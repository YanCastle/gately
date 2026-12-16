package webservice

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
)

// 分路径规则的类型。
const (
	// LocationProxy 为反向代理（默认）
	LocationProxy = "proxy"
	// LocationStatic 为静态文件服务
	LocationStatic = "static"
	// LocationText 为固定内容（域名归属校验文件等）
	LocationText = "text"
)

// Location 把站点下某个路径前缀的请求分到另一组后端或一个静态文件目录，
// 相当于 nginx 的 location /api/ { proxy_pass ...; } 与 location /static/ { root ...; }。
// 反向代理规则默认路径原样转发；StripPrefix 开启时去掉前缀再转发（nginx 的 proxy_pass 带 URI 的写法）。
// 静态文件规则在 StripPrefix 开启时先去掉前缀再在目录中查找（nginx 的 alias），关闭时按完整请求路径查找（nginx 的 root）。
// 其余反向代理设置（Host、转发头、TLS 校验等）沿用站点。
type Location struct {
	// Prefix 为路径前缀，按路径段边界匹配：/api 与 /api/ 都匹配 /api 及 /api/x，不匹配 /apix
	Prefix string `json:"prefix"`
	// Type 为规则类型：空或 proxy 为反向代理，static 为静态文件，text 为固定内容
	Type string `json:"type,omitempty"`
	// Targets 为该路径的后端，格式同站点后端；留空时沿用站点后端，只追加请求头
	Targets []string `json:"targets"`
	// StripPrefix 开启时转发或查找文件前去掉路径前缀：反向代理时 /api/zyqd/abc 发往后端为 /abc，
	// 后端地址自带的路径会接在前面；静态文件时在目录中查找去掉前缀后的路径（nginx 的 alias）
	StripPrefix bool `json:"stripPrefix"`
	// RequestHeaders 追加在站点请求头之后，同名时覆盖站点的设置（仅反向代理）
	RequestHeaders []string `json:"requestHeaders"`
	// UpstreamH2C 为该路径单独指定 http:// 后端是否按明文 HTTP/2（h2c）连接：nil 沿用站点设置，true/false 覆盖站点设置。
	// 用于同一个站点里 gRPC 路径需要 h2c、网页路径只讲 HTTP/1.1 的场景（如 NetBird 的 Management/Signal 与 Dashboard 共用一个域名）
	UpstreamH2C *bool `json:"upstreamH2c,omitempty"`

	// 以下为静态文件规则（Type 为 static）的设置
	// Root 为静态文件目录，需为绝对路径
	Root string `json:"root,omitempty"`
	// ListDir 为 true 时目录请求列出文件
	ListDir bool `json:"listDir,omitempty"`
	// CleanURLs 时找不到文件会再尝试 路径.html 与 路径/index.html
	CleanURLs bool `json:"cleanUrls,omitempty"`
	// SPAFallback 为单页应用回退：找不到文件且地址不是静态资源时，以 200 返回该目录的 index.html
	SPAFallback bool `json:"spaFallback,omitempty"`
	// NotFoundPage 为文件不存在时返回的页面，相对 Root 的路径
	NotFoundPage string `json:"notFoundPage,omitempty"`

	// Origin 为静态文件规则引用的回源配置 key（站点 originConfigs 中的一项），
	// 本地文件缺失时按该配置从源站拉取并写入 Root 对应路径；留空时不回源
	Origin string `json:"origin,omitempty"`

	// 以下为固定内容规则（Type 为 text）的设置，字段与固定文本站点保持一致
	// Text 为返回的固定内容，允许为空
	Text string `json:"text,omitempty"`
	// ContentType 为响应 Content-Type，留空时为 text/plain; charset=utf-8
	ContentType string `json:"contentType,omitempty"`
	// StatusCode 为响应状态码，留空时为 200
	StatusCode int `json:"statusCode,omitempty"`
}

// isStatic 判断该规则是否为静态文件服务。
func (l Location) isStatic() bool { return l.Type == LocationStatic }

// isText 判断该规则是否为固定内容服务。
func (l Location) isText() bool { return l.Type == LocationText }

// locationHandler 是编译后的分路径规则。
type locationHandler struct {
	prefix string
	// stripPrefix 为转发前是否去掉前缀，按用户分流为沿用站点后端的路径重建处理器时需要
	stripPrefix bool
	// headers 为该路径追加的请求头，按用户分流时为沿用站点后端的路径重建处理器
	headers []string
	// pool 为该路径自己的连接池：自带后端，或沿用站点后端但 h2c 设置与站点不同时才有；与站点共用时为 nil
	pool *pool
	// ownTargets 为该路径自带后端；沿用站点后端的路径在按用户分流时要换成规则的后端
	ownTargets bool
	// h2c 为该路径对 h2c 的覆盖（nil 沿用站点），按用户分流重建沿用站点后端的路径时需要
	h2c *bool
	// static 为静态文件规则：与用户无关，按用户分流时原样沿用
	static  bool
	handler http.Handler
}

// validateLocations 校验分路径规则。
func (s *Site) validateLocations() error {
	if len(s.Locations) == 0 {
		return nil
	}
	// 反向代理与静态文件站点都可以按路径分流：未命中规则的请求走站点类型对应的处理器
	if s.Type != TypeProxy && s.Type != TypeStatic {
		return errors.New("分路径规则仅适用于反向代理与静态文件站点")
	}
	seen := map[string]bool{}
	for i := range s.Locations {
		l := &s.Locations[i]
		l.Prefix = strings.TrimSpace(l.Prefix)
		if !strings.HasPrefix(l.Prefix, "/") || strings.ContainsAny(l.Prefix, " ?#") {
			return fmt.Errorf("路径前缀 %q 需以 / 开头且不含空格、? 或 #", l.Prefix)
		}
		if seen[l.Prefix] {
			return fmt.Errorf("路径前缀 %s 重复", l.Prefix)
		}
		seen[l.Prefix] = true
		switch l.Type {
		case "", LocationProxy:
			// 反向代理规则不保留类型字段，旧配置保持不变
			l.Type = ""
			l.Origin = ""
			l.Targets = cleanList(l.Targets)
			for _, t := range l.Targets {
				if _, err := parseUpstream(t); err != nil {
					return err
				}
			}
			l.RequestHeaders = cleanList(l.RequestHeaders)
			if err := validateHeaderLines(l.RequestHeaders); err != nil {
				return err
			}
			// 静态文件站点没有可沿用的站点后端，这条规则必须自己填写后端
			if s.Type == TypeStatic && len(l.Targets) == 0 {
				return fmt.Errorf("路径 %s 需要填写反向代理的后端：静态文件站点没有可沿用的站点后端", l.Prefix)
			}
			if len(l.Targets) == 0 && len(l.RequestHeaders) == 0 && !l.StripPrefix && l.UpstreamH2C == nil {
				return fmt.Errorf("路径 %s 需要填写后端、请求头、h2c 设置或开启去掉前缀", l.Prefix)
			}
		case LocationStatic:
			l.Root = strings.TrimSpace(l.Root)
			if !filepath.IsAbs(l.Root) {
				return fmt.Errorf("路径 %s 的静态文件目录需为绝对路径", l.Prefix)
			}
			if err := checkStaticRoot(l.Root); err != nil {
				return fmt.Errorf("路径 %s: %w", l.Prefix, err)
			}
			l.NotFoundPage = strings.TrimSpace(l.NotFoundPage)
			if strings.Contains(l.NotFoundPage, "..") {
				return fmt.Errorf("路径 %s 的 404 页面需为目录内的相对路径", l.Prefix)
			}
			l.Origin = strings.TrimSpace(l.Origin)
			if l.Origin != "" && s.findOrigin(l.Origin) == nil {
				return fmt.Errorf("路径 %s 引用的回源配置不存在", l.Prefix)
			}
		case LocationText:
			l.Origin = ""
			// 固定内容允许为空（例如返回空校验文件），留空时补齐站点级 text 的默认值
			if l.StatusCode == 0 {
				l.StatusCode = http.StatusOK

			}
			if l.ContentType == "" {
				l.ContentType = "text/plain; charset=utf-8"

			}
			if l.StatusCode < 100 || l.StatusCode > 599 {
				return fmt.Errorf("路径 %s 的状态码无效", l.Prefix)
			}
		default:
			return fmt.Errorf("路径 %s 的类型 %q 无效，只能是 proxy、static 或 text", l.Prefix, l.Type)
		}
	}
	return nil
}

// buildLocations 为每条分路径规则创建独立的反向代理或静态文件处理器。
func (h *siteHandler) buildLocations() error {
	for _, loc := range h.site.Locations {
		if loc.isStatic() {
			h.locations = append(h.locations, &locationHandler{prefix: loc.Prefix, static: true, handler: h.newStaticLocation(loc)})
			continue
		}
		if loc.isText() {
			h.locations = append(h.locations, &locationHandler{prefix: loc.Prefix, handler: h.newTextLocation(loc)})
			continue
		}
		// 配置未经校验（手工编辑配置文件）时可能既没有自己的后端、站点也没有可沿用的后端，跳过这条规则，
		// 避免用空的后端组处理请求
		if len(loc.Targets) == 0 && len(h.site.Targets) == 0 {
			if h.log != nil {
				h.log.Warnf("站点 %s 的分路径 %s 没有后端，已跳过", siteLabel(h.site), loc.Prefix)
			}
			continue
		}
		s := h.site
		// 请求头先应用站点的，再应用路径的，同名时以路径为准
		s.RequestHeaders = append(append([]string{}, h.site.RequestHeaders...), loc.RequestHeaders...)
		if loc.UpstreamH2C != nil {
			s.UpstreamH2C = *loc.UpstreamH2C
		}
		p := h.pool
		// 自带后端，或 h2c 与站点不同（连接方式不同，不能共用站点的连接池）时，该路径用自己的后端组
		if len(loc.Targets) > 0 || s.UpstreamH2C != h.site.UpstreamH2C {
			if len(loc.Targets) > 0 {
				s.Targets = loc.Targets
			}
			var err error
			if p, err = newPool(s, h.log); err != nil {
				return err
			}
			p.site = siteLabel(h.site) + " " + loc.Prefix
			p.scope, p.match = scopeLocation, loc.Prefix
		}
		lh := &locationHandler{prefix: loc.Prefix, headers: loc.RequestHeaders, stripPrefix: loc.StripPrefix, ownTargets: len(loc.Targets) > 0, h2c: loc.UpstreamH2C, handler: h.newProxy(s, p, stripPrefixOf(loc))}
		if p != h.pool {
			lh.pool = p
		}
		h.locations = append(h.locations, lh)
	}
	// 最长前缀优先
	sort.SliceStable(h.locations, func(i, j int) bool { return len(h.locations[i].prefix) > len(h.locations[j].prefix) })
	return nil
}

// newStaticLocation 为一条静态文件分路径规则创建处理器：目录、目录列表、无扩展名地址、单页应用回退与 404 页面
// 都取该规则自己的设置，响应头、压缩与错误页沿用站点。
// StripPrefix 开启时先去掉路径前缀再在目录中查找（nginx 的 alias），关闭时按完整请求路径查找（nginx 的 root）。
func (h *siteHandler) newStaticLocation(loc Location) http.Handler {
	root := strings.TrimSpace(loc.Root)
	// 保存时已校验；这里兜住升级前保存或手工编辑的配置，避免以当前工作目录提供文件
	if !filepath.IsAbs(root) {
		if h.log != nil {
			h.log.Warnf("站点 %s 的分路径 %s 静态文件目录 %q 需为绝对路径，已停止提供文件", siteLabel(h.site), loc.Prefix, loc.Root)
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.logStaticError(w, r, fmt.Errorf("分路径 %s 的静态文件目录 %q 需为绝对路径", loc.Prefix, loc.Root))
			writeErrorPage(h.errPage, w, r, http.StatusForbidden, "站点目录不可用", "站点的文件目录设置有误，请联系站点管理员。")
		})
	}
	s := h.site
	s.Root = root
	s.ListDir = loc.ListDir
	s.CleanURLs = loc.CleanURLs
	s.SPAFallback = loc.SPAFallback
	s.NotFoundPage = loc.NotFoundPage
	s.Origin = loc.Origin
	inner := h.newStatic(s)
	if !loc.StripPrefix || loc.Prefix == "/" {
		return inner
	}
	// 去掉前缀后前缀本身映射到目录根：与 nginx 一致，不带结尾斜杠的地址先跳转到带斜杠的地址，
	// 否则页面里的相对链接会以当前目录为基准解析，指向错误的地址
	bare := strings.TrimRight(loc.Prefix, "/")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cleanReqPath(r.URL.Path) == bare && !strings.HasSuffix(r.URL.Path, "/") {
			to := r.URL.Path + "/"
			if r.URL.RawQuery != "" {
				to += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, to, http.StatusMovedPermanently)
			return
		}
		r2 := shallowRequest(r)
		u := *r.URL
		stripLocationPrefix(&u, loc.Prefix)
		r2.URL = &u
		inner.ServeHTTP(w, r2)
	})
}

// dispatchLocations 按路径前缀在 locs 中选择后端，未命中时交给 fallback。
func (h *siteHandler) dispatchLocations(locs []*locationHandler, fallback http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := cleanReqPath(r.URL.Path)
		for _, l := range locs {
			if prefixMatch(l.prefix, p) {
				l.handler.ServeHTTP(w, r)
				return
			}
		}
		fallback.ServeHTTP(w, r)
	})
}

// stripPrefixOf 返回需要在转发前去掉的路径前缀，未开启时为空。
func stripPrefixOf(l Location) string {
	if !l.StripPrefix {
		return ""
	}
	return l.Prefix
}

// stripLocationPrefix 去掉请求路径的前缀并保留查询串，结果始终以 / 开头。
// 先按与分流匹配相同的方式清理路径（合并 //、解析 . 与 ..），避免用 /api/../x 这类写法越过前缀；
// 去掉前缀后原路径若以 / 结尾则保留，后端对 /dir 与 /dir/ 的处理可能不同。
func stripLocationPrefix(u *url.URL, prefix string) {
	if prefix == "" || prefix == "/" {
		return
	}
	p := cleanReqPath(u.Path)
	if !prefixMatch(prefix, p) {
		return
	}
	rest := strings.TrimPrefix(p, strings.TrimRight(prefix, "/"))
	if rest == "" {
		rest = "/"
	}
	if strings.HasSuffix(u.Path, "/") && !strings.HasSuffix(rest, "/") {
		rest += "/"
	}
	u.Path = rest
	// 路径已按解码后的值重建，原始编码需让标准库重新生成
	u.RawPath = ""
}
