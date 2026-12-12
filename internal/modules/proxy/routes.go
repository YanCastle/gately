package proxy

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/wangwanjie/gately/internal/httpx"
	"github.com/wangwanjie/gately/internal/l4proxy"
	"github.com/wangwanjie/gately/internal/proxyx"
)

// 分流规则的上游失败策略。
const (
	// FailureReject 在上游代理连接失败时直接断开（默认，宁可不连通也不泄漏直连）
	FailureReject = "reject"
	// FailureDirect 在上游代理连接失败时改为直连（会暴露本机出口地址）
	FailureDirect = "direct"
)

// Route 是一条按目标地址选择上游代理的分流规则。模块级列表按顺序匹配，第一条命中的规则生效；
// 没有命中任何规则时使用监听规则自己的出站代理设置（留空为直连）。
type Route struct {
	Key    string `json:"key"`
	Name   string `json:"name"`
	Enable bool   `json:"enable"`
	// Domains 为域名：github.com 精确匹配，.github.com 匹配该域名与任意子域，*.github.com 等价于 .github.com
	Domains []string `json:"domains"`
	// IPList 为目标 IP 或网段；只有客户端把目标以 IP 形式交给代理时才能匹配（SOCKS5 本地解析、HTTP 直连 IP）
	IPList []string `json:"ipList"`
	// Ports 为目标端口表达式（如 443,22、8000-8010），留空表示任意端口
	Ports string `json:"ports"`
	// Upstream 为命中的连接使用的上游代理：direct、update、http://、https://、socks5://（socks5h://）
	Upstream string `json:"upstream"`
	// OnFailure 为上游代理连接失败时的处理：reject（默认）或 direct
	OnFailure string `json:"onFailure"`
	Remark    string `json:"remark"`
}

// Validate 校验并规范化分流规则。
func (r *Route) Validate() error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return errors.New("请填写分流规则名称")
	}
	domains, err := normalizeDomains(r.Domains)
	if err != nil {
		return err
	}
	r.Domains = domains
	var ips []string
	for _, v := range r.IPList {
		if v = strings.TrimSpace(v); v != "" {
			ips = append(ips, v)
		}
	}
	r.IPList = ips
	if len(r.Domains) == 0 && len(r.IPList) == 0 {
		return errors.New("请至少填写一个域名或 IP / 网段")
	}
	if _, err := httpx.ParsePrefixes(r.IPList); err != nil {
		return err
	}
	if r.Ports = strings.TrimSpace(r.Ports); r.Ports != "" {
		if _, err := l4proxy.ParsePorts(r.Ports); err != nil {
			return err
		}
	}
	// 留空表示直连：界面上的「不使用代理」提交空值，规范化后与 direct 等价
	if r.Upstream = strings.TrimSpace(r.Upstream); r.Upstream == "" {
		r.Upstream = "direct"
	} else if r.Upstream, err = proxyx.Prepare(r.Upstream); err != nil {
		return err
	}
	r.OnFailure = strings.TrimSpace(r.OnFailure)
	if r.OnFailure == "" {
		r.OnFailure = FailureReject
	}
	if r.OnFailure != FailureReject && r.OnFailure != FailureDirect {
		return fmt.Errorf("未知的失败策略 %q", r.OnFailure)
	}
	r.Remark = strings.TrimSpace(r.Remark)
	return nil
}

// normalizeDomains 去掉空白、转小写、把 *.example.com 归一为 .example.com，并去掉重复项。
func normalizeDomains(list []string) ([]string, error) {
	var out []string
	for _, v := range list {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if strings.ContainsAny(v, " /\\") || strings.Contains(v, "://") || strings.Contains(v, ":") {
			return nil, fmt.Errorf("域名 %q 只能填写域名本身，不能带协议、路径或端口", v)
		}
		if strings.HasPrefix(v, "*.") {
			v = v[1:]
		}
		if strings.HasPrefix(v, ".") {
			if len(v) < 3 {
				return nil, fmt.Errorf("域名 %q 无效", v)
			}
		} else if !strings.Contains(v, ".") {
			return nil, fmt.Errorf("域名 %q 无效", v)
		}
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out, nil
}

// routeStat 是一条分流规则的运行统计，热更新后按 key 沿用。
type routeStat struct {
	hits   atomic.Int64
	errors atomic.Int64
}

// RouteStats 是分流规则的统计快照。
type RouteStats struct {
	Hits   int64 `json:"hits"`
	Errors int64 `json:"errors"`
}

// RouteView 是带统计的分流规则。
type RouteView struct {
	Route
	Stats RouteStats `json:"stats"`
}

// compiledRoute 是编译后的分流规则，运行中只读。
type compiledRoute struct {
	key       string
	name      string
	domains   []string
	ips       []netip.Prefix
	ports     []int
	upstream  string
	onFailure string
	stat      *routeStat
}

// routeTable 是一份编译结果，原子替换。
type routeTable struct {
	routes []*compiledRoute
}

// routeSelector 持有当前生效的分流规则，新连接读取一次。
type routeSelector struct {
	table atomic.Pointer[routeTable]
}

func newRouteSelector() *routeSelector { return &routeSelector{} }

// match 返回第一条命中的分流规则，没有命中时返回 nil。
func (s *routeSelector) match(host string, port int) *compiledRoute {
	if s == nil {
		return nil
	}
	t := s.table.Load()
	if t == nil {
		return nil
	}
	for _, r := range t.routes {
		if r.match(host, port) {
			return r
		}
	}
	return nil
}

// match 判断目标是否命中这条规则：端口条件与地址条件都要满足；地址条件中域名与 IP 网段任一命中即可。
func (r *compiledRoute) match(host string, port int) bool {
	if len(r.ports) > 0 && !slices.Contains(r.ports, port) {
		return false
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		for _, p := range r.ips {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}
	for _, d := range r.domains {
		if strings.HasPrefix(d, ".") {
			// 前导点同时匹配域名本身与任意子域，例如 .github.com 命中 github.com 与 api.github.com
			if host == d[1:] || strings.HasSuffix(host, d) {
				return true
			}
			continue
		}
		if host == d {
			return true
		}
	}
	return false
}

// compileRoutes 编译启用的分流规则；手工改坏的规则跳过，不影响其他规则与监听。
func compileRoutes(routes []Route, stats map[string]*routeStat) (*routeTable, map[string]*routeStat) {
	next := make(map[string]*routeStat, len(routes))
	t := &routeTable{}
	for i := range routes {
		route := routes[i]
		stat := stats[route.Key]
		if stat == nil {
			stat = &routeStat{}
		}
		if !route.Enable {
			// 停用的规则保留统计，重新启用后继续累计
			next[route.Key] = stat
			continue
		}
		r := &compiledRoute{
			key:       route.Key,
			name:      route.Name,
			domains:   slices.Clone(route.Domains),
			upstream:  route.Upstream,
			onFailure: route.OnFailure,
		}
		if r.onFailure == "" {
			r.onFailure = FailureReject
		}
		if r.domains == nil {
			r.domains = []string{}
		}
		if route.Ports != "" {
			ports, err := l4proxy.ParsePorts(route.Ports)
			if err != nil {
				continue
			}
			r.ports = ports
		}
		ips, err := httpx.ParsePrefixes(route.IPList)
		if err != nil {
			continue
		}
		r.ips = ips
		if len(r.domains) == 0 && len(r.ips) == 0 {
			continue
		}
		r.stat = stat
		next[route.Key] = stat
		t.routes = append(t.routes, r)
	}
	return t, next
}

// routeView 输出分流规则，上游代理中的密码按规则掩码。
func (m *Module) routeViewLocked(r Route) RouteView {
	stats := RouteStats{}
	if s := m.routeStats[r.Key]; s != nil {
		stats.Hits = s.hits.Load()
		stats.Errors = s.errors.Load()
	}
	r.Upstream = proxyx.Mask(r.Upstream)
	return RouteView{Route: r, Stats: stats}
}

// keepRoutePass 把提交中仍为掩码的上游密码恢复为原值。
func keepRoutePass(old, updated *Route) {
	if u, err := proxyx.Keep(old.Upstream, updated.Upstream); err == nil {
		updated.Upstream = u
	}
}

// checkRoute 检查分流规则的上游代理没有指向本模块自己的监听端口，避免代理链形成环路。
func (m *Module) checkRoute(r *Route) error {
	u, direct := proxyx.Resolve(r.Upstream)
	if direct || u == nil {
		return nil
	}
	port := u.Port()
	if port == "" {
		return nil
	}
	if !isLocalHost(u.Hostname()) {
		return nil
	}
	for _, rule := range m.cfg.Rules {
		if !rule.Enable {
			continue
		}
		ports, err := l4proxy.ParsePorts(rule.ListenPorts)
		if err != nil {
			continue
		}
		if n, err := strconv.Atoi(port); err == nil && slices.Contains(ports, n) {
			return fmt.Errorf("上游代理不能指向本模块自己的监听端口 %s", net.JoinHostPort(u.Hostname(), port))
		}
	}
	return nil
}

func isLocalHost(host string) bool {
	if host == "" || host == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback() || ip.Unmap().IsUnspecified()
	}
	return false
}
