package webservice

import (
	"errors"
	"net/url"

	"github.com/wangwanjie/gately/internal/crud"
)

// 站点「使用代理连接后端」的代理地址可带 用户名:密码@：接口输出时密码显示为掩码（只读账号与只读令牌看不到明文），
// 提交仍为掩码的地址沿用已保存的密码，做法与站点认证用户一致（见 siteusers.go）。

// errProxyPassLost 为掩码密码找不到原值时的提示（完整字面量，便于翻译）
var errProxyPassLost = errors.New("后端代理地址中的密码已隐藏且找不到原密码，请重新填写完整的代理地址")

// proxyParts 拆出代理地址中的协议、用户名、密码与主机；没有账号或地址无法解析时 ok 为 false
func proxyParts(raw string) (scheme, user, pass, host string, ok bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Host == "" {
		return "", "", "", "", false
	}
	pass, has := u.User.Password()
	if !has {
		return "", "", "", "", false
	}
	return u.Scheme, u.User.Username(), pass, u.Host, true
}

// joinProxy 按协议、账号与主机重新拼出代理地址（用户名与密码按 URL 规则转义）
func joinProxy(scheme, user, pass, host string) string {
	u := url.URL{Scheme: scheme, User: url.UserPassword(user, pass), Host: host}
	return u.String()
}

// maskUpstreamProxy 返回密码被掩码的代理地址；没有密码的地址原样返回。
func maskUpstreamProxy(raw string) string {
	scheme, user, _, host, ok := proxyParts(raw)
	if !ok {
		return raw
	}
	// 掩码里的 * 经 net/url 会被转义成 %2A，这里自行拼接让界面看到原样的掩码
	return scheme + "://" + url.User(user).String() + ":" + crud.SecretMask + "@" + host
}

// savedProxyPass 在已保存的站点中查找与 scheme、user、host 都相同且密码不是掩码的代理地址，返回其密码；
// 同一账号有多个不同密码时不确定，视为找不到。
func savedProxyPass(sites []Site, scheme, user, host string) (string, bool) {
	found := ""
	for _, s := range sites {
		sc, us, pw, ho, ok := proxyParts(s.UpstreamProxy)
		if !ok || sc != scheme || us != user || ho != host || pw == crud.SecretMask {
			continue
		}
		if found != "" && found != pw {
			return "", false
		}
		found = pw
	}
	return found, found != ""
}

// restoreProxy 把站点中仍为掩码密码的后端代理地址恢复为已保存的密码：
// 先沿用同一站点（prev）中同一账号的密码（改了主机或协议也沿用），再按完整的 协议+账号+主机 在全部站点中查找。
func (m *Module) restoreProxy(s *Site, prev *Site) error {
	scheme, user, pass, host, ok := proxyParts(s.UpstreamProxy)
	if ok && pass == crud.SecretMask {
		restored := false
		if prev != nil {
			if _, pu, pp, _, pok := proxyParts(prev.UpstreamProxy); pok && pu == user && pp != crud.SecretMask {
				s.UpstreamProxy = joinProxy(scheme, user, pp, host)
				restored = true
			}
		}
		if !restored {
			var all []Site
			for _, l := range m.cfg.Listeners {
				all = append(all, l.Sites...)
				all = append(all, l.Default)
			}
			pp, found := savedProxyPass(all, scheme, user, host)
			if !found {
				return errProxyPassLost
			}
			s.UpstreamProxy = joinProxy(scheme, user, pp, host)
		}
	}
	return m.restoreOriginProxies(s, prev)
}

// restoreOriginProxies 恢复站点回源配置中仍为掩码的代理密码：先沿用同一站点（prev）中同一 key 配置的密码，
// 再按 协议+账号+主机 在全部站点（含回源配置）中查找。调用方需持有模块锁。
func (m *Module) restoreOriginProxies(s *Site, prev *Site) error {
	if len(s.OriginConfigs) == 0 {
		return nil
	}
	prevByKey := map[string]*OriginConfig{}
	if prev != nil {
		for i := range prev.OriginConfigs {
			prevByKey[prev.OriginConfigs[i].Key] = &prev.OriginConfigs[i]
		}
	}
	var all []OriginConfig
	var allSites []Site
	for _, l := range m.cfg.Listeners {
		for _, site := range l.Sites {
			all = append(all, site.OriginConfigs...)
			allSites = append(allSites, site)
		}
		all = append(all, l.Default.OriginConfigs...)
		allSites = append(allSites, l.Default)
	}
	for i := range s.OriginConfigs {
		o := &s.OriginConfigs[i]
		scheme, user, pass, host, ok := proxyParts(o.UpstreamProxy)
		if !ok || pass != crud.SecretMask {
			continue
		}
		restored := false
		if po := prevByKey[o.Key]; po != nil {
			if _, pu, pp, _, pok := proxyParts(po.UpstreamProxy); pok && pu == user && pp != crud.SecretMask {
				o.UpstreamProxy = joinProxy(scheme, user, pp, host)
				restored = true
			}
		}
		if restored {
			continue
		}
		candidates := append([]Site{}, allSites...)
		for _, other := range all {
			candidates = append(candidates, Site{UpstreamProxy: other.UpstreamProxy})
		}
		if pp, found := savedProxyPass(candidates, scheme, user, host); found {
			o.UpstreamProxy = joinProxy(scheme, user, pp, host)
			continue
		}
		return errProxyPassLost
	}
	return nil
}

// restoreListenerProxies 恢复监听内各站点（含默认站点）的掩码代理密码：按站点 key 对应已保存的站点。调用方需持有模块锁。
func (m *Module) restoreListenerProxies(old *Listener, l *Listener) error {
	prevByKey := map[string]*Site{}
	if old != nil {
		for i := range old.Sites {
			if old.Sites[i].Key != "" {
				prevByKey[old.Sites[i].Key] = &old.Sites[i]
			}
		}
	}
	for i := range l.Sites {
		var prev *Site
		if l.Sites[i].Key != "" {
			prev = prevByKey[l.Sites[i].Key]
		}
		if err := m.restoreProxy(&l.Sites[i], prev); err != nil {
			return err
		}
	}
	var prevDefault *Site
	if old != nil {
		prevDefault = &old.Default
	}
	return m.restoreProxy(&l.Default, prevDefault)
}
