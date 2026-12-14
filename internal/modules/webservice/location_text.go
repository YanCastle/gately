package webservice

import (
	"errors"
	"net/http"
)

// newTextLocation 为一条固定内容分路径规则创建处理器。
// 正文与响应头中的变量、按 Content-Type 转义、错误页等沿用固定文本站点的实现；
// 站点级响应头也会应用，规则自己的字段只覆盖固定内容相关设置。
func (h *siteHandler) newTextLocation(loc Location) http.Handler {
	s := h.site
	s.Type = TypeText
	s.Text = loc.Text
	s.ContentType = loc.ContentType
	s.StatusCode = loc.StatusCode
	if s.StatusCode == 0 {
		s.StatusCode = http.StatusOK
	}
	if s.ContentType == "" {
		s.ContentType = "text/plain; charset=utf-8"
	}
	escape := textEscaper(s.ContentType)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := expandRequestVars(&s, r, s.Text, escape)
		if errors.Is(err, errBadHost) {
			writeErrorPage(h.errPage, w, r, http.StatusBadRequest, "请求无效", "请求的域名不合法")
			return
		}
		if err != nil {
			h.reqLog(r).Warnf("固定内容暂不可用: %v", err)
			writeErrorPage(h.errPage, w, r, http.StatusServiceUnavailable, "内容暂不可用", "页面内容暂时无法确定，请稍后重试。")
			return
		}
		applyHeadersVars(w.Header(), s.ResponseHeaders, &s, r)
		w.Header().Set("Content-Type", s.ContentType)
		w.WriteHeader(s.StatusCode)
		_, _ = w.Write([]byte(body))
	})
}
