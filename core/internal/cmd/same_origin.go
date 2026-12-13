package cmd

import (
	"net/http"
	"net/url"
	"strings"
)

// isSameOriginWrite 判断改动型请求（非 GET/HEAD/OPTIONS）是否来自同源页面。
// /rspamd 代理靠会话 Cookie 鉴权并注入控制器口令，外站表单 POST 会带上 Cookie（会话 Cookie 以前
// 实际没有 SameSite），必须核对 Origin，没有 Origin 时核对 Referer；两者都没有则拒绝。
func isSameOriginWrite(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	source := r.Header.Get("Origin")
	if source == "" || source == "null" {
		source = r.Header.Get("Referer")
	}
	if source == "" {
		return false
	}
	u, err := url.Parse(source)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}
