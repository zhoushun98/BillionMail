package cmd

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"

	"github.com/gogf/gf/v2/net/ghttp"
)

// clientIPHeaders 是 GoFrame GetClientIp（ghttp_request.go）会优先采信的请求头。
var clientIPHeaders = []string{
	"X-Forwarded-For",
	"Proxy-Client-IP",
	"WL-Proxy-Client-IP",
	"HTTP_CLIENT_IP",
	"HTTP_X_FORWARDED_FOR",
	"X-Real-IP",
}

// validSessionID：GoFrame 生成的会话 ID 只含字母数字。文件会话存储直接用它拼文件名。
var validSessionID = regexp.MustCompile(`^[A-Za-z0-9]{16,128}$`)

type entryOptions struct {
	// trustedProxies 内的对端才保留 X-Forwarded-For 等头（core 前面有反向代理时配置 TRUSTED_PROXIES）
	trustedProxies []netip.Prefix
	sessionIDName  string
}

// newEntryHandler 在请求进入 GoFrame 路由之前清理请求头：
//
//   - X-Url-Path：GoFrame 按它选择处理器而 r.URL.Path 不变，SafePath/IP 白名单/JWT/RBAC 都按
//     r.URL.Path 判断——带上它就能以免登录路径的身份执行任意管理接口。项目不使用该机制。
//   - X-Forwarded-For 等：core 直接面对公网，客户端自带的这些头会被 GetClientIp 采信，
//     IP 白名单、登录限速、API 白名单、fail2ban 依赖的访问日志都能被伪造。
//     只有来自 TRUSTED_PROXIES 的请求才保留。
//   - 会话 ID：文件会话存储用会话 ID 拼文件名，含 ../ 的值能在会话目录外建文件，非法值直接丢弃。
func newEntryHandler(next func(http.ResponseWriter, *http.Request), opts entryOptions) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(ghttp.HeaderXUrlPath)
		if !peerIsTrustedProxy(r.RemoteAddr, opts.trustedProxies) {
			for _, h := range clientIPHeaders {
				r.Header.Del(h)
			}
		}
		if opts.sessionIDName != "" {
			dropInvalidSessionID(r, opts.sessionIDName)
		}
		next(w, r)
	}
}

func peerIsTrustedProxy(remoteAddr string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// parseTrustedProxies 解析逗号分隔的 IP / CIDR 列表，例如 "127.0.0.1, 172.16.0.0/12"。
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			p, err := netip.ParsePrefix(item)
			if err != nil {
				return nil, fmt.Errorf("invalid TRUSTED_PROXIES entry %q: %w", item, err)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(item)
		if err != nil {
			return nil, fmt.Errorf("invalid TRUSTED_PROXIES entry %q: %w", item, err)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func dropInvalidSessionID(r *http.Request, name string) {
	if v := r.Header.Get(name); v != "" && !validSessionID.MatchString(v) {
		r.Header.Del(name)
	}
	cookies := r.Cookies()
	kept := make([]*http.Cookie, 0, len(cookies))
	dropped := false
	for _, c := range cookies {
		if c.Name == name && !validSessionID.MatchString(c.Value) {
			dropped = true
			continue
		}
		kept = append(kept, c)
	}
	if dropped {
		r.Header.Del("Cookie")
		for _, c := range kept {
			r.AddCookie(c)
		}
	}
}
