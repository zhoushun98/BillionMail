package cmd

import (
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/util/guid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startProbeServer 起一个最小 GoFrame 服务：/public 公开，/secret 受保护。
// 鉴权 hook 与项目一样按 r.URL.Path 判断。wrap 为 true 时使用入口处理器。
func startProbeServer(t *testing.T, wrap bool) string {
	t.Helper()
	s := g.Server(guid.S())
	s.SetDumpRouterMap(false)
	s.SetAddr("127.0.0.1:0")
	s.BindHookHandler("/*", ghttp.HookBeforeServe, func(r *ghttp.Request) {
		if r.URL.Path != "/public" {
			r.Response.WriteStatus(http.StatusForbidden, "forbidden")
			r.ExitAll()
		}
	})
	s.BindHandler("/public", func(r *ghttp.Request) { r.Response.Write("public") })
	s.BindHandler("/secret", func(r *ghttp.Request) { r.Response.Write("SECRET-HANDLER") })
	if wrap {
		s.SetHandler(newEntryHandler(s.ServeHTTP, entryOptions{sessionIDName: "billion_mail"}))
	}
	require.NoError(t, s.Start())
	t.Cleanup(func() { _ = s.Shutdown() })
	time.Sleep(100 * time.Millisecond)
	return fmt.Sprintf("http://127.0.0.1:%d", s.GetListenedPort())
}

func getWithHeader(t *testing.T, url, key, value string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	req.Header.Set(key, value)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return string(body)
}

// 复现：GoFrame 按 X-Url-Path 请求头选路由，鉴权看到的却是公开路径
func TestXUrlPathBypass_ReproducesWithoutEntryHandler(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a real HTTP server")
	}
	base := startProbeServer(t, false)
	assert.Equal(t, "SECRET-HANDLER", getWithHeader(t, base+"/public", "X-Url-Path", "/secret"))
}

func TestEntryHandler_BlocksXUrlPathRouting(t *testing.T) {
	base := startProbeServer(t, true)

	assert.Equal(t, "public", getWithHeader(t, base+"/public", "X-Url-Path", "/secret"))
	assert.Equal(t, "public", getWithHeader(t, base+"/public", "x-url-path", "/secret"))
	assert.Equal(t, "forbidden", getWithHeader(t, base+"/secret", "X-Test", "1"))
	assert.Equal(t, "public", getWithHeader(t, base+"/public", "X-Test", "1"))
}

// captureRequest 用入口处理器包一个记录请求的 next，返回 next 看到的请求
func captureRequest(t *testing.T, opts entryOptions, req *http.Request) *http.Request {
	t.Helper()
	var seen *http.Request
	h := newEntryHandler(func(w http.ResponseWriter, r *http.Request) { seen = r }, opts)
	h(nil, req)
	require.NotNil(t, seen)
	return seen
}

// core 直接面对公网：客户端自带的 X-Forwarded-For 等头一律删除，GetClientIp 回落到 TCP 源地址，
// IP 白名单、登录限速、API 白名单、访问日志（fail2ban）都不能再被伪造
func TestEntryHandler_StripsClientIPHeadersFromUntrustedPeers(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://x/api/login", nil)
	req.RemoteAddr = "203.0.113.7:51234"
	for _, h := range clientIPHeaders {
		req.Header.Set(h, "127.0.0.1")
	}
	seen := captureRequest(t, entryOptions{}, req)
	for _, h := range clientIPHeaders {
		assert.Empty(t, seen.Header.Get(h), h)
	}
}

func TestEntryHandler_KeepsClientIPHeadersFromTrustedProxy(t *testing.T) {
	trusted, err := parseTrustedProxies("10.0.0.0/8, 192.168.1.10")
	require.NoError(t, err)

	req, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	req.RemoteAddr = "10.1.2.3:443"
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	seen := captureRequest(t, entryOptions{trustedProxies: trusted}, req)
	assert.Equal(t, "198.51.100.9", seen.Header.Get("X-Forwarded-For"))

	req2, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	req2.RemoteAddr = "192.168.1.11:443"
	req2.Header.Set("X-Forwarded-For", "198.51.100.9")
	seen2 := captureRequest(t, entryOptions{trustedProxies: trusted}, req2)
	assert.Empty(t, seen2.Header.Get("X-Forwarded-For"))
}

func TestParseTrustedProxies(t *testing.T) {
	got, err := parseTrustedProxies("")
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = parseTrustedProxies("not-an-ip")
	assert.Error(t, err)
}

// GoFrame 文件会话存储直接用会话 ID 拼文件名：带 ../ 的会话 ID 会在会话目录外建文件
func TestEntryHandler_DropsInvalidSessionIDs(t *testing.T) {
	opts := entryOptions{sessionIDName: "billion_mail"}

	req, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	req.Header.Set("billion_mail", "../../../etc/cron.d/x")
	req.Header.Set("Cookie", "billion_mail=../../tmp/evil; other=1")
	seen := captureRequest(t, opts, req)
	assert.Empty(t, seen.Header.Get("billion_mail"))
	_, err := seen.Cookie("billion_mail")
	assert.Error(t, err, "非法会话 cookie 应被丢弃")
	c, err := seen.Cookie("other")
	require.NoError(t, err)
	assert.Equal(t, "1", c.Value)

	good := "1ajmrd5q4d0d7c0abc1234567890abcd"
	req2, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	req2.Header.Set("Cookie", "billion_mail="+good)
	seen2 := captureRequest(t, opts, req2)
	c2, err := seen2.Cookie("billion_mail")
	require.NoError(t, err)
	assert.Equal(t, good, c2.Value)
}
