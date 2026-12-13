package askai

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
	"unicode/utf8"
)

// 与 AI 供应商（上游）通信时的资源上限。上游地址由用户配置，可能是异常或恶意的服务；
// 这里不限制内网地址，因为用户可能使用本机的 Ollama 等服务。

const (
	// 读取上游普通响应体（如 /models）的上限
	maxUpstreamBodySize = 10 << 20
	// 上游错误响应体的上限：go-openai 会用 io.ReadAll 读取并整段拼进错误信息
	maxUpstreamErrorBodySize = 1 << 20
	// 返回给前端的上游错误信息长度上限（字节）
	maxUpstreamErrorLen = 300

	upstreamDialTimeout         = 10 * time.Second
	upstreamTLSHandshakeTimeout = 10 * time.Second
	// 等待响应头的上限；本地模型首次加载可能较慢，留得宽一些
	upstreamResponseHeaderTimeout = 120 * time.Second
)

// upstreamHTTPClient 供 go-openai 使用的共享 HTTP 客户端。
var upstreamHTTPClient = newUpstreamHTTPClient(upstreamResponseHeaderTimeout)

// newUpstreamHTTPClient 连接、TLS 握手、等待响应头都有超时，但不设整体 Timeout，
// 否则流式长回复会在中途被截断。
func newUpstreamHTTPClient(responseHeaderTimeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   upstreamDialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   upstreamTLSHandshakeTimeout,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &http.Client{Transport: &limitErrorBodyTransport{base: transport, limit: maxUpstreamErrorBodySize}}
}

// limitErrorBodyTransport 只对失败状态码的响应体限量，正常的流式响应不受影响。
type limitErrorBodyTransport struct {
	base  http.RoundTripper
	limit int64
}

func (t *limitErrorBodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if err != nil || (resp.StatusCode >= http.StatusOK && resp.StatusCode < http.StatusBadRequest) {
		return resp, err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.LimitReader(resp.Body, t.limit), resp.Body}
	return resp, nil
}

// readLimitedBody 最多读取 limit 字节，超出时返回错误而不是静默截断。
func readLimitedBody(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response body exceeds %d bytes", limit)
	}
	return data, nil
}

// truncateError 截断过长的错误信息再返回给前端：上游错误里可能带整段响应体或用户填写的超长 URL。
func truncateError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if len(msg) <= maxUpstreamErrorLen {
		return err
	}
	const suffix = "..."
	cut := maxUpstreamErrorLen - len(suffix)
	// 退到字符边界，避免切坏多字节字符
	for cut > 0 && !utf8.RuneStart(msg[cut]) {
		cut--
	}
	return errors.New(msg[:cut] + suffix)
}
