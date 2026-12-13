package askai

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTruncateError(t *testing.T) {
	assert.Nil(t, truncateError(nil))

	short := errors.New("short error")
	assert.Equal(t, short, truncateError(short))

	long := truncateError(errors.New(strings.Repeat("a", 5000)))
	assert.LessOrEqual(t, len(long.Error()), 300)
	assert.True(t, strings.HasSuffix(long.Error(), "..."))

	// 按字符边界截断，不能切坏多字节字符
	cjk := truncateError(errors.New(strings.Repeat("错", 500)))
	assert.LessOrEqual(t, len(cjk.Error()), 300)
	assert.True(t, utf8.ValidString(cjk.Error()))
}

func TestReadLimitedBody(t *testing.T) {
	data, err := readLimitedBody(strings.NewReader("12345"), 5)
	require.NoError(t, err)
	assert.Equal(t, "12345", string(data))

	_, err = readLimitedBody(strings.NewReader("123456"), 5)
	assert.Error(t, err)
}

func TestNewUpstreamHTTPClient_Config(t *testing.T) {
	client := newUpstreamHTTPClient(upstreamResponseHeaderTimeout)
	// 不能设整体超时，否则流式长回复会被截断
	assert.Zero(t, client.Timeout)
	lt, ok := client.Transport.(*limitErrorBodyTransport)
	require.True(t, ok)
	tr, ok := lt.base.(*http.Transport)
	require.True(t, ok)
	assert.NotNil(t, tr.DialContext)
	assert.NotNil(t, tr.Proxy, "保留环境变量代理设置")
	assert.Greater(t, tr.TLSHandshakeTimeout, time.Duration(0))
	assert.Greater(t, tr.ResponseHeaderTimeout, time.Duration(0))
}

func TestNewUpstreamHTTPClient_ResponseHeaderTimeout(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	upstream, _ := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})

	client := newUpstreamHTTPClient(200 * time.Millisecond)
	start := time.Now()
	resp, err := client.Get(upstream.URL)
	if resp != nil {
		resp.Body.Close()
	}
	assert.Error(t, err)
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestNewUpstreamHTTPClient_LongStreamNotCut(t *testing.T) {
	upstream, _ := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		for i := 0; i < 5; i++ {
			writeSSE(w, fmt.Sprintf("chunk-%d", i))
			time.Sleep(150 * time.Millisecond)
		}
	})

	// 响应头超时只约束等待响应头的时间，响应体持续时间超过它也不能被截断
	client := newUpstreamHTTPClient(200 * time.Millisecond)
	resp, err := client.Get(upstream.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Contains(t, string(body), "chunk-4")
}

func TestNewUpstreamHTTPClient_LimitsErrorBody(t *testing.T) {
	big := strings.Repeat("x", 3*maxUpstreamErrorBodySize)
	upstream, _ := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		if r.URL.Path == "/error" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = io.WriteString(w, big)
	})
	client := newUpstreamHTTPClient(upstreamResponseHeaderTimeout)

	// go-openai 用 io.ReadAll 读取错误响应并拼进错误信息，错误响应体必须限量
	resp, err := client.Get(upstream.URL + "/error")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, maxUpstreamErrorBodySize, len(body))

	// 正常响应（流式回复）不受影响
	resp, err = client.Get(upstream.URL + "/ok")
	require.NoError(t, err)
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	assert.Equal(t, len(big), len(body))
}

func TestGetClient_UsesUpstreamHTTPClient(t *testing.T) {
	// 拦截所有请求并直接返回伪造的流式响应，不会真正连网
	var used atomic.Int32
	orig := upstreamHTTPClient
	upstreamHTTPClient = &http.Client{Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		used.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       io.NopCloser(strings.NewReader("data: " + sseContentChunk + "\n\ndata: [DONE]\n\n")),
			Request:    r,
		}, nil
	})}
	t.Cleanup(func() { upstreamHTTPClient = orig })

	for _, supplier := range []string{"OpenAI", "my-llm"} {
		// 127.0.0.1:1 若未被拦截会直接连接失败
		o := &OpenAI{ApiKey: "sk", BaseUrl: "http://127.0.0.1:1/v1", SupplierName: supplier}
		stream, err := o.GetClient().CreateChatCompletionStream(context.Background(), testChatRequest())
		require.NoError(t, err, supplier)
		stream.Close()
	}
	assert.Equal(t, int32(2), used.Load())
}

// 上游错误（go-openai 会把整段错误响应体拼进错误信息）返回前端前要截断到 300 字符以内。
func TestCreateChatCompletionStream_TruncatesUpstreamError(t *testing.T) {
	useTempWorkDir(t)
	chatId := GetUUID()
	upstream, _ := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "<html>"+strings.Repeat("upstream proxy error page ", 20000)+"</html>")
	})

	o := newTestOpenAI(context.Background(), chatId, upstream.URL)
	// 创建流失败时直接返回，不会用到 request
	err := o.CreateChatCompletionStream(nil, testChatRequest(), true)
	require.Error(t, err)
	assert.LessOrEqual(t, len(err.Error()), 300)
}

func TestTesting_TruncatesError(t *testing.T) {
	// 127.0.0.1:1 会立即拒绝连接；错误信息里会带上整段 URL
	longUrl := "http://127.0.0.1:1/" + strings.Repeat("a", 2000)
	err := Testing("my-llm", longUrl, "sk")
	require.Error(t, err)
	assert.LessOrEqual(t, len(err.Error()), 300)
}

func TestGetCloudModels_LimitsResponseBody(t *testing.T) {
	useTempWorkDir(t)
	modelsJSON := `{"data":[{"id":"m1","object":"model","owned_by":"x"}]}`
	upstream, _ := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		_, _ = io.WriteString(w, modelsJSON)
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer sk-big") {
			// 合法 JSON 后面跟超过上限的空白：不加上限时会被整段读入内存
			_, _ = io.WriteString(w, strings.Repeat(" ", maxUpstreamBodySize))
		}
	})

	require.NoError(t, AddSupplier("Big", "big", upstream.URL, "sk-big"))
	GetCloudModels("big")
	assert.Empty(t, GetModelList("big"), "超过上限的响应应被拒绝")

	require.NoError(t, AddSupplier("Normal", "normal", upstream.URL, "sk-normal"))
	GetCloudModels("normal")
	models := GetModelList("normal")
	require.Len(t, models, 1)
	assert.Equal(t, "m1", models[0].ModelId)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
