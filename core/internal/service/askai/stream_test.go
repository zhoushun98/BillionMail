package askai

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"billionmail-core/internal/service/public"

	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/net/ghttp"
	"github.com/gogf/gf/v2/util/guid"
	openai "github.com/sashabaranov/go-openai"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 以下脚手架模拟 OpenAI 兼容的流式接口，并在真实的 GoFrame 请求里运行 CreateChatCompletionStream：
// WriteEvent 依赖 ghttp.Request，结束时 WriteExit 会以 panic 的方式退出 handler。

const (
	sseContentChunk      = `{"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"hello"},"finish_reason":null}]}`
	sseFinishChunk       = `{"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	sseEmptyChoicesChunk = `{"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`
	sseDone              = `[DONE]`
)

// OpenAI 流式工具调用的分片格式：首片带 id/name、arguments 为空，参数在后续分片里，最后一片给出 finish_reason。
var sseToolCallChunks = []string{
	`{"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"http_request","arguments":""}}]},"finish_reason":null}]}`,
	`{"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"url\":\"http://example.com\"}"}}]},"finish_reason":null}]}`,
	`{"id":"c1","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	sseDone,
}

// writeSSE 按 SSE 格式逐条写出并立即 flush。
func writeSSE(w http.ResponseWriter, chunks ...string) {
	w.Header().Set("Content-Type", "text/event-stream")
	flusher, _ := w.(http.Flusher)
	for _, chunk := range chunks {
		fmt.Fprintf(w, "data: %s\n\n", chunk)
		if flusher != nil {
			flusher.Flush()
		}
	}
}

// newFakeUpstream 启动模拟上游，handler 的 n 是第几次请求（从 1 开始）。
func newFakeUpstream(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, n int32)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, count.Add(1))
	}))
	t.Cleanup(srv.Close)
	return srv, &count
}

// newTestOpenAI 构造指向模拟上游的 OpenAI 对象。
func newTestOpenAI(ctx context.Context, chatId string, baseUrl string) *OpenAI {
	o := &OpenAI{
		ApiKey:       "sk-test",
		BaseUrl:      baseUrl,
		ModelId:      "m",
		ChatId:       chatId,
		SupplierName: "test",
		MaxTokens:    100,
		Ctx:          ctx,
	}
	o.GetClient()
	return o
}

func testChatRequest() openai.ChatCompletionRequest {
	return openai.ChatCompletionRequest{
		Model:    "m",
		Messages: []openai.ChatCompletionMessage{{Role: openai.ChatMessageRoleUser, Content: "hi"}},
		Stream:   true,
	}
}

// runInGFRequest 起一个 GoFrame 服务，在真实请求里执行 fn，等 fn 结束（含 WriteExit 退出）后返回响应体。
func runInGFRequest(t *testing.T, fn func(r *ghttp.Request)) string {
	t.Helper()
	done := make(chan struct{})
	s := g.Server(guid.S())
	s.SetDumpRouterMap(false)
	s.SetAddr("127.0.0.1:0")
	s.BindHandler("/stream", func(r *ghttp.Request) {
		defer close(done)
		fn(r)
	})
	require.NoError(t, s.Start())
	t.Cleanup(func() { _ = s.Shutdown() })
	time.Sleep(100 * time.Millisecond)

	resp, err := (&http.Client{Timeout: 30 * time.Second}).Get(fmt.Sprintf("http://127.0.0.1:%d/stream", s.GetListenedPort()))
	require.NoError(t, err)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("handler 未结束")
	}
	return string(body)
}

// readChatMessages 读取 chat 目录下保存的消息。
func readChatMessages(t *testing.T, root string, chatId string) []Message {
	t.Helper()
	var messages []Message
	require.NoError(t, json.Unmarshal([]byte(readFile(t, filepath.Join(root, "conf", "chat", chatId, "message.json"))), &messages))
	return messages
}

// Stop 要能打断阻塞中的 Recv：修复前只在两次 Recv 之间检查状态，上游不再发数据时会一直卡住。
func TestCreateChatCompletionStream_StopInterruptsBlockedRecv(t *testing.T) {
	root := useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)

	firstChunkSent := make(chan struct{})
	upstream, _ := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		writeSSE(w, sseContentChunk)
		close(firstChunkSent)
		// 模拟上游卡住：直到连接被取消或 15 秒安全超时
		select {
		case <-r.Context().Done():
		case <-time.After(15 * time.Second):
		}
	})

	go func() {
		<-firstChunkSent
		time.Sleep(200 * time.Millisecond)
		_ = Stop(chatId)
	}()

	start := time.Now()
	runInGFRequest(t, func(r *ghttp.Request) {
		ctx, run, finish := startChatRun(r.Context(), chatId)
		defer finish()
		o := newTestOpenAI(ctx, chatId, upstream.URL)
		o.run = run
		_ = o.CreateChatCompletionStream(r, testChatRequest(), true)
	})
	assert.Less(t, time.Since(start), 5*time.Second, "Stop 后应立即结束，而不是等上游超时")

	messages := readChatMessages(t, root, chatId)
	require.Len(t, messages, 2)
	assert.Equal(t, "stop", messages[1].FinishReason)
	assert.Equal(t, "hello", messages[1].Content, "停止时已生成的内容要保留")
}

func TestCreateChatCompletionStream_NormalCompletion(t *testing.T) {
	root := useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)
	upstream, count := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		writeSSE(w, sseContentChunk, sseFinishChunk, sseDone)
	})

	body := runInGFRequest(t, func(r *ghttp.Request) {
		ctx, run, finish := startChatRun(r.Context(), chatId)
		defer finish()
		o := newTestOpenAI(ctx, chatId, upstream.URL)
		o.run = run
		_ = o.CreateChatCompletionStream(r, testChatRequest(), true)
	})

	assert.Equal(t, int32(1), count.Load())
	assert.Contains(t, body, "hello")
	messages := readChatMessages(t, root, chatId)
	require.Len(t, messages, 2)
	assert.Equal(t, "hello", messages[1].Content)
	assert.Equal(t, "stop", messages[1].FinishReason)
}

// 部分供应商会发送不带 choices 的分片（如最后的 usage 统计），修复前直接取 Choices[0] 会越界 panic。
func TestCreateChatCompletionStream_EmptyChoicesChunk(t *testing.T) {
	root := useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)
	upstream, _ := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		writeSSE(w, sseEmptyChoicesChunk, sseContentChunk, sseFinishChunk, sseEmptyChoicesChunk, sseDone)
	})

	runInGFRequest(t, func(r *ghttp.Request) {
		o := newTestOpenAI(r.Context(), chatId, upstream.URL)
		_ = o.CreateChatCompletionStream(r, testChatRequest(), true)
	})

	messages := readChatMessages(t, root, chatId)
	require.Len(t, messages, 2)
	assert.Equal(t, "hello", messages[1].Content)
}

// 模型每次都要求调用工具时，修复前会无限递归地重新请求上游；现在最多执行 5 轮工具调用。
func TestCreateChatCompletionStream_ToolCallRoundsLimited(t *testing.T) {
	root := useTempWorkDir(t)
	chatId, err := CreateChat("example.com", 99, "tpl")
	require.NoError(t, err)
	// 预置 http_request 工具的本地缓存，避免测试真的去请求 CDN
	mustWriteFile(t, filepath.Join(root, "conf", "chat", chatId, "temp", public.Md5("http://example.com")), strings.Repeat("x", 200))

	upstream, count := newFakeUpstream(t, func(w http.ResponseWriter, r *http.Request, n int32) {
		if n > 20 {
			// 安全阀：修复前会一直递归，到这里才结束
			writeSSE(w, sseContentChunk, sseFinishChunk, sseDone)
			return
		}
		writeSSE(w, sseToolCallChunks...)
	})

	body := runInGFRequest(t, func(r *ghttp.Request) {
		o := newTestOpenAI(r.Context(), chatId, upstream.URL)
		_ = o.CreateChatCompletionStream(r, testChatRequest(), true)
	})

	// 首次请求 + 5 轮工具调用后的请求
	assert.Equal(t, int32(6), count.Load())
	assert.Equal(t, 5, strings.Count(body, "<tool>Requesting URL: http://example.com"))
	messages := readChatMessages(t, root, chatId)
	require.Len(t, messages, 2, "达到上限后应正常结束并保存消息")
}
