package subscribe_list

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// gtimer（gf v1）回调里的 panic 会让整个进程退出；SendMailAsync 必须在回调里兜住。
// 没兜住的话这个测试进程会直接崩溃。
func TestSendMailAsync_RecoversPanic(t *testing.T) {
	called := make(chan map[string]string, 1)

	old := sendMailFunc
	sendMailFunc = func(_ context.Context, _, _, _ string, links map[string]string) error {
		called <- links
		panic("boom")
	}
	t.Cleanup(func() { sendMailFunc = old })

	SendMailAsync(context.Background(), "confirm", "<p>x</p>", "user@example.com", "subject",
		map[string]string{"ConfirmURL": "https://example.com/api/subscribe/confirm?token=t"})

	select {
	case links := <-called:
		assert.Equal(t, "https://example.com/api/subscribe/confirm?token=t", links["ConfirmURL"])
	case <-time.After(5 * time.Second):
		t.Fatal("send callback did not run")
	}

	// 给 recover 一点时间执行完
	time.Sleep(200 * time.Millisecond)
}

// 回调在请求结束后才执行，请求 ctx 已被取消也不能影响发信
func TestSendMailAsync_DetachesRequestCancellation(t *testing.T) {
	ctxErr := make(chan error, 1)

	old := sendMailFunc
	sendMailFunc = func(ctx context.Context, _, _, _ string, _ map[string]string) error {
		ctxErr <- ctx.Err()
		return nil
	}
	t.Cleanup(func() { sendMailFunc = old })

	ctx, cancel := context.WithCancel(context.Background())
	SendMailAsync(ctx, "welcome", "<p>x</p>", "user@example.com", "subject", nil)
	cancel()

	select {
	case err := <-ctxErr:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("send callback did not run")
	}
}
