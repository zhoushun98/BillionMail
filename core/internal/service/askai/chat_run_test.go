package askai

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 并发的 Chat/Stop 请求会同时读写对话登记表。修复前是无锁的全局 map，
// 会触发 Go 运行时的 fatal error: concurrent map writes（无法 recover，core 直接退出）。
func TestChatRunRegistry_ConcurrentAccess(t *testing.T) {
	ids := []string{GetUUID(), GetUUID(), GetUUID()}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 500; j++ {
				id := ids[(i+j)%len(ids)]
				_, _, finish := startChatRun(context.Background(), id)
				_ = Stop(id)
				finish()
			}
		}(i)
	}
	wg.Wait()

	chatRunsMu.Lock()
	defer chatRunsMu.Unlock()
	assert.Empty(t, chatRuns)
}

func TestStop_CancelsRunningChat(t *testing.T) {
	chatId := GetUUID()
	ctx, run, finish := startChatRun(context.Background(), chatId)
	defer finish()

	require.NoError(t, Stop(chatId))
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("Stop 后 ctx 应立即取消")
	}
	assert.True(t, run.stopped.Load())
	// 重复 Stop 仍返回成功（对话尚未结束）
	assert.NoError(t, Stop(chatId))
}

func TestStop_UnknownOrFinishedChat(t *testing.T) {
	chatId := GetUUID()
	assert.Error(t, Stop(chatId))

	_, _, finish := startChatRun(context.Background(), chatId)
	finish()
	assert.Error(t, Stop(chatId))

	assert.Error(t, Stop("../../vmail-data"))
	assert.Error(t, Stop(""))
}

func TestChatRun_ConcurrentRunsOnSameChat(t *testing.T) {
	chatId := GetUUID()
	oldCtx, _, finishOld := startChatRun(context.Background(), chatId)
	newCtx, _, finishNew := startChatRun(context.Background(), chatId)

	// 旧的一次结束只注销自己，不影响同一 chatId 上仍在进行的另一次
	finishOld()
	assert.Error(t, oldCtx.Err())
	assert.NoError(t, newCtx.Err())

	require.NoError(t, Stop(chatId))
	assert.Error(t, newCtx.Err())
	finishNew()
	assert.Error(t, Stop(chatId))
}
