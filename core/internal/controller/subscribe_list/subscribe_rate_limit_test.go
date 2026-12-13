package subscribe_list

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memCounter 是 rateCounter 的内存实现，记录每个 key 的计数和窗口。
type memCounter struct {
	counts  map[string]int64
	windows map[string]time.Duration
	err     error
}

func useMemCounter(t *testing.T) *memCounter {
	t.Helper()

	c := &memCounter{counts: map[string]int64{}, windows: map[string]time.Duration{}}
	old := rateCounter
	rateCounter = func(_ context.Context, key string, window time.Duration) (int64, error) {
		if c.err != nil {
			return 0, c.err
		}
		c.counts[key]++
		c.windows[key] = window
		return c.counts[key], nil
	}
	t.Cleanup(func() { rateCounter = old })

	return c
}

func TestAllowSubmitFromIP(t *testing.T) {
	c := useMemCounter(t)
	ctx := context.Background()

	for i := 0; i < submitLimitPerIP; i++ {
		ok, err := allowSubmitFromIP(ctx, "203.0.113.7")
		require.NoError(t, err)
		require.True(t, ok, "submission %d should be allowed", i+1)
	}

	ok, err := allowSubmitFromIP(ctx, "203.0.113.7")
	require.NoError(t, err)
	assert.False(t, ok, "submission over the hourly limit must be rejected")

	// 其他来源不受影响
	ok, err = allowSubmitFromIP(ctx, "203.0.113.8")
	require.NoError(t, err)
	assert.True(t, ok)

	assert.Equal(t, time.Hour, c.windows["subscribe:rl:ip:203.0.113.7"])
}

func TestAllowSubmitFromIP_IPv6SharesSlash64(t *testing.T) {
	useMemCounter(t)
	ctx := context.Background()

	// 同一 /64 里换地址不能绕过限流
	for i := 0; i < submitLimitPerIP; i++ {
		ok, err := allowSubmitFromIP(ctx, "2001:db8:1:2::"+string(rune('a'+i%6))+"1")
		require.NoError(t, err)
		require.True(t, ok)
	}

	ok, err := allowSubmitFromIP(ctx, "2001:db8:1:2:ffff:ffff:ffff:ffff")
	require.NoError(t, err)
	assert.False(t, ok)

	ok, err = allowSubmitFromIP(ctx, "2001:db8:1:3::1")
	require.NoError(t, err)
	assert.True(t, ok, "a different /64 is a different bucket")
}

func TestClientIPBucket(t *testing.T) {
	assert.Equal(t, "203.0.113.7", clientIPBucket("203.0.113.7"))
	assert.Equal(t, "203.0.113.7", clientIPBucket(" 203.0.113.7 "))
	assert.Equal(t, "203.0.113.7", clientIPBucket("::ffff:203.0.113.7"))
	assert.Equal(t, "2001:db8:1:2::/64", clientIPBucket("2001:db8:1:2:3:4:5:6"))
	assert.Equal(t, clientIPBucket("2001:db8:1:2::1"), clientIPBucket("2001:db8:1:2:aaaa::9"))

	// 解析不了的来源共用一个桶，伪造的垃圾值换不出新的配额
	assert.Equal(t, "unknown", clientIPBucket(""))
	assert.Equal(t, "unknown", clientIPBucket("not-an-ip"))
	assert.Equal(t, clientIPBucket("garbage-1"), clientIPBucket("garbage-2"))
}

func TestAllowSubscribeMail(t *testing.T) {
	c := useMemCounter(t)
	ctx := context.Background()

	for i := 0; i < mailLimitPerAddress; i++ {
		ok, err := allowSubscribeMail(ctx, "victim@example.com", 7)
		require.NoError(t, err)
		require.True(t, ok, "mail %d should be allowed", i+1)
	}

	// 第 4 封被拒；大小写变体算同一个地址
	ok, err := allowSubscribeMail(ctx, "victim@example.com", 7)
	require.NoError(t, err)
	assert.False(t, ok)
	ok, err = allowSubscribeMail(ctx, "VICTIM@Example.COM", 7)
	require.NoError(t, err)
	assert.False(t, ok)

	// 不同分组分开计数
	ok, err = allowSubscribeMail(ctx, "victim@example.com", 8)
	require.NoError(t, err)
	assert.True(t, ok)

	assert.Equal(t, 24*time.Hour, c.windows["subscribe:rl:mail:7:victim@example.com"])
}

// Redis 出错时不放行：宁可这次订阅失败，也不能让限流形同虚设
func TestRateLimit_FailsClosed(t *testing.T) {
	c := useMemCounter(t)
	c.err = errors.New("redis down")
	ctx := context.Background()

	ok, err := allowSubmitFromIP(ctx, "203.0.113.7")
	assert.Error(t, err)
	assert.False(t, ok)

	ok, err = allowSubscribeMail(ctx, "user@example.com", 1)
	assert.Error(t, err)
	assert.False(t, ok)
}
