package batch_mail

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memLockStore 用内存模拟 Redis 的 SET NX EX / 比对后续期 / 比对后删除
type memLockStore struct {
	mu   sync.Mutex
	data map[string]string
}

func newMemLockStore() *memLockStore {
	return &memLockStore{data: make(map[string]string)}
}

func (m *memLockStore) SetNX(ctx context.Context, key, value string, ttlSeconds int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[key]; ok {
		return false, nil
	}
	m.data[key] = value
	return true, nil
}

func (m *memLockStore) CompareAndExpire(ctx context.Context, key, value string, ttlSeconds int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.data[key] == value, nil
}

func (m *memLockStore) CompareAndDelete(ctx context.Context, key, value string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v, ok := m.data[key]; ok && v == value {
		delete(m.data, key)
		return true, nil
	}
	return false, nil
}

func (m *memLockStore) get(key string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	return v, ok
}

// expire 模拟锁过期
func (m *memLockStore) expire(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
}

func TestQueueLock_MutualExclusion(t *testing.T) {
	ctx := context.Background()
	store := newMemLockStore()

	first, ok, err := acquireQueueLock(ctx, store, LockKey, LockTimeout)
	require.NoError(t, err)
	require.True(t, ok)

	_, ok, err = acquireQueueLock(ctx, store, LockKey, LockTimeout)
	require.NoError(t, err)
	assert.False(t, ok, "锁被持有时第二个实例不能再拿到")

	require.NoError(t, first.release(ctx))
	_, ok, err = acquireQueueLock(ctx, store, LockKey, LockTimeout)
	require.NoError(t, err)
	assert.True(t, ok, "释放后可以重新加锁")
}

func TestQueueLock_TokenIsRandom(t *testing.T) {
	ctx := context.Background()
	store := newMemLockStore()

	a, ok, err := acquireQueueLock(ctx, store, LockKey, LockTimeout)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, a.release(ctx))

	b, ok, err := acquireQueueLock(ctx, store, LockKey, LockTimeout)
	require.NoError(t, err)
	require.True(t, ok)

	assert.Len(t, a.token, 32)
	assert.NotEqual(t, a.token, b.token)
	assert.NotEqual(t, "1", b.token)
}

func TestQueueLock_StaleHolderCannotRenewOrRelease(t *testing.T) {
	ctx := context.Background()
	store := newMemLockStore()

	stale, ok, err := acquireQueueLock(ctx, store, LockKey, LockTimeout)
	require.NoError(t, err)
	require.True(t, ok)

	// 旧持有者处理超时、锁过期后被新的实例拿走
	store.expire(LockKey)
	current, ok, err := acquireQueueLock(ctx, store, LockKey, LockTimeout)
	require.NoError(t, err)
	require.True(t, ok)

	renewed, err := stale.renew(ctx)
	require.NoError(t, err)
	assert.False(t, renewed, "旧持有者不能给别人的锁续期")

	require.NoError(t, stale.release(ctx))
	v, held := store.get(LockKey)
	assert.True(t, held, "旧持有者释放时不能删掉别人的锁")
	assert.Equal(t, current.token, v)

	renewed, err = current.renew(ctx)
	require.NoError(t, err)
	assert.True(t, renewed)
}

func TestProcessApiMailQueueWithLock_SkipsWhenLockHeld(t *testing.T) {
	store := newMemLockStore()
	store.data[LockKey] = "held-by-another-instance"

	orig := apiQueueLockStore
	apiQueueLockStore = store
	t.Cleanup(func() { apiQueueLockStore = orig })

	// 锁被别的实例持有：必须直接返回，既不覆盖也不删除对方的锁（也不会走到查库）
	ProcessApiMailQueueWithLock(context.Background())

	v, ok := store.get(LockKey)
	assert.True(t, ok)
	assert.Equal(t, "held-by-another-instance", v)
}

// stubFetchers 替换缓存未命中时的数据库查询
func stubFetchers(t *testing.T) {
	t.Helper()
	origApi, origEmail, origContact := fetchApiTemplate, fetchEmailTemplate, fetchContactByEmail
	t.Cleanup(func() {
		fetchApiTemplate, fetchEmailTemplate, fetchContactByEmail = origApi, origEmail, origContact
	})

	fetchApiTemplate = func(ctx context.Context, id int) (entity.ApiTemplates, error) {
		return entity.ApiTemplates{Id: id, TemplateId: id + 1000, Addresser: fmt.Sprintf("api%d@example.com", id)}, nil
	}
	fetchEmailTemplate = func(ctx context.Context, id int) (entity.EmailTemplate, error) {
		return entity.EmailTemplate{Id: id, Content: "<p>hi</p>"}, nil
	}
	fetchContactByEmail = func(ctx context.Context, email string) (entity.Contact, error) {
		return entity.Contact{Id: 1, Email: email, Active: 1}, nil
	}
}

func TestCacheData_ConcurrentMissesAreSafe(t *testing.T) {
	stubFetchers(t)

	// 空缓存 + 大量并发未命中：原来直接写 map，会触发不可 recover 的 concurrent map writes
	cache := &CacheData{}
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				id := (i*200 + j) % 500
				tpl, err := cache.loadApiTemplate(ctx, id)
				assert.NoError(t, err)
				assert.Equal(t, id, tpl.Id)

				et, err := cache.loadEmailTemplate(ctx, tpl.TemplateId)
				assert.NoError(t, err)
				assert.Equal(t, tpl.TemplateId, et.Id)

				email := fmt.Sprintf("u%d@example.com", id)
				c, err := cache.loadContact(ctx, email)
				assert.NoError(t, err)
				assert.Equal(t, email, c.Email)
			}
		}(i)
	}
	wg.Wait()

	assert.Len(t, cache.ApiTemplates, 500)
	assert.Len(t, cache.EmailTemplates, 500)
	assert.Len(t, cache.Contacts, 500)
}

func TestCacheData_FetchErrorIsNotCached(t *testing.T) {
	stubFetchers(t)
	fetchApiTemplate = func(ctx context.Context, id int) (entity.ApiTemplates, error) {
		return entity.ApiTemplates{}, errors.New("db down")
	}

	cache := &CacheData{}
	_, err := cache.loadApiTemplate(context.Background(), 1)
	assert.Error(t, err)
	assert.Empty(t, cache.ApiTemplates)
}

func TestGroupByTemplateAddresser(t *testing.T) {
	templates := map[int]entity.ApiTemplates{
		1: {Id: 1, Addresser: "news@example.com"},
		2: {Id: 2, Addresser: "alerts@example.org"},
	}
	templateOf := func(apiId int) (entity.ApiTemplates, error) {
		tpl, ok := templates[apiId]
		if !ok {
			return tpl, errors.New("not found")
		}
		return tpl, nil
	}

	logs := []ApiMailLog{
		{Id: 1, ApiId: 1, Addresser: "news@example.com", Recipient: "a@test.com"},
		// 旧版本允许调用方指定任意发件人，队列里可能已经有这样的记录
		{Id: 2, ApiId: 1, Addresser: "admin@example.com", Recipient: "b@test.com"},
		{Id: 3, ApiId: 2, Addresser: "postmaster@other-hosted.com", Recipient: "c@test.com"},
		{Id: 4, ApiId: 9, Addresser: "news@example.com", Recipient: "d@test.com"},
	}

	groups, failed := groupByTemplateAddresser(context.Background(), logs, templateOf)

	require.Len(t, groups, 2)
	assert.NotContains(t, groups, "admin@example.com")
	assert.NotContains(t, groups, "postmaster@other-hosted.com")

	news := groups["news@example.com"]
	require.Len(t, news, 2)
	for _, l := range news {
		assert.Equal(t, "news@example.com", l.Addresser)
	}
	require.Len(t, groups["alerts@example.org"], 1)
	assert.Equal(t, "alerts@example.org", groups["alerts@example.org"][0].Addresser)

	require.Contains(t, failed, int64(4))
	assert.Contains(t, failed[4], "Failed to get API template")
}

func TestSplitBatches(t *testing.T) {
	mk := func(n int) []ApiMailLog {
		logs := make([]ApiMailLog, n)
		for i := range logs {
			logs[i].Id = int64(i + 1)
		}
		return logs
	}

	tests := []struct {
		name        string
		total, n    int
		wantBatches int
	}{
		{"0 条", 0, 5, 0},
		{"1 条只建 1 个发送协程", 1, 5, 1},
		{"3 条只建 3 个", 3, 5, 3},
		{"7 条最多 5 份", 7, 5, 4},
		{"10 条正好 5 份", 10, 5, 5},
		{"1000 条 5 份", 1000, 5, 5},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logs := mk(tt.total)
			batches := splitBatches(logs, tt.n)
			assert.Len(t, batches, tt.wantBatches)
			assert.LessOrEqual(t, len(batches), tt.n)

			seen := 0
			for _, b := range batches {
				assert.NotEmpty(t, b)
				seen += len(b)
			}
			assert.Equal(t, tt.total, seen, "每条日志都必须分到某个批次")
		})
	}
}

func TestForEachAddresser_BoundedConcurrency(t *testing.T) {
	groups := make(map[string][]ApiMailLog)
	for i := 0; i < 40; i++ {
		addr := fmt.Sprintf("sender%d@example.com", i)
		groups[addr] = []ApiMailLog{{Id: int64(i), Addresser: addr}}
	}

	var running, maxRunning, done int32
	forEachAddresser(context.Background(), groups, 3, func(addresser string, logs []ApiMailLog) {
		n := atomic.AddInt32(&running, 1)
		for {
			m := atomic.LoadInt32(&maxRunning)
			if n <= m || atomic.CompareAndSwapInt32(&maxRunning, m, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		atomic.AddInt32(&running, -1)
		atomic.AddInt32(&done, 1)
	})

	assert.Equal(t, int32(40), atomic.LoadInt32(&done))
	assert.LessOrEqual(t, atomic.LoadInt32(&maxRunning), int32(3))
}

func TestForEachAddresser_RecoversPanic(t *testing.T) {
	groups := map[string][]ApiMailLog{
		"a@example.com": {{Id: 1}},
		"b@example.com": {{Id: 2}},
		"c@example.com": {{Id: 3}},
	}

	var done int32
	assert.NotPanics(t, func() {
		forEachAddresser(context.Background(), groups, 2, func(addresser string, logs []ApiMailLog) {
			if addresser == "b@example.com" {
				panic("boom")
			}
			atomic.AddInt32(&done, 1)
		})
	})
	assert.Equal(t, int32(2), atomic.LoadInt32(&done))
}

func TestSendQueuedApiMail_PanicMarksLogFailed(t *testing.T) {
	stubFetchers(t)
	fetchApiTemplate = func(ctx context.Context, id int) (entity.ApiTemplates, error) {
		panic("unexpected nil")
	}

	type statusUpdate struct {
		id     int64
		status int
		msg    string
	}
	var updates []statusUpdate
	origUpdate := updateLogStatus
	updateLogStatus = func(ctx context.Context, id int64, status int, errorMsg string) {
		updates = append(updates, statusUpdate{id, status, errorMsg})
	}
	t.Cleanup(func() { updateLogStatus = origUpdate })

	assert.NotPanics(t, func() {
		sendQueuedApiMail(context.Background(), &CacheData{}, ApiMailLog{Id: 42, ApiId: 1, Recipient: "a@test.com"}, nil)
	})

	require.Len(t, updates, 1)
	assert.Equal(t, int64(42), updates[0].id)
	assert.Equal(t, StatusFailed, updates[0].status)
}
