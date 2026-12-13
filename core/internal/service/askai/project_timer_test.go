package askai

import (
	"path/filepath"
	"testing"

	"billionmail-core/internal/service/public"

	"github.com/stretchr/testify/assert"
)

// 定时任务每 5 秒调用一次 AutoGetProjectInfo。之前直接用 domain 当全局缓存键并做不带 ok 的断言，
// 其他模块恰好用同名键存了非 bool 值时会 panic，gtimer 再把 panic 抛出导致 core 进程退出。
func TestAutoGetProjectInfo_LockKeyDoesNotCollide(t *testing.T) {
	root := useTempWorkDir(t)
	mustWriteFile(t, filepath.Join(root, "conf", "askai", "example.com", "project.json"),
		`{"domain":"example.com","urls":["https://example.com"],"status":true,"update_time":0}`)

	// 其他模块用同名键存了非 bool 值
	public.SetCache("example.com", "other-module-value", 0)
	t.Cleanup(func() { public.RemoveCache("example.com") })
	// 预先持有本模块的锁，让测试在发起 CDN 请求前就跳过
	lockKey := "askai:project_lock:example.com"
	public.SetCache(lockKey, true, 600)
	t.Cleanup(func() { public.RemoveCache(lockKey) })

	assert.NotPanics(t, AutoGetProjectInfo)
	assert.Equal(t, "other-module-value", public.GetCache("example.com"), "不能覆盖或删除其他模块的缓存")
	assert.Equal(t, true, public.GetCache(lockKey))
}

func TestAutoGetProjectInfo_SkipsInvalidDomainDirs(t *testing.T) {
	root := useTempWorkDir(t)
	for _, name := range []string{"language", "ACCOUNT_ROLES_1"} {
		mustWriteFile(t, filepath.Join(root, "conf", "askai", name, "project.json"),
			`{"domain":"x","urls":["https://example.com"],"status":true,"update_time":0}`)
	}
	public.SetCache("language", "en", 0)
	t.Cleanup(func() { public.RemoveCache("language") })

	assert.NotPanics(t, AutoGetProjectInfo)
	assert.Equal(t, "en", public.GetCache("language"))
}

func TestProjectLockKey_Namespaced(t *testing.T) {
	assert.Equal(t, "askai:project_lock:example.com", projectLockKey("example.com"))
	assert.NotEqual(t, "language", projectLockKey("language"))
}

func TestRecoverTimerPanic(t *testing.T) {
	assert.NotPanics(t, func() {
		defer recoverTimerPanic("test")
		panic("boom")
	})
	// 没有 panic 时什么都不做
	assert.NotPanics(t, func() {
		defer recoverTimerPanic("test")
	})
}
