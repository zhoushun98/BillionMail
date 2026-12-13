package rbac

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 以前从池里取验证码后 delete 的是空串键，池子永远不消耗：同一个验证码被发给多个人，
// 第一个人校验后其余人全部失败，约 100 次之后所有下发的验证码都过不了
func TestCodePool_GetCodeConsumesPoolEntries(t *testing.T) {
	p := NewCodePool(5, time.Minute, 2)
	p.RefreshPool(true)

	seen := make(map[string]bool)
	for i := 0; i < 20; i++ {
		id, b64s, err := p.GetCode()
		require.NoError(t, err)
		require.NotEmpty(t, b64s)
		assert.False(t, seen[id], "验证码 ID 重复下发: %s", id)
		seen[id] = true
	}
}
