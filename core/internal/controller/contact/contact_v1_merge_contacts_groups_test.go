package contact

import (
	"testing"

	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMergeContactRows(t *testing.T) {
	acc := make(map[string]*mergedContact)

	// 分两页并入，模拟按 id 分页
	mergeContactRows(acc, []*entity.Contact{
		{Id: 1, Email: "a@test.com", GroupId: 10, Active: 1, Status: 1, Attribs: map[string]string{"name": "A", "city": "Paris"}},
		{Id: 2, Email: "b@test.com", GroupId: 10, Active: 1, Status: 1},
		{Id: 3, Email: "c@test.com", GroupId: 10, Active: 0, Status: 1},
	})
	mergeContactRows(acc, []*entity.Contact{
		{Id: 4, Email: "a@test.com", GroupId: 11, Active: 1, Status: 1, Attribs: map[string]string{"city": "Berlin", "plan": "pro"}},
		{Id: 5, Email: "b@test.com", GroupId: 11, Active: 0, Status: 0},
		{Id: 6, Email: "c@test.com", GroupId: 11, Active: 1, Status: 1},
	})

	require.Len(t, acc, 3)

	a := acc["a@test.com"]
	assert.Equal(t, 1, a.active)
	assert.Equal(t, 1, a.status)
	assert.Equal(t, map[string]string{"name": "A", "city": "Berlin", "plan": "pro"}, a.attribs, "属性合并，后出现的覆盖先出现的")

	b := acc["b@test.com"]
	assert.Equal(t, 0, b.active, "任一源分组退订则合并后为退订")
	assert.Equal(t, 0, b.status, "任一源分组未确认则合并后为未确认")
	assert.NotNil(t, b.attribs)

	c := acc["c@test.com"]
	assert.Equal(t, 0, c.active, "先退订后订阅也按退订处理")
	assert.Equal(t, 1, c.status)
}

func TestMergeInsertRows(t *testing.T) {
	acc := map[string]*mergedContact{
		"b@test.com": {active: 0, status: 1, attribs: map[string]string{}},
		"a@test.com": {active: 1, status: 0, attribs: map[string]string{"name": "A"}},
	}

	rows := mergeInsertRows(acc, 20, 1700000000)

	require.Len(t, rows, 2)
	assert.Equal(t, "a@test.com", rows[0]["email"], "按邮箱排序，结果稳定")
	assert.Equal(t, "b@test.com", rows[1]["email"])

	assert.Equal(t, 20, rows[0]["group_id"])
	assert.Equal(t, 1, rows[0]["active"])
	assert.Equal(t, 0, rows[0]["status"], "合并时要带上 status")
	assert.Equal(t, map[string]string{"name": "A"}, rows[0]["attribs"], "合并时要带上 attribs")
	assert.Equal(t, int64(1700000000), rows[0]["create_time"])
}
