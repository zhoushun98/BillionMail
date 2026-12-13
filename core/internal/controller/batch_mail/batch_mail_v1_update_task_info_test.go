package batch_mail

import (
	"testing"

	"billionmail-core/api/batch_mail/v1"

	"github.com/stretchr/testify/assert"
)

func TestTaskUpdateData_SwitchesOnlyWhenProvided(t *testing.T) {
	t.Run("只改备注时不动退订和预热开关，也没有 subject", func(t *testing.T) {
		req := &v1.UpdateTaskInfoReq{TaskId: 1, Remark: "note"}
		params := map[string]interface{}{"task_id": 1, "remark": "note"}

		data := taskUpdateData(req, params)

		assert.Equal(t, "note", data["remark"])
		assert.NotContains(t, data, "unsubscribe", "没传 unsubscribe 时不能写成 0")
		assert.NotContains(t, data, "warmup", "没传 warmup 时不能写成 0")
		assert.NotContains(t, data, "subject")
	})

	t.Run("显式传 0 时关闭", func(t *testing.T) {
		req := &v1.UpdateTaskInfoReq{TaskId: 1, Unsubscribe: 0, Warmup: 0}
		params := map[string]interface{}{"task_id": 1, "unsubscribe": 0, "warmup": 0}

		data := taskUpdateData(req, params)

		assert.Equal(t, 0, data["unsubscribe"])
		assert.Equal(t, 0, data["warmup"])
	})

	t.Run("前端完整提交", func(t *testing.T) {
		req := &v1.UpdateTaskInfoReq{TaskId: 1, Subject: "Hello", Unsubscribe: 1, Warmup: 1, Threads: 3}
		params := map[string]interface{}{"task_id": 1, "subject": "Hello", "unsubscribe": 1, "warmup": 1, "threads": 3}

		data := taskUpdateData(req, params)

		assert.Equal(t, "Hello", data["subject"])
		assert.Equal(t, 1, data["unsubscribe"])
		assert.Equal(t, 1, data["warmup"])
		assert.Equal(t, 3, data["threads"])
	})
}

func TestTaskLogSubject(t *testing.T) {
	assert.Equal(t, "New", taskLogSubject("New", "Old"))
	assert.Equal(t, "Old", taskLogSubject("", "Old"), "没传 subject 时用任务原来的标题，原先类型断言直接 panic")
}
