package batch_mail

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"billionmail-core/api/batch_mail/v1"
	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func stubTaskStore(t *testing.T, get func(ctx context.Context, id int) (*entity.EmailTask, error)) *bool {
	t.Helper()
	origGet, origDelete := getTaskInfo, deleteTask
	t.Cleanup(func() { getTaskInfo, deleteTask = origGet, origDelete })

	deleted := false
	getTaskInfo = get
	deleteTask = func(ctx context.Context, id int) error {
		deleted = true
		return nil
	}
	return &deleted
}

func TestDeleteTask_NotFoundDoesNotPanic(t *testing.T) {
	deleted := stubTaskStore(t, func(ctx context.Context, id int) (*entity.EmailTask, error) {
		return nil, fmt.Errorf("failed to get task info: %w", sql.ErrNoRows)
	})

	var res *v1.DeleteTaskRes
	require.NotPanics(t, func() {
		res, _ = (&ControllerV1{}).DeleteTask(context.Background(), &v1.DeleteTaskReq{Id: 404})
	})

	require.NotNil(t, res)
	assert.False(t, res.Success)
	assert.Equal(t, 404, res.Code)
	assert.False(t, *deleted)
}

func TestDeleteTask_LookupErrorIsReported(t *testing.T) {
	deleted := stubTaskStore(t, func(ctx context.Context, id int) (*entity.EmailTask, error) {
		return nil, fmt.Errorf("failed to get task info: %w", sql.ErrConnDone)
	})

	res, _ := (&ControllerV1{}).DeleteTask(context.Background(), &v1.DeleteTaskReq{Id: 1})

	require.NotNil(t, res)
	assert.False(t, res.Success)
	assert.Equal(t, 500, res.Code)
	assert.False(t, *deleted)
}
