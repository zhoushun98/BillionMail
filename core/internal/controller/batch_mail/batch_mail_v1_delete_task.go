package batch_mail

import (
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/batch_mail"
	"billionmail-core/internal/service/public"
	"context"
	"database/sql"
	"errors"

	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"

	"billionmail-core/api/batch_mail/v1"
)

// 查询、删除任务的函数，抽成变量便于单测替换（单测环境没有数据库）
var (
	getTaskInfo = batch_mail.GetTaskInfo
	deleteTask  = batch_mail.DeleteTask
)

func (c *ControllerV1) DeleteTask(ctx context.Context, req *v1.DeleteTaskReq) (res *v1.DeleteTaskRes, err error) {
	res = &v1.DeleteTaskRes{}

	// 先确认任务存在：id 不存在时 GetTaskInfo 返回 (nil, err)，原先忽略错误、直接取 task.Subject 导致 panic
	task, err := getTaskInfo(ctx, req.Id)
	if err != nil || task == nil {
		if err == nil || errors.Is(err, sql.ErrNoRows) {
			res.Code = 404
			res.SetError(gerror.New(public.LangCtx(ctx, "The task does not exist.")))
			return res, nil
		}
		g.Log().Errorf(ctx, "Failed to get task %d: %v", req.Id, err)
		res.Code = 500
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to delete task {}", err.Error())))
		return res, nil
	}

	err = deleteTask(ctx, req.Id)
	if err != nil {
		res.Code = 500
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to delete task {}", err.Error())))
		return
	}
	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.Task,
		Log:  "Delete task :" + task.Subject + " successfully",
		Data: task,
	})

	res.SetSuccess(public.LangCtx(ctx, "Task deleted successfully"))
	return
}
