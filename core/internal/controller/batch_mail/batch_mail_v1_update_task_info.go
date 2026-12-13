package batch_mail

import (
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/batch_mail"
	"billionmail-core/internal/service/public"
	"context"
	"strings"

	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"

	"billionmail-core/api/batch_mail/v1"
)

func (c *ControllerV1) UpdateTaskInfo(ctx context.Context, req *v1.UpdateTaskInfoReq) (res *v1.UpdateTaskInfoRes, err error) {

	res = &v1.UpdateTaskInfoRes{}

	var task struct {
		Id          int    `json:"id"`
		TaskProcess int    `json:"task_process"`
		Pause       int    `json:"pause"`
		Subject     string `json:"subject"`
	}

	err = g.DB().Model("email_tasks").
		Fields("id, task_process, pause, subject").
		Where("id", req.TaskId).
		Scan(&task)

	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Query task failed: {}", err.Error())))
		return nil, err
	}

	if task.Id == 0 {
		res.SetError(gerror.New(public.LangCtx(ctx, "The task does not exist.")))
		return
	}

	executor := batch_mail.GetTaskExecutor(req.TaskId)
	if executor != nil && executor.IsRunning() && task.Pause == 0 {
		res.SetError(gerror.New(public.LangCtx(ctx, "The task is currently running. Please pause the task first.")))
		return
	}

	var params map[string]interface{}
	if r := g.RequestFromCtx(ctx); r != nil {
		params = r.GetRequestMap()
	}
	updateData := taskUpdateData(req, params)
	if len(updateData) == 0 {
		res.SetError(gerror.New(public.LangCtx(ctx, "No valid update fields")))
		return
	}

	_, err = g.DB().Model("email_tasks").
		Where("id", req.TaskId).
		Data(updateData).
		Update()

	if err != nil {

		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to update task information : {}", err.Error())))
		return nil, err
	}

	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.Task,
		Log:  "Update Task Info :" + taskLogSubject(req.Subject, task.Subject) + " successfully",
		Data: updateData,
	})

	res.SetSuccess(public.LangCtx(ctx, "Task update successful"))
	return
}

// taskUpdateData 组装任务更新字段。unsubscribe、warmup 是 0/1 开关，0 和“没传”分不开，
// 只在请求里确实带了时才更新：原先不传 unsubscribe 也会被写成 0，任务的退订链接被悄悄关掉（warmup 同理）。
func taskUpdateData(req *v1.UpdateTaskInfoReq, params map[string]interface{}) map[string]interface{} {
	updateData := map[string]interface{}{}
	// 0 or 1 fields
	if requestHasKey(params, "unsubscribe") && (req.Unsubscribe == 0 || req.Unsubscribe == 1) {
		updateData["unsubscribe"] = req.Unsubscribe
	}
	if requestHasKey(params, "warmup") && (req.Warmup == 0 || req.Warmup == 1) {
		updateData["warmup"] = req.Warmup
	}

	if req.Addresser != "" {
		updateData["addresser"] = req.Addresser
	}
	if req.Subject != "" {
		updateData["subject"] = req.Subject
	}
	if req.FullName != "" {
		updateData["full_name"] = req.FullName
	}

	if req.Remark != "" {
		updateData["remark"] = req.Remark
	}
	if req.TemplateId > 0 {
		updateData["template_id"] = req.TemplateId
	}
	if req.Threads > 0 {
		updateData["threads"] = req.Threads
	}
	if req.StartTime > 0 {
		updateData["start_time"] = req.StartTime
	}

	if len(req.TagIds) > 0 {
		updateData["tag_ids"] = req.TagIds
	}
	if req.TagLogic == "AND" || req.TagLogic == "OR" || req.TagLogic == "NOT" {
		updateData["tag_logic"] = req.TagLogic
	}
	return updateData
}

// taskLogSubject 操作日志里的任务标题：没改标题时用原标题（原先对 updateData["subject"] 做类型断言，不传 subject 就 panic）
func taskLogSubject(newSubject, currentSubject string) string {
	if newSubject != "" {
		return newSubject
	}
	return currentSubject
}

// requestHasKey 判断请求里是否带了某个参数。GoFrame 把参数映射到结构体字段时忽略大小写和 _、- 等符号，
// 这里按同样规则比较，避免把 camelCase 写法误判为没传。
func requestHasKey(params map[string]interface{}, key string) bool {
	if _, ok := params[key]; ok {
		return true
	}
	want := normalizeParamKey(key)
	for k := range params {
		if normalizeParamKey(k) == want {
			return true
		}
	}
	return false
}

func normalizeParamKey(key string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(key) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
