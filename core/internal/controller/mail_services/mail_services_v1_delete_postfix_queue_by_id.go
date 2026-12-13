package mail_services

import (
	"billionmail-core/internal/consts"
	docker "billionmail-core/internal/service/dockerapi"
	"billionmail-core/internal/service/mail_service"
	"billionmail-core/internal/service/public"
	"context"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
	"strings"

	"billionmail-core/api/mail_services/v1"
)

func (c *ControllerV1) DeletePostfixQueueById(ctx context.Context, req *v1.DeletePostfixQueueByIdReq) (res *v1.DeletePostfixQueueByIdRes, err error) {
	res = &v1.DeletePostfixQueueByIdRes{}

	if len(req.QueueIDs) == 0 {
		res.SetError(gerror.New(public.LangCtx(ctx, "No queue IDs provided")))
		return res, nil
	}

	// 先校验全部 ID 再执行：传 "ALL" 会让 postsuper -d 清空整个队列，"-" 开头会被当成选项
	for _, queueID := range req.QueueIDs {
		if vErr := mail_service.ValidatePostfixQueueID(queueID); vErr != nil {
			res.SetError(gerror.New(public.LangCtx(ctx, "Invalid queue ID: {}", vErr.Error())))
			return res, nil
		}
	}

	dockerApi, err := docker.NewDockerAPI()
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "docker api unavailable: {}", err.Error())))
		return res, nil
	}
	defer dockerApi.Close()

	failed := make([]string, 0)
	success := make([]string, 0)
	for _, queueID := range req.QueueIDs {
		// 以前忽略了命令的退出码，postsuper 执行失败也报成功
		result, execErr := dockerApi.ExecCommandByName(ctx, consts.SERVICES.Postfix, []string{"postsuper", "-d", queueID}, "root")
		if execErr != nil || result == nil || result.ExitCode != 0 {
			g.Log().Error(ctx, "Failed to delete postfix queue mail:", queueID, execErr, result)
			failed = append(failed, queueID)
			continue
		}
		success = append(success, queueID)
	}

	if len(failed) > 0 {
		if len(success) > 0 {
			_ = public.WriteLog(ctx, public.LogParams{
				Type: consts.LOGTYPE.PostfixQueue,
				Log:  "Delete postfix queue mail " + strings.Join(success, ",") + " successfully",
			})
		}
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to delete some queue mails: {}", failed)))
		return res, nil
	}

	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.PostfixQueue,
		Log:  "Delete postfix queue mail " + strings.Join(req.QueueIDs, ",") + " successfully",
	})

	res.SetSuccess(public.LangCtx(ctx, "delete postfix queue mails success"))
	return res, nil
}
