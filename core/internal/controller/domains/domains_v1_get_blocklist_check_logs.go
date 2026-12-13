package domains

import (
	"billionmail-core/api/domains/v1"
	"billionmail-core/internal/service/domains"
	"billionmail-core/internal/service/public"
	"context"

	"github.com/gogf/gf/v2/errors/gerror"
)

func (c *ControllerV1) GetBlocklistCheckLogs(ctx context.Context, req *v1.GetBlocklistCheckLogsReq) (res *v1.GetBlocklistCheckLogsRes, err error) {
	res = &v1.GetBlocklistCheckLogsRes{}

	// 只允许读取黑名单检测日志目录下的 *_blcheck.txt，见 domains.ReadBlacklistLog
	content, readErr := domains.ReadBlacklistLog(req.Path)
	if readErr != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid log path")))
		return res, nil
	}

	res.Data = content
	res.SetSuccess(public.LangCtx(ctx, "Success"))
	return
}
