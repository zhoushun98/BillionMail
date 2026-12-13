package dockerapi

import (
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/public"
	"context"
	"fmt"
	"github.com/gogf/gf/os/gtimer"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
	"time"

	"billionmail-core/api/dockerapi/v1"
)

func (c *ControllerV1) RestartContainer(ctx context.Context, req *v1.RestartContainerReq) (res *v1.RestartContainerRes, err error) {
	res = &v1.RestartContainerRes{}

	dk := public.DockerApiFromCtx(ctx)

	// 只允许重启本项目的容器：core 挂载了 docker.sock，不校验就能重启宿主机上的任意容器
	ctnr, findErr := dk.FindProjectContainer(ctx, req.ContainerID)
	if findErr != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid container: {}", findErr.Error())))
		return res, nil
	}
	containerID := ctnr.ID

	gtimer.AddOnce(500*time.Millisecond, func() {
		// gtimer 回调里的 panic 会让 core 进程退出
		defer func() {
			if r := recover(); r != nil {
				g.Log().Errorf(context.Background(), "RestartContainer panic: %v", r)
			}
		}()

		if restartErr := dk.RestartContainer(context.Background(), containerID); restartErr != nil {
			g.Log().Error(context.Background(), "RestartContainer error:", restartErr)
		}
	})

	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.DockerApi,
		Log:  fmt.Sprintf("Restart container: %s successfully", containerID),
	})

	res.SetSuccess(public.LangCtx(ctx, "Success"))

	return
}
