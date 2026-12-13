package dockerapi

import (
	"billionmail-core/internal/service/public"
	"context"
	"github.com/gogf/gf/v2/errors/gerror"

	"billionmail-core/api/dockerapi/v1"
)

func (c *ControllerV1) ContainerState(ctx context.Context, req *v1.ContainerStateReq) (res *v1.ContainerStateRes, err error) {
	res = &v1.ContainerStateRes{}

	dk := public.DockerApiFromCtx(ctx)

	// 只允许查看本项目的容器，不能借接口探测宿主机上的其他容器
	ctnr, findErr := dk.FindProjectContainer(ctx, req.ContainerID)
	if findErr != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid container: {}", findErr.Error())))
		return res, nil
	}

	res.Data, err = dk.GetContainerStats(ctx, ctnr.ID)

	res.SetSuccess(public.LangCtx(ctx, "Success"))

	return
}
