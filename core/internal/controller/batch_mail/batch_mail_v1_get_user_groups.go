package batch_mail

import (
	"billionmail-core/internal/service/batch_mail"
	"billionmail-core/internal/service/public"
	"context"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"

	"billionmail-core/api/batch_mail/v1"
)

func (c *ControllerV1) GetUserGroups(ctx context.Context, req *v1.GetUserGroupsReq) (res *v1.GetUserGroupsRes, err error) {
	res = &v1.GetUserGroupsRes{}

	// 邮箱只从验签后的退订令牌里取：以前未认证传任意 email 就能枚举它所在的全部分组
	claims, err := batch_mail.ParseUnsubscribeJWT(req.Jwt)
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid token")))
		return res, nil
	}

	var groups []*v1.GroupInfo
	err = g.DB().Model("bm_contacts c").
		LeftJoin("bm_contact_groups cg", "c.group_id = cg.id").
		Fields("cg.id, cg.name").
		Where("c.email", claims.Email).
		Where("c.active", 1).
		Scan(&groups)
	if err != nil {
		g.Log().Error(ctx, "Failed to get user groups:", err)
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to get user groups")))
		return res, nil
	}

	res.Data = groups
	res.SetSuccess(public.LangCtx(ctx, "Success"))
	return res, nil
}
