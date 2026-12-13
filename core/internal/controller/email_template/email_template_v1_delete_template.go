package email_template

import (
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/email_template"
	"billionmail-core/internal/service/public"
	"context"

	"github.com/gogf/gf/v2/errors/gerror"

	"billionmail-core/api/email_template/v1"
)

// 查询、删除模板的函数，抽成变量便于单测替换（单测环境没有数据库）
var (
	getTemplate    = email_template.GetTemplate
	deleteTemplate = email_template.DeleteTemplate
)

func (c *ControllerV1) DeleteTemplate(ctx context.Context, req *v1.DeleteTemplateReq) (res *v1.DeleteTemplateRes, err error) {
	res = &v1.DeleteTemplateRes{}

	template, err := getTemplate(ctx, req.Id)
	if err != nil {
		res.Code = 500
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to get template")))
		return res, nil
	}
	// 模板不存在时 GetTemplate 返回 (nil, nil)，原先直接取 template.TempName 导致 panic
	if template == nil {
		res.Code = 400
		res.SetError(gerror.New(public.LangCtx(ctx, "Template not found")))
		return res, nil
	}

	err = deleteTemplate(ctx, req.Id)
	if err != nil {
		res.Code = 500
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to delete template")))
		return
	}

	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.Template,
		Log:  "Delete template :" + template.TempName + " successfully",
		Data: template,
	})

	res.SetSuccess(public.LangCtx(ctx, "Template deleted successfully"))
	return
}
