package campaign

import (
	"context"
	"net/http"

	"github.com/gogf/gf/v2/frame/g"

	"billionmail-core/api/campaign/v1"
)

// Form 原本是绑在无 JWT 的 "/" 组上的公开订阅表单：GET 列出全部联系人分组，
// POST 能把任意邮箱加进任意分组（绕过分组的双重确认设置），再把未转义的 name 拼进 HTML 从 noreply@ 发信，
// 模板 subscription_form.html 里的分组名也未转义（与后台同源的存储型 XSS）。
// 前端和订阅链接都不用它（正式订阅流程是 /subscribe_form.html + /api/subscribe/submit），
// 所以 GET、POST 一律返回 404，只保留空壳以免改动 cmd.go 的路由绑定。
func (c *ControllerV1) Form(ctx context.Context, req *v1.FormReq) (res *v1.FormRes, err error) {
	g.RequestFromCtx(ctx).Response.WriteStatus(http.StatusNotFound)
	return
}
