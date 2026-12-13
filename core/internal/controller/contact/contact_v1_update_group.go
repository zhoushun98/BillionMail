package contact

import (
	"billionmail-core/api/contact/v1"
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/contact"
	"billionmail-core/internal/service/public"
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
)

// requestHasKey 判断请求里是否带了某个参数。GoFrame 把参数映射到结构体字段时忽略大小写和 _、- 等符号，
// 这里按同样规则比较，避免把 doubleOptin 这类写法误判为没传。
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

func (c *ControllerV1) UpdateGroup(ctx context.Context, req *v1.UpdateGroupReq) (res *v1.UpdateGroupRes, err error) {
	res = &v1.UpdateGroupRes{}

	var params map[string]interface{}
	if r := g.RequestFromCtx(ctx); r != nil {
		params = r.GetRequestMap()
	}
	updateData := groupUpdateData(req, params)

	if len(updateData) == 0 {
		res.Code = 400
		res.SetError(gerror.New(public.LangCtx(ctx, "No fields to update")))
		return
	}

	oldGroup, err := contact.GetGroup(ctx, req.GroupId)
	if err != nil && err != sql.ErrNoRows {
		res.Code = 404
		res.SetError(gerror.New(public.LangCtx(ctx, "Group not found")))
		return
	}

	err = contact.UpdateGroup(ctx, req.GroupId, updateData)
	if err != nil {
		res.Code = 500
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to update group: {}", err.Error())))
		return
	}
	var log string
	if req.Name != "" {
		log = fmt.Sprintf("Updated group: %s successfully", req.Name)
	} else {
		//Update the subscription link Settings for group aad
		log = fmt.Sprintf("Update the subscription link Settings for group: %s ", oldGroup.Name)
	}
	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.ContactsGroup,
		Log:  log,
		Data: updateData,
	})

	res.SetSuccess(public.LangCtx(ctx, "Group updated successfully"))
	return
}

// groupUpdateData 组装要更新的分组字段。double_optin、send_welcome_email 是 0/1 开关，
// 0 和“没传”分不开，所以只在请求里确实带了这两个参数时才更新：
// 前端重命名分组只提交 {group_id, name}，原先会把双重确认和欢迎邮件悄悄关掉。
func groupUpdateData(req *v1.UpdateGroupReq, params map[string]interface{}) g.Map {
	updateData := g.Map{}
	if req.Name != "" {
		updateData["name"] = req.Name
	}
	if req.Description != "" {
		updateData["description"] = req.Description
	}
	if requestHasKey(params, "double_optin") {
		updateData["double_optin"] = req.DoubleOptin
	}
	if requestHasKey(params, "send_welcome_email") {
		updateData["send_welcome_email"] = req.SendWelcomeEmail
	}

	if req.WelcomeHtml != "" {
		updateData["welcome_mail_html"] = req.WelcomeHtml
	}
	if req.WelcomeDrag != "" {
		updateData["welcome_mail_drag"] = req.WelcomeDrag
	}
	if req.ConfirmHtml != "" {
		updateData["confirm_mail_html"] = req.ConfirmHtml
	}
	if req.ConfirmDrag != "" {
		updateData["confirm_mail_drag"] = req.ConfirmDrag
	}
	if req.SuccessUrl != "" {
		updateData["success_url"] = req.SuccessUrl
	}
	if req.ConfirmUrl != "" {
		updateData["confirm_url"] = req.ConfirmUrl
	}
	if req.AlreadyUrl != "" {
		updateData["already_url"] = req.AlreadyUrl
	}
	//if req.SubscribeForm != "" {
	//	updateData["subscribe_form"] = req.SubscribeForm
	//}

	if req.WelcomeSubject != "" {
		updateData["welcome_subject"] = req.WelcomeSubject
	}
	if req.ConfirmSubject != "" {
		updateData["confirm_subject"] = req.ConfirmSubject
	}

	return updateData
}
