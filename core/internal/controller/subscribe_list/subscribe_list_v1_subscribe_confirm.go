package subscribe_list

import (
	"billionmail-core/internal/service/contact_activity"
	"billionmail-core/internal/service/domains"
	"billionmail-core/internal/service/public"
	"context"
	"fmt"

	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"

	"billionmail-core/api/subscribe_list/v1"
)

func (c *ControllerV1) SubscribeConfirm(ctx context.Context, req *v1.SubscribeConfirmReq) (res *v1.SubscribeConfirmRes, err error) {
	res = &v1.SubscribeConfirmRes{}
	r := g.RequestFromCtx(ctx)

	// 只接受订阅确认令牌（ParseSubscribeConfirmJWT 校验签名、算法、exp 和 typ）
	email, groupToken, err := getEmailFromToken(req.Token)
	if err != nil || email == "" || groupToken == "" {
		r.Response.RedirectTo("/invalid.html", 302)
		return res, nil
	}

	// 1. 令牌里的分组必须存在：以前分组不存在时也会一路走到「订阅成功」
	group, err := getGroupByToken(groupToken)
	if err != nil || group.Id == 0 {
		r.Response.RedirectTo("/invalid.html", 302)
		return res, nil
	}

	// 2. 该分组里必须真有这个联系人（由订阅表单提交时创建）
	contact, err := getContactByEmailAndGroup(email, group.Id)
	if err != nil || contact.Id == 0 {
		r.Response.RedirectTo("/invalid.html", 302)
		return res, nil
	}

	hostUrl := domains.GetBaseURL()
	if contact.Status == 1 && contact.Active == 1 {
		// 持有效确认令牌的访问，视为本人操作
		contact_activity.UpdateActivityByEmailAndGroup(email, group.Id)

		if group.AlreadyUrl != "" {
			r.Response.RedirectTo(group.AlreadyUrl, 302)
		} else {
			r.Response.RedirectTo(fmt.Sprintf("%s/already_subscribed.html", hostUrl), 302)
		}
		return res, nil
	}

	// 3. Update contact status to confirmed (status=1, active=1)
	err = updateContactStatus(email, group.Id, 1)
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to confirm subscription")))
		return res, nil
	}

	// 确认成功才刷新活跃时间：公开的订阅提交证明不了是本人，不计入
	contact_activity.UpdateActivityByEmailAndGroup(email, group.Id)

	// 4. Send welcome email
	if group.SendWelcomeEmail == 1 {
		if group.WelcomeHtml == "" {
			group.WelcomeHtml, _ = GetDefaultTemplate(1)
		}
		if group.WelcomeSubject == "" {
			group.WelcomeSubject = "Welcome Aboard!"
		}
		SendMailAsync(ctx, "welcome", group.WelcomeHtml, email, group.WelcomeSubject, nil)
	}

	// 5. Redirect to subscription success page
	if group.SuccessUrl != "" {
		r.Response.RedirectTo(group.SuccessUrl, 302)
	} else {
		r.Response.RedirectTo(fmt.Sprintf("%s/subscribe_success.html", hostUrl), 302)
	}
	return res, nil
}
