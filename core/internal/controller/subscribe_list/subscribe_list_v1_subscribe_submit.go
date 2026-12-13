package subscribe_list

import (
	"billionmail-core/api/subscribe_list/v1"
	"billionmail-core/internal/service/domains"
	"billionmail-core/internal/service/public"
	"context"
	"fmt"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
)

// SubscribeSubmit 公开订阅表单的提交入口，未认证即可调用。
//
// 提交者证明不了自己是邮箱主人，所以这里：不刷新联系人活跃时间（只在确认成功时刷新）、
// 不覆盖已有联系人的 attribs、之前退订过的人必须本人点确认链接才能恢复，并按来源 IP、
// 按「邮箱+分组」限流，超限不再发信。
func (c *ControllerV1) SubscribeSubmit(ctx context.Context, req *v1.SubscribeSubmitReq) (res *v1.SubscribeSubmitRes, err error) {
	res = &v1.SubscribeSubmitRes{}
	r := g.RequestFromCtx(ctx)

	// 1. 先按来源 IP 限流，挡住批量提交和对分组 token 的穷举
	allowed, err := allowSubmitFromIP(ctx, r.GetClientIp())
	if err != nil {
		g.Log().Error(ctx, "subscribe submit: rate limit check failed:", err)
		res.SetError(gerror.New(public.LangCtx(ctx, "Service is temporarily unavailable, please try again later")))
		return res, nil
	}
	if !allowed {
		res.Code = 429
		res.SetError(gerror.New(public.LangCtx(ctx, "Too many requests, please try again later")))
		return res, nil
	}

	// 2. 校验输入
	email, err := normalizeSubscribeEmail(req.Email)
	if err != nil {
		res.Code = 400
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid email address")))
		return res, nil
	}

	if err = validateSubscribeAttribs(req.Attribs); err != nil {
		res.Code = 400
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid subscription attributes: {}", err.Error())))
		return res, nil
	}

	group, err := getGroupByToken(req.Token)
	if err != nil || group.Id == 0 {
		r.Response.RedirectTo("/invalid.html", 302)
		return res, nil
	}

	hostUrl := domains.GetBaseURL()

	// 3. Find contact by email and group
	contact, err := getContactByEmailAndGroup(email, group.Id)
	if err != nil {
		g.Log().Error(ctx, "subscribe submit: query contact failed:", err)
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to add contact")))
		return res, nil
	}

	if isConfirmedSubscriber(contact) {
		if group.AlreadyUrl != "" {
			r.Response.RedirectTo(group.AlreadyUrl, 302)
		} else {
			r.Response.RedirectTo(fmt.Sprintf("%s/already_subscribed.html", hostUrl), 302)
		}
		return res, nil
	}

	// 4. 双重确认分组、之前退订过的联系人都走确认信流程
	needConfirm := needsConfirmation(group, contact)
	if !needConfirm {
		// 联系人记录可能已被删掉，但退订记录还在，也算退订过
		if needConfirm, err = hasUnsubscribedBefore(email, group.Id); err != nil {
			g.Log().Error(ctx, "subscribe submit: query unsubscribe records failed:", err)
			res.SetError(gerror.New(public.LangCtx(ctx, "Failed to add contact")))
			return res, nil
		}
	}

	if needConfirm {
		if !reserveSubscribeMail(ctx, res, email, group.Id) {
			return res, nil
		}

		// 待确认：status=0；已退订的联系人 active 保持 0，确认后才恢复为 1
		err = addOrUpdateContact(email, group.Id, req.Attribs, 0)
		if err != nil {
			res.SetError(gerror.New(public.LangCtx(ctx, "Failed to add contact")))
			return res, nil
		}

		// Send confirmation email
		confirmToken := GenerateConfirmToken(email, group.Token)
		confirmUrl := buildConfirmUrl(confirmToken)
		if group.ConfirmHtml == "" {
			group.ConfirmHtml, _ = GetDefaultTemplate(2)
		}
		if group.ConfirmSubject == "" {
			group.ConfirmSubject = "Confirm Your Subscription"
		}
		SendMailAsync(ctx, "confirm", group.ConfirmHtml, email, group.ConfirmSubject, map[string]string{"ConfirmURL": confirmUrl})

		// Redirect to subscription confirmation page
		if group.ConfirmUrl != "" {
			r.Response.RedirectTo(group.ConfirmUrl, 302)
		} else {
			r.Response.RedirectTo(fmt.Sprintf("%s/subscribe_confirm.html", hostUrl), 302)
		}
		return res, nil
	}

	// 5. Single opt-in (no confirmation required)
	if group.SendWelcomeEmail == 1 && !reserveSubscribeMail(ctx, res, email, group.Id) {
		return res, nil
	}

	err = addOrUpdateContact(email, group.Id, req.Attribs, 1)
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to add contact")))
		return res, nil
	}

	// Send welcome email if enabled for the group
	if group.SendWelcomeEmail == 1 {
		if group.WelcomeHtml == "" {
			group.WelcomeHtml, _ = GetDefaultTemplate(1)
		}
		if group.WelcomeSubject == "" {
			group.WelcomeSubject = "Welcome Aboard!"
		}
		SendMailAsync(ctx, "welcome", group.WelcomeHtml, email, group.WelcomeSubject, nil)
	}

	if group.SuccessUrl != "" {
		r.Response.RedirectTo(group.SuccessUrl, 302)
	} else {
		r.Response.RedirectTo(fmt.Sprintf("%s/subscribe_success.html", hostUrl), 302)
	}
	return res, nil
}

// reserveSubscribeMail 发确认信/欢迎信前占用「邮箱+分组」的发信配额。
// 返回 false 时已在 res 里写好错误，调用方直接返回，不写库也不发信。
func reserveSubscribeMail(ctx context.Context, res *v1.SubscribeSubmitRes, email string, groupId int) bool {
	allowed, err := allowSubscribeMail(ctx, email, groupId)
	if err != nil {
		g.Log().Error(ctx, "subscribe submit: mail rate limit check failed:", err)
		res.SetError(gerror.New(public.LangCtx(ctx, "Service is temporarily unavailable, please try again later")))
		return false
	}

	if !allowed {
		res.Code = 429
		res.SetError(gerror.New(public.LangCtx(ctx, "Too many subscription emails have been sent to this address, please try again later")))
		return false
	}

	return true
}
