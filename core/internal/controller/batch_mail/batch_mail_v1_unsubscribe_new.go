package batch_mail

import (
	"billionmail-core/api/batch_mail/v1"
	"billionmail-core/internal/controller/subscribe_list"
	"billionmail-core/internal/model/entity"
	"billionmail-core/internal/service/batch_mail"
	"billionmail-core/internal/service/contact_activity"
	"billionmail-core/internal/service/domains"
	"billionmail-core/internal/service/public"
	"context"
	"fmt"
	"github.com/gogf/gf/v2/database/gdb"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
	"net/url"
	"strings"
	"time"
)

func (c *ControllerV1) UnsubscribeNew(ctx context.Context, req *v1.UnsubscribeNewReq) (res *v1.UnsubscribeNewRes, err error) {
	res = &v1.UnsubscribeNewRes{}

	claims, err := batch_mail.ParseUnsubscribeJWT(req.Jwt)
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid token")))
		return res, nil
	}

	g.Log().Infof(ctx, "UnsubscribeNew request - Email: %s, Template: %d, Task: %d, GroupId: %d",
		claims.Email, claims.TemplateId, claims.TaskId, claims.GroupId)

	if claims.Email == "" {
		res.SetError(gerror.New(public.LangCtx(ctx, "Email address is required")))
		return res, nil
	}

	if claims.GroupId <= 0 {
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid group information")))
		return res, nil
	}

	var groupInfo entity.ContactGroup

	err = g.DB().Model("bm_contact_groups").
		Where("id", claims.GroupId).
		Scan(&groupInfo)
	if err != nil {
		g.Log().Error(ctx, "Failed to get group info:", err)
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to get group information")))
		return res, nil
	}

	// Update contact activity when user accesses unsubscribe page (user interaction)
	contact_activity.UpdateActivityByEmailAndGroup(claims.Email, claims.GroupId)

	if groupInfo.Id == 0 {
		res.SetError(gerror.New(public.LangCtx(ctx, "Group not found")))
		return res, nil
	}

	// 本次请求是否真的把联系人从「在订」改成了「退订」
	var unsubscribedNow bool

	err = g.DB().Transaction(ctx, func(ctx context.Context, tx gdb.TX) error {
		// 只改仍在订的联系人：同一个令牌 30 天内可反复提交，已经退订的不再重复写退订记录、
		// 不再发退订通知，否则拿到令牌的人可以无限次触发通知邮件。
		result, err := tx.Model("bm_contacts").
			Where("email", claims.Email).
			Where("group_id", claims.GroupId).
			Where("active", 1).
			Data(g.Map{"active": 0}).
			Update()

		if err != nil {
			g.Log().Error(ctx, "Failed to update contact status:", err)
			return err
		}

		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}

		if affected > 0 {
			unsubscribedNow = true
		} else {
			// 联系人已退订或已被删除：之前有退订记录就不再写；没有则补一条，
			// 公开订阅接口靠它判断这个邮箱退订过、重新订阅要本人确认
			recorded, err := tx.Model("unsubscribe_records").
				Where("email", claims.Email).
				Where("group_id", claims.GroupId).
				Exist()
			if err != nil {
				return err
			}

			if recorded {
				return nil
			}
		}

		_, err = tx.Model("unsubscribe_records").InsertIgnore(g.Map{
			"email":            claims.Email,
			"group_id":         claims.GroupId,
			"template_id":      claims.TemplateId,
			"task_id":          claims.TaskId,
			"unsubscribe_time": time.Now().Unix(),
		})

		if err != nil {
			g.Log().Error(ctx, "Failed to record unsubscribe:", err)
			return err
		}

		return nil
	})

	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to process unsubscribe request")))
		return res, nil
	}

	if unsubscribedNow && groupInfo.SendUnsubscribeEmail == 1 {
		var senderEmail string
		if claims.TaskId > 0 {
			val, _ := g.DB().Model("email_tasks").Where("id", claims.TaskId).Value("addresser")
			senderEmail = val.String()
		}
		hostUrl := domains.GetBaseURLBySender(senderEmail)

		if groupInfo.UnsubscribeMailHtml == "" {
			//groupInfo.UnsubscribeMailHtml, _ = readTemplateUnsubscribeFiles()
			groupInfo.UnsubscribeMailHtml, _ = subscribe_list.GetDefaultTemplate(3)
		}
		if groupInfo.UnsubscribeSubject == "" {
			groupInfo.UnsubscribeSubject = "You're unsubscribed"
		}

		// 重新订阅链接作为数据交给模板函数 {{ ResubscribeLink . }}，不拼进模板源码
		links := map[string]string{}
		if strings.Contains(groupInfo.UnsubscribeMailHtml, "ResubscribeLink") {
			confirmToken := subscribe_list.GenerateConfirmToken(claims.Email, groupInfo.Token)
			links["ResubscribeLink"] = fmt.Sprintf("%s/api/subscribe/confirm?token=%s&email=%s",
				hostUrl, url.QueryEscape(confirmToken), url.QueryEscape(claims.Email))
		}

		subscribe_list.SendMailAsync(ctx, "unsubscribe notice", groupInfo.UnsubscribeMailHtml, claims.Email, groupInfo.UnsubscribeSubject, links)
	}

	res.Data = v1.UnsubscribeResult{
		Email:       claims.Email,
		GroupName:   groupInfo.Name,
		RedirectUrl: groupInfo.UnsubscribeRedirectUrl,
	}

	res.SetSuccess(public.LangCtx(ctx, "You have been successfully unsubscribed"))
	return res, nil
}
