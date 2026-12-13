package batch_mail

import (
	"billionmail-core/api/batch_mail/v1"
	"billionmail-core/internal/model/entity"
	"billionmail-core/internal/service/batch_mail"
	"billionmail-core/internal/service/contact"
	"billionmail-core/internal/service/mail_service"
	"billionmail-core/internal/service/public"
	"billionmail-core/utility/types/api_v1"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
)

// batch_send 单次请求的收件人上限：每个收件人都要读写联系人表、占一条发送队列，
// 不设上限时一个 API key 一次请求就能压垮数据库和发信队列。
const maxApiBatchRecipients = 1000

var errRecipientUnsubscribed = errors.New("the recipient has unsubscribed from the current group and cannot send")

// 入队时写联系人表的两个函数，抽成变量便于单测替换（单测环境没有数据库）
var (
	addContactToGroup           = contact.AddContactToGroup
	ensureLegacyApiGroupContact = ensureContactAndGroup
)

// ensureApiRecipient 把收件人放进 API 模板对应的联系人分组后才允许入队；
// 收件人已在该分组退订（active=0）时拒绝。原先绑定了分组的 API 遇到已存在的联系人直接放行、不看 active，
// 退订对 API 发信完全不起作用。
func ensureApiRecipient(ctx context.Context, apiTemplate *entity.ApiTemplates, recipient string) error {
	if apiTemplate.GroupId > 0 {
		existing, err := addContactToGroup(ctx, recipient, apiTemplate.GroupId)
		if err != nil {
			return err
		}
		if existing != nil && existing.Active == 0 {
			return errRecipientUnsubscribed
		}
		return nil
	}

	// 未绑定分组：用自动建的 api_group_<id> 分组
	_, err := ensureLegacyApiGroupContact(ctx, recipient, apiTemplate.Id)
	return err
}

// apiKeyExpired 判断 API key 是否过期：expire_time 是从 last_key_update_time 起算的有效秒数，0 表示永不过期。
func apiKeyExpired(apiTemplate *entity.ApiTemplates, now int64) bool {
	if apiTemplate.ExpireTime <= 0 {
		return false
	}
	return now > int64(apiTemplate.LastKeyUpdateTime)+int64(apiTemplate.ExpireTime)
}

// resolveApiAddresser 请求里的发件人只能为空或等于模板绑定的发件人，返回实际使用的发件人。
// 发信时会用该邮箱的密码做 SMTP 认证，放开的话 API key 持有者能冒用服务器上任意邮箱
// （其他托管域名、管理员邮箱）发出带 DKIM 签名的信。
func resolveApiAddresser(boundAddresser, requested string) (string, bool) {
	requested = strings.TrimSpace(requested)
	if requested == "" || strings.EqualFold(requested, strings.TrimSpace(boundAddresser)) {
		return boundAddresser, true
	}
	return "", false
}

// rejectExpiredApiKey 恢复 API key 有效期校验（此前被注释掉，设了有效期也永不过期）；过期时写好响应并返回 true
func rejectExpiredApiKey(ctx context.Context, apiTemplate *entity.ApiTemplates, res *api_v1.StandardRes) bool {
	if !apiKeyExpired(apiTemplate, time.Now().Unix()) {
		return false
	}
	res.Code = 1002
	res.SetError(gerror.New(public.LangCtx(ctx, "API key has expired")))
	return true
}

func (c *ControllerV1) ApiMailSend(ctx context.Context, req *v1.ApiMailSendReq) (res *v1.ApiMailSendRes, err error) {
	res = &v1.ApiMailSendRes{}
	clientIP := g.RequestFromCtx(ctx).GetClientIp()
	// 1. check API Key
	apiTemplate, err := getApiTemplateByKey(ctx, req.ApiKey, clientIP)
	if err != nil {
		res.Code = 1001
		res.SetError(gerror.New(public.LangCtx(ctx, err.Error())))
		return res, nil
	}

	// check client IP
	err = CheckClientIP(ctx, apiTemplate.Id, clientIP)
	if err != nil {
		res.Code = 1002
		res.SetError(gerror.New(public.LangCtx(ctx, err.Error())))
		return res, nil
	}

	if rejectExpiredApiKey(ctx, apiTemplate, &res.StandardRes) {
		return res, nil
	}

	// 2. check email template
	_, err = getEmailTemplateById(ctx, apiTemplate.TemplateId)
	if err != nil {
		res.Code = 1004
		res.SetError(gerror.New(public.LangCtx(ctx, "Email template does not exist")))
		return res, nil
	}

	// 3. check recipient
	if req.Recipient == "" || !strings.Contains(req.Recipient, "@") {
		res.Code = 1003
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid recipient")))
		return res, nil
	}

	// 发件人先于写联系人校验，被拒的请求不留下任何副作用
	addresser, ok := resolveApiAddresser(apiTemplate.Addresser, req.Addresser)
	if !ok {
		res.Code = 1006
		res.SetError(gerror.New(public.LangCtx(ctx, "The addresser must be empty or the addresser bound to this API")))
		return res, nil
	}

	// 4. process contact and group
	if err = ensureApiRecipient(ctx, apiTemplate, req.Recipient); err != nil {
		g.Log().Warningf(ctx, "Failed to process API recipient %s (API ID %d, group %d): %v", req.Recipient, apiTemplate.Id, apiTemplate.GroupId, err)
		res.Code = 1003
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to process recipient: {}", err.Error())))
		return res, nil
	}

	// 5. Join the sender queue
	err = recordApiMailLog(ctx, apiTemplate, req.Recipient, addresser, req.Attribs)
	if err != nil {
		res.Code = 1005
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to record email log: {}", err.Error())))
		return res, nil
	}

	res.SetSuccess(public.LangCtx(ctx, "Email sent successfully"))
	return res, nil
}

// 记录到日志表，状态为待发送
func recordApiMailLog(ctx context.Context, apiTemplate *entity.ApiTemplates, recipient, addresser string, attribs map[string]string) error {
	// 生成消息ID

	sender, err := mail_service.NewEmailSenderWithLocal(addresser)
	if err != nil {
		return gerror.New(public.LangCtx(ctx, "Failed to create email sender: {}", err))
	}
	defer sender.Close()

	messageId := sender.GenerateMessageID()
	messageId = strings.Trim(messageId, "<>")

	// 直接记录到日志表，状态为待发送
	now := int(time.Now().Unix())
	_, err = g.DB().Model("api_mail_logs").Insert(g.Map{
		"api_id":        apiTemplate.Id,
		"recipient":     recipient,
		"message_id":    messageId, // 发送时需要加<>
		"addresser":     addresser,
		"status":        0, // 待发送
		"error_message": "",
		"send_time":     0,
		"create_time":   now,
		"attribs":       attribs,
	})

	return err

}

// get API template
func getApiTemplateByKey(ctx context.Context, apiKey string, clientIP string) (*entity.ApiTemplates, error) {
	var apiTemplate entity.ApiTemplates
	err := g.DB().Model("api_templates").Where("api_key", apiKey).Where("active", 1).Scan(&apiTemplate)
	if err != nil || apiTemplate.Id == 0 {
		return nil, gerror.New(public.LangCtx(ctx, "API key is invalid"))
	}

	return &apiTemplate, nil
}

// ipWhitelistQuery 是 API IP 白名单的两个计数查询，抽出来便于单测替换（单测环境没有数据库）
type ipWhitelistQuery struct {
	countAll func(ctx context.Context, apiId int) (int, error)
	countIP  func(ctx context.Context, apiId int, ip string) (int, error)
}

var apiIpWhitelist = ipWhitelistQuery{
	countAll: func(ctx context.Context, apiId int) (int, error) {
		return g.DB().Model("api_ip_whitelist").Ctx(ctx).Where("api_id", apiId).Count()
	},
	countIP: func(ctx context.Context, apiId int, ip string) (int, error) {
		return g.DB().Model("api_ip_whitelist").Ctx(ctx).Where("api_id", apiId).Where("ip", ip).Count()
	},
}

// check API template by key and client IP
func CheckClientIP(ctx context.Context, Id int, clientIP string) error {
	return apiIpWhitelist.check(ctx, Id, clientIP)
}

// check 任何一步查询出错都拒绝：原先白名单计数出错时直接放行，数据库抖动就等于白名单失效
func (q ipWhitelistQuery) check(ctx context.Context, apiId int, clientIP string) error {
	total, err := q.countAll(ctx, apiId)
	if err != nil {
		g.Log().Errorf(ctx, "[API] failed to count IP whitelist for API %d: %v", apiId, err)
		return gerror.New(public.LangCtx(ctx, "Failed to verify client IP"))
	}
	if total == 0 {
		return nil
	}

	if clientIP == "" {
		return gerror.New(public.LangCtx(ctx, "IP not allowed"))
	}

	count, err := q.countIP(ctx, apiId, clientIP)
	if err != nil {
		g.Log().Errorf(ctx, "[API] failed to check IP whitelist for API %d: %v", apiId, err)
		return gerror.New(public.LangCtx(ctx, "Failed to verify client IP"))
	}
	if count == 0 {
		return gerror.New(public.LangCtx(ctx, "IP not allowed"))
	}

	return nil
}

// get email template
func getEmailTemplateById(ctx context.Context, templateId int) (*entity.EmailTemplate, error) {
	var emailTemplate entity.EmailTemplate
	err := g.DB().Model("email_templates").Where("id", templateId).Scan(&emailTemplate)
	if err != nil || emailTemplate.Id == 0 {
		return nil, gerror.New(public.LangCtx(ctx, "Email template does not exist"))
	}
	return &emailTemplate, nil
}

// ensure contact and group exists
func ensureContactAndGroup(ctx context.Context, email string, apiId int) (entity.Contact, error) {
	var contact entity.Contact
	now := int(time.Now().Unix())

	apiGroupName := batch_mail.ApiGroupName(apiId)
	var group entity.ContactGroup
	err := g.DB().Model("bm_contact_groups").Where("name", apiGroupName).Scan(&group)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			group = entity.ContactGroup{}
		} else {
			return contact, fmt.Errorf("failed to query group: %w", err)
		}
	}
	if group.Id == 0 {
		groupResult, err := g.DB().Model("bm_contact_groups").Insert(g.Map{
			"name":        apiGroupName,
			"description": fmt.Sprintf(public.LangCtx(ctx, "API %d automatically created contact group"), apiId),
			"create_time": now,
			"update_time": now,
		})
		if err != nil {
			return contact, err
		}
		groupId, _ := groupResult.LastInsertId()
		group.Id = int(groupId)
	} else {

		count, err := g.DB().Model("bm_contacts").
			Where("email", email).
			Where("group_id", group.Id).
			Where("active", 0).
			Count()
		if err != nil {
			return contact, fmt.Errorf("failed to check unsubscribe: %w", err)
		}
		if count > 0 {
			return contact, errRecipientUnsubscribed
		}
	}

	contactData := g.Map{
		"email":       email,
		"group_id":    group.Id,
		"active":      1,
		"status":      1,
		"create_time": now,
	}
	// 已存在的联系人保持原样：原来的 upsert 会把 active 改回 1，
	// 与上面的检查之间若恰好发生退订，退订就被悄悄撤销了
	contactResult, err := g.DB().Model("bm_contacts").
		Data(contactData).
		InsertIgnore()
	if err != nil {
		return contact, err
	}

	contactId, _ := contactResult.LastInsertId()
	contact.Id = int(contactId)
	contact.Email = email
	contact.GroupId = group.Id
	contact.Active = 1
	contact.Status = 1
	contact.CreateTime = now

	return contact, nil
}

//// process mail content and subject
//func processMailContentAndSubject(ctx context.Context, content, subject string, apiTemplate *entity.ApiTemplates, contact entity.Contact, req *v1.ApiMailSendReq) (string, string) {
//	// unsubscribe link processing
//	if apiTemplate.Unsubscribe == 1 {
//		if !strings.Contains(content, "__UNSUBSCRIBE_URL__") && !strings.Contains(content, "{{ UnsubscribeURL . }}") {
//			content = public.AddUnsubscribeButton(content)
//		}
//		//domain := domains.GetBaseURLBySender(req.Addresser)
//		domain := domains.GetBaseURL()
//		unsubscribeURL := fmt.Sprintf("%s/api/unsubscribe", domain)
//		groupURL := fmt.Sprintf("%s/api/unsubscribe/user_group", domain)
//		jwtToken, _ := batch_mail.GenerateUnsubscribeJWT(req.Recipient, apiTemplate.TemplateId, apiTemplate.Id, contact.GroupId)
//		unsubscribeJumpURL := fmt.Sprintf("%s/unsubscribe.html?jwt=%s&email=%s&url_type=%s&url_unsubscribe=%s", domain, jwtToken, req.Recipient, groupURL, unsubscribeURL)
//
//		if contact.Id > 0 {
//			engine := batch_mail.GetTemplateEngine()
//			renderedContent, err := engine.RenderEmailTemplate(ctx, content, &contact, nil, unsubscribeJumpURL)
//			if err == nil {
//				content = renderedContent
//			}
//			renderedSubject, err := engine.RenderEmailTemplate(ctx, subject, &contact, nil, unsubscribeJumpURL)
//			if err == nil {
//				subject = renderedSubject
//			}
//		} else {
//			content = strings.ReplaceAll(content, "{{ UnsubscribeURL . }}", unsubscribeJumpURL)
//		}
//	} else if contact.Id > 0 {
//		engine := batch_mail.GetTemplateEngine()
//		renderedContent, err := engine.RenderEmailTemplate(ctx, content, &contact, nil, "")
//		if err == nil {
//			content = renderedContent
//		}
//		renderedSubject, err := engine.RenderEmailTemplate(ctx, subject, &contact, nil, "")
//		if err == nil {
//			subject = renderedSubject
//		}
//	}
//	return content, subject
//}
//
//// send email
//func sendApiMail(ctx context.Context, apiTemplate *entity.ApiTemplates, subject, content, recipient, addresser string) error {
//
//	// create email sender
//	sender, err := mail_service.NewEmailSenderWithLocal(addresser)
//	if err != nil {
//		return gerror.New(public.LangCtx(ctx, "Failed to create email sender: {}", err))
//	}
//	defer sender.Close()
//
//	// generate message ID
//	messageId := sender.GenerateMessageID()
//	// add 1 billion to prevent conflict with marketing task id
//	//baseURL := domains.GetBaseURLBySender(addresser)
//	baseURL := domains.GetBaseURL()
//	apiTemplate_id := apiTemplate.Id + 1000000000
//	mailTracker := maillog_stat.NewMailTracker(content, apiTemplate_id, messageId, recipient, baseURL)
//	mailTracker.TrackLinks()
//	mailTracker.AppendTrackingPixel()
//	content = mailTracker.GetHTML()
//
//	// create email message
//	message := mail_service.NewMessage(subject, content)
//	message.SetMessageID(messageId)
//	// set sender display name
//	if apiTemplate.FullName != "" {
//		message.SetRealName(apiTemplate.FullName)
//	}
//	// send email
//	err = sender.Send(message, []string{recipient})
//	if err != nil {
//		return err
//	}
//	// record email log
//	messageId = strings.Trim(messageId, "<>")
//	_, err = g.DB().Model("api_mail_logs").Insert(g.Map{
//		"api_id":     apiTemplate.Id,
//		"recipient":  recipient,
//		"message_id": messageId,
//		"addresser":  addresser,
//	})
//	if err != nil {
//		return err
//	}
//	return nil
//}
