package batch_mail

import (
	"billionmail-core/api/batch_mail/v1"
	"billionmail-core/internal/service/batch_mail"
	"billionmail-core/internal/service/contact_activity"
	"billionmail-core/internal/service/public"
	"context"
	"errors"
	"github.com/gogf/gf/v2/database/gdb"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
	"time"
)

// maxUnsubscribeGroups 一次退订请求最多涉及的分组数。
// 以前 group_id 不限数量也不去重，几 MB 的请求就能让一个事务执行上百万次 UPDATE+INSERT。
const maxUnsubscribeGroups = 100

var (
	errNoUnsubscribeGroups      = errors.New("no group IDs provided for unsubscribe")
	errTooManyUnsubscribeGroups = errors.New("too many group IDs for unsubscribe")
)

// normalizeUnsubscribeGroupIds 去重、丢掉非正数 ID，去重后超过 maxUnsubscribeGroups 个直接拒绝。
func normalizeUnsubscribeGroupIds(ids []int) ([]int, error) {
	seen := make(map[int]struct{}, min(len(ids), maxUnsubscribeGroups))
	out := make([]int, 0, min(len(ids), maxUnsubscribeGroups))

	for _, id := range ids {
		if id <= 0 {
			continue
		}

		if _, ok := seen[id]; ok {
			continue
		}

		if len(out) == maxUnsubscribeGroups {
			return nil, errTooManyUnsubscribeGroups
		}

		seen[id] = struct{}{}
		out = append(out, id)
	}

	if len(out) == 0 {
		return nil, errNoUnsubscribeGroups
	}

	return out, nil
}

func (c *ControllerV1) Unsubscribe(ctx context.Context, req *v1.UnsubscribeReq) (res *v1.UnsubscribeRes, err error) {
	res = &v1.UnsubscribeRes{}

	// Parse JWT token to get user information
	claims, err := batch_mail.ParseUnsubscribeJWT(req.Jwt)
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid token")))
		return res, nil
	}

	groupIds, err := normalizeUnsubscribeGroupIds(req.GroupId)
	if errors.Is(err, errTooManyUnsubscribeGroups) {
		res.SetError(gerror.New(public.LangCtx(ctx, "Too many groups in one request, at most {}", maxUnsubscribeGroups)))
		return res, nil
	}
	if err != nil {
		res.SetError(gerror.New(public.LangCtx(ctx, "No group IDs provided for unsubscribe")))
		return res, nil
	}

	g.Log().Infof(ctx, "Unsubscribe request received - Email: %s, Template: %d, Task: %d, Groups: %v",
		claims.Email, claims.TemplateId, claims.TaskId, groupIds)

	// 本次真正从「在订」变为「退订」的分组
	var unsubscribed []int

	err = g.DB().Transaction(ctx, func(ctx context.Context, tx gdb.TX) error {
		// 一条 UPDATE 处理所有所选分组。只改仍在订的联系人，RETURNING 拿到实际变化的分组：
		// 退订记录只为它们写，重复提交同一请求不会反复插入记录。
		rows, err := tx.GetAll(
			"UPDATE bm_contacts SET active = 0 WHERE email = ? AND group_id IN (?) AND active = 1 RETURNING group_id",
			claims.Email, groupIds,
		)
		if err != nil {
			return err
		}

		if rows.IsEmpty() {
			return nil
		}

		now := time.Now().Unix()
		records := make(g.List, 0, len(rows))
		for _, row := range rows {
			groupId := row["group_id"].Int()
			unsubscribed = append(unsubscribed, groupId)
			records = append(records, g.Map{
				"email":            claims.Email,
				"group_id":         groupId,
				"template_id":      claims.TemplateId,
				"task_id":          claims.TaskId,
				"unsubscribe_time": now,
			})
		}

		_, err = tx.Model("unsubscribe_records").Data(records).Batch(len(records)).InsertIgnore()

		return err
	})

	if err != nil {
		g.Log().Error(ctx, "Failed to process unsubscribe request:", err)
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to process unsubscribe request")))
		return res, nil
	}

	// Update contact activity when user unsubscribes (user interaction)
	for _, groupId := range unsubscribed {
		contact_activity.UpdateActivityByEmailAndGroup(claims.Email, groupId)
	}

	res.SetSuccess(public.LangCtx(ctx, "You have been successfully unsubscribed"))
	return res, nil
}
