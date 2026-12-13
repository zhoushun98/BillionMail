package contact

import (
	"billionmail-core/internal/consts"
	"billionmail-core/internal/model/entity"
	"billionmail-core/internal/service/contact"
	"billionmail-core/internal/service/public"
	"context"
	"sort"
	"time"

	"github.com/gogf/gf/v2/database/gdb"
	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"

	"billionmail-core/api/contact/v1"
)

func (c *ControllerV1) MergeContactsGroups(ctx context.Context, req *v1.MergeContactsGroupsReq) (res *v1.MergeContactsGroupsRes, err error) {
	res = &v1.MergeContactsGroupsRes{}

	const batchSize = 1000 // Batch size

	sourceGroups := contact.UniqueIds(req.SourceGroups)

	// 回调里的语句一律走 tx（GetGroup 带的是回调的 ctx，同样在事务里）；原先用的 g.DB().Model 不在事务里
	err = g.DB().Transaction(ctx, func(ctx context.Context, tx gdb.TX) error {

		_, err := contact.GetGroup(ctx, req.TargetGroup)
		if err != nil {
			return gerror.New(public.LangCtx(ctx, "Target group not found"))
		}

		for _, sourceId := range sourceGroups {
			if _, err := contact.GetGroup(ctx, sourceId); err != nil {
				return gerror.New(public.LangCtx(ctx, "Source group {} not found", sourceId))
			}
		}

		// 1. 按 id 分页读源分组联系人：原先 Limit/Offset 不带排序，翻页时可能漏行或重复
		merged := make(map[string]*mergedContact)
		lastId := 0
		for {
			var contacts []*entity.Contact
			err = tx.Model("bm_contacts").
				WhereIn("group_id", sourceGroups).
				WhereGT("id", lastId).
				OrderAsc("id").
				Limit(batchSize).
				Scan(&contacts)
			if err != nil {
				return err
			}
			if len(contacts) == 0 {
				break
			}

			// 2. Process the status of this batch of contacts
			mergeContactRows(merged, contacts)

			lastId = contacts[len(contacts)-1].Id
			if len(contacts) < batchSize {
				break
			}
		}

		// 3. 插入目标分组：已在目标分组的邮箱由 ON CONFLICT DO NOTHING 跳过（保持原样，与原逻辑一致）
		insertData := mergeInsertRows(merged, req.TargetGroup, time.Now().Unix())
		for i := 0; i < len(insertData); i += batchSize {
			end := i + batchSize
			if end > len(insertData) {
				end = len(insertData)
			}

			if _, err = tx.Model("bm_contacts").Data(insertData[i:end]).InsertIgnore(); err != nil {
				return err
			}
		}

		return nil
	})

	if err != nil {
		res.Code = 500
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to merge contact groups: {}", err.Error())))
		return
	}

	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.ContactsGroup,
		Log:  "Contact groups merged successfully",
		Data: req,
	})

	res.SetSuccess(public.LangCtx(ctx, "Contact groups merged successfully"))
	return
}

// mergedContact 合并分组时同一邮箱在各源分组里的状态汇总
type mergedContact struct {
	active  int
	status  int
	attribs map[string]string
}

// mergeContactRows 把一批源分组联系人（按 id 升序）并入 acc。
// 订阅状态、确认状态有冲突时取 0（退订、未确认优先，与原先 active 的规则一致）；
// 属性按 id 先后合并，后出现的覆盖先出现的。原先只带 active，status 和 attribs 都丢了。
func mergeContactRows(acc map[string]*mergedContact, rows []*entity.Contact) {
	for _, c := range rows {
		m, ok := acc[c.Email]
		if !ok {
			m = &mergedContact{active: c.Active, status: c.Status, attribs: make(map[string]string)}
			acc[c.Email] = m
		} else {
			if c.Active != m.active {
				m.active = 0
			}
			if c.Status != m.status {
				m.status = 0
			}
		}
		for k, v := range c.Attribs {
			m.attribs[k] = v
		}
	}
}

// mergeInsertRows 生成插入目标分组的数据，按邮箱排序保证分批插入的结果稳定
func mergeInsertRows(acc map[string]*mergedContact, targetGroup int, now int64) []g.Map {
	emails := make([]string, 0, len(acc))
	for email := range acc {
		emails = append(emails, email)
	}
	sort.Strings(emails)

	rows := make([]g.Map, 0, len(emails))
	for _, email := range emails {
		m := acc[email]
		rows = append(rows, g.Map{
			"email":       email,
			"group_id":    targetGroup,
			"active":      m.active,
			"status":      m.status,
			"attribs":     m.attribs,
			"create_time": now,
		})
	}
	return rows
}
