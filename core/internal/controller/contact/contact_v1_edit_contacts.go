package contact

import (
	"billionmail-core/internal/consts"
	"billionmail-core/internal/service/contact"
	"billionmail-core/internal/service/public"
	"context"
	"encoding/json"
	"fmt"
	"github.com/gogf/gf/v2/database/gdb"
	"github.com/gogf/gf/v2/frame/g"
	"strings"
	"time"

	"github.com/gogf/gf/v2/errors/gerror"

	"billionmail-core/api/contact/v1"
)

func (c *ControllerV1) EditContacts(ctx context.Context, req *v1.EditContactsReq) (res *v1.EditContactsRes, err error) {
	res = &v1.EditContactsRes{}

	var attribs map[string]string
	if req.Attribs != "" {

		attribsStr := strings.Trim(req.Attribs, "\"")

		attribsStr = strings.ReplaceAll(attribsStr, "\"\"", "\"")

		var rawAttribs map[string]interface{}
		if err := json.Unmarshal([]byte(attribsStr), &rawAttribs); err != nil {
			res.Code = 400
			res.SetError(gerror.New(public.LangCtx(ctx, "Invalid attributes format:{}", err.Error())))
			return res, nil
		}

		attribs = make(map[string]string)
		for k, v := range rawAttribs {
			switch val := v.(type) {
			case string:
				attribs[k] = val
			case float64: // Numbers in JSON parse to float64 by default
				if float64(int64(val)) == val {
					// Integer
					attribs[k] = fmt.Sprintf("%d", int64(val))
				} else {
					// Float
					attribs[k] = fmt.Sprintf("%g", val)
				}
			case bool:
				attribs[k] = fmt.Sprintf("%v", val)
			case nil:
				attribs[k] = ""
			default:
				// Other types try to convert to JSON string
				if bytes, err := json.Marshal(val); err == nil {
					attribs[k] = string(bytes)
				} else {
					attribs[k] = fmt.Sprintf("%v", val)
				}
			}
		}
	}

	// group_ids 去重：重复时下面的插入会撞 (group_id, email) 唯一约束
	groupIds := contact.UniqueIds(req.GroupIds)

	// 回调里的语句一律走 tx（GetGroup 带的是回调的 ctx，同样在事务里）。原先用的 g.DB().Model
	// 不在事务里：先删光再插入，插入失败时删除已经生效，联系人整个丢失
	err = g.DB().Transaction(ctx, func(ctx context.Context, tx gdb.TX) error {

		if len(groupIds) > 0 {
			for _, groupId := range groupIds {
				if _, err := contact.GetGroup(ctx, groupId); err != nil {
					return gerror.New(public.LangCtx(ctx, "Group {} not found", groupId))
				}
			}
		}

		var existingContact struct {
			Attribs map[string]string `json:"attribs"`
			Status  int               `json:"status"`
		}
		err := tx.Model("bm_contacts").
			Where("email", req.Emails).
			Order("id DESC").
			Limit(1).
			Scan(&existingContact)

		var finalAttribs map[string]string
		if attribs != nil {
			// If new attributes are provided, use them directly (without merging)
			finalAttribs = attribs
		} else if err == nil && existingContact.Attribs != nil {
			// If no new attributes are provided, use existing attributes
			finalAttribs = existingContact.Attribs
		} else {

			finalAttribs = make(map[string]string)
		}

		// 3. If group relations need to be updated：原地更新而不是先删后插，
		// 保留已有记录的 id（bm_contact_tags 的标签关联、create_time 不丢）
		if len(groupIds) > 0 {
			attribsJSON, err := json.Marshal(finalAttribs)
			if err != nil {
				return gerror.New(public.LangCtx(ctx, "Invalid attributes format:{}", err.Error()))
			}

			// 已在目标分组里的记录：更新订阅状态和属性
			_, err = tx.Model("bm_contacts").
				Where("email", req.Emails).
				WhereIn("group_id", groupIds).
				Data(g.Map{
					"active":  req.Active,
					"attribs": string(attribsJSON),
					"status":  existingContact.Status,
				}).
				Update()
			if err != nil {
				return gerror.New(public.LangCtx(ctx, "Failed to update contact records"))
			}

			// 移出不在新分组列表里的记录（分组被删后 group_id 为 NULL 的也一并清掉）
			_, err = tx.Model("bm_contacts").
				Where("email", req.Emails).
				Where("(group_id IS NULL OR group_id NOT IN(?))", groupIds).
				Delete()
			if err != nil {
				return gerror.New(public.LangCtx(ctx, "Failed to delete old contact records"))
			}

			// 补上新加入的分组，已存在的由 ON CONFLICT DO NOTHING 跳过
			now := time.Now().Unix()
			data := make([]g.Map, 0, len(groupIds))
			for _, groupId := range groupIds {
				data = append(data, g.Map{
					"email":       req.Emails,
					"group_id":    groupId,
					"active":      req.Active,
					"create_time": now,
					"attribs":     string(attribsJSON),
					"status":      existingContact.Status,
				})
			}

			if _, err = tx.Model("bm_contacts").Data(data).InsertIgnore(); err != nil {
				return gerror.New(public.LangCtx(ctx, "Failed to create new contact records"))
			}
		}

		return nil
	})

	if err != nil {
		res.Code = 500
		res.SetError(gerror.New(public.LangCtx(ctx, "Failed to edit contact: {}", err.Error())))
		return
	}

	newContactInfo := map[string]interface{}{
		"email":     req.Emails,
		"group_ids": groupIds,
		"active":    req.Active,
		"attribs":   attribs,
	}

	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.Contacts,
		Log:  fmt.Sprintf("Edit contact: %s successfully", req.Emails),
		Data: newContactInfo,
	})
	res.SetSuccess(public.LangCtx(ctx, "Contact updated successfully"))
	return
}
