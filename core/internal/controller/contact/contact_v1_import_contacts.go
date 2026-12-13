// core/internal/controller/contact/contact_v1_import_contacts.go
package contact

import (
	"billionmail-core/api/contact/v1"
	"billionmail-core/internal/consts"
	"billionmail-core/internal/model/entity"
	"billionmail-core/internal/service/contact"
	"billionmail-core/internal/service/public"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/gogf/gf/v2/errors/gerror"
	"github.com/gogf/gf/v2/frame/g"
	"github.com/gogf/gf/v2/util/gvalid"
)

const (
	ImportTypeFile   = 1
	ImportTypePaste  = 2
	DefaultBatchSize = 1000
)

// maxImportContacts 单次导入的行数上限（不含表头和空行，无效行也计入）：每行都要校验、写库，还要乘以分组数，
// 不设上限时一次请求就能长时间占满 CPU 和数据库。是变量只为单测能调小。
var maxImportContacts = 200000

var errTooManyImportContacts = errors.New("too many contacts in one import")

// isCSVFormat Check if the content is in CSV format
func isCSVFormat(firstLine string) bool {
	// 1. Check if the standard CSV header is included
	lowercaseLine := strings.ToLower(firstLine)
	if strings.Contains(lowercaseLine, "email") {
		return true
	}

	// 2. Try to parse the first line with CSV reader
	reader := csv.NewReader(strings.NewReader(firstLine))
	record, err := reader.Read()
	if err != nil {
		return false
	}

	// If it can be parsed into multiple columns and the first column is not a valid email address, it may be a CSV header
	if len(record) > 1 && !strings.Contains(record[0], "@") {
		return true
	}

	return false
}

// parseJSONAttributes Parse JSON attribute string
func parseJSONAttributes(ctx context.Context, attribsStr string) (map[string]string, error) {
	g.Log().Debug(ctx, "Parsing JSON attributes: %s", attribsStr)

	// Handle double quote escaping
	attribsStr = strings.ReplaceAll(attribsStr, "\"\"", "\"")
	// Remove leading and trailing quotes
	attribsStr = strings.Trim(attribsStr, "\"")

	if attribsStr == "{}" {
		return make(map[string]string), nil
	}

	var attribs map[string]interface{}
	if err := json.Unmarshal([]byte(attribsStr), &attribs); err != nil {
		g.Log().Error(ctx, "Failed to unmarshal JSON attributes: %v", err)
		return nil, err
	}

	// Convert all values to strings
	stringAttribs := make(map[string]string)
	for k, v := range attribs {
		switch val := v.(type) {
		case string:
			stringAttribs[k] = val
			g.Log().Debug(ctx, "Processed attribute %s: %s", k, val)
		case float64:
			if float64(int64(val)) == val {
				stringAttribs[k] = fmt.Sprintf("%d", int64(val))
			} else {
				stringAttribs[k] = fmt.Sprintf("%g", val)
			}
		case bool:
			stringAttribs[k] = fmt.Sprintf("%v", val)
		case nil:
			stringAttribs[k] = ""
		default:
			stringAttribs[k] = fmt.Sprintf("%v", val)
		}
	}

	g.Log().Debug(ctx, "Final parsed attributes: %v", stringAttribs)
	return stringAttribs, nil
}

// parseCSVContent Parse CSV content
func parseCSVContent(ctx context.Context, content string) ([]*entity.Contact, error) {
	var contacts []*entity.Contact
	reader := csv.NewReader(strings.NewReader(content))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = true
	reader.TrimLeadingSpace = true

	// Read headers
	headers, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("failed to read CSV headers: %v", err)
	}

	// Find the index of the required columns
	columnIndexes := make(map[string]int)
	for i, header := range headers {
		header = strings.ToLower(strings.TrimSpace(header))
		columnIndexes[header] = i
	}

	// Check the required columns
	emailIdx, ok := columnIndexes["email"]
	if !ok {
		return nil, fmt.Errorf("required column 'email' not found")
	}

	// Process data rows
	rows := 0
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			g.Log().Debugf(ctx, "Error reading CSV record: %v", err)
			continue
		}

		rows++
		if rows > maxImportContacts {
			return nil, errTooManyImportContacts
		}

		// FieldsPerRecord=-1 允许各行列数不同，列数不足的行直接跳过，原先 record[emailIdx] 越界 panic
		if emailIdx >= len(record) {
			continue
		}
		email := strings.TrimSpace(record[emailIdx])
		if email == "" {
			continue
		}

		// Validate email format
		if err := gvalid.New().Rules("email").Data(email).Run(ctx); err != nil {
			g.Log().Debugf(ctx, "Invalid email format in CSV, skipping: %s", email)
			continue
		}

		contact_s := &entity.Contact{
			Email:   email,
			Active:  1,
			Attribs: make(map[string]string),
		}

		// Process active field
		if activeIdx, ok := columnIndexes["active"]; ok && len(record) > activeIdx {
			activeStr := strings.TrimSpace(record[activeIdx])
			if activeStr == "0" {
				contact_s.Active = 0
			} else if activeStr == "1" {
				contact_s.Active = 1
			}
		}

		// Process attributes
		if attribsIdx, ok := columnIndexes["attributes"]; ok && len(record) > attribsIdx {
			attribsStr := strings.TrimSpace(record[attribsIdx])
			if attribsStr != "" {
				attribs, err := parseJSONAttributes(ctx, attribsStr)
				if err != nil {
					g.Log().Debugf(ctx, "Failed to parse attributes for email %s: %v", email, err)
				} else {
					contact_s.Attribs = attribs
				}
			}
		}

		contacts = append(contacts, contact_s)
	}

	return contacts, nil
}

// parseEmailContent parse email content with attributes
// 行数超过 maxImportContacts 时返回 errTooManyImportContacts；其他解析失败沿用原逻辑返回空列表
func parseEmailContent(ctx context.Context, content string, importType int) ([]*entity.Contact, error) {
	content = strings.TrimSpace(content)
	if content == "" {
		return nil, nil
	}

	// If it is a CSV format and the import type is file upload
	firstLine, _, _ := strings.Cut(content, "\n")
	if isCSVFormat(firstLine) && importType == ImportTypeFile {
		contacts, err := parseCSVContent(ctx, content)
		if errors.Is(err, errTooManyImportContacts) {
			return nil, err
		}
		if err != nil {
			g.Log().Error(ctx, "Failed to parse CSV content: %v", err)
			return nil, nil
		}
		return contacts, nil
	}

	// Process normal text format：逐行切分，不再 strings.Split 出整份行切片
	var contacts []*entity.Contact
	rows := 0
	for rest := content; rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		rows++
		if rows > maxImportContacts {
			return nil, errTooManyImportContacts
		}

		parts := strings.SplitN(line, ",", 2)
		email := strings.TrimSpace(parts[0])
		if email == "" {
			continue
		}

		contactInfo := &entity.Contact{
			Email:   email,
			Active:  1,
			Attribs: make(map[string]string),
		}

		if len(parts) > 1 {
			attribsStr := strings.TrimSpace(parts[1])
			if attribsStr != "" && attribsStr != "null" {
				attribs, err := parseJSONAttributes(ctx, attribsStr)
				if err == nil {
					contactInfo.Attribs = attribs
				}
			}
		}

		contacts = append(contacts, contactInfo)
	}

	return contacts, nil
}

// tooManyImportContactsMsg 超过导入行数上限时返回给前端的提示
func tooManyImportContactsMsg(ctx context.Context) error {
	return gerror.New(public.LangCtx(ctx, "Too many contacts, at most {} rows per import", maxImportContacts))
}

func (c *ControllerV1) ImportContacts(ctx context.Context, req *v1.ImportContactsReq) (res *v1.ImportContactsRes, err error) {
	res = &v1.ImportContactsRes{}

	// Parameter validation
	if err := c.validateImportRequest(ctx, req); err != nil {
		res.Code = 400
		res.SetError(err)
		return res, nil
	}

	var contactList []*entity.Contact
	var parseErr error

	// Process content based on import type
	switch req.ImportType {
	case ImportTypeFile:
		if req.FileData == "" {
			res.Code = 400
			res.SetError(gerror.New(public.LangCtx(ctx, "File content cannot be empty")))
			return res, nil
		}

		g.Log().Debug(ctx, "Processing file import")
		contactList, parseErr = parseEmailContent(ctx, req.FileData, req.ImportType)

	case ImportTypePaste:
		if req.Contacts == "" {
			res.Code = 400
			res.SetError(gerror.New(public.LangCtx(ctx, "Contacts content cannot be empty")))
			return res, nil
		}
		g.Log().Debug(ctx, "Processing paste import")
		contactList, parseErr = parseEmailContent(ctx, req.Contacts, req.ImportType)

	default:
		res.Code = 400
		res.SetError(gerror.New(public.LangCtx(ctx, "Invalid import type")))
		return res, nil
	}

	if parseErr != nil {
		res.Code = 400
		res.SetError(tooManyImportContactsMsg(ctx))
		return res, nil
	}

	if len(contactList) == 0 {
		res.Code = 400
		res.SetError(gerror.New(public.LangCtx(ctx, "No valid contacts found")))
		return res, nil
	}

	g.Log().Debug(ctx, "Found %d valid contacts to import", len(contactList))

	// Import contacts to each group
	successCount := 0
	for _, groupId := range req.GroupIds {
		var groupContacts []*entity.Contact
		for _, c := range contactList {
			contactInfo := *c
			contactInfo.GroupId = groupId

			if err := gvalid.New().Rules("email").Data(contactInfo.Email).Run(ctx); err != nil {
				g.Log().Debugf(ctx, "Invalid email format in CSV, skipping: %s", contactInfo.Email)
				continue
			}

			// Fix: If "active" is not explicitly specified, then use "DefaultActive" as specified in the request.
			if c.Active == 1 {
				contactInfo.Active = req.DefaultActive
			}

			contactInfo.Status = req.Status
			groupContacts = append(groupContacts, &contactInfo)

			// Print the attributes of each contact for debugging
			g.Log().Debug(ctx, "Contact to import - Email: %s, Active: %d, Attributes: %v",
				contactInfo.Email,
				contactInfo.Active,
				contactInfo.Attribs)
		}

		if len(groupContacts) > 0 {
			count, importErr := c.importContactsToGroup(ctx, groupContacts, req.Overwrite)
			if importErr != nil {
				res.Code = 500
				res.SetError(gerror.New(public.LangCtx(ctx, "Failed to import contacts: {}", importErr.Error())))
				return res, importErr
			}
			successCount += count
		}
	}
	var groups []*entity.ContactGroup
	err = g.DB().Model("bm_contact_groups").Ctx(ctx).WhereIn("id", req.GroupIds).Scan(&groups)
	groupNames := make([]string, 0, len(groups))
	for _, group := range groups {
		groupNames = append(groupNames, group.Name)
	}
	groupNamesStr := strings.Join(groupNames, ", ")
	_ = public.WriteLog(ctx, public.LogParams{
		Type: consts.LOGTYPE.Contacts,
		Log:  fmt.Sprintf("Import contacts: %s successfully", groupNamesStr),
		Data: contactList,
	})

	res.Data.ImportedCount = successCount
	res.SetSuccess(public.LangCtx(ctx, "Successfully imported {} contacts", successCount))
	return res, nil
}

// validateImportRequest Validate import request parameters
func (c *ControllerV1) validateImportRequest(ctx context.Context, req *v1.ImportContactsReq) error {
	if len(req.GroupIds) == 0 {
		return gerror.New(public.LangCtx(ctx, "Group IDs cannot be empty"))
	}

	// Check if the group exists
	for _, groupId := range req.GroupIds {
		_, err := contact.GetGroup(ctx, groupId)
		if err != nil {
			return gerror.New(public.LangCtx(ctx, "Group {} does not exist", groupId))
		}
	}

	return nil
}

// importContactsToGroup Import contacts to the specified group
func (c *ControllerV1) importContactsToGroup(ctx context.Context, contacts []*entity.Contact, overwrite int) (int, error) {
	if overwrite == 1 {
		return contact.BatchCreateContactsWithOverwrite(ctx, contacts)
	}
	return contact.BatchCreateContactsIgnoreDuplicate(ctx, contacts)
}
