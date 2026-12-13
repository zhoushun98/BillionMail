package batch_mail

import (
	"context"
	"errors"
	"regexp"
	"testing"

	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type groupContactKey struct {
	email   string
	groupId int
}

// unsubscribeFixture 替换发送前用到的数据库查询
type unsubscribeFixture struct {
	groupContacts map[groupContactKey]*entity.Contact
	anyContact    map[string]entity.Contact
	groupsByName  map[string]int
	groupErr      error
	lookups       []groupContactKey
}

func newUnsubscribeFixture(t *testing.T) *unsubscribeFixture {
	t.Helper()
	// 退订令牌密钥改为临时目录里的随机密钥文件，测试结束自动还原（见 jwt_test.go）
	useTempJWTKeys(t)

	f := &unsubscribeFixture{
		groupContacts: make(map[groupContactKey]*entity.Contact),
		anyContact:    make(map[string]entity.Contact),
		groupsByName:  make(map[string]int),
	}

	origApi, origEmail, origContact := fetchApiTemplate, fetchEmailTemplate, fetchContactByEmail
	origGroupContact, origGroupId, origBaseURL := fetchGroupContact, fetchGroupIdByName, baseURLBySender
	t.Cleanup(func() {
		fetchApiTemplate, fetchEmailTemplate, fetchContactByEmail = origApi, origEmail, origContact
		fetchGroupContact, fetchGroupIdByName, baseURLBySender = origGroupContact, origGroupId, origBaseURL
	})

	fetchApiTemplate = func(ctx context.Context, id int) (entity.ApiTemplates, error) {
		t.Fatalf("API 模板应该已在缓存里: %d", id)
		return entity.ApiTemplates{}, nil
	}
	fetchEmailTemplate = func(ctx context.Context, id int) (entity.EmailTemplate, error) {
		t.Fatalf("邮件模板应该已在缓存里: %d", id)
		return entity.EmailTemplate{}, nil
	}
	fetchContactByEmail = func(ctx context.Context, email string) (entity.Contact, error) {
		c, ok := f.anyContact[email]
		if !ok {
			return c, errors.New("sql: no rows in result set")
		}
		return c, nil
	}
	fetchGroupContact = func(ctx context.Context, email string, groupId int) (*entity.Contact, error) {
		key := groupContactKey{email, groupId}
		f.lookups = append(f.lookups, key)
		if f.groupErr != nil {
			return nil, f.groupErr
		}
		return f.groupContacts[key], nil
	}
	fetchGroupIdByName = func(ctx context.Context, name string) (int, error) {
		return f.groupsByName[name], nil
	}
	baseURLBySender = func(sender string) string {
		return "https://mail.example.com"
	}
	return f
}

func newUnsubscribeTestCache(tpl entity.ApiTemplates) *CacheData {
	return &CacheData{
		ApiTemplates: map[int]entity.ApiTemplates{tpl.Id: tpl},
		EmailTemplates: map[int]entity.EmailTemplate{
			tpl.TemplateId: {Id: tpl.TemplateId, Content: `<html><body><p>Hello {{.Subscriber.Email}}</p></body></html>`},
		},
		Contacts: map[string]entity.Contact{},
	}
}

var jwtInContent = regexp.MustCompile(`jwt=([A-Za-z0-9_\-\.]+)`)

func unsubscribeGroupOf(t *testing.T, content string) int {
	t.Helper()
	m := jwtInContent.FindStringSubmatch(content)
	require.Len(t, m, 2, "正文里应该有退订链接: %s", content)
	claims, err := ParseUnsubscribeJWT(m[1])
	require.NoError(t, err)
	return claims.GroupId
}

func TestPrepareApiMail_SkipsRecipientUnsubscribedFromBoundGroup(t *testing.T) {
	f := newUnsubscribeFixture(t)
	tpl := entity.ApiTemplates{Id: 5, TemplateId: 50, GroupId: 7, Addresser: "news@example.com", Unsubscribe: 1}
	f.groupContacts[groupContactKey{"u@test.com", 7}] = &entity.Contact{Id: 11, Email: "u@test.com", GroupId: 7, Active: 0}
	// 别的分组里仍是订阅状态：不能因此绕过 API 分组的退订
	f.anyContact["u@test.com"] = entity.Contact{Id: 12, Email: "u@test.com", GroupId: 99, Active: 1}

	_, content, _, skip, err := prepareApiMail(context.Background(), newUnsubscribeTestCache(tpl), ApiMailLog{Id: 1, ApiId: 5, Recipient: "u@test.com", Addresser: "news@example.com"})

	require.NoError(t, err)
	assert.Equal(t, unsubscribedSkipReason, skip)
	assert.Empty(t, content)
	assert.Equal(t, []groupContactKey{{"u@test.com", 7}}, f.lookups)
}

func TestPrepareApiMail_SkipsRecipientUnsubscribedFromAutoApiGroup(t *testing.T) {
	f := newUnsubscribeFixture(t)
	tpl := entity.ApiTemplates{Id: 5, TemplateId: 50, GroupId: 0, Addresser: "news@example.com"}
	f.groupsByName[ApiGroupName(5)] = 42
	f.groupContacts[groupContactKey{"u@test.com", 42}] = &entity.Contact{Id: 11, Email: "u@test.com", GroupId: 42, Active: 0}

	_, _, _, skip, err := prepareApiMail(context.Background(), newUnsubscribeTestCache(tpl), ApiMailLog{Id: 1, ApiId: 5, Recipient: "u@test.com"})

	require.NoError(t, err)
	assert.Equal(t, unsubscribedSkipReason, skip)
}

func TestPrepareApiMail_SubscriptionCheckErrorBlocksSending(t *testing.T) {
	f := newUnsubscribeFixture(t)
	f.groupErr = errors.New("db down")
	tpl := entity.ApiTemplates{Id: 5, TemplateId: 50, GroupId: 7}

	_, _, _, skip, err := prepareApiMail(context.Background(), newUnsubscribeTestCache(tpl), ApiMailLog{Id: 1, ApiId: 5, Recipient: "u@test.com"})

	assert.Error(t, err, "查不到订阅状态时不能照发")
	assert.Empty(t, skip)
}

func TestPrepareApiMail_UnsubscribeTokenPointsToApiGroup(t *testing.T) {
	t.Run("收件人在 API 分组里", func(t *testing.T) {
		f := newUnsubscribeFixture(t)
		tpl := entity.ApiTemplates{Id: 5, TemplateId: 50, GroupId: 7, Addresser: "news@example.com", Unsubscribe: 1}
		f.groupContacts[groupContactKey{"u@test.com", 7}] = &entity.Contact{Id: 11, Email: "u@test.com", GroupId: 7, Active: 1}

		_, content, _, skip, err := prepareApiMail(context.Background(), newUnsubscribeTestCache(tpl), ApiMailLog{Id: 1, ApiId: 5, Recipient: "u@test.com"})

		require.NoError(t, err)
		require.Empty(t, skip)
		assert.Contains(t, content, "Hello u@test.com")
		assert.Equal(t, 7, unsubscribeGroupOf(t, content))
	})

	t.Run("API 分组里没有记录时也不能指向收件人的其他分组", func(t *testing.T) {
		f := newUnsubscribeFixture(t)
		tpl := entity.ApiTemplates{Id: 5, TemplateId: 50, GroupId: 7, Addresser: "news@example.com", Unsubscribe: 1}
		f.anyContact["u@test.com"] = entity.Contact{Id: 12, Email: "u@test.com", GroupId: 99, Active: 1}

		_, content, _, skip, err := prepareApiMail(context.Background(), newUnsubscribeTestCache(tpl), ApiMailLog{Id: 1, ApiId: 5, Recipient: "u@test.com"})

		require.NoError(t, err)
		require.Empty(t, skip)
		assert.Equal(t, 7, unsubscribeGroupOf(t, content))
	})

	t.Run("未绑定分组时指向自动建的 api_group", func(t *testing.T) {
		f := newUnsubscribeFixture(t)
		tpl := entity.ApiTemplates{Id: 5, TemplateId: 50, GroupId: 0, Addresser: "news@example.com", Unsubscribe: 1}
		f.groupsByName[ApiGroupName(5)] = 42
		f.groupContacts[groupContactKey{"u@test.com", 42}] = &entity.Contact{Id: 11, Email: "u@test.com", GroupId: 42, Active: 1}

		_, content, _, _, err := prepareApiMail(context.Background(), newUnsubscribeTestCache(tpl), ApiMailLog{Id: 1, ApiId: 5, Recipient: "u@test.com"})

		require.NoError(t, err)
		assert.Equal(t, 42, unsubscribeGroupOf(t, content))
	})
}

func TestSendQueuedApiMail_UnsubscribedIsRecordedNotSent(t *testing.T) {
	f := newUnsubscribeFixture(t)
	tpl := entity.ApiTemplates{Id: 5, TemplateId: 50, GroupId: 7, Addresser: "news@example.com"}
	f.groupContacts[groupContactKey{"u@test.com", 7}] = &entity.Contact{Id: 11, Email: "u@test.com", GroupId: 7, Active: 0}

	type statusUpdate struct {
		id     int64
		status int
		msg    string
	}
	var updates []statusUpdate
	origUpdate := updateLogStatus
	updateLogStatus = func(ctx context.Context, id int64, status int, errorMsg string) {
		updates = append(updates, statusUpdate{id, status, errorMsg})
	}
	t.Cleanup(func() { updateLogStatus = origUpdate })

	// sender 传 nil：一旦走到发送就会 panic，被记成 Internal error，断言会失败
	sendQueuedApiMail(context.Background(), newUnsubscribeTestCache(tpl), ApiMailLog{Id: 9, ApiId: 5, Recipient: "u@test.com"}, nil)

	require.Len(t, updates, 1)
	assert.Equal(t, int64(9), updates[0].id)
	assert.Equal(t, StatusFailed, updates[0].status)
	assert.Equal(t, unsubscribedSkipReason, updates[0].msg)
}
