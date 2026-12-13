package subscribe_list

import (
	"fmt"
	"strings"
	"testing"

	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeSubscribeEmail_Valid(t *testing.T) {
	cases := map[string]string{
		"user@example.com":                "user@example.com",
		"  user@example.com\t":            "user@example.com",
		"User.Name+tag@Sub.Example.co.uk": "User.Name+tag@Sub.Example.co.uk",
		"o'brien@example.ie":              "o'brien@example.ie",
		"a@b.cd":                          "a@b.cd",
		"x@xn--80ak6aa92e.xn--p1ai":       "x@xn--80ak6aa92e.xn--p1ai",
		"first_last-1@mail-1.example.org": "first_last-1@mail-1.example.org",
	}

	for in, want := range cases {
		got, err := normalizeSubscribeEmail(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
}

func TestNormalizeSubscribeEmail_Invalid(t *testing.T) {
	cases := []string{
		"",
		"   ",
		"plainaddress",
		"@example.com",
		"user@",
		"user@localhost",
		"user@@example.com",
		"user@ex@ample.com",
		"us er@example.com",
		"user@exa mple.com",
		`"quoted"@example.com`,
		"user@example.com\r\nRCPT TO:<x@example.com>",
		"user\r@example.com",
		"<user@example.com>",
		"User <user@example.com>",
		"user@example.com,other@example.com",
		".user@example.com",
		"user.@example.com",
		"us..er@example.com",
		"user@-example.com",
		"user@example-.com",
		"user@example..com",
		"user@.example.com",
		"user@example.c",
		"user@example.123",
		"user@[127.0.0.1]",
		"user@exam_ple.com",
		"用户@example.com",
		"user@例子.com",
		"user@example.com.",
	}

	for _, in := range cases {
		_, err := normalizeSubscribeEmail(in)
		assert.Error(t, err, "%q should be rejected", in)
	}
}

func TestNormalizeSubscribeEmail_Length(t *testing.T) {
	// 本地部分最多 64 个字符
	_, err := normalizeSubscribeEmail(strings.Repeat("a", 64) + "@example.com")
	assert.NoError(t, err)
	_, err = normalizeSubscribeEmail(strings.Repeat("a", 65) + "@example.com")
	assert.Error(t, err)

	// 整个地址最多 254 个字符
	domain := strings.Repeat("d", 61) + "." + strings.Repeat("e", 61) + "." + strings.Repeat("f", 61) + ".com"
	local := strings.Repeat("a", 254-1-len(domain))
	require.Len(t, local, 64)
	_, err = normalizeSubscribeEmail(local + "@" + domain)
	assert.NoError(t, err)
	// 本地部分仍是 64、首个域名标签 62 个字符也合法，只是总长变成 255
	_, err = normalizeSubscribeEmail(local + "@d" + domain)
	assert.Error(t, err)

	_, err = normalizeSubscribeEmail(strings.Repeat("a", 10000) + "@example.com")
	assert.Error(t, err)
}

func TestValidateSubscribeAttribs_Valid(t *testing.T) {
	assert.NoError(t, validateSubscribeAttribs(nil))
	assert.NoError(t, validateSubscribeAttribs(map[string]string{}))
	assert.NoError(t, validateSubscribeAttribs(map[string]string{"name": "John", "company": ""}))
	assert.NoError(t, validateSubscribeAttribs(map[string]string{"Name_2": "x", strings.Repeat("k", 64): "v"}))

	// 值按字符计数，多字节字符 1000 个也可以
	assert.NoError(t, validateSubscribeAttribs(map[string]string{"bio": strings.Repeat("中", maxSubscribeAttribValueLen)}))

	full := make(map[string]string, maxSubscribeAttribs)
	for i := 0; i < maxSubscribeAttribs; i++ {
		full[fmt.Sprintf("k%d", i)] = "v"
	}
	assert.NoError(t, validateSubscribeAttribs(full))
}

func TestValidateSubscribeAttribs_Invalid(t *testing.T) {
	tooMany := make(map[string]string, maxSubscribeAttribs+1)
	for i := 0; i <= maxSubscribeAttribs; i++ {
		tooMany[fmt.Sprintf("k%d", i)] = "v"
	}
	assert.Error(t, validateSubscribeAttribs(tooMany))

	for _, key := range []string{"", "first-name", "a b", "<script>", "na.me", "名字", strings.Repeat("k", 65)} {
		assert.Error(t, validateSubscribeAttribs(map[string]string{key: "v"}), "key %q", key)
	}

	assert.Error(t, validateSubscribeAttribs(map[string]string{"bio": strings.Repeat("a", maxSubscribeAttribValueLen+1)}))
}

// 系统内部键会进后台「视频外联」列表的链接，公开表单不能写，大小写变体也不行
func TestValidateSubscribeAttribs_ReservedKeys(t *testing.T) {
	for _, key := range []string{
		"video_url", "thumbnail_url", "landing_page_url", "lead_tier", "lead_score", "lead_signals",
		"VIDEO_URL", "Landing_Page_Url", "Lead_Score",
	} {
		err := validateSubscribeAttribs(map[string]string{"name": "x", key: "javascript:alert(1)"})
		assert.Error(t, err, "reserved key %q must be rejected", key)
	}
}

func TestGetGroupByToken_EmptyTokenNeverMatches(t *testing.T) {
	// 还没生成 token 的分组 token 是空串，空 token 不能命中它们（这里也不会去查库）
	for _, token := range []string{"", "   "} {
		group, err := getGroupByToken(token)
		require.NoError(t, err)
		assert.Zero(t, group.Id)
	}
}

func TestIsConfirmedSubscriber(t *testing.T) {
	assert.False(t, isConfirmedSubscriber(&entity.Contact{}))
	assert.True(t, isConfirmedSubscriber(&entity.Contact{Id: 1, Active: 1, Status: 1}))
	assert.False(t, isConfirmedSubscriber(&entity.Contact{Id: 1, Active: 1, Status: 0}))
	assert.False(t, isConfirmedSubscriber(&entity.Contact{Id: 1, Active: 0, Status: 1}))
}

func TestNeedsConfirmation(t *testing.T) {
	single := &entity.ContactGroup{Id: 1, DoubleOptin: 0}
	double := &entity.ContactGroup{Id: 1, DoubleOptin: 1}

	// 双重确认分组一律发确认信
	assert.True(t, needsConfirmation(double, &entity.Contact{}))
	assert.True(t, needsConfirmation(double, &entity.Contact{Id: 1, Active: 1, Status: 0}))

	// 单次确认：新联系人、未确认的在订联系人直接订阅
	assert.False(t, needsConfirmation(single, &entity.Contact{}))
	assert.False(t, needsConfirmation(single, &entity.Contact{Id: 1, Active: 1, Status: 0}))

	// 之前退订过的（active=0）：即使是单次确认分组，也必须本人点确认链接
	assert.True(t, needsConfirmation(single, &entity.Contact{Id: 1, Active: 0, Status: 1}))
	assert.True(t, needsConfirmation(single, &entity.Contact{Id: 1, Active: 0, Status: 0}))
}
