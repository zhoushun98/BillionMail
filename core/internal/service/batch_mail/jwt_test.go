package batch_mail

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useTempJWTKeys 让两类令牌的密钥文件落在临时目录，测试不碰 core/data。
func useTempJWTKeys(t *testing.T) (unsubscribeFile, confirmFile string) {
	t.Helper()

	dir := t.TempDir()
	unsubscribeFile = filepath.Join(dir, "unsubscribe_jwt_secret")
	confirmFile = filepath.Join(dir, "subscribe_confirm_jwt_secret")

	oldUnsubscribe, oldConfirm := unsubscribeJWTKey, subscribeConfirmJWTKey
	unsubscribeJWTKey = newJWTKey(TokenTypeUnsubscribe, func() string { return unsubscribeFile })
	subscribeConfirmJWTKey = newJWTKey(TokenTypeSubscribeConfirm, func() string { return confirmFile })
	t.Cleanup(func() {
		unsubscribeJWTKey, subscribeConfirmJWTKey = oldUnsubscribe, oldConfirm
	})

	return unsubscribeFile, confirmFile
}

// legacyDerivedSecret 复现旧版 generateSecret：固定字符串 + config.yaml 里公开的
// server.address、sessionIdName、serverAgent 做 SHA256。线上 bm_options 里存的就是这个值。
func legacyDerivedSecret() []byte {
	h := sha256.New()
	for _, c := range []string{"BILLION_MAIL_UNSUBSCRIBE", ":80", "billion_mail", "nginx"} {
		h.Write([]byte(c))
	}

	return []byte(fmt.Sprintf("%x", h.Sum(nil)))
}

func signToken(t *testing.T, method jwt.SigningMethod, key interface{}, claims jwt.Claims) string {
	t.Helper()

	s, err := jwt.NewWithClaims(method, claims).SignedString(key)
	require.NoError(t, err)

	return s
}

func futureClaims() jwt.RegisteredClaims {
	return jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}
}

func unsubscribeClaimsFor(email string) UnsubscribeClaims {
	return UnsubscribeClaims{
		Email:            email,
		TemplateId:       1,
		TaskId:           2,
		GroupId:          3,
		Type:             TokenTypeUnsubscribe,
		RegisteredClaims: futureClaims(),
	}
}

func confirmClaimsFor(email, groupToken string) SubscribeConfirmClaims {
	return SubscribeConfirmClaims{
		Email:            email,
		GroupToken:       groupToken,
		Type:             TokenTypeSubscribeConfirm,
		RegisteredClaims: futureClaims(),
	}
}

func TestUnsubscribeJWT_RoundTrip(t *testing.T) {
	useTempJWTKeys(t)

	tests := []struct {
		name       string
		email      string
		templateId int
		taskId     int
		groupId    int
	}{
		{"basic email", "user@example.com", 1, 100, 5},
		{"special characters in email", "user+tag@sub.domain.com", 999, 0, 0},
		{"zero IDs", "test@test.com", 0, 0, 0},
		{"large IDs", "big@ids.org", 999999, 888888, 777777},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := GenerateUnsubscribeJWT(tt.email, tt.templateId, tt.taskId, tt.groupId)
			require.NoError(t, err)

			claims, err := ParseUnsubscribeJWT(token)
			require.NoError(t, err)
			assert.Equal(t, tt.email, claims.Email)
			assert.Equal(t, tt.templateId, claims.TemplateId)
			assert.Equal(t, tt.taskId, claims.TaskId)
			assert.Equal(t, tt.groupId, claims.GroupId)
			assert.Equal(t, TokenTypeUnsubscribe, claims.Type)
			require.NotNil(t, claims.ExpiresAt)
			assert.WithinDuration(t, time.Now().Add(30*24*time.Hour), claims.ExpiresAt.Time, time.Minute)
		})
	}
}

func TestSubscribeConfirmJWT_RoundTrip(t *testing.T) {
	useTempJWTKeys(t)

	tests := []struct {
		name       string
		email      string
		groupToken string
	}{
		{"basic", "subscriber@example.com", "abc123"},
		{"long group token", "sub@domain.org", "very-long-group-token-with-special-chars-123!@#"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := GenerateSubscribeConfirmJWT(tt.email, tt.groupToken)
			require.NoError(t, err)

			claims, err := ParseSubscribeConfirmJWT(token)
			require.NoError(t, err)
			assert.Equal(t, tt.email, claims.Email)
			assert.Equal(t, tt.groupToken, claims.GroupToken)
			assert.Equal(t, TokenTypeSubscribeConfirm, claims.Type)
		})
	}
}

// 用旧的可推算密钥签的令牌（类型、exp 都齐全）必须被拒：攻击者手里只有这个密钥。
func TestJWT_RejectsLegacyDerivedSecret(t *testing.T) {
	useTempJWTKeys(t)
	legacy := legacyDerivedSecret()

	forgedUnsubscribe := signToken(t, jwt.SigningMethodHS256, legacy, unsubscribeClaimsFor("victim@example.com"))
	_, err := ParseUnsubscribeJWT(forgedUnsubscribe)
	assert.Error(t, err)

	forgedConfirm := signToken(t, jwt.SigningMethodHS256, legacy, confirmClaimsFor("victim@example.com", "abc123"))
	_, err = ParseSubscribeConfirmJWT(forgedConfirm)
	assert.Error(t, err)
}

// 密钥是随机生成并落盘的：与旧推算值无关、两类令牌各不相同、重启后（新实例读同一文件）不变。
func TestJWT_SecretsAreRandomPersistedAndIndependent(t *testing.T) {
	unsubscribeFile, confirmFile := useTempJWTKeys(t)

	// 先用订阅确认令牌：以前两类共用一个 once，谁先调用谁决定密钥
	confirmToken, err := GenerateSubscribeConfirmJWT("a@example.com", "abc123")
	require.NoError(t, err)
	unsubscribeToken, err := GenerateUnsubscribeJWT("a@example.com", 1, 2, 3)
	require.NoError(t, err)

	unsubscribeSecret, err := os.ReadFile(unsubscribeFile)
	require.NoError(t, err)
	confirmSecret, err := os.ReadFile(confirmFile)
	require.NoError(t, err)

	assert.Equal(t, strings.TrimSpace(string(unsubscribeSecret)), string(unsubscribeJWTKey.get()))
	assert.Equal(t, strings.TrimSpace(string(confirmSecret)), string(subscribeConfirmJWTKey.get()))
	assert.NotEqual(t, unsubscribeJWTKey.get(), subscribeConfirmJWTKey.get())
	assert.NotEqual(t, legacyDerivedSecret(), unsubscribeJWTKey.get())
	assert.NotEqual(t, legacyDerivedSecret(), subscribeConfirmJWTKey.get())

	info, err := os.Stat(unsubscribeFile)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())

	// 模拟进程重启：新实例读同一文件，旧令牌仍然有效
	unsubscribeJWTKey = newJWTKey(TokenTypeUnsubscribe, func() string { return unsubscribeFile })
	subscribeConfirmJWTKey = newJWTKey(TokenTypeSubscribeConfirm, func() string { return confirmFile })

	_, err = ParseUnsubscribeJWT(unsubscribeToken)
	assert.NoError(t, err)
	_, err = ParseSubscribeConfirmJWT(confirmToken)
	assert.NoError(t, err)
}

func TestJWT_RequiresExpiration(t *testing.T) {
	useTempJWTKeys(t)

	noExpUnsubscribe := unsubscribeClaimsFor("user@example.com")
	noExpUnsubscribe.ExpiresAt = nil
	token := signToken(t, jwt.SigningMethodHS256, unsubscribeJWTKey.get(), noExpUnsubscribe)
	_, err := ParseUnsubscribeJWT(token)
	assert.Error(t, err)

	noExpConfirm := confirmClaimsFor("user@example.com", "abc123")
	noExpConfirm.ExpiresAt = nil
	token = signToken(t, jwt.SigningMethodHS256, subscribeConfirmJWTKey.get(), noExpConfirm)
	_, err = ParseSubscribeConfirmJWT(token)
	assert.Error(t, err)
}

func TestJWT_RejectsExpired(t *testing.T) {
	useTempJWTKeys(t)

	expired := unsubscribeClaimsFor("user@example.com")
	expired.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-time.Hour))
	token := signToken(t, jwt.SigningMethodHS256, unsubscribeJWTKey.get(), expired)

	_, err := ParseUnsubscribeJWT(token)
	assert.Error(t, err)
}

func TestJWT_RejectsWrongType(t *testing.T) {
	useTempJWTKeys(t)

	// 另一类令牌：密钥不同，类型也不同
	confirmToken, err := GenerateSubscribeConfirmJWT("user@example.com", "abc123")
	require.NoError(t, err)
	_, err = ParseUnsubscribeJWT(confirmToken)
	assert.Error(t, err)

	unsubscribeToken, err := GenerateUnsubscribeJWT("user@example.com", 1, 2, 3)
	require.NoError(t, err)
	_, err = ParseSubscribeConfirmJWT(unsubscribeToken)
	assert.Error(t, err)

	// 即使用对了密钥，类型声明不符或缺失也要拒绝
	wrongType := unsubscribeClaimsFor("user@example.com")
	wrongType.Type = TokenTypeSubscribeConfirm
	_, err = ParseUnsubscribeJWT(signToken(t, jwt.SigningMethodHS256, unsubscribeJWTKey.get(), wrongType))
	assert.Error(t, err)

	noType := unsubscribeClaimsFor("user@example.com")
	noType.Type = ""
	_, err = ParseUnsubscribeJWT(signToken(t, jwt.SigningMethodHS256, unsubscribeJWTKey.get(), noType))
	assert.Error(t, err)

	confirmWrongType := confirmClaimsFor("user@example.com", "abc123")
	confirmWrongType.Type = TokenTypeUnsubscribe
	_, err = ParseSubscribeConfirmJWT(signToken(t, jwt.SigningMethodHS256, subscribeConfirmJWTKey.get(), confirmWrongType))
	assert.Error(t, err)
}

func TestJWT_OnlyAcceptsHS256(t *testing.T) {
	useTempJWTKeys(t)

	hs512 := signToken(t, jwt.SigningMethodHS512, unsubscribeJWTKey.get(), unsubscribeClaimsFor("user@example.com"))
	_, err := ParseUnsubscribeJWT(hs512)
	assert.Error(t, err)

	none := signToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, unsubscribeClaimsFor("user@example.com"))
	_, err = ParseUnsubscribeJWT(none)
	assert.Error(t, err)

	noneConfirm := signToken(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, confirmClaimsFor("user@example.com", "abc123"))
	_, err = ParseSubscribeConfirmJWT(noneConfirm)
	assert.Error(t, err)
}

func TestJWT_RejectsMissingEmail(t *testing.T) {
	useTempJWTKeys(t)

	_, err := ParseUnsubscribeJWT(signToken(t, jwt.SigningMethodHS256, unsubscribeJWTKey.get(), unsubscribeClaimsFor("")))
	assert.Error(t, err)

	_, err = ParseSubscribeConfirmJWT(signToken(t, jwt.SigningMethodHS256, subscribeConfirmJWTKey.get(), confirmClaimsFor("", "abc123")))
	assert.Error(t, err)

	_, err = ParseSubscribeConfirmJWT(signToken(t, jwt.SigningMethodHS256, subscribeConfirmJWTKey.get(), confirmClaimsFor("user@example.com", "")))
	assert.Error(t, err)
}

func TestJWT_RejectsEmptyAndOversizedToken(t *testing.T) {
	useTempJWTKeys(t)

	_, err := ParseUnsubscribeJWT("")
	assert.Error(t, err)
	_, err = ParseSubscribeConfirmJWT("")
	assert.Error(t, err)

	huge := strings.Repeat("a", maxTokenLength+1)
	_, err = ParseUnsubscribeJWT(huge)
	assert.Error(t, err)
	_, err = ParseSubscribeConfirmJWT(huge)
	assert.Error(t, err)
}
