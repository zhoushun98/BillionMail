package maillog_stat

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type tokenPayload struct {
	Type       string `json:"type"`
	CampaignId int    `json:"campaign_id"`
	Url        string `json:"url"`
}

func TestSignedTrackingToken_Roundtrip(t *testing.T) {
	tok := SignTrackingToken(map[string]interface{}{"type": "click", "campaign_id": 7, "url": "https://example.com/x"})
	assert.Contains(t, tok, ".")

	var got tokenPayload
	signed, err := ParseTrackingToken(tok, &got)
	require.NoError(t, err)
	assert.True(t, signed)
	assert.Equal(t, "click", got.Type)
	assert.Equal(t, 7, got.CampaignId)
	assert.Equal(t, "https://example.com/x", got.Url)
}

func TestSignedTrackingToken_ForgedPayloadRejected(t *testing.T) {
	// 攻击者自己用 Encrypt 构造密文（密钥就在密文里），再随便拼一个签名
	forged := Encrypt(map[string]interface{}{"type": "click", "campaign_id": 1, "url": "https://evil.example"})

	var got tokenPayload
	_, err := ParseTrackingToken(forged+".AAAAAAAAAAAAAAAAAAAAAA", &got)
	assert.Error(t, err)

	// 把合法签名挪到别的密文上也不行
	good := SignTrackingToken(map[string]interface{}{"type": "open", "campaign_id": 1})
	sig := good[strings.LastIndex(good, ".")+1:]
	_, err = ParseTrackingToken(forged+"."+sig, &got)
	assert.Error(t, err)
}

func TestSignedTrackingToken_LegacyUnsigned(t *testing.T) {
	legacy := Encrypt(map[string]interface{}{"type": "click", "campaign_id": 3, "url": "https://example.com"})

	var got tokenPayload
	signed, err := ParseTrackingToken(legacy, &got)
	require.NoError(t, err)
	assert.False(t, signed, "old links decode but must be reported as unsigned")
	assert.Equal(t, 3, got.CampaignId)
}

func TestSafeRedirectURL(t *testing.T) {
	assert.True(t, isSafeRedirectURL("https://example.com/a?b=c"))
	assert.True(t, isSafeRedirectURL("http://example.com"))
	assert.False(t, isSafeRedirectURL("javascript:alert(1)"))
	assert.False(t, isSafeRedirectURL("//evil.example"))
	assert.False(t, isSafeRedirectURL("data:text/html,x"))
	assert.False(t, isSafeRedirectURL(""))
}

func TestLegacyClickPage_EscapesURL(t *testing.T) {
	page := legacyClickPage(`https://example.com/"><script>x</script>`)
	assert.NotContains(t, page, "<script>x")
	assert.Contains(t, page, "&lt;script&gt;")
}
