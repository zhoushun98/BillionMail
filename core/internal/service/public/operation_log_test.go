package public

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 操作日志快照以前原样写入请求结构体：Authorization 头（admin JWT/永久 API Token）、
// 管理员口令、证书私钥、邮箱可还原密码都落在 0644 的 JSON 文件里
func TestRedactSnapshot_MasksSensitiveFields(t *testing.T) {
	type sslReq struct {
		Authorization string `json:"authorization"`
		Domain        string `json:"domain"`
		Certificate   string `json:"certificate"`
		Key           string `json:"key"`
	}
	type nested struct {
		AdminPassword string            `json:"admin_password"`
		Mailboxes     []map[string]any  `json:"mailboxes"`
		Extra         map[string]string `json:"extra"`
	}

	data := []any{
		sslReq{Authorization: "Bearer eyJhbGciOi", Domain: "a.com", Certificate: "-----BEGIN CERTIFICATE-----", Key: "-----BEGIN PRIVATE KEY-----"},
		nested{
			AdminPassword: "s3cret",
			Mailboxes:     []map[string]any{{"username": "a@a.com", "password_encode": "4d54497a", "password": "x"}},
			Extra:         map[string]string{"api_key": "k", "refreshToken": "r", "jwt_secret": "j", "note": "ok"},
		},
	}

	out, err := json.Marshal(redactSnapshot(data))
	require.NoError(t, err)
	s := string(out)

	for _, leaked := range []string{"eyJhbGciOi", "BEGIN PRIVATE KEY", "s3cret", "4d54497a", `"password":"x"`, `"api_key":"k"`, `"refreshToken":"r"`, `"jwt_secret":"j"`} {
		assert.NotContains(t, s, leaked)
	}
	for _, kept := range []string{"a.com", "BEGIN CERTIFICATE", "a@a.com", `"note":"ok"`} {
		assert.Contains(t, s, kept)
	}
}
