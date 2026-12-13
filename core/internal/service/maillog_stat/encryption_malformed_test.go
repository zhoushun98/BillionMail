package maillog_stat

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// /pmta 公开接收旧版（无签名）令牌：长度恰好 32 字节或中间段不是 16 的倍数时，
// 以前 PKCS7UnPadding 越界 / CryptBlocks panic，未认证即可刷带堆栈的错误日志
func TestDecrypt_MalformedInputDoesNotPanic(t *testing.T) {
	inputs := [][]byte{
		make([]byte, 32),
		make([]byte, 40),
		make([]byte, 47),
		append(make([]byte, 48), 1),
	}
	for _, raw := range inputs {
		token := strings.TrimRight(base64.URLEncoding.EncodeToString(raw), "=")
		var out map[string]interface{}
		assert.NotPanics(t, func() {
			err := Decrypt(token, &out)
			assert.Error(t, err, "len=%d", len(raw))
		})
	}
}

func TestPKCS7UnPadding_Empty(t *testing.T) {
	assert.NotPanics(t, func() {
		assert.Empty(t, PKCS7UnPadding(nil, 16))
	})
}
