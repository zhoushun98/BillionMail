package cmd

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsSameOriginWrite(t *testing.T) {
	mk := func(method, origin, referer string) *http.Request {
		r, _ := http.NewRequest(method, "https://mail.example.com/rspamd/saveactions", nil)
		r.Host = "mail.example.com"
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if referer != "" {
			r.Header.Set("Referer", referer)
		}
		return r
	}

	assert.True(t, isSameOriginWrite(mk(http.MethodGet, "", "")), "读请求不受限")
	assert.True(t, isSameOriginWrite(mk(http.MethodPost, "https://mail.example.com", "")))
	assert.True(t, isSameOriginWrite(mk(http.MethodPost, "", "https://mail.example.com/rspamd/")))

	assert.False(t, isSameOriginWrite(mk(http.MethodPost, "https://evil.example", "")), "跨站 POST")
	assert.False(t, isSameOriginWrite(mk(http.MethodPost, "", "https://evil.example/x")))
	assert.False(t, isSameOriginWrite(mk(http.MethodPost, "", "")), "无来源信息的写请求")
	assert.False(t, isSameOriginWrite(mk(http.MethodPost, "null", "")))
	assert.False(t, isSameOriginWrite(mk(http.MethodPost, "https://mail.example.com.evil.example", "")))
}
