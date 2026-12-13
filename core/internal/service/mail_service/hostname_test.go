package mail_service

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsValidHostname(t *testing.T) {
	label63 := strings.Repeat("a", 63)

	valid := []string{
		"localhost",
		"postfix",
		"smtp.gmail.com",
		"email-smtp.us-east-1.amazonaws.com",
		"MAIL.Example.COM",
		"mail.a.com.cn",
		"xn--fiqs8s.com",
		"1.2.3.4",
		"a.b",
		label63 + ".com",
		// 253 字符：63+1+63+1+63+1+61
		label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61),
	}
	for _, s := range valid {
		assert.True(t, IsValidHostname(s), "%q should be a valid hostname", s)
	}

	invalid := []string{
		"",
		".",
		"smtp.gmail.com.",
		".example.com",
		"a..b",
		"-a.com",
		"a-.com",
		"a_b.com",
		"a b.com",
		"a.com\n",
		"a.com\nb.com",
		"a.com\r",
		"a.com/x",
		"../etc",
		"[1.2.3.4]",
		"a.com:25",
		"a.com,b.com",
		"例子.com",
		strings.Repeat("a", 64) + ".com",
		label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 62),
	}
	for _, s := range invalid {
		assert.False(t, IsValidHostname(s), "%q should be rejected", s)
	}
}
