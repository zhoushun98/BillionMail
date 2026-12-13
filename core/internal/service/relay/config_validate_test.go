package relay

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"billionmail-core/internal/model/entity"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func validRelayFields() RelayFields {
	return RelayFields{
		RelayHost:     "smtp.gmail.com",
		RelayPort:     "587",
		AuthUser:      "user@gmail.com",
		AuthPassword:  "p@ss w0rd!#$%^&*()+/=中文",
		SenderDomains: []string{"example.com", "mail.example.org"},
	}
}

func TestValidateRelayConfigAcceptsNormalValues(t *testing.T) {
	cases := map[string]func(f *RelayFields){
		"gmail defaults":   func(f *RelayFields) {},
		"aws ses 465":      func(f *RelayFields) { f.RelayHost = "email-smtp.us-east-1.amazonaws.com"; f.RelayPort = "465" },
		"ipv4 port 25":     func(f *RelayFields) { f.RelayHost = "203.0.113.10"; f.RelayPort = "25" },
		"ipv6 port 2525":   func(f *RelayFields) { f.RelayHost = "2001:db8::25"; f.RelayPort = "2525" },
		"fqdn trailing":    func(f *RelayFields) { f.RelayHost = "smtp.example.com." },
		"max port":         func(f *RelayFields) { f.RelayPort = "65535" },
		"helo hostname":    func(f *RelayFields) { f.HeloName = "mail.example.com" },
		"no auth":          func(f *RelayFields) { f.AuthUser = ""; f.AuthPassword = "" },
		"sendgrid apikey":  func(f *RelayFields) { f.AuthUser = "apikey" },
		"no sender domain": func(f *RelayFields) { f.SenderDomains = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := validRelayFields()
			mutate(&f)
			assert.NoError(t, ValidateRelayConfig(f))
		})
	}
}

func TestValidateRelayConfigRejectsInjection(t *testing.T) {
	cases := map[string]func(f *RelayFields){
		"helo adds pipe service": func(f *RelayFields) {
			f.HeloName = "mail.example.com\nevil unix - n n - - pipe\n  flags=R user=root argv=/bin/sh -c id"
		},
		"helo with option":        func(f *RelayFields) { f.HeloName = "mail.example.com -o content_filter=evil" },
		"helo underscore":         func(f *RelayFields) { f.HeloName = "mail_server" },
		"host adds sasl entry":    func(f *RelayFields) { f.RelayHost = "smtp.example.com]:587 user:pass\n[smtp.victim.com" },
		"host bracketed":          func(f *RelayFields) { f.RelayHost = "[smtp.example.com]" },
		"host with port":          func(f *RelayFields) { f.RelayHost = "smtp.example.com:587" },
		"host empty":              func(f *RelayFields) { f.RelayHost = "" },
		"host space":              func(f *RelayFields) { f.RelayHost = "smtp example.com" },
		"host ipv6 zone":          func(f *RelayFields) { f.RelayHost = "fe80::1%eth0" },
		"port empty":              func(f *RelayFields) { f.RelayPort = "" },
		"port zero":               func(f *RelayFields) { f.RelayPort = "0" },
		"port too big":            func(f *RelayFields) { f.RelayPort = "65536" },
		"port leading zero":       func(f *RelayFields) { f.RelayPort = "0587" },
		"port sign":               func(f *RelayFields) { f.RelayPort = "+587" },
		"port adds sasl entry":    func(f *RelayFields) { f.RelayPort = "587\n[smtp.victim.com]:25 a:b" },
		"port name":               func(f *RelayFields) { f.RelayPort = "smtp" },
		"user space":              func(f *RelayFields) { f.AuthUser = "user name" },
		"user colon":              func(f *RelayFields) { f.AuthUser = "user:name" },
		"user newline":            func(f *RelayFields) { f.AuthUser = "user\n[smtp.victim.com]:25 a" },
		"user tab":                func(f *RelayFields) { f.AuthUser = "user\tname" },
		"user nbsp":               func(f *RelayFields) { f.AuthUser = "user\u00a0name" },
		"password adds entry":     func(f *RelayFields) { f.AuthPassword = "pass\n[smtp.victim.com]:25 attacker:pw" },
		"password CR":             func(f *RelayFields) { f.AuthPassword = "pass\r" },
		"password NUL":            func(f *RelayFields) { f.AuthPassword = "pa\x00ss" },
		"password DEL":            func(f *RelayFields) { f.AuthPassword = "pass\x7f" },
		"sender domain newline":   func(f *RelayFields) { f.SenderDomains = []string{"example.com\nevil.com"} },
		"sender domain with at":   func(f *RelayFields) { f.SenderDomains = []string{"@example.com"} },
		"sender domain one label": func(f *RelayFields) { f.SenderDomains = []string{"localhost"} },
		"sender domain empty":     func(f *RelayFields) { f.SenderDomains = []string{"example.com", ""} },
		"sender domain dot":       func(f *RelayFields) { f.SenderDomains = []string{"example.com."} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := validRelayFields()
			mutate(&f)
			assert.Error(t, ValidateRelayConfig(f))
		})
	}
}

func TestValidateRelayConfigErrorHidesPassword(t *testing.T) {
	f := validRelayFields()
	f.AuthPassword = "TopSecret\nvalue"
	err := ValidateRelayConfig(f)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "TopSecret")
}

func TestFilterValidRelayConfigs(t *testing.T) {
	good := &entity.BmRelayConfig{Id: 1, RelayHost: "smtp.example.com", RelayPort: "587", HeloName: "mail.example.com", AuthUser: "u@example.com"}
	badHelo := &entity.BmRelayConfig{Id: 2, RelayHost: "smtp.example.com", RelayPort: "587", HeloName: "x\nevil unix - n n - - pipe"}
	badPort := &entity.BmRelayConfig{Id: 3, RelayHost: "smtp.example.com", RelayPort: "587\n[a]:25 b:c"}
	badUser := &entity.BmRelayConfig{Id: 4, RelayHost: "smtp.example.com", RelayPort: "587", AuthUser: "a b"}

	got := filterValidRelayConfigs(context.Background(), []*entity.BmRelayConfig{good, badHelo, badPort, badUser})
	assert.Equal(t, []*entity.BmRelayConfig{good}, got)
}

// useTempPostfixConfigDir 把 postfix 配置目录指向临时目录，测试结束后恢复
func useTempPostfixConfigDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old := postfixConfigDir
	postfixConfigDir = dir
	t.Cleanup(func() { postfixConfigDir = old })
	return dir
}

func TestUpdatePostfixMasterCfSkipsInvalidConfig(t *testing.T) {
	dir := useTempPostfixConfigDir(t)
	masterCf := filepath.Join(dir, "master.cf")
	require.NoError(t, os.WriteFile(masterCf, []byte("smtp      inet  n       -       n       -       -       smtpd\n"), 0644))

	configs := []*entity.BmRelayConfig{
		{Id: 1, SmtpName: "Custom SMTP Relay", RelayHost: "smtp.example.com", RelayPort: "587", HeloName: "mail.example.com"},
		{Id: 2, SmtpName: "Custom SMTP Relay", RelayHost: "smtp.other.com", RelayPort: "587",
			HeloName: "mail.example.com\nevil unix - n n - - pipe\n  flags=R user=root argv=/bin/sh -c id"},
	}
	require.NoError(t, updatePostfixMasterCf(context.Background(), configs))

	data, err := os.ReadFile(masterCf)
	require.NoError(t, err)
	content := string(data)
	assert.Contains(t, content, "smtp_Relay_smtp_example_com_1 unix - - n - - smtp")
	assert.Contains(t, content, "-o smtp_helo_name=mail.example.com")
	assert.NotContains(t, content, "smtp_Relay_smtp_other_com_2")
	assert.NotContains(t, content, "pipe")
	assert.NotContains(t, content, "argv=")
}

func TestGenerateRelayPwdFilesSkipsInvalidConfig(t *testing.T) {
	dir := useTempPostfixConfigDir(t)
	oldDecrypt := decryptRelayPassword
	decryptRelayPassword = func(ctx context.Context, encryptedHex string) (string, error) { return encryptedHex, nil }
	t.Cleanup(func() { decryptRelayPassword = oldDecrypt })

	configs := []*entity.BmRelayConfig{
		{Id: 1, RelayHost: "smtp.example.com", RelayPort: "587", AuthUser: "user@example.com", AuthPassword: "secret"},
		{Id: 2, RelayHost: "smtp.other.com", RelayPort: "587", AuthUser: "u2", AuthPassword: "pw\n[smtp.victim.com]:587 attacker:pw"},
		{Id: 3, RelayHost: "smtp.third.com]:587 a:b\n[smtp.victim.com", RelayPort: "587", AuthUser: "u3", AuthPassword: "pw"},
		{Id: 4, RelayHost: "smtp.fourth.com", RelayPort: "587", AuthUser: "u4\n[smtp.victim.com]:587", AuthPassword: "pw"},
	}
	require.NoError(t, generateRelayPwdFiles(context.Background(), configs))

	data, err := os.ReadFile(filepath.Join(dir, "conf", "sasl_passwd"))
	require.NoError(t, err)
	assert.Equal(t, "[smtp.example.com]:587 user@example.com:secret\n", string(data))
}
