package mail_service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

func TestWriteFileWithModeTightensExistingPrivateKey(t *testing.T) {
	dir := t.TempDir()

	// 以前私钥以 0755 写入；os.WriteFile 不会改已存在文件的权限，必须显式收紧
	keyPath := filepath.Join(dir, "privkey.pem")
	require.NoError(t, os.WriteFile(keyPath, []byte("old key"), 0755))
	require.NoError(t, os.Chmod(keyPath, 0755))

	require.NoError(t, writeFileWithMode(keyPath, []byte("new key"), privateKeyFileMode))
	assert.Equal(t, os.FileMode(0600), fileMode(t, keyPath))
	data, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	assert.Equal(t, "new key", string(data))

	newKey := filepath.Join(dir, "new.key")
	require.NoError(t, writeFileWithMode(newKey, []byte("k"), privateKeyFileMode))
	assert.Equal(t, os.FileMode(0600), fileMode(t, newKey))

	certPath := filepath.Join(dir, "fullchain.pem")
	require.NoError(t, os.WriteFile(certPath, []byte("old cert"), 0755))
	require.NoError(t, os.Chmod(certPath, 0755))
	require.NoError(t, writeFileWithMode(certPath, []byte("new cert"), certFileMode))
	assert.Equal(t, os.FileMode(0644), fileMode(t, certPath))
}

func TestUpsertSNIMapLineMatchesHostExactly(t *testing.T) {
	content := "mail.a.com.cn /etc/ssl/mail/mail.a.com.cn/privkey.pem /etc/ssl/mail/mail.a.com.cn/fullchain.pem\n" +
		"# mail.a.com commented out\n" +
		"MAIL.A.COM /old/key /old/cert\n"

	got := upsertSNIMapLine(content, "mail.a.com", "/new/key", "/new/cert")
	assert.Equal(t,
		"mail.a.com.cn /etc/ssl/mail/mail.a.com.cn/privkey.pem /etc/ssl/mail/mail.a.com.cn/fullchain.pem\n"+
			"# mail.a.com commented out\n"+
			"mail.a.com /new/key /new/cert\n", got)

	// 只有 mail.a.com.cn 时，给 mail.a.com 设证书要追加新行，不能改掉 .cn 那一行
	onlyCN := "mail.a.com.cn /k /c"
	got = upsertSNIMapLine(onlyCN, "mail.a.com", "/new/key", "/new/cert")
	assert.Equal(t, "mail.a.com.cn /k /c\nmail.a.com /new/key /new/cert", got)
}

func dovecotBlock(host, cert, key string) string {
	return "#DOMAIN_SSL_BEGIN_" + host + "\nlocal_name " + host + " {\n    ssl_cert = < " + cert +
		"\n    ssl_key = < " + key + "\n}\n#DOMAIN_SSL_END_" + host
}

func TestReplaceDovecotSNIBlockOnlyTouchesExactHost(t *testing.T) {
	cnBlock := dovecotBlock("mail.a.com.cn", "/cn/cert", "/cn/key")
	oldBlock := dovecotBlock("mail.a.com", "/old/cert", "/old/key")
	newBlock := dovecotBlock("mail.a.com", "/new/cert", "/new/key")

	// 旧实现：域名未转义 + 贪婪匹配，会把 mail.a.com.cn 和 mail.a.com 两个块一起吞掉
	content := "ssl = yes\n\n" + cnBlock + "\n\n" + oldBlock + "\n"
	got := replaceDovecotSNIBlock(content, "mail.a.com", "/new/cert", "/new/key")
	assert.Equal(t, "ssl = yes\n\n"+cnBlock+"\n\n"+newBlock+"\n", got)

	// 重复设置结果不变，不会越写越多空行
	assert.Equal(t, got, replaceDovecotSNIBlock(got, "mail.a.com", "/new/cert", "/new/key"))

	// 只有 mail.a.com.cn 的块时，给 mail.a.com 设证书要追加新块
	content = "ssl = yes\n" + cnBlock + "\n"
	got = replaceDovecotSNIBlock(content, "mail.a.com", "/new/cert", "/new/key")
	assert.Equal(t, content+"\n"+newBlock+"\n", got)

	// 域名里的 . 必须按字面匹配：旧实现里 mail.a.com 会匹配到 mailxaycom 的起始标记，
	// 再贪婪匹配到 mail.a.com 的结束标记，把前面其他主机的块一起替换掉
	other := dovecotBlock("mailxaycom", "/x/cert", "/x/key")
	content = other + "\n" + oldBlock + "\n"
	got = replaceDovecotSNIBlock(content, "mail.a.com", "/new/cert", "/new/key")
	assert.Equal(t, other+"\n"+newBlock+"\n", got)
	assert.True(t, strings.HasPrefix(got, other+"\n"), "block of another host must be kept: %q", got)
}

func TestDockerApiClientReturnsErrorInsteadOfPanic(t *testing.T) {
	t.Setenv("DOCKER_HOST", "not a valid docker host")

	c := &Certificate{}
	assert.NotPanics(t, func() {
		_, err := c.dockerApiClient()
		assert.Error(t, err)
	})
	assert.NotPanics(t, func() {
		assert.Error(t, c.restartPostfix())
	})
}
