package relay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSyncPostfixSqlConfigFiles_CreatesMissingFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sql")

	changed, err := syncPostfixSqlConfigFiles(dir, "billionmail_app", "newpass", "billionmail")
	require.NoError(t, err)
	assert.True(t, changed)

	for _, name := range []string{"pgsql_sender_relay_maps.cf", "pgsql_sender_transport_maps.cf"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		content := string(data)
		assert.Contains(t, content, "user = billionmail_app\n")
		assert.Contains(t, content, "password = newpass\n")
		assert.Contains(t, content, "dbname = billionmail\n")
		assert.Contains(t, content, "query = SELECT")
	}
}

// 数据库账号更换后，已存在但仍是旧账号的文件必须被重写，否则 postfix 查表认证失败、外发全部 451
func TestSyncPostfixSqlConfigFiles_RewritesStaleCredentials(t *testing.T) {
	dir := t.TempDir()
	_, err := syncPostfixSqlConfigFiles(dir, "billionmail", "oldpass", "billionmail")
	require.NoError(t, err)

	changed, err := syncPostfixSqlConfigFiles(dir, "billionmail_app", "newpass", "billionmail")
	require.NoError(t, err)
	assert.True(t, changed)

	for _, name := range []string{"pgsql_sender_relay_maps.cf", "pgsql_sender_transport_maps.cf"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		content := string(data)
		assert.Contains(t, content, "user = billionmail_app\n")
		assert.Contains(t, content, "password = newpass\n")
		assert.False(t, strings.Contains(content, "oldpass"))
	}
}

func TestSyncPostfixSqlConfigFiles_NoChangeWhenUpToDate(t *testing.T) {
	dir := t.TempDir()
	_, err := syncPostfixSqlConfigFiles(dir, "billionmail_app", "newpass", "billionmail")
	require.NoError(t, err)

	changed, err := syncPostfixSqlConfigFiles(dir, "billionmail_app", "newpass", "billionmail")
	require.NoError(t, err)
	assert.False(t, changed, "内容一致时不应重写，也就不会触发 postfix reload")
}

func TestSyncPostfixSqlConfigFiles_RejectsEmptyCredentials(t *testing.T) {
	dir := t.TempDir()
	_, err := syncPostfixSqlConfigFiles(dir, "billionmail_app", "newpass", "billionmail")
	require.NoError(t, err)

	for _, tc := range []struct{ user, pass, name string }{
		{"", "newpass", "billionmail"},
		{"billionmail_app", "", "billionmail"},
		{"billionmail_app", "newpass", ""},
	} {
		changed, err := syncPostfixSqlConfigFiles(dir, tc.user, tc.pass, tc.name)
		assert.Error(t, err)
		assert.False(t, changed)
	}

	// 读不到 .env 时不能把现有可用的文件改坏
	data, err := os.ReadFile(filepath.Join(dir, "pgsql_sender_transport_maps.cf"))
	require.NoError(t, err)
	assert.Contains(t, string(data), "user = billionmail_app\n")
}
