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

// 中继用的两个文件的内容必须与以前逐字节一致：线上已经有这两个文件，内容一变就会多一次重写和 postfix reload
func TestPostfixSqlConfigContents_RelayFilesKeepTheirExactContent(t *testing.T) {
	contents := postfixSqlConfigContents("billionmail_app", "s3cret", "billionmail")

	assert.Equal(t, "user = billionmail_app\npassword = s3cret\nhosts = pgsql\ndbname = billionmail\n\n"+
		"query = SELECT CONCAT('[', rc.relay_host, ']:', rc.relay_port) FROM bm_relay_config rc JOIN bm_relay_domain_mapping rdm ON rc.id = rdm.relay_id WHERE rdm.sender_domain = REPLACE('%s', '@', '') AND rc.active = 1 LIMIT 1",
		contents["pgsql_sender_relay_maps.cf"])
	assert.Equal(t, "user = billionmail_app\npassword = s3cret\nhosts = pgsql\ndbname = billionmail\n\n"+
		"query = SELECT CONCAT(smtp_name, ':') FROM bm_domain_smtp_transport WHERE domain = '%s' LIMIT 1",
		contents["pgsql_sender_transport_maps.cf"])
}

// 邮件协议加固要用的两个查表配置和中继的一起生成、一起随数据库账号同步
func TestPostfixSqlConfigContents_HardeningFiles(t *testing.T) {
	contents := postfixSqlConfigContents("billionmail_app", "s3cret", "billionmail")
	require.Len(t, contents, 4)

	// 发信人绑定：邮箱只属于自己，别名属于它指向的邮箱，catch-all（@domain）不授予发信权
	assert.Equal(t, "user = billionmail_app\npassword = s3cret\nhosts = pgsql\ndbname = billionmail\n\n"+
		"query = SELECT username FROM mailbox WHERE username = '%s' AND active = 1 UNION SELECT goto FROM alias WHERE address = '%s' AND left(address, 1) <> '@' AND active = 1",
		contents["pgsql_sender_login_maps.cf"])

	// 别名查表：与 postfix 镜像生成的相同，只是把 like 换成 =（like 会把收件地址里的 _ 和 % 当通配符）
	exact := contents["pgsql_virtual_alias_maps_exact.cf"]
	assert.Equal(t, "user = billionmail_app\npassword = s3cret\nhosts = pgsql\ndbname = billionmail\n\n"+
		"query = (select username from mailbox where username = '%s' and active = 1 limit 1) union (select goto from alias where address = '%s' and active = 1 limit 1)",
		exact)
	assert.NotContains(t, strings.ToLower(exact), "like")

	// 查询里的 %s 是 postfix 的占位符，每个文件里都必须原样保留
	for name, content := range contents {
		assert.Contains(t, content, "'%s'", name)
		assert.NotContains(t, content, "%!", name)
	}
}

func TestSyncPostfixSqlConfigFiles_WritesHardeningFilesWithoutLeftovers(t *testing.T) {
	dir := t.TempDir()
	changed, err := syncPostfixSqlConfigFiles(dir, "billionmail_app", "newpass", "billionmail")
	require.NoError(t, err)
	assert.True(t, changed)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		info, err := e.Info()
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0644), info.Mode().Perm(), "%s：postfix 容器里的进程要能读到", e.Name())
	}
	// 先写临时文件再 rename，临时文件不能留下
	assert.Equal(t, []string{
		"pgsql_sender_login_maps.cf",
		"pgsql_sender_relay_maps.cf",
		"pgsql_sender_transport_maps.cf",
		"pgsql_virtual_alias_maps_exact.cf",
	}, names)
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
