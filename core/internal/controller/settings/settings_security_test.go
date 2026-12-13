package settings

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 值里带换行就能往 .env 追加任意变量（如 ALLOW_SERVICE_CONFIG_EDIT=1、AAPANEL_SSO_SECRET=...），
// bm.sh 还会 source .env 以 root 执行。所有键、任何大小写写法都必须拒绝控制字符。
func TestValidateConfigValue_RejectsEnvInjection(t *testing.T) {
	payloads := []string{
		"abc\nALLOW_SERVICE_CONFIG_EDIT=1",
		"abc\rALLOW_SERVICE_CONFIG_EDIT=1",
		"abc\tdef",
		"abc def",
		`abc"def`,
		"abc'def",
		"abc\x00",
		"abc\x7f",
	}
	keys := []string{
		"safe_path", "SafePath", "SAFE_PATH",
		"admin_password", "ADMIN_PASSWORD", "Admin_Password",
		"db_pass", "db_user", "db_name", "redis_pass",
		"ip_whitelist_enable", "IP_WHITELIST_ENABLE",
		"timezone", "Timezone", "TZ",
		"retention_days", "Retention_Days",
		"billionmail_hostname", "admin_username",
	}
	for _, k := range keys {
		for _, p := range payloads {
			assert.Error(t, validateConfigValue(k, p), "key=%q value=%q", k, p)
		}
	}
}

func TestValidateConfigValue_CaseVariantsUseSpecificRules(t *testing.T) {
	assert.Error(t, validateConfigValue("Timezone", "Not/AZone"))
	assert.Error(t, validateConfigValue("Retention_Days", "abc"))
	assert.Error(t, validateConfigValue("HTTPS_PORT", "70000"))
	assert.Error(t, validateConfigValue("Ip_Whitelist_Enable", "yes"))
}

func TestValidateConfigValue_AcceptsNormalValues(t *testing.T) {
	ok := map[string]string{
		"safe_path":            "BillionMailAdmin",
		"SafePath":             "mailadmin",
		"admin_password":       "yt2dzHjsFbgApo9e9S",
		"admin_username":       "admin",
		"ip_whitelist_enable":  "true",
		"IP_WHITELIST_ENABLE":  "false",
		"timezone":             "Asia/Shanghai",
		"retention_days":       "30",
		"https":                "443",
		"billionmail_hostname": "mail.example.com",
		"db_name":              "billionmail",
		"db_user":              "billionmail_app",
		"redis_pass":           "Ab3dEf6hIj9kLm2nOp5q",
	}
	for k, v := range ok {
		assert.NoError(t, validateConfigValue(k, v), "key=%q value=%q", k, v)
	}
}

func TestValidateConfigValue_SafePathFormat(t *testing.T) {
	for _, v := range []string{"a/b", "..", "abc=def", "ab", "x.y"} {
		assert.Error(t, validateConfigValue("safe_path", v), v)
	}
}

func withTempEnv(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), ".env")
	require.NoError(t, os.WriteFile(p, []byte(content), 0600))
	old := envPath
	envPath = p
	t.Cleanup(func() { envPath = old })
	return p
}

// 写回时只替换值确实变化的行，其余行（包括带引号的值、注释）原样保留
func TestSaveEnvFile_OnlyRewritesChangedLines(t *testing.T) {
	p := withTempEnv(t, "# comment\nADMIN_USERNAME=admin\nDBPASS=\"quoted\"\nSafePath=old\n")

	err := saveEnvFile(map[string]string{
		"ADMIN_USERNAME": "admin",
		"DBPASS":         "quoted",
		"SafePath":       "newpath",
	})
	require.NoError(t, err)

	data, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "# comment\nADMIN_USERNAME=admin\nDBPASS=\"quoted\"\nSafePath=newpath\n", string(data))
}

func TestSaveEnvFile_RejectsControlCharacters(t *testing.T) {
	p := withTempEnv(t, "SafePath=old\n")

	assert.Error(t, saveEnvFile(map[string]string{"SafePath": "x\nALLOW_SERVICE_CONFIG_EDIT=1"}))
	assert.Error(t, saveEnvFile(map[string]string{"Bad\nKey": "v"}))

	data, err := os.ReadFile(p)
	require.NoError(t, err)
	assert.Equal(t, "SafePath=old\n", string(data), "拒绝时不能改动文件")
}
