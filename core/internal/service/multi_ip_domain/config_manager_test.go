package multi_ip_domain

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// useTempPostfixFiles 把 main.cf / master.cf 指向临时目录里的文件，测试结束后恢复
func useTempPostfixFiles(t *testing.T, mainCf, masterCf string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	mainPath := filepath.Join(dir, "main.cf")
	masterPath := filepath.Join(dir, "master.cf")
	require.NoError(t, os.WriteFile(mainPath, []byte(mainCf), 0644))
	require.NoError(t, os.WriteFile(masterPath, []byte(masterCf), 0644))

	oldMain, oldMaster := PostfixMainCfPath, PostfixMasterCfPath
	PostfixMainCfPath, PostfixMasterCfPath = mainPath, masterPath
	t.Cleanup(func() { PostfixMainCfPath, PostfixMasterCfPath = oldMain, oldMaster })

	return mainPath, masterPath
}

func TestUpdateMainCfKeepsDollarInExistingValue(t *testing.T) {
	mainPath, _ := useTempPostfixFiles(t,
		"smtp_bind_address = 172.66.1.100\nsender_dependent_relayhost_maps = hash:$config_directory/relay_maps\n", "")

	m := &ConfigManager{}
	require.NoError(t, m.updateMainCf(context.Background(), nil))

	data, err := os.ReadFile(mainPath)
	require.NoError(t, err)
	// 现有值里的 $config_directory 是 Postfix 变量，必须原样保留，不能被当成正则分组引用吞掉
	assert.Contains(t, string(data),
		"sender_dependent_relayhost_maps = pgsql:/etc/postfix/sql/pgsql_sender_relay_maps.cf, hash:$config_directory/relay_maps\n")
}

func TestUpdateMasterCfWritesBlockLiterally(t *testing.T) {
	_, masterPath := useTempPostfixFiles(t, "",
		"smtp inet n - n - - smtpd\n"+masterCfBlockMarkerStart+"\nold_service unix - - n - - smtp\n"+masterCfBlockMarkerEnd+"\n")

	m := &ConfigManager{}
	configs := []map[string]interface{}{
		{"smtp_server_name": "smtp_bind_ip_203_0_113_7", "postfix_ip": "172.66.2.100$1"},
	}
	require.NoError(t, m.updateMasterCf(context.Background(), configs))

	data, err := os.ReadFile(masterPath)
	require.NoError(t, err)
	content := string(data)
	assert.Contains(t, content, "-o smtp_bind_address=172.66.2.100$1\n")
	assert.NotContains(t, content, "old_service")
}
