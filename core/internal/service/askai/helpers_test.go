package askai

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// useTempWorkDir 把工作目录切到临时目录下的 core/（与线上 /opt/billionmail/core 的布局一致），
// 使代码里的 "../conf/..." 落在临时目录内。返回临时根目录（相当于 /opt/billionmail）。
// 线上 conf/chat、conf/askai、conf/supplier/template 都已存在，这里同样预建：
// 否则 "conf/chat/../.." 这类路径会因中间目录不存在而解析失败，掩盖穿越问题。
func useTempWorkDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"core", "conf/chat", "conf/askai", "conf/supplier/template"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, dir), 0o755))
	}
	t.Chdir(filepath.Join(root, "core"))
	return root
}

// mustWriteFile 写入测试文件并自动创建父目录。
func mustWriteFile(t *testing.T, path string, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

// fileMode 返回文件或目录的权限位。
func fileMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	require.NoError(t, err)
	return fi.Mode().Perm()
}

// readFile 读取文件内容。
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}
