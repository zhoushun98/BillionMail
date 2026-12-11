package maillog_stat

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain 把跟踪链接签名密钥指到临时目录，避免测试往仓库里的 core/data 写文件。
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "tracking-secret-")
	if err != nil {
		panic(err)
	}

	trackingSecretFile = func() string {
		return filepath.Join(dir, "tracking_secret")
	}

	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
