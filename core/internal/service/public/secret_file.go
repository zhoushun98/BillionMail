package public

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// minSecretLen 是持久化密钥文件可接受的最短长度，短于它视为无效并重新生成。
const minSecretLen = 32

// LoadOrCreateSecretFile 读取持久化的随机密钥，不存在（或过短）就生成 32 字节随机密钥写入，权限 0600。
//
// 用于 JWT 签名、跟踪链接签名等「只有本服务知道」的密钥：
// 不能从数据库口令等其他配置推导，否则任何一处配置泄露都会连带签名失效。
// 放在 core/data（宿主机 ./core-data）下，容器重建后保持不变。
func LoadOrCreateSecretFile(file string) (string, error) {
	data, err := os.ReadFile(file)
	if err == nil {
		if secret := strings.TrimSpace(string(data)); len(secret) >= minSecretLen {
			return secret, nil
		}
	} else if !os.IsNotExist(err) {
		return "", err
	}

	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(buf)

	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		return "", err
	}

	// 先写临时文件再 rename，避免进程中途退出留下半截密钥
	tmp := file + ".tmp"
	if err := os.WriteFile(tmp, []byte(secret+"\n"), 0600); err != nil {
		return "", err
	}

	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}

	return secret, nil
}
