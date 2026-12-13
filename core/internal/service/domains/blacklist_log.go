package domains

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
)

var blacklistLogName = regexp.MustCompile(`^[A-Za-z0-9.-]+_blcheck\.txt$`)

const maxBlacklistLogSize = 1 << 20

// ReadBlacklistLog 读取黑名单检测日志。
// 接口参数是前端回传的日志路径，以前直接 gfile.GetContents(req.Path)：可读 core/data/jwt_secret、
// .env、私钥等任意文件，传 /dev/zero 还会把内存读爆。现在只允许检测日志目录下的 *_blcheck.txt 普通文件。
func ReadBlacklistLog(path string) (string, error) {
	clean := filepath.Clean(path)
	if filepath.Dir(clean) != filepath.Clean(DOMAIN_SCAN_LOG_PATH) || !blacklistLogName.MatchString(filepath.Base(clean)) {
		return "", errors.New("invalid blacklist log path")
	}
	fi, err := os.Lstat(clean)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New("invalid blacklist log path")
	}
	f, err := os.Open(clean)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBlacklistLogSize))
	return string(data), err
}
