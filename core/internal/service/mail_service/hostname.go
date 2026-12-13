package mail_service

import (
	"regexp"
	"strings"
)

var hostnameLabelPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// IsValidHostname 按 RFC 1123 校验主机名：点分隔的若干段，每段 1-63 个字母、数字或连字符，
// 不以连字符开头或结尾，总长不超过 253，不接受末尾的点。
// 主机名会被写进 postfix/dovecot 的配置文件和证书路径，不能混进空白、换行、斜杠等任何其他字符。
func IsValidHostname(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}

	for _, label := range strings.Split(s, ".") {
		if !hostnameLabelPattern.MatchString(label) {
			return false
		}
	}

	return true
}
