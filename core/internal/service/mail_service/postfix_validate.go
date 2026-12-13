package mail_service

import (
	"fmt"
	"regexp"
	"strings"
)

// postfixTimePattern 匹配 Postfix 时间参数：数字加可选单位 s/m/h/d/w（如 5d、300s）。
// 队列参数会以 "key = value" 写进 main.cf 再 postfix reload，值里只要带换行就能追加任意
// Postfix 参数（可导致命令执行），所以必须整串匹配，不能只做 TrimSpace。
var postfixTimePattern = regexp.MustCompile(`^[0-9]{1,8}[smhdw]?$`)

// ValidatePostfixTimeValue 校验要写进 main.cf 的队列时间参数值
func ValidatePostfixTimeValue(key, value string) error {
	if !postfixTimePattern.MatchString(value) {
		return fmt.Errorf("invalid value for %s: %q, expected a Postfix time value such as 300s or 5d", key, value)
	}

	return nil
}

// postfixQueueIDPattern 匹配 Postfix 队列 ID（短 ID 为十六进制，长 ID 为字母数字）
var postfixQueueIDPattern = regexp.MustCompile(`^[0-9A-Za-z]{5,20}$`)

// ValidatePostfixQueueID 校验要交给 postsuper / postqueue / postcat 的队列 ID。
// "ALL" 会让 postsuper -d 清空整个队列，以 - 开头会被当成命令选项，都必须拒绝。
func ValidatePostfixQueueID(id string) error {
	if strings.EqualFold(id, "ALL") || !postfixQueueIDPattern.MatchString(id) {
		return fmt.Errorf("invalid queue id %q", id)
	}

	return nil
}
