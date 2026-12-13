package mail_service

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	bccDomainPattern = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`)
	bccLocalPattern  = regexp.MustCompile(`^[A-Za-z0-9._%+\-]{1,64}$`)
)

// isBccDomain 地址是否为裸域名（写入映射时加 @ 前缀）
func isBccDomain(address string) bool {
	return bccDomainPattern.MatchString(address)
}

// isBccEmail 地址是否为 local@domain
func isBccEmail(address string) bool {
	at := strings.LastIndex(address, "@")
	if at <= 0 || at == len(address)-1 {
		return false
	}
	return bccLocalPattern.MatchString(address[:at]) && bccDomainPattern.MatchString(address[at+1:])
}

// ValidateBccRule 校验抄送规则：address 为邮箱、域名或 @域名，goto 为邮箱。
// 两个字段会原样写进 postfix 的 sender_bcc / recipient_bcc 映射文件：以前 address 只校验 required，
// 带换行就能新增一条“把某整个域名的邮件抄送给攻击者”的映射。
func ValidateBccRule(address, gotoAddr string) error {
	a := strings.TrimPrefix(address, "@")
	if len(address) > 254 || !(isBccDomain(a) || isBccEmail(address)) {
		return fmt.Errorf("invalid bcc address: %q", address)
	}
	if len(gotoAddr) > 254 || !isBccEmail(gotoAddr) {
		return fmt.Errorf("invalid bcc target: %q", gotoAddr)
	}
	return nil
}
