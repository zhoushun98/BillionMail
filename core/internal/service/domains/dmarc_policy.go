package domains

import "regexp"

// dmarcEnforcedPolicy 匹配 DMARC 记录里的 p=quarantine / p=reject（不误匹配 sp=）
var dmarcEnforcedPolicy = regexp.MustCompile(`(?i)(^|;)\s*p\s*=\s*(quarantine|reject)\s*(;|$)`)

// dmarcPolicyEnforced 判断实际查到的 DMARC TXT 记录是否为强制策略。
// 以前比较的是期望值而不是 DNS 实际值，还把 p=reject 写成了 q=reject：任意 v=DMARC1（包括 p=none）都显示有效。
func dmarcPolicyEnforced(txt string) bool {
	return dmarcEnforcedPolicy.MatchString(txt)
}
