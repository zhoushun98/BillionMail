package multi_ip_domain

import (
	"fmt"
	"net"
	"regexp"

	"github.com/gogf/gf/v2/util/gconv"
)

// snatRuleComment 用来识别 BillionMail 自己加的 SNAT 规则，删除旧规则时按它匹配。
const snatRuleComment = "billionmail-outbound"

// bm_multi_ip_domain 里的值会被写进宿主机 iptables 命令、docker-compose、
// postfix main.cf / master.cf。库里的数据不可信（拿到数据库写权限的人可以随意改），
// 所以每次读出来用之前都要重新校验，不能只依赖 AddConfig 入口的校验。
var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	smtpNamePattern   = regexp.MustCompile(`^[A-Za-z0-9_]{1,128}$`)
)

// parseIPv4 只接受规范的点分 IPv4。
func parseIPv4(s string) (net.IP, error) {
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("invalid IPv4 address %q", s)
	}

	return ip.To4(), nil
}

// parseIPv4CIDR 只接受 IPv4 CIDR，并要求写法就是网络地址本身。
func parseIPv4CIDR(s string) (*net.IPNet, error) {
	ip, ipNet, err := net.ParseCIDR(s)
	if err != nil || ip.To4() == nil || !ip.Equal(ipNet.IP) {
		return nil, fmt.Errorf("invalid IPv4 subnet %q", s)
	}

	return ipNet, nil
}

// snatAddCommand 生成添加 SNAT 规则的 argv。
// 直接以 argv 交给容器执行，不经过 /bin/sh -c，参数里有什么字符都不会被 shell 解释；
// 同时要求 subnet / outboundIP 是合法地址，杜绝额外的 iptables 参数混进来。
func snatAddCommand(subnet, outboundIP string) ([]string, error) {
	ipNet, err := parseIPv4CIDR(subnet)
	if err != nil {
		return nil, err
	}

	ip, err := parseIPv4(outboundIP)
	if err != nil {
		return nil, err
	}

	return []string{
		"chroot", "/host_root", "/sbin/iptables",
		"-t", "nat", "-I", "POSTROUTING",
		"-s", ipNet.String(),
		"-j", "SNAT", "--to-source", ip.String(),
		"-m", "comment", "--comment", snatRuleComment,
	}, nil
}

// validateConfigRecord 校验一条 bm_multi_ip_domain 记录里所有会被写进配置文件或命令的字段。
func validateConfigRecord(cfg map[string]interface{}) error {
	if domain := gconv.String(cfg["domain"]); !isValidDomain(domain) {
		return fmt.Errorf("invalid domain %q", domain)
	}

	if _, err := parseIPv4(gconv.String(cfg["outbound_ip"])); err != nil {
		return err
	}

	ipNet, err := parseIPv4CIDR(gconv.String(cfg["subnet"]))
	if err != nil {
		return err
	}

	postfixIP, err := parseIPv4(gconv.String(cfg["postfix_ip"]))
	if err != nil {
		return err
	}

	if !ipNet.Contains(postfixIP) {
		return fmt.Errorf("postfix_ip %s is outside subnet %s", postfixIP, ipNet)
	}

	for _, field := range []string{"network_name", "aliases"} {
		if v := gconv.String(cfg[field]); !identifierPattern.MatchString(v) {
			return fmt.Errorf("invalid %s %q", field, v)
		}
	}

	if v := gconv.String(cfg["smtp_server_name"]); !smtpNamePattern.MatchString(v) {
		return fmt.Errorf("invalid smtp_server_name %q", v)
	}

	return nil
}
