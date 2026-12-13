package relay

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"billionmail-core/internal/model/entity"
	"billionmail-core/internal/service/mail_service"

	"github.com/gogf/gf/v2/frame/g"
)

// 中继配置的 relay_host / relay_port / helo_name / auth_user / auth_password 会被拼进
// postfix 的 master.cf（-o smtp_helo_name=...）和 sasl_passwd（[host]:port user:pass）。
// 这两个文件都按行解析，值里带换行就能新增任意 master.cf 服务（pipe 即命令执行），
// 或注入额外的 sasl 条目劫持其他域名的中继认证，所以入库前、写文件前都按这里的规则校验。

var relayPortPattern = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)

// RelayFields 是中继配置里需要校验的字段
type RelayFields struct {
	RelayHost     string
	RelayPort     string
	HeloName      string
	AuthUser      string
	AuthPassword  string // 明文密码
	SenderDomains []string
}

// ValidateRelayConfig 校验中继配置，任何一个字段不合法都返回错误（错误信息里不带密码）
func ValidateRelayConfig(f RelayFields) error {
	if !isValidRelayHost(f.RelayHost) {
		return fmt.Errorf("invalid relay_host %q: must be a hostname or an IP address", f.RelayHost)
	}

	if !isValidRelayPort(f.RelayPort) {
		return fmt.Errorf("invalid relay_port %q: must be an integer between 1 and 65535", f.RelayPort)
	}

	if f.HeloName != "" && !isValidFQDN(f.HeloName) {
		return fmt.Errorf("invalid helo_name %q: must be empty or a hostname", f.HeloName)
	}

	if hasControlChar(f.AuthUser) || strings.ContainsRune(f.AuthUser, ':') || strings.IndexFunc(f.AuthUser, unicode.IsSpace) >= 0 {
		return fmt.Errorf("invalid auth_user %q: must not contain whitespace, colons or control characters", f.AuthUser)
	}

	if hasControlChar(f.AuthPassword) {
		return fmt.Errorf("invalid auth_password: must not contain control characters")
	}

	for _, domain := range f.SenderDomains {
		if !strings.Contains(domain, ".") || !mail_service.IsValidHostname(domain) {
			return fmt.Errorf("invalid sender domain %q", domain)
		}
	}

	return nil
}

// storedRelayFields 取出库里一条中继配置中会写进 postfix 配置文件的字段（密码是密文，需解密后另填）
func storedRelayFields(cfg *entity.BmRelayConfig) RelayFields {
	return RelayFields{
		RelayHost: cfg.RelayHost,
		RelayPort: cfg.RelayPort,
		HeloName:  cfg.HeloName,
		AuthUser:  cfg.AuthUser,
	}
}

func validateStoredRelayConfig(cfg *entity.BmRelayConfig) error {
	return ValidateRelayConfig(storedRelayFields(cfg))
}

// filterValidRelayConfigs 丢弃字段不合法的中继配置并记 Warning。
// 库里可能有输入校验上线前写入、或被直接改过的坏数据，不能原样写进 postfix 配置文件。
func filterValidRelayConfigs(ctx context.Context, configs []*entity.BmRelayConfig) []*entity.BmRelayConfig {
	valid := make([]*entity.BmRelayConfig, 0, len(configs))
	for _, cfg := range configs {
		if err := validateStoredRelayConfig(cfg); err != nil {
			g.Log().Warningf(ctx, "Skip invalid relay configuration ID %d: %v", cfg.Id, err)
			continue
		}
		valid = append(valid, cfg)
	}

	return valid
}

// isValidFQDN 接受主机名，允许末尾带一个表示根域的点（smtp.example.com.）
func isValidFQDN(s string) bool {
	return mail_service.IsValidHostname(strings.TrimSuffix(s, "."))
}

func isValidRelayHost(s string) bool {
	return isValidFQDN(s) || net.ParseIP(s) != nil
}

func isValidRelayPort(s string) bool {
	if !relayPortPattern.MatchString(s) {
		return false
	}

	port, err := strconv.Atoi(s)
	return err == nil && port <= 65535
}

// hasControlChar 检查 ASCII 控制字符（\x00-\x1f、\x7f）；UTF-8 多字节字符的字节都 >= 0x80，不会误判
func hasControlChar(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}

	return false
}
