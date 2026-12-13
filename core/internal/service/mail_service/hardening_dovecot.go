package mail_service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Dovecot 加固：未加密的连接（143 / 110 没走 TLS）不再接受明文登录，只有 Docker 内网（Webmail）例外。
//
// 做法是在 conf.d 里放一个排在最后的文件，覆盖 10-auth.conf 里的 disable_plaintext_auth = no。
// 这个设置只影响 IMAP / POP3 的登录进程，不影响 Postfix 通过认证端口做的 SMTP 认证。

const dovecotHardeningFile = "99-billionmail-hardening.conf"

// dovecotHardeningContent 生成加固配置。注释用英文：这个文件由 Dovecot 解析，只放 ASCII 最稳妥。
func dovecotHardeningContent(n internalNetwork) string {
	var b strings.Builder
	b.WriteString("# Managed by BillionMail core (mail protocol hardening). Do not edit: it is rewritten\n")
	b.WriteString("# when core starts. Set MAIL_HARDENING=n in .env and delete this file to opt out.\n")
	b.WriteString("#\n")
	b.WriteString("# Plaintext logins are refused on connections without TLS, except from the internal\n")
	b.WriteString("# Docker network (Webmail). The Docker gateway is left out on purpose: connections the\n")
	b.WriteString("# host forwards through docker-proxy (external IPv6, host loopback) all appear to come\n")
	b.WriteString("# from it.\n")
	b.WriteString("disable_plaintext_auth = yes\n")
	fmt.Fprintf(&b, "login_trusted_networks = %s\n", dovecotTrustedNetworks(n))
	return b.String()
}

// dovecotTrustedNetworks 是 login_trusted_networks 的取值：内网去掉网关，空格分隔
func dovecotTrustedNetworks(n internalNetwork) string {
	prefixes := n.trustedPrefixes()
	out := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		out = append(out, p.String())
	}
	return strings.Join(out, " ")
}

// dovecotHardener 执行 Dovecot 加固。依赖都通过字段注入，便于测试。
type dovecotHardener struct {
	run     execFunc // 在 dovecot 容器里执行命令
	confDir string   // core 视角的 conf/dovecot/conf.d

	// probe 从 core 连内网 dovecot 的 143 端口，确认它正常应答且仍允许内网明文登录
	probe func(ctx context.Context) error
	// settle 是 reload 之后、自检之前的等待时间
	settle time.Duration
}

// harden 让加固配置文件的内容与当前内网一致，有变化才检查配置并 reload。返回是否做了改动。
// 新配置通不过 doveconf 检查、reload 失败或改动后的自检没通过时，恢复原状并返回包着 errRolledBack 的错误。
func (h *dovecotHardener) harden(ctx context.Context, n internalNetwork) (changed bool, err error) {
	path := filepath.Join(h.confDir, dovecotHardeningFile)
	want := dovecotHardeningContent(n)

	previous, readErr := os.ReadFile(path)
	existed := readErr == nil
	if existed && string(previous) == want {
		return false, nil
	}
	if readErr != nil && !os.IsNotExist(readErr) {
		return false, readErr
	}

	// 基线不正常（dovecot 还没起来）时不动配置
	if err = h.probe(ctx); err != nil {
		return false, fmt.Errorf("dovecot is not healthy, hardening postponed: %w", err)
	}

	if _, err = writeFileIfChanged(path, want, 0644); err != nil {
		return false, err
	}

	restore := func(cause error) error {
		var restoreErr error
		if existed {
			_, restoreErr = writeFileIfChanged(path, string(previous), 0644)
		} else {
			restoreErr = os.Remove(path)
		}
		if restoreErr == nil {
			_, restoreErr = runOK(context.WithoutCancel(ctx), h.run, "doveadm", "reload")
		}
		if restoreErr != nil {
			return fmt.Errorf("%w: %v; RESTORING THE ORIGINAL CONFIGURATION ALSO FAILED: %v", errRolledBack, cause, restoreErr)
		}
		return fmt.Errorf("%w: %v", errRolledBack, cause)
	}

	// 配置有语法问题的话 Dovecot 下次重启会起不来，必须先让它自己检查一遍
	out, err := runOK(ctx, h.run, "doveconf", "disable_plaintext_auth", "login_trusted_networks")
	if err != nil {
		return false, restore(err)
	}
	if got := parseDoveconfOutput(out); got["disable_plaintext_auth"] != "yes" || got["login_trusted_networks"] != dovecotTrustedNetworks(n) {
		// conf.d 里有排在更后面的文件覆盖了这两项时，加固并没有生效
		return false, restore(fmt.Errorf("dovecot does not pick up the hardening settings, doveconf reports %v", got))
	}

	if _, err = runOK(ctx, h.run, "doveadm", "reload"); err != nil {
		return false, restore(err)
	}
	if err = sleepContext(ctx, h.settle); err == nil {
		err = h.probe(ctx)
	}
	if err != nil {
		return false, restore(fmt.Errorf("self-check after the change failed: %w", err))
	}

	return true, nil
}

// parseDoveconfOutput 解析 "doveconf name..." 输出的 "name = value" 行，告警行（doveconf: Warning: ...）跳过
func parseDoveconfOutput(out string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "doveconf:") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		values[strings.TrimSpace(name)] = strings.Join(strings.Fields(value), " ")
	}
	return values
}
