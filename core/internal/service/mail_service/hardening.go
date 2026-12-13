package mail_service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"billionmail-core/internal/consts"
	docker "billionmail-core/internal/service/dockerapi"
	"billionmail-core/internal/service/public"

	"github.com/gogf/gf/v2/frame/g"
)

// 邮件协议加固的入口。core 启动后执行一次，之后定期复查：
// 已加固时只读配置；配置被改回去（后台整体替换 main.cf、手工恢复备份）或上次因为
// 服务还没起来而推迟的项，会在复查时补上。
//
// 不想要这些加固时在 .env 里设 MAIL_HARDENING=n（已经写进配置的项不会自动撤销）。

const (
	mailHardeningEnvKey = "MAIL_HARDENING"

	internalSMTPAddr = "postfix:25"
	internalIMAPAddr = "dovecot:143"

	probeHeloName = "core.billionmail.internal"

	// reload 之后旧进程要过一会儿才退出，改动后的自检先等一下；自检失败再重试几次
	probeSettleDelay   = 1500 * time.Millisecond
	probeRetryInterval = 2 * time.Second
	probeAttempts      = 3
)

var (
	hardeningMu sync.Mutex

	// 改动后的自检没通过、已经回滚过的服务，本次进程内不再重试（否则每次复查都会改一遍再回滚一遍）
	hardeningGaveUp = map[string]bool{}

	// 上一次记过日志的状态，状态没变就不重复刷日志
	hardeningLastNote = map[string]string{}
)

// mailHardeningDisabled 判断 .env 的 MAIL_HARDENING 是否表示关闭。没设置或其他取值都按开启处理。
func mailHardeningDisabled(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "n", "no", "off", "false", "0":
		return true
	}
	return false
}

// noteOnce 同一件事的内容没变时只记一次日志
func noteOnce(ctx context.Context, topic, message string) {
	if hardeningLastNote[topic] == message {
		return
	}
	hardeningLastNote[topic] = message
	if message != "" {
		g.Log().Warning(ctx, "Mail hardening: "+message)
	}
}

// EnforceMailHardening 检查并补齐 Postfix / Dovecot 的协议加固。任何一步出错都只记日志，不影响 core 运行。
func EnforceMailHardening(ctx context.Context) {
	// 开发环境没有 postfix / dovecot 容器
	if !public.IsRunningInContainer() {
		return
	}
	// 上一轮还没跑完就不叠加
	if !hardeningMu.TryLock() {
		return
	}
	defer hardeningMu.Unlock()

	if value, _ := public.DockerEnv(mailHardeningEnvKey); mailHardeningDisabled(value) {
		noteOnce(ctx, "switch", "disabled by "+mailHardeningEnvKey+" in .env")
		return
	}
	noteOnce(ctx, "switch", "")

	var (
		network      *internalNetwork
		networkIssue string
	)
	if envNetwork, err := public.DockerEnv("IPV4_NETWORK"); err != nil {
		networkIssue = err.Error()
	} else if n, err := detectInternalNetwork(envNetwork, localIPv4Addrs(), defaultIPv4Gateway()); err != nil {
		networkIssue = err.Error()
	} else {
		network = &n
	}

	dk, err := docker.NewDockerAPI()
	if err != nil {
		noteOnce(ctx, "docker", fmt.Sprintf("cannot connect to Docker: %v", err))
		return
	}
	defer dk.Close()
	noteOnce(ctx, "docker", "")

	postfixExec := containerExec(dk, consts.SERVICES.Postfix)
	steps := hardeningSteps{
		reloadPostfix: func(ctx context.Context) error {
			_, rerr := runOK(ctx, postfixExec, "postfix", "reload")
			return rerr
		},
	}

	switch {
	case hardeningGaveUp["dovecot"]:
	case network == nil:
		noteOnce(ctx, "dovecot-skipped", "dovecot not hardened, internal network is unknown: "+networkIssue)
	default:
		noteOnce(ctx, "dovecot-skipped", "")
		steps.dovecot = func(ctx context.Context) (bool, error) {
			h := &dovecotHardener{
				run:     containerExec(dk, consts.SERVICES.Dovecot),
				confDir: public.AbsPath("../conf/dovecot/conf.d"),
				probe:   retryingProbe(func(ctx context.Context) error { return probeInternalIMAP(ctx, internalIMAPAddr) }),
				settle:  probeSettleDelay,
			}
			changed, err := h.harden(ctx, *network)
			if changed {
				// 改了邮件服务的配置要留下记录；线上日志级别是 prod，Info 不会输出，所以用 Warning
				g.Log().Warningf(ctx, "Mail hardening: dovecot now refuses plaintext logins without TLS, trusted networks: %s", dovecotTrustedNetworks(*network))
			}
			reportHardeningError(ctx, "dovecot", err)
			return changed || errors.Is(err, errRolledBack), err
		}
	}

	if !hardeningGaveUp["postfix"] {
		steps.postfix = func(ctx context.Context) (bool, error) {
			h := &postfixHardener{
				run:          postfixExec,
				sqlDir:       public.AbsPath("../conf/postfix/sql"),
				confDir:      public.AbsPath("../conf/postfix/conf"),
				network:      network,
				networkIssue: networkIssue,
				probe:        retryingProbe(func(ctx context.Context) error { return probeInternalSMTP(ctx, internalSMTPAddr) }),
				settle:       probeSettleDelay,
			}
			res, err := h.harden(ctx)
			for _, s := range res.Changed {
				g.Log().Warningf(ctx, "Mail hardening: postfix %s changed from %q to %q", s.Name, s.Old, s.Value)
			}
			noteOnce(ctx, "postfix-skipped", joinNotes("postfix items not applied", res.Skipped))
			reportHardeningError(ctx, "postfix", err)
			return res.Reloaded || errors.Is(err, errRolledBack), err
		}
	}

	if err := runHardeningSteps(ctx, steps); err != nil {
		noteOnce(ctx, "postfix-refresh", fmt.Sprintf("postfix reload after the dovecot change failed: %v", err))
	} else {
		noteOnce(ctx, "postfix-refresh", "")
	}
}

// hardeningSteps 是一轮加固的两步。每一步返回它有没有 reload 过自己的服务；为 nil 表示这一轮不做。
type hardeningSteps struct {
	dovecot       func(ctx context.Context) (reloaded bool, err error)
	postfix       func(ctx context.Context) (reloaded bool, err error)
	reloadPostfix func(ctx context.Context) error
}

// runHardeningSteps 按“先 Dovecot、后 Postfix”执行，返回补做的 postfix reload 的错误（两步自己的错误由各自上报）。
//
// 顺序有讲究：Dovecot reload 会换掉认证进程，而每个 smtpd 进程都长期连着认证进程，
// 换掉之后它的下一次认证会失败一次（454 Connection lost to authentication server）。
// 把 Postfix 放在后面，它 reload 时换上的新 smtpd 进程连的就是新的认证进程；
// Dovecot reload 了而 Postfix 这一轮没有 reload 时，补一次 postfix reload。
func runHardeningSteps(ctx context.Context, steps hardeningSteps) error {
	dovecotReloaded := false
	if steps.dovecot != nil {
		dovecotReloaded, _ = steps.dovecot(ctx)
	}

	postfixReloaded := false
	if steps.postfix != nil {
		postfixReloaded, _ = steps.postfix(ctx)
	}

	if dovecotReloaded && !postfixReloaded && steps.reloadPostfix != nil {
		return steps.reloadPostfix(ctx)
	}
	return nil
}

func joinNotes(prefix string, notes []string) string {
	if len(notes) == 0 {
		return ""
	}
	return prefix + ": " + strings.Join(notes, "; ")
}

func reportHardeningError(ctx context.Context, service string, err error) {
	if err == nil {
		noteOnce(ctx, service+"-error", "")
		return
	}
	if errors.Is(err, errRolledBack) {
		hardeningGaveUp[service] = true
		g.Log().Errorf(ctx, "Mail hardening: %s: %v. The original configuration is back in place; no further attempt until core restarts.", service, err)
		return
	}
	noteOnce(ctx, service+"-error", fmt.Sprintf("%s: %v", service, err))
}

// containerExec 返回在指定服务的容器里以 root 执行命令的函数。
// docker exec 读输出时不看 ctx：容器里的命令卡住的话会一直等下去，所以这里自己按 ctx 截止，
// 超时就返回错误（那条命令留在后台，结束后自行回收），不让定时任务被永久挂住。
func containerExec(dk *docker.DockerAPI, service string) execFunc {
	return withDeadline(func(ctx context.Context, argv ...string) (string, int, error) {
		res, err := dk.ExecCommandByName(ctx, service, argv, "root")
		if err != nil {
			return "", -1, err
		}
		if res == nil {
			return "", -1, errors.New("no result from container exec")
		}
		return res.Output, res.ExitCode, nil
	})
}

// withDeadline 让 run 在 ctx 结束时立即返回，不管底层调用有没有理会 ctx
func withDeadline(run execFunc) execFunc {
	type result struct {
		out  string
		code int
		err  error
	}
	return func(ctx context.Context, argv ...string) (string, int, error) {
		done := make(chan result, 1)
		go func() {
			out, code, err := run(ctx, argv...)
			done <- result{out, code, err}
		}()

		select {
		case r := <-done:
			return r.out, r.code, r.err
		case <-ctx.Done():
			return "", -1, ctx.Err()
		}
	}
}

// retryingProbe 给自检加上重试：服务刚 reload 或刚启动时，头一两次连接可能失败
func retryingProbe(probe func(ctx context.Context) error) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		var err error
		for attempt := 0; attempt < probeAttempts; attempt++ {
			if attempt > 0 {
				if serr := sleepContext(ctx, probeRetryInterval); serr != nil {
					return serr
				}
			}
			if err = probe(ctx); err == nil {
				return nil
			}
		}
		return err
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func dialProbe(ctx context.Context, addr string) (net.Conn, *bufio.Reader, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	// 应答有限，读到的数据设个上限
	return conn, bufio.NewReader(io.LimitReader(conn, 64<<10)), nil
}

// probeInternalSMTP 从 core 连内网 postfix 的 25 端口发 EHLO：必须正常应答，并且向我们宣告了 AUTH
// （Webmail 和 core 自己发信都靠它）。只握手不发信。
func probeInternalSMTP(ctx context.Context, addr string) error {
	conn, r, err := dialProbe(ctx, addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	if _, err = readSMTPReply(r, "220"); err != nil {
		return fmt.Errorf("%s greeting: %w", addr, err)
	}
	if _, err = fmt.Fprintf(conn, "EHLO %s\r\n", probeHeloName); err != nil {
		return err
	}
	lines, err := readSMTPReply(r, "250")
	if err != nil {
		return fmt.Errorf("%s EHLO: %w", addr, err)
	}
	_, _ = fmt.Fprint(conn, "QUIT\r\n")

	if !ehloOffersAuth(lines) {
		return fmt.Errorf("%s does not offer AUTH to the internal network", addr)
	}
	return nil
}

// readSMTPReply 读一个（可能多行的）SMTP 应答，要求状态码是 wantCode，返回每行状态码之后的文本
func readSMTPReply(r *bufio.Reader, wantCode string) ([]string, error) {
	var lines []string
	for i := 0; i < 100; i++ {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 || line[:3] != wantCode {
			return nil, fmt.Errorf("unexpected reply %q", line)
		}
		if len(line) == 3 {
			return append(lines, ""), nil
		}
		lines = append(lines, line[4:])
		if line[3] == ' ' {
			return lines, nil
		}
		if line[3] != '-' {
			return nil, fmt.Errorf("unexpected reply %q", line)
		}
	}
	return nil, errors.New("reply has too many lines")
}

// ehloOffersAuth 判断 EHLO 应答的关键字里有没有 AUTH
func ehloOffersAuth(lines []string) bool {
	for _, line := range lines {
		keyword := strings.ToUpper(line)
		if keyword == "AUTH" || strings.HasPrefix(keyword, "AUTH ") || strings.HasPrefix(keyword, "AUTH=") {
			return true
		}
	}
	return false
}

// probeInternalIMAP 从 core 连内网 dovecot 的 143 端口看能力列表：必须正常应答，
// 并且没有对我们禁用明文登录（Webmail 就是这样不加密连进来的）。不登录。
func probeInternalIMAP(ctx context.Context, addr string) error {
	conn, r, err := dialProbe(ctx, addr)
	if err != nil {
		return err
	}
	defer conn.Close()

	greeting, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("%s greeting: %w", addr, err)
	}
	if !strings.HasPrefix(greeting, "* OK") {
		return fmt.Errorf("%s greeting: unexpected reply %q", addr, strings.TrimSpace(greeting))
	}

	if _, err = fmt.Fprint(conn, "a1 CAPABILITY\r\n"); err != nil {
		return err
	}
	capabilities := greeting
	done := false
	for i := 0; i < 20 && !done; i++ {
		line, rerr := r.ReadString('\n')
		if rerr != nil {
			return fmt.Errorf("%s CAPABILITY: %w", addr, rerr)
		}
		capabilities += line
		if strings.HasPrefix(line, "a1 ") {
			if !strings.HasPrefix(line, "a1 OK") {
				return fmt.Errorf("%s CAPABILITY: unexpected reply %q", addr, strings.TrimSpace(line))
			}
			done = true
		}
	}
	if !done {
		return fmt.Errorf("%s CAPABILITY: no tagged reply", addr)
	}
	_, _ = fmt.Fprint(conn, "a2 LOGOUT\r\n")

	if imapLoginDisabled(capabilities) {
		return fmt.Errorf("%s refuses plaintext logins from the internal network", addr)
	}
	return nil
}

// imapLoginDisabled 判断 IMAP 能力列表里有没有 LOGINDISABLED
func imapLoginDisabled(capabilities string) bool {
	return strings.Contains(strings.ToUpper(capabilities), "LOGINDISABLED")
}
