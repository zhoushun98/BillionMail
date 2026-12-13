package mail_service

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMailHardeningDisabled(t *testing.T) {
	for _, v := range []string{"n", "N", "no", "No", "off", "OFF", "false", "0", " n "} {
		assert.True(t, mailHardeningDisabled(v), "%q", v)
	}
	// 没设置或其他取值都按开启处理：写错开关不能悄悄关掉加固
	for _, v := range []string{"", "y", "yes", "on", "true", "1", "disabled", "nope"} {
		assert.False(t, mailHardeningDisabled(v), "%q", v)
	}
}

// serveOnce 起一个只接一个连接的本地服务，script 决定怎么应答；返回监听地址
func serveOnce(t *testing.T, script func(conn net.Conn, r *bufio.Reader)) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		script(conn, bufio.NewReader(conn))
	}()

	return ln.Addr().String()
}

// smtpServer 模拟 postfix：问候、应答 EHLO（关键字由 keywords 给出）、应答 QUIT
func smtpServer(greeting string, keywords ...string) func(net.Conn, *bufio.Reader) {
	return func(conn net.Conn, r *bufio.Reader) {
		_, _ = conn.Write([]byte(greeting))
		line, err := r.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "EHLO ") {
			return
		}
		reply := "250-mail.example.com\r\n"
		for i, kw := range keywords {
			sep := "-"
			if i == len(keywords)-1 {
				sep = " "
			}
			reply += "250" + sep + kw + "\r\n"
		}
		_, _ = conn.Write([]byte(reply))
		if line, err = r.ReadString('\n'); err == nil && strings.HasPrefix(line, "QUIT") {
			_, _ = conn.Write([]byte("221 2.0.0 Bye\r\n"))
		}
	}
}

func TestProbeInternalSMTP(t *testing.T) {
	ctx := context.Background()
	greeting := "220 mail.example.com ESMTP Postfix\r\n"

	// 内网客户端看到的正常应答
	addr := serveOnce(t, smtpServer(greeting, "PIPELINING", "SIZE 102400000", "STARTTLS", "AUTH PLAIN LOGIN", "8BITMIME"))
	assert.NoError(t, probeInternalSMTP(ctx, addr))

	// AUTH 是最后一个关键字
	addr = serveOnce(t, smtpServer(greeting, "PIPELINING", "AUTH PLAIN LOGIN"))
	assert.NoError(t, probeInternalSMTP(ctx, addr))

	// 多行问候
	addr = serveOnce(t, smtpServer("220-mail.example.com ESMTP\r\n220 ready\r\n", "AUTH PLAIN"))
	assert.NoError(t, probeInternalSMTP(ctx, addr))

	// 没有宣告 AUTH：Webmail 和 core 自己会发不了信
	addr = serveOnce(t, smtpServer(greeting, "PIPELINING", "SIZE 102400000", "STARTTLS", "8BITMIME"))
	err := probeInternalSMTP(ctx, addr)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does not offer AUTH")

	// 名字里带 AUTH 的其他关键字不算
	addr = serveOnce(t, smtpServer(greeting, "X-AUTHORITY", "AUTHX"))
	assert.Error(t, probeInternalSMTP(ctx, addr))

	// 服务不可用
	addr = serveOnce(t, smtpServer("554 mail.example.com ESMTP not accepting connections\r\n"))
	assert.Error(t, probeInternalSMTP(ctx, addr))

	// 屏蔽表打不开时 Postfix 应答完问候、收到 EHLO 就断开
	addr = serveOnce(t, func(conn net.Conn, r *bufio.Reader) {
		_, _ = conn.Write([]byte(greeting))
		_, _ = r.ReadString('\n')
	})
	assert.Error(t, probeInternalSMTP(ctx, addr))

	// 连不上
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, lerr)
	closed := ln.Addr().String()
	require.NoError(t, ln.Close())
	assert.Error(t, probeInternalSMTP(ctx, closed))
}

// imapServer 模拟 dovecot：问候里带能力列表，再应答一次 CAPABILITY
func imapServer(capabilities string) func(net.Conn, *bufio.Reader) {
	return func(conn net.Conn, r *bufio.Reader) {
		_, _ = conn.Write([]byte("* OK [CAPABILITY " + capabilities + "] Dovecot ready.\r\n"))
		line, err := r.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "a1 CAPABILITY") {
			return
		}
		_, _ = conn.Write([]byte("* CAPABILITY " + capabilities + "\r\na1 OK Pre-login capabilities listed, post-login capabilities have more.\r\n"))
		_, _ = r.ReadString('\n')
	}
}

func TestProbeInternalIMAP(t *testing.T) {
	ctx := context.Background()

	// 受信任的内网客户端：允许明文登录
	addr := serveOnce(t, imapServer("IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN AUTH=LOGIN"))
	assert.NoError(t, probeInternalIMAP(ctx, addr))

	// 被当成外部客户端：LOGINDISABLED，Webmail 会登不上
	addr = serveOnce(t, imapServer("IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS LOGINDISABLED"))
	err := probeInternalIMAP(ctx, addr)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "refuses plaintext logins")

	// 不是 IMAP 问候
	addr = serveOnce(t, func(conn net.Conn, _ *bufio.Reader) { _, _ = conn.Write([]byte("* BYE Too many connections\r\n")) })
	assert.Error(t, probeInternalIMAP(ctx, addr))

	// CAPABILITY 没有正常应答
	addr = serveOnce(t, func(conn net.Conn, r *bufio.Reader) {
		_, _ = conn.Write([]byte("* OK Dovecot ready.\r\n"))
		_, _ = r.ReadString('\n')
		_, _ = conn.Write([]byte("a1 BAD Error in IMAP command\r\n"))
	})
	assert.Error(t, probeInternalIMAP(ctx, addr))
}

func TestReadSMTPReply(t *testing.T) {
	read := func(s string) ([]string, error) {
		return readSMTPReply(bufio.NewReader(strings.NewReader(s)), "250")
	}

	lines, err := read("250-mail.example.com\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
	require.NoError(t, err)
	assert.Equal(t, []string{"mail.example.com", "AUTH PLAIN LOGIN", "8BITMIME"}, lines)

	_, err = read("503 5.5.1 Error\r\n")
	assert.Error(t, err)
	_, err = read("250-first\r\n")
	assert.Error(t, err, "应答没结束连接就断了")
	_, err = read("250xbad\r\n")
	assert.Error(t, err)
	_, err = read(strings.Repeat("250-x\r\n", 200))
	assert.Error(t, err, "行数太多")
}

func TestEhloOffersAuth(t *testing.T) {
	assert.True(t, ehloOffersAuth([]string{"PIPELINING", "AUTH PLAIN LOGIN"}))
	assert.True(t, ehloOffersAuth([]string{"auth plain"}))
	assert.True(t, ehloOffersAuth([]string{"AUTH=PLAIN LOGIN"}))
	assert.True(t, ehloOffersAuth([]string{"AUTH"}))
	assert.False(t, ehloOffersAuth([]string{"PIPELINING", "STARTTLS"}))
	assert.False(t, ehloOffersAuth([]string{"AUTHX", "X-AUTH PLAIN"}))
	assert.False(t, ehloOffersAuth(nil))
}

// Dovecot reload 会换掉认证进程，此前连着它的 smtpd 进程下一次认证会失败一次（454）。
// 所以先 Dovecot 后 Postfix；Dovecot reload 了而 Postfix 没 reload 时要补一次 postfix reload。
func TestRunHardeningSteps(t *testing.T) {
	type outcome struct {
		order        []string
		extraReloads int
	}
	run := func(dovecotReloaded, postfixReloaded bool, withDovecot bool) outcome {
		var o outcome
		steps := hardeningSteps{
			postfix: func(context.Context) (bool, error) {
				o.order = append(o.order, "postfix")
				return postfixReloaded, nil
			},
			reloadPostfix: func(context.Context) error {
				o.extraReloads++
				return nil
			},
		}
		if withDovecot {
			steps.dovecot = func(context.Context) (bool, error) {
				o.order = append(o.order, "dovecot")
				return dovecotReloaded, nil
			}
		}
		require.NoError(t, runHardeningSteps(context.Background(), steps))
		return o
	}

	// 首次加固：两边都改了，Postfix 自己的 reload 已经换掉了 smtpd 进程
	o := run(true, true, true)
	assert.Equal(t, []string{"dovecot", "postfix"}, o.order)
	assert.Zero(t, o.extraReloads)

	// 只有 Dovecot 改了：补一次 postfix reload
	o = run(true, false, true)
	assert.Equal(t, []string{"dovecot", "postfix"}, o.order)
	assert.Equal(t, 1, o.extraReloads)

	// 都已到位、或只有 Postfix 改了：不多做 reload
	assert.Zero(t, run(false, false, true).extraReloads)
	assert.Zero(t, run(false, true, true).extraReloads)

	// 这一轮不做 Dovecot（内网未知、或之前回滚过）
	o = run(false, true, false)
	assert.Equal(t, []string{"postfix"}, o.order)
	assert.Zero(t, o.extraReloads)

	// Postfix 这一步不做时（之前回滚过），Dovecot 改了照样要补 reload；补的 reload 失败要报出来
	extra := 0
	err := runHardeningSteps(context.Background(), hardeningSteps{
		dovecot: func(context.Context) (bool, error) { return true, nil },
		reloadPostfix: func(context.Context) error {
			extra++
			return errors.New("postfix is down")
		},
	})
	require.Error(t, err)
	assert.Equal(t, 1, extra)

	// 两步自己出错不影响流程：Dovecot 回滚过（等于 reload 过），Postfix 出错没 reload，仍要补
	extra = 0
	err = runHardeningSteps(context.Background(), hardeningSteps{
		dovecot: func(context.Context) (bool, error) { return true, errRolledBack },
		postfix: func(context.Context) (bool, error) { return false, errors.New("postponed") },
		reloadPostfix: func(context.Context) error {
			extra++
			return nil
		},
	})
	require.NoError(t, err)
	assert.Equal(t, 1, extra)
}

// docker exec 卡住时不能把定时任务永久挂住：到了截止时间必须返回
func TestWithDeadline(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	hanging := withDeadline(func(context.Context, ...string) (string, int, error) {
		<-release
		return "late", 0, nil
	})

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, code, err := hanging(ctx, "postfix", "reload")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, -1, code)
	assert.Less(t, time.Since(start), 2*time.Second)

	// 正常返回时结果原样透传
	quick := withDeadline(func(_ context.Context, argv ...string) (string, int, error) {
		return strings.Join(argv, " "), 3, nil
	})
	out, code, err := quick(context.Background(), "postconf", "-P")
	require.NoError(t, err)
	assert.Equal(t, "postconf -P", out)
	assert.Equal(t, 3, code)

	// runOK 自带单条命令的超时，卡住的命令会变成一个明确的错误
	_, err = runOK(ctx, hanging, "postfix", "reload")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "postfix reload")
}

func TestRetryingProbe(t *testing.T) {
	calls := 0
	probe := retryingProbe(func(context.Context) error {
		calls++
		return nil
	})
	require.NoError(t, probe(context.Background()))
	assert.Equal(t, 1, calls, "成功就不重试")

	// 一直失败：重试到上限后返回最后的错误；取消时立即停下
	calls = 0
	ctx, cancel := context.WithCancel(context.Background())
	failing := retryingProbe(func(context.Context) error {
		calls++
		cancel()
		return errors.New("still down")
	})
	err := failing(ctx)
	require.Error(t, err)
	assert.Equal(t, 1, calls, "调用方取消后不再等待重试")
}
