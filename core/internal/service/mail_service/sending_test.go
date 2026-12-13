package mail_service

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeSMTPRecorder 记录假 SMTP 服务端收到的命令
type fakeSMTPRecorder struct {
	mu       sync.Mutex
	commands []string
	authTLS  []bool // 每次收到 AUTH 时连接是否已加密
	messages int
}

func (r *fakeSMTPRecorder) snapshot() (commands []string, authTLS []bool, messages int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.commands...), append([]bool(nil), r.authTLS...), r.messages
}

// startFakeSMTPServer 启动一个最小的 SMTP 服务端；tlsConfig 非空时在 EHLO 里通告 STARTTLS
func startFakeSMTPServer(t *testing.T, tlsConfig *tls.Config) (string, *fakeSMTPRecorder) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	rec := &fakeSMTPRecorder{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSMTP(conn, tlsConfig, rec)
		}
	}()

	return ln.Addr().String(), rec
}

func serveFakeSMTP(conn net.Conn, tlsConfig *tls.Config, rec *fakeSMTPRecorder) {
	defer func() { _ = conn.Close() }()

	isTLS := false
	reader := bufio.NewReader(conn)
	reply := func(s string) { _, _ = io.WriteString(conn, s) }

	reply("220 fake.example.com ESMTP\r\n")
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		verb := strings.ToUpper(strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 2)[0])

		rec.mu.Lock()
		rec.commands = append(rec.commands, verb)
		rec.mu.Unlock()

		switch verb {
		case "EHLO":
			if tlsConfig != nil && !isTLS {
				reply("250-fake.example.com\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n")
			} else {
				reply("250-fake.example.com\r\n250 AUTH PLAIN LOGIN\r\n")
			}
		case "STARTTLS":
			if tlsConfig == nil {
				reply("502 5.5.1 Error: command not implemented\r\n")
				continue
			}
			reply("220 2.0.0 Ready to start TLS\r\n")
			tlsConn := tls.Server(conn, tlsConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			reader = bufio.NewReader(conn)
			isTLS = true
		case "AUTH":
			rec.mu.Lock()
			rec.authTLS = append(rec.authTLS, isTLS)
			rec.mu.Unlock()
			reply("235 2.7.0 Authentication successful\r\n")
		case "DATA":
			reply("354 End data with <CR><LF>.<CR><LF>\r\n")
			for {
				l, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
			}
			rec.mu.Lock()
			rec.messages++
			rec.mu.Unlock()
			reply("250 2.0.0 Ok: queued\r\n")
		case "QUIT":
			reply("221 2.0.0 Bye\r\n")
			return
		default:
			reply("250 2.0.0 Ok\r\n")
		}
	}
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "smtp.example.com"},
		DNSNames:     []string{"smtp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// shortenHandshakeTimeout 缩短握手期限，测试结束后恢复
func shortenHandshakeTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := smtpHandshakeTimeout
	smtpHandshakeTimeout = d
	t.Cleanup(func() { smtpHandshakeTimeout = old })
}

func splitHostPort(t *testing.T, addr string) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	return host, port
}

func TestIsLocalSMTPHost(t *testing.T) {
	for _, h := range []string{"postfix", "POSTFIX", "localhost", "127.0.0.1", "127.0.0.53", "::1"} {
		assert.True(t, isLocalSMTPHost(h), "%q should be local", h)
	}
	for _, h := range []string{"smtp.gmail.com", "postfix.example.com", "203.0.113.10", "10.0.0.5", "::ffff:203.0.113.10", ""} {
		assert.False(t, isLocalSMTPHost(h), "%q should not be local", h)
	}
}

func TestCustomAuthRefusesPlaintextToRemoteHost(t *testing.T) {
	a := &customAuth{Username: "user@example.com", Password: "secret"}

	_, _, err := a.Start(&smtp.ServerInfo{Name: "smtp.example.com", TLS: false})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unencrypted")
	assert.NotContains(t, err.Error(), "secret")

	mech, resp, err := a.Start(&smtp.ServerInfo{Name: "smtp.example.com", TLS: true})
	require.NoError(t, err)
	assert.Equal(t, "PLAIN", mech)
	assert.Equal(t, "\x00user@example.com\x00secret", string(resp))

	// core 默认通过 compose 内部的 postfix:25 发信，流量不出 docker 网络，保留原有行为
	for _, local := range []string{"postfix", "localhost", "127.0.0.1"} {
		_, _, err = a.Start(&smtp.ServerInfo{Name: local, TLS: false})
		assert.NoError(t, err, "plaintext auth to %q should be allowed", local)
	}
}

func TestConnectTimesOutWhenServerNeverGreets(t *testing.T) {
	shortenHandshakeTimeout(t, 300*time.Millisecond)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	var mu sync.Mutex
	var accepted []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range accepted {
			_ = c.Close()
		}
	})
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			// 只建连、从不发问候
			mu.Lock()
			accepted = append(accepted, conn)
			mu.Unlock()
		}
	}()

	host, port := splitHostPort(t, ln.Addr().String())
	sender := &EmailSender{Host: host, Port: port}

	done := make(chan error, 1)
	go func() { done <- sender.Connect() }()

	select {
	case err := <-done:
		assert.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Connect hung on a server that never sends the greeting")
	}
}

func TestConnectWithoutCredentialsSkipsAuth(t *testing.T) {
	addr, rec := startFakeSMTPServer(t, nil)
	host, port := splitHostPort(t, addr)

	sender := &EmailSender{Host: host, Port: port}
	require.NoError(t, sender.Connect())
	sender.Close()

	commands, authTLS, _ := rec.snapshot()
	assert.Contains(t, commands, "EHLO")
	assert.Empty(t, authTLS, "no AUTH should be sent without credentials")
}

// 握手期限只约束建连阶段，复用的长连接过了期限仍要能正常发信
func TestConnectionUsableAfterHandshakeDeadline(t *testing.T) {
	shortenHandshakeTimeout(t, 300*time.Millisecond)
	addr, rec := startFakeSMTPServer(t, nil)
	host, port := splitHostPort(t, addr)

	sender := &EmailSender{Host: host, Port: port, Email: "from@example.com"}
	require.NoError(t, sender.Connect())
	defer sender.Close()

	time.Sleep(600 * time.Millisecond)

	msg := NewMessage("subject", "<p>body</p>")
	require.NoError(t, sender.Send(msg, []string{"to@example.com"}))

	commands, _, messages := rec.snapshot()
	assert.Equal(t, 1, messages)
	// Send 失败会自动重连，只看投递结果发现不了期限没清除；每条连接只有一次 EHLO，借此确认没有重连
	ehlo := 0
	for _, c := range commands {
		if c == "EHLO" {
			ehlo++
		}
	}
	assert.Equal(t, 1, ehlo, "the original connection should be reused without reconnecting")
}

// dialFakeClient 直接连假服务端并以 serverName 建立 smtp.Client，用于测试 25 端口的会话逻辑
func dialFakeClient(t *testing.T, addr, serverName string) *smtp.Client {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	require.NoError(t, err)
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
	client, err := smtp.NewClient(conn, serverName)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestPort25RemoteUpgradesToTLSBeforeAuth(t *testing.T) {
	addr, rec := startFakeSMTPServer(t, selfSignedTLSConfig(t))
	client := dialFakeClient(t, addr, "smtp.example.com")

	sender := &EmailSender{Host: "smtp.example.com", Port: "25", UserName: "user@example.com", Password: "secret"}
	require.NoError(t, sender.startPlainSession(client))

	commands, authTLS, _ := rec.snapshot()
	assert.Contains(t, commands, "STARTTLS")
	assert.Equal(t, []bool{true}, authTLS, "AUTH must only be sent after STARTTLS")
}

func TestPort25RemoteWithoutSTARTTLSRefusesAuth(t *testing.T) {
	addr, rec := startFakeSMTPServer(t, nil)
	client := dialFakeClient(t, addr, "smtp.example.com")

	sender := &EmailSender{Host: "smtp.example.com", Port: "25", UserName: "user@example.com", Password: "secret"}
	err := sender.startPlainSession(client)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unencrypted")

	_, authTLS, _ := rec.snapshot()
	assert.Empty(t, authTLS, "credentials must not be sent over plaintext")
}

// core 发信默认走 postfix:25，这条路径的行为（明文 AUTH PLAIN、不做 STARTTLS）必须保持不变
func TestPort25LocalPostfixKeepsPlainAuth(t *testing.T) {
	addr, rec := startFakeSMTPServer(t, selfSignedTLSConfig(t))
	client := dialFakeClient(t, addr, "postfix")

	sender := &EmailSender{Host: "postfix", Port: "25", UserName: "user@example.com", Password: "secret"}
	require.NoError(t, sender.startPlainSession(client))

	commands, authTLS, _ := rec.snapshot()
	assert.NotContains(t, commands, "STARTTLS")
	assert.Equal(t, []bool{false}, authTLS)
}
