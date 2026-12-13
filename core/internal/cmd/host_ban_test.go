package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"testing"

	docker "billionmail-core/internal/service/dockerapi"

	"github.com/gogf/gf/v2/os/gcmd"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseHostBanArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want hostBanRequest
	}{
		{"add IPv4", []string{"add", "203.0.113.7"}, hostBanRequest{action: hostBanAdd, ip: netip.MustParseAddr("203.0.113.7")}},
		{"del IPv4", []string{"del", "62.60.134.103"}, hostBanRequest{action: hostBanDel, ip: netip.MustParseAddr("62.60.134.103")}},
		{"flush", []string{"flush"}, hostBanRequest{action: hostBanFlush}},
		{"IPv4 映射的 IPv6 还原成 IPv4", []string{"add", "::ffff:198.51.100.9"}, hostBanRequest{action: hostBanAdd, ip: netip.MustParseAddr("198.51.100.9")}},
	}
	for _, tc := range cases {
		got, err := parseHostBanArgs(tc.args)
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.want, got, tc.name)
	}
}

func TestParseHostBanArgsSkipsIPv6(t *testing.T) {
	for _, args := range [][]string{
		{"add", "2001:db8::1"},
		{"del", "2001:db8::1"},
		{"add", "::1"},
		{"add", "fe80::1"},
	} {
		got, err := parseHostBanArgs(args)
		require.NoError(t, err, "IPv6 不处理但不能报错，否则 fail2ban 会记动作失败：%v", args)
		assert.Contains(t, got.skip, "IPv6", args)
		assert.False(t, got.ip.IsValid(), "跳过时不能带出地址：%v", args)
	}
}

func TestParseHostBanArgsSkipsPrivateAddresses(t *testing.T) {
	for _, args := range [][]string{
		{"add", "10.0.0.5"},
		{"del", "172.16.9.1"},
		{"add", "192.168.1.20"},
		{"add", "169.254.10.1"},
		{"add", "::ffff:10.0.0.5"},
	} {
		got, err := parseHostBanArgs(args)
		require.NoError(t, err, "%v", args)
		assert.Contains(t, got.skip, "内网", args)
		assert.False(t, got.ip.IsValid(), "跳过时不能带出地址：%v", args)
	}

	// 紧挨着私有网段的公网地址照常处理
	for _, ip := range []string{"172.15.255.255", "172.32.0.1", "11.0.0.1", "192.169.0.1", "100.64.0.1"} {
		got, err := parseHostBanArgs([]string{"add", ip})
		require.NoError(t, err, ip)
		assert.Empty(t, got.skip, ip)
		assert.Equal(t, netip.MustParseAddr(ip), got.ip)
	}
}

// withLocalPrefixes 在测试期间替换“本容器直连的网段”
func withLocalPrefixes(t *testing.T, cidrs ...string) {
	old := hostBanLocalPrefixes
	t.Cleanup(func() { hostBanLocalPrefixes = old })

	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		prefixes = append(prefixes, netip.MustParsePrefix(c))
	}
	hostBanLocalPrefixes = func() []netip.Prefix { return prefixes }
}

// 同一个网桥上容器之间的流量也经过 DOCKER-USER：封了 Docker 内网的地址，Webmail 就连不上 postfix / dovecot 了。
// 默认的 Docker 网段 172.66.1.0/24 不是私网地址，必须按本容器实际所在的网段判断。
func TestRunHostBanSkipsDockerNetworkWithoutDocker(t *testing.T) {
	withLocalPrefixes(t, "172.66.1.0/24")

	for _, args := range [][]string{
		{"add", "172.66.1.8"},
		{"add", "172.66.1.1"},
		{"del", "172.66.1.8"},
		{"add", "::ffff:172.66.1.8"},
	} {
		fake := &fakeHostRunner{}
		run := runHostBanWith(args, fake, nil)

		assert.Equal(t, 0, run.code, "%v", args)
		assert.Contains(t, run.stdout, "内网", "%v", args)
		assert.Zero(t, run.connects, "%v", args)
		assert.Empty(t, fake.calls, "%v", args)
	}

	// 网段之外的地址照常封
	fake := &fakeHostRunner{result: &docker.HostCommandResult{ExitCode: 0}}
	run := runHostBanWith([]string{"add", "172.66.2.8"}, fake, nil)
	assert.Equal(t, 0, run.code, run.stderr)
	assert.Len(t, fake.calls, 1)
}

func TestHostBanLocalPrefixes(t *testing.T) {
	// 真实网卡：不含回环，都是规整的 IPv4 网段
	for _, p := range hostBanLocalPrefixes() {
		assert.True(t, p.Addr().Is4(), p.String())
		assert.False(t, p.Addr().IsLoopback(), p.String())
		assert.Equal(t, p.Masked(), p, p.String())
	}

	assert.True(t, inAnyPrefix(netip.MustParseAddr("172.66.1.8"), []netip.Prefix{netip.MustParsePrefix("172.66.1.0/24")}))
	assert.False(t, inAnyPrefix(netip.MustParseAddr("172.66.2.8"), []netip.Prefix{netip.MustParsePrefix("172.66.1.0/24")}))
	assert.False(t, inAnyPrefix(netip.MustParseAddr("172.66.1.8"), nil))
}

func TestParseHostBanArgsRejectsInvalidInput(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{},
		{"add"},
		{"del"},
		{"add", "203.0.113.7", "198.51.100.9"},
		{"flush", "203.0.113.7"},
		{"ban", "203.0.113.7"},
		{"ADD", "203.0.113.7"},
		{"add", ""},
		{"add", "1.2.3"},
		{"add", "256.1.1.1"},
		{"add", "01.2.3.4"},
		{"add", "203.0.113.7/32"},
		{"add", " 203.0.113.7"},
		{"add", "203.0.113.7 "},
		{"add", "203.0.113.7\n"},
		{"add", "203.0.113.7;reboot"},
		{"add", "203.0.113.7 -j ACCEPT"},
		{"add", "$(reboot)"},
		{"add", "`id`"},
		{"add", "mail.example.com"},
		{"add", "fe80::1%eth0"},
		// 特殊地址不可能是爆破来源，宁可报错也不往宿主机写规则
		{"add", "0.0.0.0"},
		{"add", "127.0.0.1"},
		{"del", "224.0.0.1"},
		{"add", "255.255.255.255"},
	} {
		_, err := parseHostBanArgs(args)
		assert.Error(t, err, "%q", args)
	}
}

const hostBanScriptPrefix = "PATH=/usr/sbin:/sbin:/usr/bin:/bin\n" +
	"export PATH\n" +
	"iptables -w -N BILLIONMAIL-F2B 2>/dev/null\n" +
	"iptables -w -S BILLIONMAIL-F2B >/dev/null || exit 1\n" +
	"iptables -w -C DOCKER-USER -j BILLIONMAIL-F2B 2>/dev/null || iptables -w -I DOCKER-USER -j BILLIONMAIL-F2B || exit 1\n"

const hostBanTestRule = "BILLIONMAIL-F2B -s 203.0.113.7/32 -p tcp -m multiport --dports 25,465,587,110,143,993,995 -j DROP"

func TestHostBanScript(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.7")
	cases := []struct {
		req  hostBanRequest
		want string
	}{
		{
			hostBanRequest{action: hostBanAdd, ip: ip},
			hostBanScriptPrefix +
				"iptables -w -C " + hostBanTestRule + " 2>/dev/null || iptables -w -I " + hostBanTestRule + " || exit 1\n" +
				"exit 0\n",
		},
		{
			hostBanRequest{action: hostBanDel, ip: ip},
			hostBanScriptPrefix +
				"i=0\n" +
				"while [ \"$i\" -lt 100 ] && iptables -w -D " + hostBanTestRule + " 2>/dev/null; do\n" +
				"\ti=$((i+1))\n" +
				"done\n" +
				"exit 0\n",
		},
		{
			hostBanRequest{action: hostBanFlush},
			hostBanScriptPrefix +
				"iptables -w -F BILLIONMAIL-F2B || exit 1\n" +
				"exit 0\n",
		},
	}
	for _, tc := range cases {
		got, err := hostBanScript(tc.req)
		require.NoError(t, err, tc.req.String())
		assert.Equal(t, tc.want, got, tc.req.String())
		assertEveryIptablesWaits(t, got)
	}
}

// assertEveryIptablesWaits 检查脚本里每一次 iptables 调用都带 -w（等 xtables 锁，避免和 Docker 自己改规则时冲突失败）
func assertEveryIptablesWaits(t *testing.T, script string) {
	t.Helper()
	fields := strings.Fields(script)
	calls := 0
	for i, f := range fields {
		if f != "iptables" {
			continue
		}
		calls++
		if assert.Less(t, i+1, len(fields)) {
			assert.Equal(t, "-w", fields[i+1], "第 %d 次 iptables 调用没有带 -w", calls)
		}
	}
	assert.Positive(t, calls)
}

func TestHostBanScriptRejectsUnvalidatedRequest(t *testing.T) {
	for _, req := range []hostBanRequest{
		{action: hostBanAdd},
		{action: hostBanDel},
		{action: hostBanAdd, ip: netip.MustParseAddr("2001:db8::1")},
		{action: "reboot", ip: netip.MustParseAddr("203.0.113.7")},
		{},
	} {
		_, err := hostBanScript(req)
		assert.Error(t, err, "%+v", req)
	}
}

func TestHostBanArgv(t *testing.T) {
	assert.Equal(t,
		[]string{"chroot", "/host_root", "/bin/sh", "-c", "exit 0\n"},
		hostBanArgv("exit 0\n"))
}

// dockerFrame 按 docker 非 TTY 日志流的格式给一段输出加 8 字节帧头
func dockerFrame(stream byte, payload string) string {
	head := make([]byte, 8)
	head[0] = stream
	binary.BigEndian.PutUint32(head[4:], uint32(len(payload)))
	return string(head) + payload
}

func TestCleanHostOutput(t *testing.T) {
	// ExecHostCommand 直接拷贝 ContainerLogs 的字节流再 TrimSpace，帧头还在，最后一帧的换行也被裁掉了
	raw := strings.TrimSpace(dockerFrame(2, "iptables: No chain/target/match by that name.\n") + dockerFrame(1, "done\n"))
	assert.Equal(t, "iptables: No chain/target/match by that name.\ndone", cleanHostOutput(raw))

	assert.Equal(t, "plain text", cleanHostOutput("plain text"), "不是帧格式时原样保留")
	assert.Equal(t, "", cleanHostOutput(""))
	// 帧头声明的长度超过剩余字节时取到末尾为止，不能越界
	assert.Equal(t, "abc", cleanHostOutput(dockerFrame(1, strings.Repeat("x", 100))[:8]+"abc"))
}

// fakeHostRunner 模拟在宿主机上执行命令，记录调用
type fakeHostRunner struct {
	calls       [][]string
	hasDeadline bool
	result      *docker.HostCommandResult
	err         error
}

func (f *fakeHostRunner) ExecHostCommand(ctx context.Context, cmd []string) (*docker.HostCommandResult, error) {
	f.calls = append(f.calls, cmd)
	_, f.hasDeadline = ctx.Deadline()
	return f.result, f.err
}

type hostBanRun struct {
	code           int
	stdout, stderr string
	connects       int
	closed         bool
}

func runHostBanWith(args []string, fake *fakeHostRunner, connectErr error) hostBanRun {
	var run hostBanRun
	var stdout, stderr bytes.Buffer
	connect := func() (hostCommandRunner, func(), error) {
		run.connects++
		if connectErr != nil {
			return nil, nil, connectErr
		}
		return fake, func() { run.closed = true }, nil
	}
	run.code = runHostBan(context.Background(), args, connect, &stdout, &stderr)
	run.stdout, run.stderr = stdout.String(), stderr.String()
	return run
}

func TestRunHostBanAdd(t *testing.T) {
	fake := &fakeHostRunner{result: &docker.HostCommandResult{ExitCode: 0}}
	run := runHostBanWith([]string{"add", "203.0.113.7"}, fake, nil)

	assert.Equal(t, 0, run.code, run.stderr)
	require.Len(t, fake.calls, 1)
	want, err := hostBanScript(hostBanRequest{action: hostBanAdd, ip: netip.MustParseAddr("203.0.113.7")})
	require.NoError(t, err)
	assert.Equal(t, hostBanArgv(want), fake.calls[0])
	assert.True(t, fake.hasDeadline, "在宿主机执行要有超时，不能让 fail2ban 的动作一直挂着")
	assert.True(t, run.closed, "Docker 客户端要关闭")
	assert.Contains(t, run.stdout, "203.0.113.7")
}

func TestRunHostBanSkipsIPv6WithoutDocker(t *testing.T) {
	fake := &fakeHostRunner{}
	run := runHostBanWith([]string{"add", "2001:db8::1"}, fake, nil)

	assert.Equal(t, 0, run.code)
	assert.Contains(t, run.stdout, "IPv6")
	assert.Equal(t, 1, strings.Count(strings.TrimSpace(run.stdout), "\n")+1, "只输出一行说明")
	assert.Zero(t, run.connects, "IPv6 不处理，不该连 Docker")
	assert.Empty(t, fake.calls)
}

func TestRunHostBanRejectsBadArgsWithoutDocker(t *testing.T) {
	for _, args := range [][]string{nil, {"add", "203.0.113.7;reboot"}, {"flush", "x"}, {"ban", "203.0.113.7"}} {
		fake := &fakeHostRunner{}
		run := runHostBanWith(args, fake, nil)

		assert.Equal(t, 2, run.code, "%q", args)
		assert.NotEmpty(t, run.stderr, "要打印原因：%q", args)
		assert.Contains(t, run.stderr, hostBanUsage)
		assert.Zero(t, run.connects, "%q", args)
		assert.Empty(t, fake.calls, "%q", args)
	}
}

func TestRunHostBanFailures(t *testing.T) {
	t.Run("连不上 Docker", func(t *testing.T) {
		run := runHostBanWith([]string{"flush"}, &fakeHostRunner{}, errors.New("cannot connect to docker daemon"))
		assert.Equal(t, 1, run.code)
		assert.Contains(t, run.stderr, "cannot connect to docker daemon")
	})

	t.Run("临时容器执行出错", func(t *testing.T) {
		fake := &fakeHostRunner{err: errors.New("failed to start temporary container")}
		run := runHostBanWith([]string{"del", "203.0.113.7"}, fake, nil)
		assert.Equal(t, 1, run.code)
		assert.Contains(t, run.stderr, "failed to start temporary container")
		assert.True(t, run.closed)
	})

	t.Run("没有结果也没有错误", func(t *testing.T) {
		run := runHostBanWith([]string{"flush"}, &fakeHostRunner{}, nil)
		assert.Equal(t, 1, run.code)
		assert.NotEmpty(t, run.stderr)
	})

	t.Run("iptables 退出码非 0", func(t *testing.T) {
		out := strings.TrimSpace(dockerFrame(2, "iptables: No chain/target/match by that name.\n"))
		fake := &fakeHostRunner{result: &docker.HostCommandResult{ExitCode: 1, Output: out}}
		run := runHostBanWith([]string{"add", "203.0.113.7"}, fake, nil)
		assert.Equal(t, 1, run.code)
		assert.Contains(t, run.stderr, "iptables: No chain/target/match by that name.")
		assert.NotContains(t, run.stderr, "\x02\x00\x00\x00", "docker 日志帧头要去掉")
	})
}

func TestHostBanCommandRegisteredOnMain(t *testing.T) {
	var help bytes.Buffer
	Main.PrintTo(&help)
	assert.Contains(t, help.String(), "host-ban")
}

// 用一个模拟 Main 的根命令走一遍 gcmd 的分发：运行 host-ban 时只执行子命令，
// 根命令的 Func（Main 里是初始化数据库、启动 HTTP 服务）不能被执行。
func TestHostBanCommandDispatch(t *testing.T) {
	for _, tc := range []struct {
		argv []string
		want []string
	}{
		{[]string{"/opt/billionmail/core/billionmail", "host-ban", "add", "203.0.113.7"}, []string{"add", "203.0.113.7"}},
		{[]string{"/opt/billionmail/core/billionmail", "host-ban", "del", "2001:db8::1"}, []string{"del", "2001:db8::1"}},
		{[]string{"/opt/billionmail/core/billionmail", "host-ban", "flush"}, []string{"flush"}},
		{[]string{"/opt/billionmail/core/billionmail", "host-ban"}, []string{}},
	} {
		root := gcmd.Command{
			Name: "billionmail",
			Func: func(ctx context.Context, parser *gcmd.Parser) error {
				t.Errorf("运行 %q 时执行了根命令", tc.argv)
				return nil
			},
		}
		var got []string
		called := false
		sub := hostBanCommand
		sub.Func = func(ctx context.Context, parser *gcmd.Parser) error {
			called = true
			got = hostBanCommandArgs(ctx, parser)
			return nil
		}
		require.NoError(t, root.AddCommand(&sub))

		_, err := root.RunWithSpecificArgs(context.Background(), tc.argv)
		require.NoError(t, err, "%q", tc.argv)
		assert.True(t, called, "%q", tc.argv)
		assert.Equal(t, tc.want, got, "%q", tc.argv)
	}
}
