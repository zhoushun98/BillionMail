package cmd

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	docker "billionmail-core/internal/service/dockerapi"

	"github.com/gogf/gf/v2/os/gcmd"
)

// host-ban 子命令供 fail2ban 的 billionmail-hostban 动作调用（conf/core/fail2ban_init/action.d），
// 在宿主机 iptables 的 DOCKER-USER 链里封禁/解封来源 IP 对邮件端口的访问：
//
//	billionmail host-ban add <ip> | del <ip> | flush
//
// fail2ban 跑在 core 容器里，容器内的 iptables 只作用于 core 自己的网络命名空间，
// 拦不到发往 postfix/dovecot 容器的流量；这些包在宿主机 FORWARD/DOCKER-USER 阶段
// 已经做过 DNAT，所以规则匹配的是容器端口。

const (
	hostBanUsage = "billionmail host-ban add <ip> | del <ip> | flush"

	// hostBanChain 是封禁专用链，DOCKER-USER 里只放一条跳转到它的规则
	hostBanChain       = "BILLIONMAIL-F2B"
	hostBanParentChain = "DOCKER-USER"
	// hostBanPorts 是邮件服务的容器端口：SMTP、SMTPS、Submission、POP3、IMAP、IMAPS、POP3S
	hostBanPorts = "25,465,587,110,143,993,995"

	// hostBanTimeout 比 fail2ban 动作的默认超时（60 秒）短，超时时由本命令报出明确的原因
	hostBanTimeout = 50 * time.Second
	// hostBanMaxDeletes 是 del 循环删除同一条规则的次数上限，防止意外情况下死循环
	hostBanMaxDeletes = 100
)

type hostBanAction string

const (
	hostBanAdd   hostBanAction = "add"
	hostBanDel   hostBanAction = "del"
	hostBanFlush hostBanAction = "flush"
)

// hostBanRequest 是解析、校验之后的一次 host-ban 调用
type hostBanRequest struct {
	action hostBanAction
	ip     netip.Addr // add/del 时为校验过的公网 IPv4
	skip   string     // 非空表示不处理（IPv6、内网地址），打印这条说明后以 0 退出
}

func (r hostBanRequest) String() string {
	if r.ip.IsValid() {
		return string(r.action) + " " + r.ip.String()
	}
	return string(r.action)
}

var hostBanCommand = gcmd.Command{
	Name:  "host-ban",
	Usage: hostBanUsage,
	Brief: "在宿主机 DOCKER-USER 链封禁/解封来源 IP 对邮件端口的访问（供 fail2ban 调用）",
	// 声明了位置参数，gcmd 才会把 host-ban 后面的参数交给本命令，而不是当成下一级子命令去找
	Arguments: []gcmd.Argument{
		{Name: "action", IsArg: true, Brief: "add / del / flush"},
		{Name: "ip", IsArg: true, Brief: "IPv4 地址，add / del 时必填；IPv6 直接跳过"},
	},
	Func: func(ctx context.Context, parser *gcmd.Parser) error {
		code := runHostBan(ctx, hostBanCommandArgs(ctx, parser), newDockerHostRunner, os.Stdout, os.Stderr)
		if code != 0 {
			// 退出码和输出由 runHostBan 决定；返回 error 的话 gcmd 会把它打成 FATAL 日志
			os.Exit(code)
		}
		return nil
	},
}

// 注册到 Main。gcmd 匹配到子命令时只执行子命令自己的 Func，
// 不会进入 Main.Func（初始化数据库/Redis、启动定时任务和 HTTP 服务）。
func init() {
	if err := Main.AddCommand(&hostBanCommand); err != nil {
		panic(err)
	}
}

// hostBanCommandArgs 取 "host-ban" 之后的位置参数。gcmd 匹配到子命令时，会把这些参数
// 在 parser.GetArgAll()（含程序名和子命令名）里的起始下标放进 ctx 的 CtxKeyArgumentsIndex。
func hostBanCommandArgs(ctx context.Context, parser *gcmd.Parser) []string {
	all := parser.GetArgAll()
	idx, ok := ctx.Value(gcmd.CtxKeyArgumentsIndex).(int)
	if !ok || idx < 0 || idx > len(all) {
		return nil
	}
	return all[idx:]
}

// parseHostBanArgs 严格解析 host-ban 后面的参数：add/del 必须且只能带一个 IP，flush 不带参数
func parseHostBanArgs(args []string) (hostBanRequest, error) {
	if len(args) == 0 {
		return hostBanRequest{}, errors.New("缺少操作")
	}

	switch action := hostBanAction(args[0]); action {
	case hostBanFlush:
		if len(args) != 1 {
			return hostBanRequest{}, errors.New("flush 不接受参数")
		}
		return hostBanRequest{action: action}, nil
	case hostBanAdd, hostBanDel:
		if len(args) != 2 {
			return hostBanRequest{}, fmt.Errorf("%s 需要且只需要一个 IP 参数", action)
		}
		ip, skip, err := parseHostBanIP(args[1])
		if err != nil {
			return hostBanRequest{}, err
		}
		return hostBanRequest{action: action, ip: ip, skip: skip}, nil
	default:
		return hostBanRequest{}, fmt.Errorf("未知操作 %q", args[0])
	}
}

// parseHostBanIP 用 netip 严格校验单个地址：不接受 CIDR、主机名、前导零、首尾空白、带 zone 的地址。
// IPv4 映射的 IPv6（::ffff:a.b.c.d）还原成 IPv4；其余 IPv6 和内网地址返回跳过说明（不封，但也不算失败，
// 否则 fail2ban 会把这次动作记成出错）。
func parseHostBanIP(s string) (ip netip.Addr, skip string, err error) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, "", fmt.Errorf("非法 IP 地址 %q", s)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, "", fmt.Errorf("不接受带 zone 的地址 %q", s)
	}

	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Addr{}, fmt.Sprintf("host-ban：%s 是 IPv6 地址，宿主机封禁只处理 IPv4，已跳过", addr), nil
	}
	// 这些地址不可能是爆破来源，宁可报错也不往宿主机写规则
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() || addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, "", fmt.Errorf("拒绝处理特殊地址 %s", addr)
	}
	// 私网地址不封（下面 runHostBan 还会按本容器所在的网段再判断一次）
	if addr.IsPrivate() || addr.IsLinkLocalUnicast() {
		return netip.Addr{}, hostBanInternalSkip(addr), nil
	}
	return addr, "", nil
}

func hostBanInternalSkip(addr netip.Addr) string {
	return fmt.Sprintf("host-ban：%s 是内网地址，不做封禁，已跳过", addr)
}

// hostBanLocalPrefixes 返回本容器直连的网段（也就是 Docker 内网），测试里可以替换。
//
// 同一个网桥上容器之间的流量也经过宿主机的 DOCKER-USER：封了 Webmail 容器的地址，它就连不上
// postfix / dovecot 了。Docker 网段不一定是私网地址（默认的 172.66.1.0/24 就不是），
// 所以不能只靠 IsPrivate，要按实际网卡判断。fail2ban 的 ignoreip 已经排除了这个网段，这里再兜一层。
var hostBanLocalPrefixes = func() []netip.Prefix {
	ifaceAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}

	var out []netip.Prefix
	for _, a := range ifaceAddrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		ones, bits := ipNet.Mask.Size()
		if !addr.Is4() || addr.IsLoopback() || bits != 32 {
			continue
		}
		out = append(out, netip.PrefixFrom(addr, ones).Masked())
	}
	return out
}

func inAnyPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// hostBanScript 生成在宿主机 /bin/sh 里执行的脚本。脚本只由常量和 netip 规范化后的 IPv4
// （只含数字和点）拼成，调用方传入的原始字符串不会进入脚本，没有注入面。
func hostBanScript(req hostBanRequest) (string, error) {
	var b strings.Builder
	b.WriteString("PATH=/usr/sbin:/sbin:/usr/bin:/bin\n")
	b.WriteString("export PATH\n")
	// 确保链存在：链已存在时 -N 会失败（忽略），随后用 -S 确认链确实在，并发创建也不会误报
	b.WriteString("iptables -w -N " + hostBanChain + " 2>/dev/null\n")
	b.WriteString("iptables -w -S " + hostBanChain + " >/dev/null || exit 1\n")
	// DOCKER-USER 里没有跳转就插到最前面
	jump := hostBanParentChain + " -j " + hostBanChain
	b.WriteString("iptables -w -C " + jump + " 2>/dev/null || iptables -w -I " + jump + " || exit 1\n")

	switch req.action {
	case hostBanAdd, hostBanDel:
		if !req.ip.Is4() {
			return "", fmt.Errorf("%s 需要校验过的 IPv4 地址", req.action)
		}
		rule := hostBanChain + " -s " + req.ip.String() + "/32 -p tcp -m multiport --dports " + hostBanPorts + " -j DROP"
		if req.action == hostBanAdd {
			b.WriteString("iptables -w -C " + rule + " 2>/dev/null || iptables -w -I " + rule + " || exit 1\n")
		} else {
			// 同一条规则可能因并发或手工操作重复，一直删到 -D 失败（已不存在）为止
			fmt.Fprintf(&b, "i=0\nwhile [ \"$i\" -lt %d ] && iptables -w -D %s 2>/dev/null; do\n\ti=$((i+1))\ndone\n", hostBanMaxDeletes, rule)
		}
	case hostBanFlush:
		b.WriteString("iptables -w -F " + hostBanChain + " || exit 1\n")
	default:
		return "", fmt.Errorf("未知操作 %q", req.action)
	}

	b.WriteString("exit 0\n")
	return b.String(), nil
}

// hostBanArgv 是交给 ExecHostCommand 的命令：在挂载了宿主机根目录的特权临时容器里 chroot 进宿主机执行脚本
func hostBanArgv(script string) []string {
	return []string{"chroot", "/host_root", "/bin/sh", "-c", script}
}

// hostCommandRunner 在宿主机上执行命令（*docker.DockerAPI 实现了它），便于测试注入
type hostCommandRunner interface {
	ExecHostCommand(ctx context.Context, command []string) (*docker.HostCommandResult, error)
}

func newDockerHostRunner() (hostCommandRunner, func(), error) {
	dk, err := docker.NewDockerAPI()
	if err != nil {
		return nil, nil, err
	}
	return dk, func() { _ = dk.Close() }, nil
}

// runHostBan 执行一次 host-ban 并返回进程退出码：0 成功或按规则跳过，1 执行失败，2 参数错误。
// 参数错误、IPv6 和内网地址都在连接 Docker 之前处理掉。
func runHostBan(ctx context.Context, args []string, connect func() (hostCommandRunner, func(), error), stdout, stderr io.Writer) int {
	req, err := parseHostBanArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "host-ban：%v\n用法：%s\n", err, hostBanUsage)
		return 2
	}
	if req.skip == "" && req.ip.IsValid() && inAnyPrefix(req.ip, hostBanLocalPrefixes()) {
		req.skip = hostBanInternalSkip(req.ip)
	}
	if req.skip != "" {
		fmt.Fprintln(stdout, req.skip)
		return 0
	}

	script, err := hostBanScript(req)
	if err != nil {
		fmt.Fprintf(stderr, "host-ban %s：%v\n", req, err)
		return 1
	}

	runner, closeRunner, err := connect()
	if err != nil {
		fmt.Fprintf(stderr, "host-ban %s：连接 Docker 失败：%v\n", req, err)
		return 1
	}
	defer closeRunner()

	ctx, cancel := context.WithTimeout(ctx, hostBanTimeout)
	defer cancel()

	res, err := runner.ExecHostCommand(ctx, hostBanArgv(script))
	if err != nil {
		fmt.Fprintf(stderr, "host-ban %s：在宿主机执行失败：%v\n", req, err)
		return 1
	}
	if res == nil {
		fmt.Fprintf(stderr, "host-ban %s：在宿主机执行失败：没有拿到执行结果\n", req)
		return 1
	}
	if res.ExitCode != 0 {
		detail := cleanHostOutput(res.Output)
		if res.Error != "" {
			detail = strings.TrimSpace(detail + "\n" + res.Error)
		}
		fmt.Fprintf(stderr, "host-ban %s：宿主机 iptables 执行失败（退出码 %d）：%s\n", req, res.ExitCode, detail)
		return 1
	}

	fmt.Fprintf(stdout, "host-ban %s：完成\n", req)
	return 0
}

// cleanHostOutput 去掉 docker 日志流的帧头，只留文本。ExecHostCommand 没有用 stdcopy 解复用，
// 非 TTY 容器的日志每帧前面都有 8 字节头：[流类型(0-3) 0 0 0 长度(4 字节大端)]。
// 它还对整体做过 TrimSpace，最后一帧可能比声明的长度短。
func cleanHostOutput(s string) string {
	b := []byte(s)
	var out strings.Builder
	for len(b) > 0 {
		if len(b) < 8 || b[0] > 3 || b[1] != 0 || b[2] != 0 || b[3] != 0 {
			// 不是帧格式，剩下的原样保留
			out.Write(b)
			break
		}
		n := uint64(binary.BigEndian.Uint32(b[4:8]))
		b = b[8:]
		if n > uint64(len(b)) {
			n = uint64(len(b))
		}
		out.Write(b[:n])
		b = b[n:]
	}
	return strings.TrimSpace(out.String())
}
