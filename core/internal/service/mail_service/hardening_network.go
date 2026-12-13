package mail_service

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// defaultDockerNetwork 与 docker-compose.yml 里的 ${IPV4_NETWORK:-172.66.1} 保持一致
const defaultDockerNetwork = "172.66.1"

// internalNetwork 描述 Docker 内网里哪些地址算“内部客户端”（Webmail、core 自己）。
//
// 网关不算：宿主机替别人转发进来的连接（docker-proxy：外部 IPv6、宿主机回环）在容器里
// 看到的来源都是网关地址，把它当内网就等于把这些外部来源也放了进来。
type internalNetwork struct {
	Prefix  netip.Prefix // 例如 172.66.1.0/24
	Gateway netip.Addr   // 例如 172.66.1.1
	Self    netip.Addr   // core 容器自己在这个网段里的地址，加固后用它自检
}

var dockerNetworkPattern = regexp.MustCompile(`^(\d{1,3})\.(\d{1,3})\.(\d{1,3})$`)

// parseDockerNetworkPrefix 把 .env 的 IPV4_NETWORK（前三段，如 172.66.1）解析成 /24 网段。
// 这个值会写进 Postfix / Dovecot 配置，必须严格校验，带换行或其他字符的一律拒绝。
func parseDockerNetworkPrefix(value string) (netip.Prefix, error) {
	m := dockerNetworkPattern.FindStringSubmatch(value)
	if m == nil {
		return netip.Prefix{}, fmt.Errorf("IPV4_NETWORK %q is not three dot-separated numbers", value)
	}

	var octets [4]byte
	for i, part := range m[1:] {
		n, err := strconv.Atoi(part)
		if err != nil || n > 255 || (len(part) > 1 && part[0] == '0') {
			return netip.Prefix{}, fmt.Errorf("IPV4_NETWORK %q has an invalid octet %q", value, part)
		}
		octets[i] = byte(n)
	}

	return netip.PrefixFrom(netip.AddrFrom4(octets), 24), nil
}

// detectInternalNetwork 由 .env 的 IPV4_NETWORK、本机网卡地址和默认网关得出内网信息。
//
// 只信 .env 不够：改了 IPV4_NETWORK 却没重建网络时，配置里的网段和容器实际所在的网段不一致，
// 按配置加固会把 Webmail 和 core 自己挡在外面。所以要求 core 自己的地址落在这个网段里，否则报错。
func detectInternalNetwork(envValue string, localAddrs []netip.Addr, defaultGateway netip.Addr) (internalNetwork, error) {
	if envValue == "" {
		envValue = defaultDockerNetwork
	}

	prefix, err := parseDockerNetworkPrefix(envValue)
	if err != nil {
		return internalNetwork{}, err
	}

	n := internalNetwork{Prefix: prefix}
	for _, addr := range localAddrs {
		addr = addr.Unmap()
		if addr.Is4() && prefix.Contains(addr) {
			n.Self = addr
			break
		}
	}
	if !n.Self.IsValid() {
		return internalNetwork{}, fmt.Errorf("this container has no address inside %s: IPV4_NETWORK does not match the network it is attached to", prefix)
	}

	// 默认网关在网段内就用它；读不到时退回 Docker 的默认约定（网段第一个地址）
	n.Gateway = prefix.Addr().Next()
	if gw := defaultGateway.Unmap(); gw.Is4() && prefix.Contains(gw) {
		n.Gateway = gw
	}
	if n.Gateway == n.Self {
		return internalNetwork{}, fmt.Errorf("this container's address %s is the gateway of %s", n.Self, prefix)
	}

	return n, nil
}

// trustedPrefixes 返回“网段去掉网关”的最小 CIDR 列表，给不支持排除写法的配置用（Dovecot）
func (n internalNetwork) trustedPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range excludeAddr(n.Prefix, n.Gateway) {
		// 网段地址本身不会是客户端，单独一条 /32 没有意义
		if p.IsSingleIP() && p.Addr() == n.Prefix.Addr() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// excludeAddr 把 prefix 拆成不含 addr 的若干 CIDR（按地址从小到大）
func excludeAddr(prefix netip.Prefix, addr netip.Addr) []netip.Prefix {
	prefix = prefix.Masked()
	if !prefix.Contains(addr) {
		return []netip.Prefix{prefix}
	}
	if prefix.IsSingleIP() {
		return nil
	}

	bits := prefix.Bits() + 1
	low := netip.PrefixFrom(prefix.Addr(), bits)
	high := netip.PrefixFrom(lastAddr(low).Next(), bits)

	return append(excludeAddr(low, addr), excludeAddr(high, addr)...)
}

// lastAddr 返回 IPv4 网段的最后一个地址
func lastAddr(prefix netip.Prefix) netip.Addr {
	a := prefix.Masked().Addr().As4()
	v := binary.BigEndian.Uint32(a[:])
	v |= uint32(1)<<(32-prefix.Bits()) - 1
	binary.BigEndian.PutUint32(a[:], v)
	return netip.AddrFrom4(a)
}

// localIPv4Addrs 返回本机所有网卡上的 IPv4 地址（不含回环）
func localIPv4Addrs() []netip.Addr {
	ifaceAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}

	var out []netip.Addr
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
		if addr.Is4() && !addr.IsLoopback() {
			out = append(out, addr)
		}
	}
	return out
}

// procNetRoute 是 Linux 的 IPv4 路由表；其他系统上不存在，读不到时网关按约定取网段第一个地址
const procNetRoute = "/proc/net/route"

// defaultIPv4Gateway 返回本机默认路由的网关，读不到时返回零值
func defaultIPv4Gateway() netip.Addr {
	data, err := os.ReadFile(procNetRoute)
	if err != nil {
		return netip.Addr{}
	}
	return parseDefaultGateway(string(data))
}

// parseDefaultGateway 从 /proc/net/route 的内容里取默认路由的网关。
// 每行：Iface Destination Gateway Flags ...，地址是按主机字节序（小端）打印的 8 位十六进制。
func parseDefaultGateway(routeTable string) netip.Addr {
	const (
		flagUp      = 0x1
		flagGateway = 0x2
	)

	for _, line := range strings.Split(routeTable, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&flagUp == 0 || flags&flagGateway == 0 {
			continue
		}
		gw, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil || len(fields[2]) != 8 {
			continue
		}

		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gw))
		return netip.AddrFrom4(b)
	}

	return netip.Addr{}
}
