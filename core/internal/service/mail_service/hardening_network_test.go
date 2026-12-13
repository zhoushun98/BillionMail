package mail_service

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func testNetwork() internalNetwork {
	return internalNetwork{
		Prefix:  netip.MustParsePrefix("172.66.1.0/24"),
		Gateway: netip.MustParseAddr("172.66.1.1"),
		Self:    netip.MustParseAddr("172.66.1.6"),
	}
}

func TestParseDockerNetworkPrefix(t *testing.T) {
	p, err := parseDockerNetworkPrefix("172.66.1")
	require.NoError(t, err)
	assert.Equal(t, netip.MustParsePrefix("172.66.1.0/24"), p)

	p, err = parseDockerNetworkPrefix("10.0.255")
	require.NoError(t, err)
	assert.Equal(t, netip.MustParsePrefix("10.0.255.0/24"), p)

	// 这个值会写进 Postfix / Dovecot 配置，格式不对的一律拒绝
	for _, bad := range []string{
		"", "172.66", "172.66.1.0", "172.66.1.0/24", "172.66.256", "172.066.1", "a.b.c",
		"172.66.1\n0.0.0.0/0", "172.66.1 ", " 172.66.1", "172.66.-1", "2001:db8::",
	} {
		_, err := parseDockerNetworkPrefix(bad)
		assert.Error(t, err, "%q", bad)
	}
}

func TestDetectInternalNetwork(t *testing.T) {
	n, err := detectInternalNetwork("172.66.1", addrs("172.66.1.6"), netip.MustParseAddr("172.66.1.1"))
	require.NoError(t, err)
	assert.Equal(t, testNetwork(), n)

	// 没配置 IPV4_NETWORK 时与 docker-compose.yml 的默认值一致
	n, err = detectInternalNetwork("", addrs("172.66.1.6"), netip.MustParseAddr("172.66.1.1"))
	require.NoError(t, err)
	assert.Equal(t, testNetwork(), n)

	// 容器接了多个网络时，取落在内网网段里的那个地址
	n, err = detectInternalNetwork("172.66.1", addrs("10.9.0.3", "172.66.1.9"), netip.MustParseAddr("10.9.0.1"))
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("172.66.1.9"), n.Self)
	assert.Equal(t, netip.MustParseAddr("172.66.1.1"), n.Gateway, "默认网关不在内网网段时按约定取网段第一个地址")
}

func TestDetectInternalNetwork_UsesTheRealGateway(t *testing.T) {
	n, err := detectInternalNetwork("172.66.1", addrs("172.66.1.6"), netip.MustParseAddr("172.66.1.254"))
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("172.66.1.254"), n.Gateway)

	// 读不到默认网关
	n, err = detectInternalNetwork("172.66.1", addrs("172.66.1.6"), netip.Addr{})
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("172.66.1.1"), n.Gateway)
}

// 改了 IPV4_NETWORK 却没重建网络时，按配置加固会把 Webmail 和 core 自己挡在外面，必须报错
func TestDetectInternalNetwork_RejectsMismatch(t *testing.T) {
	_, err := detectInternalNetwork("172.70.1", addrs("172.66.1.6"), netip.MustParseAddr("172.66.1.1"))
	assert.Error(t, err)

	_, err = detectInternalNetwork("172.66.1", nil, netip.Addr{})
	assert.Error(t, err)

	_, err = detectInternalNetwork("172.66.1\n", addrs("172.66.1.6"), netip.Addr{})
	assert.Error(t, err)

	// 自己的地址就是网关，说明判断有误，不能继续
	_, err = detectInternalNetwork("172.66.1", addrs("172.66.1.1"), netip.MustParseAddr("172.66.1.1"))
	assert.Error(t, err)
}

func TestTrustedPrefixesExcludeTheGateway(t *testing.T) {
	n := testNetwork()
	got := n.trustedPrefixes()
	assert.Equal(t, prefixes(
		"172.66.1.2/31", "172.66.1.4/30", "172.66.1.8/29", "172.66.1.16/28",
		"172.66.1.32/27", "172.66.1.64/26", "172.66.1.128/25",
	), got)

	// 逐个地址核对：除了网段地址和网关，网段里的每个地址都恰好被覆盖
	covered := func(a netip.Addr) bool {
		for _, p := range got {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for a := n.Prefix.Addr(); n.Prefix.Contains(a); a = a.Next() {
		want := a != n.Gateway && a != n.Prefix.Addr()
		assert.Equal(t, want, covered(a), a.String())
	}
	assert.False(t, covered(netip.MustParseAddr("172.66.2.0")))
	assert.False(t, covered(netip.MustParseAddr("172.66.0.255")))
}

func TestTrustedPrefixes_GatewayElsewhere(t *testing.T) {
	n := testNetwork()
	n.Gateway = netip.MustParseAddr("172.66.1.254")
	got := n.trustedPrefixes()

	// 网关不在开头时，网段地址会被并进更大的块里（无害：它不会是客户端）；关键是网关以外都覆盖、网关不覆盖
	for a := n.Prefix.Addr(); n.Prefix.Contains(a); a = a.Next() {
		in := false
		for _, p := range got {
			in = in || p.Contains(a)
		}
		assert.Equal(t, a != n.Gateway, in, a.String())
	}
}

func TestExcludeAddr(t *testing.T) {
	p := netip.MustParsePrefix("10.0.0.0/30")
	assert.Equal(t, prefixes("10.0.0.0/30"), excludeAddr(p, netip.MustParseAddr("10.0.1.1")), "地址不在网段里时原样返回")
	assert.Equal(t, prefixes("10.0.0.1/32", "10.0.0.2/31"), excludeAddr(p, netip.MustParseAddr("10.0.0.0")))
	assert.Equal(t, prefixes("10.0.0.0/31", "10.0.0.2/32"), excludeAddr(p, netip.MustParseAddr("10.0.0.3")))
	assert.Empty(t, excludeAddr(netip.MustParsePrefix("10.0.0.7/32"), netip.MustParseAddr("10.0.0.7")))
}

func TestParseDefaultGateway(t *testing.T) {
	// core 容器里 /proc/net/route 的实际样子：地址按小端打印，010142AC 即 172.66.1.1
	table := "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t010142AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t000142AC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
	assert.Equal(t, netip.MustParseAddr("172.66.1.1"), parseDefaultGateway(table))

	// 没有默认路由、内容残缺时返回零值
	assert.False(t, parseDefaultGateway("").IsValid())
	assert.False(t, parseDefaultGateway("Iface\tDestination\tGateway\n").IsValid())
	assert.False(t, parseDefaultGateway("eth0\t000142AC\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n").IsValid())
	assert.False(t, parseDefaultGateway("eth0\t00000000\tzzzz\t0003\n").IsValid())
	// 默认路由没有网关标志（直连）时不算
	assert.False(t, parseDefaultGateway("eth0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n").IsValid())
}
