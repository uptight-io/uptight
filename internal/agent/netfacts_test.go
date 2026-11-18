package agent

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// iface builds a NetInterface; up sets Up and Running, and the name "lo"
// sets Loopback. Each addr is a CIDR.
func iface(index int, name string, up bool, addrs ...string) NetInterface {
	ni := NetInterface{Index: index, Name: name, Up: up, Running: up, Loopback: name == "lo"}
	for _, a := range addrs {
		ni.Addrs = append(ni.Addrs, netip.MustParsePrefix(a))
	}
	return ni
}

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }

// lister returns a FactSource.Interfaces that ignores want.
func lister(ifs ...NetInterface) func(func(string) bool) ([]NetInterface, error) {
	return func(func(string) bool) ([]NetInterface, error) { return slices.Clone(ifs), nil }
}

func routeFixture(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "facts", "route", name))
	require.NoError(t, err)
	return string(raw)
}

func parseRouteFixture(t *testing.T, name string) []DefaultRoute {
	t.Helper()
	return ParseDefaultRoutes(strings.NewReader(routeFixture(t, name)))
}

func joinAddrs(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ",")
}

func TestParseDefaultRoutes(t *testing.T) {
	require.Equal(t, []DefaultRoute{{"eth0", addr("10.20.30.1"), 100}}, parseRouteFixture(t, "eth0"))
	require.Equal(t, []DefaultRoute{
		{"eth0", addr("10.0.0.1"), 100},
		{"eth1", addr("10.1.0.1"), 100},
		{"wlan0", addr("192.168.1.1"), 600},
	}, parseRouteFixture(t, "multi"))
	for _, name := range []string{"none", "ipv6-only", "reject"} {
		require.Empty(t, parseRouteFixture(t, name), name)
	}

	inline := "Iface\tDestination\tGateway\n" +
		"eth9 00000000 0100000A 0003\n" + // short
		"eth8\tZZZZZZZZ\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n" + // non-hex destination
		"Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t00000000\t0001\t0\t0\t5\t00000000\t0\t0\t0\n"
	require.Equal(t, []DefaultRoute{{Iface: "eth0", Metric: 5}}, ParseDefaultRoutes(strings.NewReader(inline)))

	line := "eth0\t001E140A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
	big := strings.Repeat(line, (5<<20)/len(line)+1) + "eth0\t00000000\t011E140A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
	start := time.Now()
	require.Empty(t, ParseDefaultRoutes(strings.NewReader(big)), "the default line is past the cap")
	require.Less(t, time.Since(start), 2*time.Second)

	// A read error returns the routes parsed so far.
	r := io.MultiReader(strings.NewReader(routeFixture(t, "eth0")), errReader{})
	require.Equal(t, []DefaultRoute{{"eth0", addr("10.20.30.1"), 100}}, ParseDefaultRoutes(r))
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestPrefixOf(t *testing.T) {
	for name, tc := range map[string]struct {
		in   *net.IPNet
		want string
	}{
		"16-byte ipv4":   {&net.IPNet{IP: net.IPv4(10, 0, 0, 5), Mask: net.CIDRMask(24, 32)}, "10.0.0.5/24"},
		"4-byte ipv4":    {&net.IPNet{IP: net.IP{10, 0, 0, 5}, Mask: net.CIDRMask(24, 32)}, "10.0.0.5/24"},
		"128-bit mask":   {&net.IPNet{IP: net.IPv4(10, 0, 0, 5), Mask: net.CIDRMask(120, 128)}, "10.0.0.5/24"},
		"ipv6":           {&net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)}, "2001:db8::1/64"},
		"nil mask":       {&net.IPNet{IP: net.IPv4(10, 0, 0, 5)}, ""},
		"short v6 mask":  {&net.IPNet{IP: net.IPv4(10, 0, 0, 5), Mask: net.CIDRMask(64, 128)}, ""},
		"non-canonical":  {&net.IPNet{IP: net.IPv4(10, 0, 0, 5), Mask: net.IPMask{255, 0, 255, 0}}, ""},
		"bad ip, v4 len": {&net.IPNet{IP: net.IP{1, 2, 3}, Mask: net.CIDRMask(24, 32)}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p, ok := prefixOf(tc.in)
			if tc.want == "" {
				require.False(t, ok, "%v", p)
				return
			}
			require.True(t, ok)
			require.Equal(t, pfx(tc.want), p)
			if p.Addr().Is4() {
				require.True(t, p.Contains(addr("10.0.0.1")))
			}
		})
	}
}

func TestPrimaryIPv4(t *testing.T) {
	eth0 := parseRouteFixture(t, "eth0")
	multi := parseRouteFixture(t, "multi")
	gw := func(name, g string) []DefaultRoute {
		r := DefaultRoute{Iface: name, Metric: 100}
		if g != "" {
			r.Gateway = addr(g)
		}
		return []DefaultRoute{r}
	}
	noCarrier := iface(2, "eth0", true, "10.0.0.5/24")
	noCarrier.Running = false
	linuxShape := NetInterface{Index: 2, Name: "eth0", Up: true, Running: true}
	for _, n := range []*net.IPNet{
		{IP: net.IPv4(10, 0, 0, 99), Mask: net.CIDRMask(32, 32)},
		{IP: net.IPv4(10, 0, 0, 5), Mask: net.CIDRMask(24, 32)},
	} {
		p, ok := prefixOf(n)
		require.True(t, ok)
		linuxShape.Addrs = append(linuxShape.Addrs, p)
	}

	for _, tc := range []struct {
		name   string
		routes []DefaultRoute
		ifs    []NetInterface
		want   string
	}{
		{"default route on eth0", eth0,
			[]NetInterface{iface(1, "lo", true, "127.0.0.1/8"), iface(2, "eth0", true, "10.20.30.106/24"), iface(3, "docker0", true, "172.17.0.1/16")},
			"10.20.30.106"},
		{"vip listed first", gw("eth0", "10.20.30.1"),
			[]NetInterface{iface(2, "eth0", true, "10.20.30.200/32", "10.20.30.106/24")}, "10.20.30.106"},
		{"no prefix holds the gateway", gw("eth0", "10.20.30.1"),
			[]NetInterface{iface(2, "eth0", true, "10.9.9.9/32", "10.20.30.106/32")}, "10.9.9.9"},
		{"no gateway", gw("eth0", ""),
			[]NetInterface{iface(2, "eth0", true, "10.0.0.7/24", "10.0.0.5/24")}, "10.0.0.7"},
		{"lowest metric wins", multi,
			[]NetInterface{iface(4, "wlan0", true, "192.168.1.20/24"), iface(2, "eth0", true, "10.0.0.5/24"), iface(3, "eth1", true, "10.1.0.5/24")},
			"10.0.0.5"},
		{"equal metrics prefer lower interface index",
			[]DefaultRoute{{"eth1", addr("10.1.0.1"), 100}, {"eth0", addr("10.0.0.1"), 100}},
			[]NetInterface{iface(3, "eth1", true, "10.1.0.5/24"), iface(2, "eth0", true, "10.0.0.5/24")}, "10.0.0.5"},
		{"route interface down", multi,
			[]NetInterface{iface(2, "eth0", false, "10.0.0.5/24"), iface(3, "eth1", true, "10.1.0.5/24")}, "10.1.0.5"},
		{"route interface no carrier", multi,
			[]NetInterface{noCarrier, iface(3, "eth1", true, "10.1.0.5/24")}, "10.1.0.5"},
		{"route interface has no ipv4", gw("eth0", "10.0.0.1"),
			[]NetInterface{iface(2, "eth0", true, "fe80::1/64", "169.254.3.3/16"), iface(3, "eth1", true, "10.1.0.5/24")}, "10.1.0.5"},
		{"route interface missing", gw("eth9", "10.0.0.1"),
			[]NetInterface{iface(2, "eth0", true, "10.0.0.5/24")}, "10.0.0.5"},
		{"bridge br0 holds the host ip", gw("br0", "192.168.50.1"),
			[]NetInterface{iface(2, "eth0", true), iface(3, "br0", true, "192.168.50.10/24")}, "192.168.50.10"},
		{"no default route", nil,
			[]NetInterface{iface(1, "lo", true, "127.0.0.1/8"), iface(2, "eth0", true, "10.0.0.9/24", "10.0.0.5/24"),
				iface(3, "docker0", true, "172.17.0.1/16"), iface(4, "eth1", true, "10.1.0.9/24")},
			"10.0.0.5"},
		{"fallback skips bridges", nil,
			[]NetInterface{iface(2, "docker0", true, "172.17.0.1/16"), iface(3, "eth0", true, "10.0.0.5/24")}, "10.0.0.5"},
		{"fallback sorts by index", nil,
			[]NetInterface{iface(4, "eth1", true, "10.1.0.9/24"), iface(2, "eth0", true, "10.0.0.5/24")}, "10.0.0.5"},
		{"only virtual and loopback", nil,
			[]NetInterface{iface(1, "lo", true, "127.0.0.1/8"), iface(2, "docker0", true, "172.17.0.1/16")}, ""},
		{"linux ipv4 shape", gw("eth0", "10.0.0.1"), []NetInterface{linuxShape}, "10.0.0.5"},
		{"unreachable default", parseRouteFixture(t, "reject"),
			[]NetInterface{iface(2, "eth0", true, "10.20.30.106/24")}, "10.20.30.106"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := PrimaryIPv4(tc.routes, tc.ifs)
			if tc.want == "" {
				require.False(t, got.IsValid(), got.String())
			} else {
				require.Equal(t, tc.want, got.String())
			}
			rev := slices.Clone(tc.ifs)
			slices.Reverse(rev)
			require.Equal(t, got, PrimaryIPv4(tc.routes, rev), "independent of the lister's order")
		})
	}
}

// fakeNetIfaces is the input of TestHostInterfacesAddrsOnlyWanted.
func fakeNetIfaces() []net.Interface {
	var out []net.Interface
	idx := 1
	add := func(name string, flags net.Flags) {
		out = append(out, net.Interface{Index: idx, Name: name, Flags: flags})
		idx++
	}
	add("lo", net.FlagUp|net.FlagRunning|net.FlagLoopback)
	add("eth0", net.FlagUp|net.FlagRunning)
	add("eth1", 0)
	add("kube-ipvs0", net.FlagUp)
	for i := range 150 {
		add(fmt.Sprintf("veth%04d", i), net.FlagUp|net.FlagRunning)
		add(fmt.Sprintf("cali%04d", i), net.FlagUp|net.FlagRunning)
	}
	add("br-abc", net.FlagUp|net.FlagRunning)
	return out
}

func TestHostInterfacesAddrsOnlyWanted(t *testing.T) {
	list := func() ([]net.Interface, error) { return fakeNetIfaces(), nil }
	var calls []string
	addrs := func(ni *net.Interface) ([]net.Addr, error) {
		calls = append(calls, ni.Name)
		if ni.Name == "eth1" {
			return nil, errors.New("gone")
		}
		return []net.Addr{
			&net.IPNet{IP: net.IPv4(10, 0, 0, byte(ni.Index%250)), Mask: net.CIDRMask(24, 32)},
			&net.IPAddr{IP: net.IPv4(1, 2, 3, 4)}, // not an *net.IPNet: skipped
		}, nil
	}

	got, err := hostInterfaces(list, addrs, func(n string) bool { return !VirtualInterface(n) || n == "eth0" })
	require.NoError(t, err)
	require.Equal(t, []string{"eth0"}, calls)
	require.Len(t, got, len(fakeNetIfaces()))
	for _, ni := range got {
		switch ni.Name {
		case "eth0":
			require.Equal(t, []netip.Prefix{pfx("10.0.0.2/24")}, ni.Addrs)
			require.True(t, ni.Up)
			require.True(t, ni.Running)
			require.False(t, ni.Loopback)
		case "lo":
			require.Nil(t, ni.Addrs)
			require.True(t, ni.Loopback)
		case "eth1":
			require.Nil(t, ni.Addrs)
			require.False(t, ni.Up)
			require.False(t, ni.Running)
		case "kube-ipvs0":
			require.Nil(t, ni.Addrs)
			require.True(t, ni.Up)
			require.False(t, ni.Running)
		default:
			require.Nil(t, ni.Addrs, ni.Name)
		}
	}

	calls = nil
	got, err = hostInterfaces(list, addrs, func(n string) bool { return !VirtualInterface(n) || n == "br-abc" })
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"eth0", "br-abc"}, calls)
	for _, ni := range got {
		if ni.Name == "br-abc" {
			require.Len(t, ni.Addrs, 1, "a default route via a filtered interface")
		}
	}

	calls = nil
	got, err = hostInterfaces(list, addrs, nil)
	require.NoError(t, err)
	require.Len(t, calls, len(fakeNetIfaces()), "a nil want reads every interface")
	for _, ni := range got {
		if ni.Name == "eth1" {
			require.Empty(t, ni.Addrs, "an addrs error lists the interface with none")
		}
	}

	_, err = hostInterfaces(func() ([]net.Interface, error) { return nil, errors.New("netlink") }, addrs, nil)
	require.Error(t, err)
}

func TestHostIPv4s(t *testing.T) {
	bridges := []NetInterface{
		iface(1, "lo", true, "127.0.0.1/8", "10.9.9.9/32"),
		iface(2, "eth0", true, "10.0.0.5/24", "169.254.10.1/16", "2001:db8::1/64"),
		iface(3, "docker0", true),
		iface(4, "br-0123456789ab", true, "172.18.0.1/16"),
		iface(5, "veth1a2b", true, "10.244.0.1/32"),
		iface(6, "virbr0", true, "192.168.122.1/24"),
		iface(7, "cni0", true, "10.88.0.1/16"),
		iface(8, "flannel.1", true, "10.244.0.0/32"),
		iface(9, "cali1234", true, "10.244.1.1/32"),
		iface(10, "lxcbr0", true, "10.0.3.1/24"),
		iface(11, "lxdbr0", true, "10.10.10.1/24"),
		iface(12, "eth1", false, "10.1.0.9/24"),
		iface(13, "wg0", true, "10.200.0.1/24"),
		iface(14, "br0", true, "192.168.50.10/24"),
	}
	reversed := slices.Clone(bridges)
	slices.Reverse(reversed)
	ipvs := iface(3, "kube-ipvs0", true)
	for i := range 300 {
		ipvs.Addrs = append(ipvs.Addrs, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 96, byte(i / 250), byte(i%250 + 1)}), 32))
	}
	var twenty []string
	var first16, keep []string
	for i := 1; i <= 20; i++ {
		twenty = append(twenty, fmt.Sprintf("10.0.0.%d/24", i))
		if i <= 16 {
			first16 = append(first16, fmt.Sprintf("10.0.0.%d", i))
		}
		if i <= 15 {
			keep = append(keep, fmt.Sprintf("10.0.0.%d", i))
		}
	}
	keep = append(keep, "10.0.0.20")

	for _, tc := range []struct {
		name    string
		ifs     []NetInterface
		primary string
		want    string
	}{
		{"bridges and down interfaces", bridges, "10.0.0.5", "10.0.0.5,10.200.0.1,192.168.50.10"},
		{"numeric order", []NetInterface{iface(2, "eth0", true, "10.0.0.10/24", "10.0.0.9/24")}, "", "10.0.0.9,10.0.0.10"},
		{"deduplicated", []NetInterface{iface(2, "eth0", true, "10.0.0.5/24"), iface(3, "eth0.100", true, "10.0.0.5/32")}, "", "10.0.0.5"},
		{"kube-ipvs0", []NetInterface{iface(2, "eth0", true, "10.0.0.5/24"), ipvs}, "10.0.0.5", "10.0.0.5"},
		{"primary on a filtered interface", []NetInterface{iface(2, "br-abc", true, "172.18.0.5/16"), iface(3, "eth0", true, "10.0.0.5/24")},
			"172.18.0.5", "10.0.0.5,172.18.0.5"},
		{"more than 16", []NetInterface{iface(2, "eth0", true, twenty...)}, "", strings.Join(first16, ",")},
		{"more than 16 keeps primary", []NetInterface{iface(2, "eth0", true, twenty...)}, "10.0.0.20", strings.Join(keep, ",")},
		{"none", []NetInterface{iface(1, "lo", true, "127.0.0.1/8"), iface(2, "docker0", true, "172.17.0.1/16")}, "", ""},
		{"reversed order", reversed, "10.0.0.5", "10.0.0.5,10.200.0.1,192.168.50.10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p netip.Addr
			if tc.primary != "" {
				p = addr(tc.primary)
			}
			got := HostIPv4s(tc.ifs, p)
			require.LessOrEqual(t, len(got), maxIPs)
			require.Equal(t, tc.want, joinAddrs(got))
		})
	}

	var wide []string
	for i := range 16 {
		wide = append(wide, fmt.Sprintf("100.100.100.%d/24", 100+i))
	}
	got := joinAddrs(HostIPv4s([]NetInterface{iface(2, "eth0", true, wide...)}, netip.Addr{}))
	require.Len(t, strings.Split(got, ","), 16)
	require.LessOrEqual(t, len(got), agentproto.MaxTagLen)
}

func TestVirtualInterface(t *testing.T) {
	for _, n := range []string{"docker0", "docker_gwbridge", "br-0123456789ab", "veth9f2c1d", "virbr0", "virbr0-nic",
		"cni0", "flannel.1", "cali1234abcd", "lxcbr0", "lxc12ab", "lxdbr0", "podman0", "cilium_host", "tunl0", "weave",
		"vxlan.calico", "kube-ipvs0", "kube-bridge", "nodelocaldns", "cbr0", "nomad", "incusbr0", "vboxnet0", "vmnet8",
		"antrea-gw0", "ovn-k8s-mp0", "genev_sys_6081", "vxlan_sys_4789"} {
		require.True(t, VirtualInterface(n), n)
	}
	for _, n := range []string{"eth0", "ens5", "enp0s3", "eno1", "bond0", "br0", "wg0", "tun0", "eth0.100", "wlan0",
		"lo", "tailscale0", "zt3jnwghuq"} {
		require.False(t, VirtualInterface(n), n)
	}
}

func TestHostFactsIP(t *testing.T) {
	hostIfs := []NetInterface{iface(1, "lo", true, "127.0.0.1/8"), iface(2, "eth0", true, "10.20.30.106/24"), iface(3, "docker0", true, "172.17.0.1/16")}
	withRoute := func(t *testing.T, fixture string, extra map[string]string) string {
		files := map[string]string{"proc/net/route": routeFixture(t, fixture)}
		for k, v := range extra {
			files[k] = v
		}
		return factsRoot(t, "", "", files)
	}

	t.Run("default route", func(t *testing.T) {
		got := HostFacts(FactSource{Root: withRoute(t, "eth0", nil), Interfaces: lister(hostIfs...)})
		require.Equal(t, "10.20.30.106", got["ip"])
		require.Equal(t, "10.20.30.106", got["ips"])
	})
	t.Run("no route file", func(t *testing.T) {
		got := HostFacts(FactSource{Root: factsRoot(t, "", "", nil), Interfaces: lister(hostIfs...)})
		require.Equal(t, "10.20.30.106", got["ip"])
	})
	t.Run("unreadable route file", func(t *testing.T) {
		root := factsRoot(t, "", "", nil)
		require.NoError(t, os.MkdirAll(filepath.Join(root, "proc", "net", "route"), 0o755))
		got := HostFacts(FactSource{Root: root, Interfaces: lister(hostIfs...)})
		require.Equal(t, "10.20.30.106", got["ip"])
	})
	t.Run("want passed", func(t *testing.T) {
		var want func(string) bool
		rec := func(w func(string) bool) ([]NetInterface, error) {
			want = w
			return hostIfs, nil
		}
		HostFacts(FactSource{Root: withRoute(t, "eth0", nil), Interfaces: rec})
		require.NotNil(t, want)
		require.True(t, want("eth0"))
		require.False(t, want("docker0"))
		require.False(t, want("veth1"))

		HostFacts(FactSource{Root: factsRoot(t, "", "", map[string]string{
			"proc/net/route": "br-abc\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
		}), Interfaces: rec})
		require.True(t, want("br-abc"), "a default route via a filtered interface")
		require.False(t, want("br-def"))
	})
	t.Run("interfaces error", func(t *testing.T) {
		root := factsRoot(t, "ubuntu-24.04", "", map[string]string{"proc/net/route": routeFixture(t, "eth0")})
		got := HostFacts(FactSource{Root: root, Interfaces: func(func(string) bool) ([]NetInterface, error) {
			return hostIfs, errors.New("netlink")
		}})
		require.NotContains(t, got, "ip")
		require.NotContains(t, got, "ips")
		require.Equal(t, "ubuntu", got["os"])
	})
	t.Run("nil interfaces", func(t *testing.T) {
		got := HostFacts(FactSource{Root: withRoute(t, "eth0", nil)})
		require.NotContains(t, got, "ip")
		require.NotContains(t, got, "ips")
	})
	t.Run("ipv6-only", func(t *testing.T) {
		got := HostFacts(FactSource{Root: withRoute(t, "ipv6-only", nil), Interfaces: lister(
			iface(1, "lo", true, "127.0.0.1/8", "::1/128"), iface(2, "eth0", true, "2001:db8::5/64", "fe80::1/64"))})
		require.NotContains(t, got, "ip")
		require.NotContains(t, got, "ips")
	})
	t.Run("container namespace", func(t *testing.T) {
		root := factsRoot(t, "", "", map[string]string{
			".dockerenv":     "",
			"proc/net/route": "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
		})
		got := HostFacts(FactSource{Root: root, Interfaces: lister(iface(1, "lo", true, "127.0.0.1/8"), iface(2, "eth0", true, "172.17.0.3/16"))})
		require.Equal(t, "container", got["virt"])
		require.Equal(t, "172.17.0.3", got["ip"])
		require.Equal(t, "172.17.0.3", got["ips"])
	})
	t.Run("no root", func(t *testing.T) {
		require.Nil(t, HostFacts(FactSource{Interfaces: lister(hostIfs...)}))
	})
}

func TestHostInterfacesSmoke(t *testing.T) {
	ifs, err := HostInterfaces(nil)
	require.NoError(t, err)
	sawLoopback := false
	for _, ni := range ifs {
		if ni.Loopback {
			sawLoopback = true
			if runtime.GOOS == "linux" {
				require.Contains(t, ni.Addrs, pfx("127.0.0.1/8"), ni.Name)
			}
		}
		for _, p := range ni.Addrs {
			require.True(t, p.IsValid(), ni.Name)
			if p.Addr().Unmap().Is4() {
				require.True(t, p.Addr().Is4(), "ipv4 is never 4in6: %v", p)
			}
		}
	}
	require.True(t, sawLoopback)
}
