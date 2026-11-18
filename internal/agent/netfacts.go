package agent

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The ip and ips facts are read from <FactsRoot>/proc/net/route and from the
// interface list of the agent's own network namespace (Go's net package, a
// netlink socket). No command is run. In a container they describe the
// container's namespace.

const (
	maxIPs   = 16
	routeMax = 4 << 20 // bytes of /proc/net/route read
)

// NetInterface is one network interface as the ip facts see it.
type NetInterface struct {
	Index    int
	Name     string
	Up       bool           // net.FlagUp
	Running  bool           // net.FlagRunning (carrier)
	Loopback bool           // net.FlagLoopback
	Addrs    []netip.Prefix // in the kernel's order (primary address first)
}

// HostInterfaces lists the interfaces of the agent's network namespace.
// It calls net.Interfaces once and reads Addrs only for interfaces that
// are up, not loopback and accepted by want (a nil want reads every
// interface); the others are listed with nil Addrs. An interface whose
// addresses cannot be read is listed with none. Addresses go through
// prefixOf.
func HostInterfaces(want func(name string) bool) ([]NetInterface, error) {
	return hostInterfaces(net.Interfaces, (*net.Interface).Addrs, want)
}

// hostInterfaces is HostInterfaces with the net calls injected (tests
// count addrs calls). HostInterfaces is
// hostInterfaces(net.Interfaces, (*net.Interface).Addrs, want).
func hostInterfaces(list func() ([]net.Interface, error),
	addrs func(*net.Interface) ([]net.Addr, error),
	want func(string) bool) ([]NetInterface, error) {
	ifs, err := list()
	if err != nil {
		return nil, err
	}
	out := make([]NetInterface, 0, len(ifs))
	for i := range ifs {
		ni := &ifs[i]
		n := NetInterface{
			Index:    ni.Index,
			Name:     ni.Name,
			Up:       ni.Flags&net.FlagUp != 0,
			Running:  ni.Flags&net.FlagRunning != 0,
			Loopback: ni.Flags&net.FlagLoopback != 0,
		}
		if want == nil || (n.Up && !n.Loopback && want(n.Name)) {
			as, err := addrs(ni)
			if err == nil {
				for _, a := range as {
					ipn, ok := a.(*net.IPNet)
					if !ok {
						continue
					}
					if p, ok := prefixOf(ipn); ok {
						n.Addrs = append(n.Addrs, p)
					}
				}
			}
		}
		out = append(out, n)
	}
	return out, nil
}

// prefixOf converts one Addrs entry. Go's Linux newAddr returns IPv4 as
// a 16-byte IP with a 4-byte mask.
func prefixOf(ipn *net.IPNet) (netip.Prefix, bool) {
	ones, bits := ipn.Mask.Size()
	if bits == 0 {
		return netip.Prefix{}, false
	}
	var a netip.Addr
	n := ones
	if ip4 := ipn.IP.To4(); ip4 != nil {
		a = netip.AddrFrom4([4]byte(ip4))
		switch bits {
		case 32:
		case 128:
			if ones < 96 {
				return netip.Prefix{}, false
			}
			n = ones - 96
		default:
			return netip.Prefix{}, false
		}
	} else {
		var ok bool
		if a, ok = netip.AddrFromSlice(ipn.IP); !ok {
			return netip.Prefix{}, false
		}
	}
	p := netip.PrefixFrom(a, n)
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	return p, true
}

// DefaultRoute is one up IPv4 default route of /proc/net/route.
type DefaultRoute struct {
	Iface   string
	Gateway netip.Addr // invalid (zero) when the route has no gateway
	Metric  int
}

const (
	rtfUp     = 0x1
	rtfReject = 0x200
)

// ParseDefaultRoutes returns the up IPv4 default routes of a
// /proc/net/route table, lowest metric first and in file order among equal
// metrics. It reads at most routeMax bytes; malformed lines are skipped;
// a read error stops it and returns the routes parsed so far.
func ParseDefaultRoutes(r io.Reader) []DefaultRoute {
	var out []DefaultRoute
	sc := bufio.NewScanner(io.LimitReader(r, routeMax))
	hex := func(s string) (uint32, bool) {
		v, err := strconv.ParseUint(s, 16, 32)
		return uint32(v), err == nil
	}
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[0] == "Iface" {
			continue
		}
		dst, ok1 := hex(f[1])
		gw, ok2 := hex(f[2])
		flags, ok3 := hex(f[3])
		mask, ok4 := hex(f[7])
		metric, err := strconv.Atoi(f[6])
		if !ok1 || !ok2 || !ok3 || !ok4 || err != nil {
			continue
		}
		if dst != 0 || mask != 0 || flags&rtfUp == 0 || flags&rtfReject != 0 || f[0] == "*" {
			continue
		}
		rt := DefaultRoute{Iface: f[0], Metric: metric}
		if gw != 0 {
			var b [4]byte
			binary.NativeEndian.PutUint32(b[:], gw)
			rt.Gateway = netip.AddrFrom4(b)
		}
		out = append(out, rt)
	}
	slices.SortStableFunc(out, func(a, b DefaultRoute) int { return cmp.Compare(a.Metric, b.Metric) })
	return out
}

// usableIPv4 reports whether a is an IPv4 address the ip facts may report:
// not loopback, link-local, unspecified or multicast.
func usableIPv4(a netip.Addr) bool {
	a = a.Unmap()
	return a.Is4() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() && !a.IsMulticast()
}

// usablePrefixes returns ni's usable IPv4 prefixes in the kernel's order,
// with IPv4-mapped prefixes unmapped.
func usablePrefixes(ni NetInterface) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ni.Addrs {
		a := p.Addr()
		if a.Is4In6() {
			if p.Bits() < 96 {
				continue
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		if p.IsValid() && usableIPv4(p.Addr()) {
			out = append(out, p)
		}
	}
	return out
}

// PrimaryIPv4 is the primary private IPv4 (Judgment calls c, d); the
// zero Addr when there is none. Among routes of equal metric, the lower
// interface index wins, then file order. The result does not depend on
// the order of ifs.
func PrimaryIPv4(routes []DefaultRoute, ifs []NetInterface) netip.Addr {
	byName := make(map[string]NetInterface, len(ifs))
	for _, ni := range ifs {
		if old, ok := byName[ni.Name]; !ok || ni.Index < old.Index {
			byName[ni.Name] = ni
		}
	}
	index := func(name string) int {
		if ni, ok := byName[name]; ok {
			return ni.Index
		}
		return int(^uint(0) >> 1)
	}
	rs := slices.Clone(routes)
	slices.SortStableFunc(rs, func(a, b DefaultRoute) int {
		return cmp.Or(cmp.Compare(a.Metric, b.Metric), cmp.Compare(index(a.Iface), index(b.Iface)))
	})
	for _, rt := range rs {
		ni, ok := byName[rt.Iface]
		if !ok || !ni.Up || !ni.Running || ni.Loopback {
			continue
		}
		ps := usablePrefixes(ni)
		if len(ps) == 0 {
			continue
		}
		if rt.Gateway.IsValid() {
			for _, p := range ps {
				if p.Contains(rt.Gateway) {
					return p.Addr()
				}
			}
		}
		return ps[0].Addr()
	}

	// No usable default route: the first usable IPv4 of an up, non-loopback,
	// non-virtual interface, by interface index then address.
	var best netip.Addr
	bestIndex := 0
	for _, ni := range ifs {
		if !ni.Up || ni.Loopback || VirtualInterface(ni.Name) {
			continue
		}
		for _, p := range usablePrefixes(ni) {
			a := p.Addr()
			if !best.IsValid() || ni.Index < bestIndex || (ni.Index == bestIndex && a.Less(best)) {
				best, bestIndex = a, ni.Index
			}
		}
	}
	return best
}

// HostIPv4s is the ips fact (Judgment calls e, f, g): sorted, at most
// maxIPs, always containing primary when primary is valid.
func HostIPv4s(ifs []NetInterface, primary netip.Addr) []netip.Addr {
	primary = primary.Unmap()
	out := []netip.Addr{}
	for _, ni := range ifs {
		if !ni.Up || ni.Loopback || VirtualInterface(ni.Name) {
			continue
		}
		for _, p := range usablePrefixes(ni) {
			out = append(out, p.Addr())
		}
	}
	hasPrimary := usableIPv4(primary)
	if hasPrimary {
		out = append(out, primary)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	out = slices.Compact(out)
	if len(out) <= maxIPs {
		return out
	}
	if !hasPrimary || slices.Index(out[:maxIPs], primary) >= 0 {
		return out[:maxIPs]
	}
	keep := make([]netip.Addr, 0, maxIPs)
	for _, a := range out {
		if len(keep) == maxIPs-1 {
			break
		}
		if a != primary {
			keep = append(keep, a)
		}
	}
	keep = append(keep, primary)
	slices.SortFunc(keep, netip.Addr.Compare)
	return keep
}

// VirtualInterfacePrefixes name container and virtual bridge interfaces
// (Judgment call e).
var VirtualInterfacePrefixes = []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "lxc", "lxdbr",
	"podman", "cilium_", "tunl", "weave", "vxlan.calico", "kube-ipvs0", "kube-bridge", "nodelocaldns", "cbr0",
	"nomad", "incusbr", "vboxnet", "vmnet", "antrea-", "ovn-k8s-", "genev_sys", "vxlan_sys"}

// VirtualInterface reports whether name starts with one of
// VirtualInterfacePrefixes.
func VirtualInterface(name string) bool {
	for _, p := range VirtualInterfacePrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
