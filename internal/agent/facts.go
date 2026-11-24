package agent

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// Host facts are read from files only: no command is run to collect them.

const (
	osReleaseMax = 64 << 10 // bytes read from os-release
	environMax   = 64 << 10 // bytes read from /proc/1/environ
	dmiMax       = 4 << 10  // bytes read from each DMI file
)

// FactSource says where host facts are read from.
type FactSource struct {
	Root  string                 // host filesystem root; "" reads nothing
	Uname func() (string, error) // kernel release; nil omits kernel
	Arch  string                 // runtime.GOARCH; "" omits arch
	EC2   bool                   // the IMDS lookup succeeded
	// Interfaces lists the network interfaces for the ip and ips facts;
	// nil omits ip and ips.
	Interfaces func(want func(name string) bool) ([]NetInterface, error)
}

// HostFacts returns the facts as sanitised tags. A missing or unreadable
// source omits its tag. It is nil when Root is "".
func HostFacts(src FactSource) map[string]string {
	if src.Root == "" {
		return nil
	}
	out := map[string]string{}
	set := func(k, v string) {
		if v = SanitizeTagValue(v); v != "" {
			out[k] = v
		}
	}
	nativeVirt := ""
	if rel := readOSRelease(src.Root); rel != nil {
		set("os", rel["ID"])
		set("os_version", rel["VERSION_ID"])
		set("os_name", rel["PRETTY_NAME"])
	} else if nf := nativeOSFacts(); nf != nil && src.Root == "/" {
		// macOS, Windows and the BSDs have no os-release: the OS says.
		set("os", nf["os"])
		set("os_version", nf["os_version"])
		set("os_name", nf["os_name"])
		nativeVirt = nf["virt"]
	}
	if src.Uname != nil {
		if k, err := src.Uname(); err == nil {
			set("kernel", k)
		}
	}
	set("arch", src.Arch)
	if v := DetectVirt(src.Root, src.EC2); v != "" || nativeVirt == "" {
		set("virt", v)
	} else {
		set("virt", nativeVirt)
	}
	if src.Interfaces != nil {
		ipFacts(src, set)
	}
	return out
}

// ipFacts sets ip and ips from <Root>/proc/net/route and src.Interfaces.
// An unreadable route table means no default routes; a lister error sets
// neither key.
func ipFacts(src FactSource, set func(k, v string)) {
	var routes []DefaultRoute
	if f, err := os.Open(filepath.Join(src.Root, "proc", "net", "route")); err == nil {
		routes = ParseDefaultRoutes(f)
		f.Close()
	}
	routeIfaces := make(map[string]bool, len(routes))
	for _, r := range routes {
		routeIfaces[r.Iface] = true
	}
	ifs, err := src.Interfaces(func(n string) bool { return !VirtualInterface(n) || routeIfaces[n] })
	if err != nil {
		return
	}
	primary := PrimaryIPv4(routes, ifs)
	if primary.IsValid() {
		set("ip", primary.String())
	}
	if ips := HostIPv4s(ifs, primary); len(ips) > 0 {
		s := make([]string, len(ips))
		for i, a := range ips {
			s[i] = a.String()
		}
		set("ips", strings.Join(s, ","))
	}
}

// readOSRelease parses root/etc/os-release, or root/usr/lib/os-release when
// the first does not exist (os-release(5)). It is nil when neither can be
// read.
func readOSRelease(root string) map[string]string {
	f, err := os.Open(filepath.Join(root, "etc", "os-release"))
	if errors.Is(err, fs.ErrNotExist) {
		f, err = os.Open(filepath.Join(root, "usr", "lib", "os-release"))
	}
	if err != nil {
		return nil
	}
	defer f.Close()
	return ParseOSRelease(f)
}

// ParseOSRelease reads os-release(5) KEY=value lines.
func ParseOSRelease(r io.Reader) map[string]string {
	raw, _ := io.ReadAll(io.LimitReader(r, osReleaseMax))
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		out[k] = osReleaseValue(strings.TrimSpace(v))
	}
	return out
}

// osReleaseValue unwraps a shell-style quoted os-release value. A value
// that opens a quote without closing it is read as if it were closed, so a
// malformed line does not leave a stray quote in the tag.
func osReleaseValue(v string) string {
	if v == "" {
		return v
	}
	q := v[0]
	if q != '\'' && q != '"' {
		return v
	}
	in := v[1:]
	if n := len(in); n > 0 && in[n-1] == q {
		// In double quotes, \" is an escaped quote, not the closing one.
		bs := 0
		for q == '"' && bs < n-1 && in[n-2-bs] == '\\' {
			bs++
		}
		if bs%2 == 0 {
			in = in[:n-1]
		}
	}
	if q == '\'' {
		return in
	}
	var b strings.Builder
	for i := 0; i < len(in); i++ {
		if in[i] == '\\' && i+1 < len(in) && strings.IndexByte("\"\\$`", in[i+1]) >= 0 {
			i++
		}
		b.WriteByte(in[i])
	}
	return b.String()
}

// The DMI files DetectVirt reads, under sys/class/dmi/id/.
var dmiFiles = []string{"sys_vendor", "product_name", "product_version", "bios_vendor", "board_vendor", "chassis_asset_tag"}

// azureAssetTag is the chassis asset tag of every Azure virtual machine.
const azureAssetTag = "7783-7084-3265-9085-8269-3286-77"

// DetectVirt classifies the host from files under root; "" is unknown.
func DetectVirt(root string, ec2 bool) string {
	if root == "" {
		if ec2 {
			return "ec2"
		}
		return ""
	}
	if inContainer(root) {
		return "container"
	}
	d := map[string]string{}
	read := false
	for _, f := range dmiFiles {
		v, err := readCapped(filepath.Join(root, "sys", "class", "dmi", "id", f), dmiMax)
		if err != nil {
			continue
		}
		v = strings.ToLower(strings.TrimSpace(v))
		d[f] = v
		if v != "" {
			read = true
		}
	}
	vendor, product, version := d["sys_vendor"], d["product_name"], d["product_version"]
	bios, board, asset := d["bios_vendor"], d["board_vendor"], d["chassis_asset_tag"]
	containsAny := func(s string, subs ...string) bool {
		for _, sub := range subs {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}
	equalsAny := func(s string, vals ...string) bool {
		for _, v := range vals {
			if s == v {
				return true
			}
		}
		return false
	}
	switch {
	case ec2, vendor == "amazon ec2", bios == "amazon ec2", board == "amazon ec2", strings.Contains(version, "amazon"):
		return "ec2"
	case vendor == "google", bios == "google", product == "google compute engine":
		return "gce"
	case vendor == "microsoft corporation" && product == "virtual machine":
		if asset == azureAssetTag {
			return "azure"
		}
		return "hyperv"
	case strings.Contains(vendor, "vmware"), strings.HasPrefix(product, "vmware"):
		return "vmware"
	case containsAny(vendor, "qemu", "nutanix", "alibaba cloud", "kubevirt", "bochs"),
		equalsAny(vendor, "red hat", "openstack foundation", "digitalocean"),
		containsAny(product, "kvm", "qemu", "alibaba cloud ecs"),
		equalsAny(product, "openstack nova", "ahv"),
		containsAny(bios, "seabios", "bochs"),
		strings.Contains(board, "qemu"),
		asset == "oraclecloud.com":
		return "kvm"
	case vendor == "xen", bios == "xen", strings.Contains(product, "hvm domu"):
		return "xen"
	case equalsAny(vendor, "innotek gmbh", "parallels"), strings.Contains(vendor, "bhyve"),
		containsAny(product, "virtualbox", "bhyve"):
		return "" // a hypervisor outside the reported set
	case read:
		return "physical"
	}
	return ""
}

// inContainer reports whether a container marker exists under root. Of
// proc/1/environ only the presence of a non-empty container= entry is kept.
func inContainer(root string) bool {
	for _, p := range []string{".dockerenv", filepath.Join("run", ".containerenv")} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			return true
		}
	}
	if v, err := readCapped(filepath.Join(root, "run", "systemd", "container"), dmiMax); err == nil && strings.TrimSpace(v) != "" {
		return true
	}
	env, err := readCapped(filepath.Join(root, "proc", "1", "environ"), environMax)
	if err != nil {
		return false
	}
	for _, e := range strings.Split(env, "\x00") {
		if v, ok := strings.CutPrefix(e, "container="); ok && v != "" {
			return true
		}
	}
	return false
}

// readCapped reads at most limit bytes of the file at path.
func readCapped(path string, limit int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit))
	return string(b), err
}

// SanitizeTagValue makes s a tag value central keeps; "" means omit. It
// drops invalid UTF-8, turns control characters into spaces, collapses
// whitespace, and cuts the result to agentproto.MaxTagLen bytes on a rune
// boundary.
func SanitizeTagValue(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.FieldsFunc(s, unicode.IsSpace), " ")
	return strings.TrimSpace(truncateUTF8(s, agentproto.MaxTagLen))
}
