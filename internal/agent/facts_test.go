package agent

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover"
)

// factsRoot builds a host filesystem root for the fact readers: an
// os-release fixture at etc/os-release, a DMI fixture directory at
// sys/class/dmi/id/, and any extra files (path relative to the root →
// content).
func factsRoot(t *testing.T, osRelease, dmi string, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if osRelease != "" {
		raw, err := os.ReadFile(filepath.Join("testdata", "facts", "os-release", osRelease))
		require.NoError(t, err)
		writeRootFile(t, root, "etc/os-release", string(raw))
	}
	if dmi != "" {
		dir := filepath.Join("testdata", "facts", "dmi", dmi)
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.NotEmpty(t, entries, dir)
		for _, e := range entries {
			raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
			require.NoError(t, err)
			writeRootFile(t, root, "sys/class/dmi/id/"+e.Name(), string(raw))
		}
	}
	for p, content := range files {
		writeRootFile(t, root, p, content)
	}
	return root
}

func writeRootFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
}

var osReleaseWant = []struct {
	name, id, version, pretty string
}{
	{"ubuntu-18.04", "ubuntu", "18.04", "Ubuntu 18.04.6 LTS"},
	{"ubuntu-24.04", "ubuntu", "24.04", "Ubuntu 24.04.1 LTS"},
	{"debian-12", "debian", "12", "Debian GNU/Linux 12 (bookworm)"},
	{"amzn-2", "amzn", "2", "Amazon Linux 2"},
	{"rhel-9", "rhel", "9.4", "Red Hat Enterprise Linux 9.4 (Plow)"},
}

func TestParseOSRelease(t *testing.T) {
	for _, tc := range osReleaseWant {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(filepath.Join("testdata", "facts", "os-release", tc.name))
			require.NoError(t, err)
			defer f.Close()
			got := ParseOSRelease(f)
			require.Equal(t, tc.id, got["ID"])
			require.Equal(t, tc.version, got["VERSION_ID"])
			require.Equal(t, tc.pretty, got["PRETTY_NAME"])
		})
	}

	got := ParseOSRelease(strings.NewReader("# c\n\nNOEQUALS\nA=\"x \\\"q\\\" \\$y \\\\ z\"\nB='lit \\n'\n C = plain \nA2=\n"))
	require.Equal(t, "x \"q\" $y \\ z", got["A"])
	require.Equal(t, "lit \\n", got["B"])
	require.Equal(t, "plain", got["C"])
	v, ok := got["A2"]
	require.True(t, ok)
	require.Empty(t, v)
	require.NotContains(t, got, "NOEQUALS")
	require.NotContains(t, got, "# c")

	got = ParseOSRelease(strings.NewReader("ID=a\nID=b\nT=\"bq\\`x\"\n"))
	require.Equal(t, "b", got["ID"], "later keys win")
	require.Equal(t, "bq`x", got["T"])

	got = ParseOSRelease(strings.NewReader("P=\"Ubuntu\nQ='Lit\nR=\"\nS='\nU=\"a \\\"b\nV=Ubuntu\"\n"))
	require.Equal(t, "Ubuntu", got["P"], "unclosed double quote")
	require.Equal(t, "Lit", got["Q"], "unclosed single quote")
	require.Empty(t, got["R"])
	require.Empty(t, got["S"])
	require.Equal(t, "a \"b", got["U"], "unclosed double quote still unescapes")
	require.Equal(t, "Ubuntu\"", got["V"], "a trailing quote alone is kept")

	got = ParseOSRelease(strings.NewReader("E=\"a\\\"\nF=\"a\\\\\"\n"))
	require.Equal(t, "a\"", got["E"], "an escaped trailing quote does not close")
	require.Equal(t, "a\\", got["F"], "an escaped backslash before the close")
}

func TestHostFactsOSRelease(t *testing.T) {
	for _, tc := range osReleaseWant {
		t.Run(tc.name, func(t *testing.T) {
			got := HostFacts(FactSource{Root: factsRoot(t, tc.name, "", nil)})
			require.Equal(t, map[string]string{"os": tc.id, "os_version": tc.version, "os_name": tc.pretty}, got)
			require.NotContains(t, got, "virt", "no DMI files at all")
		})
	}
	t.Run("missing", func(t *testing.T) {
		got := HostFacts(FactSource{Root: factsRoot(t, "", "", nil)})
		require.NotContains(t, got, "os")
		require.NotContains(t, got, "os_version")
		require.NotContains(t, got, "os_name")
	})
	t.Run("fallback", func(t *testing.T) {
		root := factsRoot(t, "", "", map[string]string{"usr/lib/os-release": "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n"})
		got := HostFacts(FactSource{Root: root})
		require.Equal(t, "arch", got["os"])
		require.Equal(t, "Arch Linux", got["os_name"])
		require.NotContains(t, got, "os_version")
	})
	t.Run("precedence", func(t *testing.T) {
		root := factsRoot(t, "debian-12", "", map[string]string{"usr/lib/os-release": "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n"})
		got := HostFacts(FactSource{Root: root})
		require.Equal(t, "debian", got["os"])
		require.Equal(t, "Debian GNU/Linux 12 (bookworm)", got["os_name"])
		require.Equal(t, "12", got["os_version"])
	})
}

func TestHostFactsKernelArch(t *testing.T) {
	root := factsRoot(t, "", "", nil)
	got := HostFacts(FactSource{Root: root, Uname: func() (string, error) { return "6.8.0-45-generic", nil }})
	require.Equal(t, "6.8.0-45-generic", got["kernel"])

	got = HostFacts(FactSource{Root: root, Uname: func() (string, error) { return "", errors.New("boom") }})
	require.NotContains(t, got, "kernel")

	got = HostFacts(FactSource{Root: root})
	require.NotContains(t, got, "kernel")

	got = HostFacts(FactSource{Root: root, Arch: "arm64"})
	require.Equal(t, "arm64", got["arch"])

	require.Nil(t, HostFacts(FactSource{Arch: "amd64"}), "no root reads nothing")
}

func TestDetectVirtDMI(t *testing.T) {
	for dir, want := range map[string]string{
		"ec2-nitro":  "ec2",
		"ec2-xen":    "ec2",
		"vmware":     "vmware",
		"kvm":        "kvm",
		"hyperv":     "hyperv",
		"azure":      "azure",
		"gce":        "gce",
		"xen":        "xen",
		"virtualbox": "",
		"physical":   "physical",
		"nutanix":    "kvm",
		"alibaba":    "kvm",
	} {
		t.Run(dir, func(t *testing.T) {
			require.Equal(t, want, DetectVirt(factsRoot(t, "", dir, nil), false))
		})
	}
	for name, files := range map[string]map[string]string{
		"kubevirt":       {"sys/class/dmi/id/sys_vendor": "KubeVirt\n"},
		"bochs":          {"sys/class/dmi/id/bios_vendor": "Bochs\n"},
		"oraclecloud":    {"sys/class/dmi/id/chassis_asset_tag": "OracleCloud.com\n"},
		"ahv":            {"sys/class/dmi/id/product_name": "AHV\n"},
		"nutanix vendor": {"sys/class/dmi/id/sys_vendor": "Nutanix\n"},
		"openstack":      {"sys/class/dmi/id/sys_vendor": "OpenStack Foundation\n"},
		"red hat":        {"sys/class/dmi/id/sys_vendor": "Red Hat\n"},
		"digitalocean":   {"sys/class/dmi/id/sys_vendor": "DigitalOcean\n"},
		"openstack nova": {"sys/class/dmi/id/product_name": "OpenStack Nova\n"},
		"product kvm":    {"sys/class/dmi/id/product_name": "KVM\n"},
		"board qemu":     {"sys/class/dmi/id/board_vendor": "QEMU\n"},
		"alibaba vendor": {"sys/class/dmi/id/sys_vendor": "Alibaba Cloud\n"},
		"alibaba ecs":    {"sys/class/dmi/id/product_name": "Alibaba Cloud ECS\n"},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, "kvm", DetectVirt(factsRoot(t, "", "", files), false))
		})
	}
	t.Run("none", func(t *testing.T) {
		require.Equal(t, "", DetectVirt(factsRoot(t, "", "", nil), false))
	})
	t.Run("empty sys_vendor", func(t *testing.T) {
		require.Equal(t, "", DetectVirt(factsRoot(t, "", "", map[string]string{"sys/class/dmi/id/sys_vendor": "\n"}), false))
	})
}

func TestDetectVirtIMDS(t *testing.T) {
	require.Equal(t, "ec2", DetectVirt(factsRoot(t, "", "", nil), true))
	require.Equal(t, "ec2", DetectVirt(factsRoot(t, "", "physical", nil), true))
	require.Equal(t, "ec2", DetectVirt(factsRoot(t, "", "xen", nil), true))
}

func TestDetectVirtContainer(t *testing.T) {
	for i, files := range []map[string]string{
		{".dockerenv": ""},
		{"run/.containerenv": ""},
		{"run/systemd/container": "docker\n"},
		{"proc/1/environ": "PATH=/bin\x00container=podman\x00"},
	} {
		t.Run("container "+strconv.Itoa(i), func(t *testing.T) {
			require.Equal(t, "container", DetectVirt(factsRoot(t, "", "ec2-nitro", files), true))
		})
	}
	for i, files := range []map[string]string{
		{"run/systemd/container": "\n"},
		{"proc/1/environ": "PATH=/bin\x00HOME=/\x00"},
		{"proc/1/environ": "xcontainer=1\x00"},
		{"proc/1/environ": "container=\x00"},
	} {
		t.Run("not container "+strconv.Itoa(i), func(t *testing.T) {
			require.Equal(t, "ec2", DetectVirt(factsRoot(t, "", "ec2-nitro", files), true))
		})
	}
	t.Run("unreadable environ", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads a mode 0 file")
		}
		root := factsRoot(t, "", "ec2-nitro", map[string]string{"proc/1/environ": "container=docker\x00"})
		require.NoError(t, os.Chmod(filepath.Join(root, "proc/1/environ"), 0))
		require.Equal(t, "ec2", DetectVirt(root, true))
	})
}

func TestSanitizeTagValue(t *testing.T) {
	for in, want := range map[string]string{
		"  Ubuntu 24.04.1 LTS\n":            "Ubuntu 24.04.1 LTS",
		"a\tb\x00c\x7fd\u0085e":             "a b c d e",
		"a  \n  b":                          "a b",
		"ok\xffok":                          "okok",
		"\x01\x02 ":                         "",
		strings.Repeat("a", 255) + " é":     strings.Repeat("a", 255),
		"Ubuntu \"24.04\" $HOME `x` \\ end": "Ubuntu \"24.04\" $HOME `x` \\ end",
	} {
		require.Equal(t, want, SanitizeTagValue(in), "%q", in)
	}
	got := SanitizeTagValue(strings.Repeat("é", 300))
	require.LessOrEqual(t, len(got), 256)
	require.True(t, utf8.ValidString(got))
	require.Equal(t, strings.Repeat("é", 128), got)
}

func TestHostFactsSanitizesValues(t *testing.T) {
	root := factsRoot(t, "", "", map[string]string{
		"etc/os-release": "ID=evil\nPRETTY_NAME=\"Evil\x07 OS  " + strings.Repeat("x", 400) + "\"\n",
	})
	got := HostFacts(FactSource{Root: root})
	name := got["os_name"]
	require.True(t, strings.HasPrefix(name, "Evil OS x"), name)
	require.LessOrEqual(t, len(name), 256)
	for i := 0; i < len(name); i++ {
		require.GreaterOrEqual(t, name[i], byte(0x20))
	}
}

// recordingRunner records every command the agent runs.
type recordingRunner struct {
	discover.Runner
	mu   sync.Mutex
	cmds []discover.Cmd
}

func (r *recordingRunner) Run(ctx context.Context, cmd discover.Cmd) ([]byte, error) {
	r.mu.Lock()
	r.cmds = append(r.cmds, cmd)
	r.mu.Unlock()
	return r.Runner.Run(ctx, cmd)
}

func fakeUname() (string, error) { return "6.8.0-45-generic", nil }

func TestFactsRunNoCommands(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	rec := &recordingRunner{Runner: fx.deps.Runner}
	fx.deps.Runner = rec
	fx.deps.FactsRoot = factsRoot(t, "ubuntu-24.04", "kvm", map[string]string{"proc/net/route": routeFixture(t, "eth0")})
	fx.deps.Uname = fakeUname
	fx.deps.Interfaces = lister(iface(2, "eth0", true, "10.20.30.106/24"))
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.discover(context.Background())
	require.Equal(t, "kvm", a.tags()["virt"], "the pass collected facts")
	require.Equal(t, "10.20.30.106", a.tags()["ip"], "the pass collected the ip facts")

	rec.mu.Lock()
	defer rec.mu.Unlock()
	sawSystemctl := false
	for _, c := range rec.cmds {
		name := filepath.Base(c.Name)
		require.Contains(t, []string{"pm2", "systemctl"}, name)
		require.NotContains(t, []string{"lsb_release", "systemd-detect-virt", "uname", "hostnamectl", "dmidecode"}, name)
		if name == "systemctl" {
			sawSystemctl = true
		}
	}
	require.True(t, sawSystemctl, "the recorder saw the discovery pass")
}

// The fact code imports no os/exec and calls no syscall.Exec or ForkExec.
func TestFactsNoExec(t *testing.T) {
	for _, name := range []string{"facts.go", "netfacts.go", "uname_linux.go", "uname_other.go"} {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, name, nil, 0)
		require.NoError(t, err, name)
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			require.NoError(t, err)
			require.NotEqual(t, "os/exec", p, name)
			if name == "netfacts.go" {
				require.NotEqual(t, "syscall", p, name)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "syscall" {
				require.NotContains(t, []string{"Exec", "ForkExec", "StartProcess"}, sel.Sel.Name, name)
			}
			return true
		})
	}
}

func TestAgentTagsIncludeFacts(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.cfg.Tags = map[string]string{"role": "web", "os": "custom"}
	fx.deps.FactsRoot = factsRoot(t, "ubuntu-24.04", "kvm", nil)
	fx.deps.Uname = fakeUname
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.discover(context.Background())
	require.Equal(t, map[string]string{
		"role": "web", "os": "custom", "os_version": "24.04", "os_name": "Ubuntu 24.04.1 LTS",
		"kernel": "6.8.0-45-generic", "arch": runtime.GOARCH, "virt": "kvm",
	}, a.tags())
}

func TestAgentTagsIncludeIPFacts(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.cfg.Tags = map[string]string{"role": "web", "ip": "192.0.2.1"}
	fx.deps.FactsRoot = factsRoot(t, "", "", map[string]string{"proc/net/route": routeFixture(t, "eth0")})
	fx.deps.Interfaces = lister(iface(1, "lo", true, "127.0.0.1/8"), iface(2, "eth0", true, "10.20.30.106/24"))
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.discover(context.Background())
	tags := a.tags()
	require.Equal(t, "192.0.2.1", tags["ip"], "agent.yaml overrides the fact")
	require.Equal(t, "10.20.30.106", tags["ips"])
}

// The ip facts are sticky: an empty pass keeps them and a change is adopted
// only when two consecutive passes agree.
func TestAgentIPFactStable(t *testing.T) {
	captureLogs(t)
	start := []NetInterface{iface(1, "lo", true, "127.0.0.1/8"), iface(2, "eth0", true, "10.20.30.106/24"), iface(3, "docker0", true, "172.17.0.1/16")}
	with := func(ip string) []NetInterface {
		out := slices.Clone(start)
		out[1] = iface(2, "eth0", true, ip+"/24")
		return out
	}
	newAgent := func(t *testing.T) (*Agent, *atomic.Pointer[[]NetInterface], *atomic.Pointer[error]) {
		var ifs atomic.Pointer[[]NetInterface]
		var lerr atomic.Pointer[error]
		ifs.Store(&start)
		fx := newFixture(t, "https://127.0.0.1:1", "")
		fx.deps.FactsRoot = factsRoot(t, "", "", map[string]string{"proc/net/route": routeFixture(t, "eth0")})
		fx.deps.Interfaces = func(func(string) bool) ([]NetInterface, error) {
			if e := lerr.Load(); e != nil {
				return nil, *e
			}
			return slices.Clone(*ifs.Load()), nil
		}
		a, err := New(fx.cfg, "1.0.0", fx.deps)
		require.NoError(t, err)
		a.discover(context.Background())
		require.Equal(t, "10.20.30.106", a.tags()["ip"], "the startup facts are adopted at once")
		return a, &ifs, &lerr
	}
	set := func(p *atomic.Pointer[[]NetInterface], ifs []NetInterface) { p.Store(&ifs) }
	ctx := context.Background()

	t.Run("stable", func(t *testing.T) {
		a, ifs, _ := newAgent(t)
		first := a.tags()
		rev := slices.Clone(start)
		slices.Reverse(rev)
		set(ifs, rev)
		a.discover(ctx)
		require.Equal(t, first, a.tags())
	})
	t.Run("lister error", func(t *testing.T) {
		a, _, lerr := newAgent(t)
		e := errors.New("netlink")
		lerr.Store(&e)
		a.discover(ctx)
		require.Equal(t, "10.20.30.106", a.tags()["ip"])
		require.Equal(t, "10.20.30.106", a.tags()["ips"])
	})
	t.Run("empty pass", func(t *testing.T) {
		a, ifs, _ := newAgent(t)
		set(ifs, nil)
		a.discover(ctx)
		require.Equal(t, "10.20.30.106", a.tags()["ip"])
		require.Equal(t, "10.20.30.106", a.tags()["ips"])
	})
	t.Run("change adopted on the second pass", func(t *testing.T) {
		a, ifs, _ := newAgent(t)
		set(ifs, with("10.20.30.107"))
		a.discover(ctx)
		require.Equal(t, "10.20.30.106", a.tags()["ip"])
		a.discover(ctx)
		require.Equal(t, "10.20.30.107", a.tags()["ip"])
		require.Equal(t, "10.20.30.107", a.tags()["ips"])
	})
	t.Run("one-pass blip", func(t *testing.T) {
		a, ifs, _ := newAgent(t)
		for _, ip := range []string{"10.20.30.107", "10.20.30.106", "10.20.30.106"} {
			set(ifs, with(ip))
			a.discover(ctx)
			require.Equal(t, "10.20.30.106", a.tags()["ip"])
		}
	})
	t.Run("blip does not leave a stale pending", func(t *testing.T) {
		a, ifs, _ := newAgent(t)
		for _, ip := range []string{"10.20.30.107", "10.20.30.106", "10.20.30.107"} {
			set(ifs, with(ip))
			a.discover(ctx)
			require.Equal(t, "10.20.30.106", a.tags()["ip"])
		}
	})
}

func TestAgentNoFactsWithoutRoot(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.discover(context.Background())
	require.Equal(t, map[string]string{"role": "web"}, a.tags())
}

func TestAgentFactsRefreshOnDiscover(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	root := factsRoot(t, "ubuntu-24.04", "", nil)
	fx.deps.FactsRoot = root
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.discover(context.Background())
	require.Equal(t, "24.04", a.tags()["os_version"])

	raw, err := os.ReadFile(filepath.Join("testdata", "facts", "os-release", "ubuntu-18.04"))
	require.NoError(t, err)
	writeRootFile(t, root, "etc/os-release", string(raw))
	a.discover(context.Background())
	require.Equal(t, "18.04", a.tags()["os_version"])
}

// A failed IMDS refresh keeps the previous AWS set, so virt does not flip
// from ec2 to xen on an old Xen-based instance.
func TestAgentFactsStableAcrossIMDSFailure(t *testing.T) {
	captureLogs(t)
	var failToken atomic.Bool
	var failedPuts atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			if failToken.Load() {
				failedPuts.Add(1)
				http.Error(w, "boom", 500)
				return
			}
			_, _ = w.Write([]byte("tok"))
		case "/latest/meta-data/instance-id":
			_, _ = w.Write([]byte("i-0abc"))
		case "/latest/meta-data/placement/region":
			_, _ = w.Write([]byte("us-east-1"))
		case "/latest/meta-data/instance-type":
			_, _ = w.Write([]byte("t3.large"))
		case "/latest/meta-data/placement/availability-zone":
			_, _ = w.Write([]byte("us-east-1b"))
		case "/latest/meta-data/local-ipv4":
			_, _ = w.Write([]byte("10.20.30.106"))
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.cfg.AWSMetadata = nil
	fx.deps.IMDSBase = srv.URL
	// Plain Xen DMI (no "amazon" in product_version): virt is ec2 only
	// through the kept AWS set, so a regression would show "xen".
	fx.deps.FactsRoot = factsRoot(t, "", "xen", nil)
	require.Equal(t, "xen", DetectVirt(fx.deps.FactsRoot, false))
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.discover(context.Background())
	tags := a.tags()
	require.Equal(t, "ec2", tags["virt"])
	require.Equal(t, "t3.large", tags["instance_type"])
	require.Equal(t, "us-east-1b", tags["availability_zone"])
	require.Equal(t, "10.20.30.106", tags["ec2.local_ipv4"])

	failToken.Store(true)
	a.mu.Lock()
	a.awsAt = a.awsAt.Add(-awsRefreshEvery)
	a.mu.Unlock()
	a.discover(context.Background())
	require.Positive(t, failedPuts.Load(), "the second discover reached the failing token endpoint")
	tags = a.tags()
	require.Equal(t, "ec2", tags["virt"])
	require.Equal(t, "t3.large", tags["instance_type"])
	require.Equal(t, "10.20.30.106", tags["ec2.local_ipv4"])
}

func TestPushCarriesFacts(t *testing.T) {
	captureLogs(t)
	fc := newFakeCentral(t)
	fc.intervalMS = 100
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	fx.deps.FactsRoot = factsRoot(t, "debian-12", "physical", nil)
	startAgent(t, fx)
	require.Eventually(t, func() bool { return len(fc.received()) > 0 }, 5*time.Second, 20*time.Millisecond)
	tags := fc.received()[0].Tags
	require.Equal(t, "debian", tags["os"])
	require.Equal(t, "physical", tags["virt"])
	require.Equal(t, "web", tags["role"])
}
