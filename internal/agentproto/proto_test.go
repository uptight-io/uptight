package agentproto

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
)

func TestRoundTrip(t *testing.T) {
	at := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	in := PushRequest{
		AgentID:           "abc",
		Hostname:          "web-1",
		Version:           "1.0.0",
		Tags:              map[string]string{"env": "prod"},
		AssignmentVersion: "v1",
		InventoryHash:     "h1",
		Inventory: []InventoryItem{
			{Kind: "pm2", Identity: "api", Display: "api", User: "app", State: "online", Description: "API"},
		},
		Results: []ResultMsg{{
			Check:     "web-1:pm2:api",
			Status:    check.StatusDown,
			Message:   "stopped",
			LatencyMS: 12,
			At:        at,
			Steps: []check.StepResult{
				{Index: 0, Name: "probe", Method: "GET", URL: "http://x", HTTPStatus: 500, Status: check.StatusDown, Latency: time.Second, Message: "boom"},
			},
			Disk:  &check.DiskInfo{Mount: "/var", UsedPct: 91},
			Certs: []check.CertInfo{{Host: "h", DaysLeft: 3}},
			Host:  &check.HostInfo{Kind: "cpu", Source: "host", Pct: new(93), WindowS: 300, CoveredS: 300, CPUs: 4},
		}},
		SentAt:       at.Add(time.Second),
		PackagesHash: "h",
		Packages: &PackageReport{Format: "dpkg", OS: "ubuntu", Release: "22.04", Codename: "jammy", Kernel: "5.15.0-1050-aws",
			Packages: []Package{{Name: "libc6", Version: "2.35-0ubuntu3.1", Arch: "amd64", Source: "glibc"}}},
	}
	b, err := json.Marshal(in)
	require.NoError(t, err)
	require.Contains(t, string(b), `"packages":{"format":"dpkg"`)
	require.Contains(t, string(b), `{"n":"libc6","v":"2.35-0ubuntu3.1","a":"amd64","s":"glibc"}`)
	var out PushRequest
	require.NoError(t, json.Unmarshal(b, &out))
	require.Equal(t, in, out)

	resp := PushResponse{
		AssignmentVersion: "v",
		Assignment: &Assignment{Version: "v", Checks: []CheckSpec{
			{Name: "h:disk:var", Kind: "disk", Target: "/var", Disk: &DiskSpec{80, 90, 85, 95}},
			{Name: "h:cpu", Kind: "cpu", Target: "cpu", Host: &HostSpec{90, 98, 300, 40}},
		}},
		RunNow:       []string{"h:pm2:api", "h:disk:var"},
		NeedPackages: true,
	}
	b, err = json.Marshal(resp)
	require.NoError(t, err)
	require.Contains(t, string(b), `"run_now":["h:pm2:api","h:disk:var"]`)
	require.Contains(t, string(b), `"need_packages":true`)
	require.Contains(t, string(b), `"disk":{"warn_pct":80,"crit_pct":90,"inode_warn_pct":85,"inode_crit_pct":95}`)
	require.Contains(t, string(b), `"host":{"warn_pct":90,"crit_pct":98,"window_s":300,"pressure_warn_pct":40}`)
	var outResp PushResponse
	require.NoError(t, json.Unmarshal(b, &outResp))
	require.Equal(t, resp, outResp)
}

func TestPushResponseRunNowOmitEmpty(t *testing.T) {
	b, err := json.Marshal(PushResponse{AssignmentVersion: "v", PushIntervalMS: 15000})
	require.NoError(t, err)
	require.NotContains(t, string(b), "run_now")
}

// TestOldAgentIgnoresRunNow pins that an agent built before run_now (0.3.6
// PushResponse) decodes a new response without error and ignores the field
// and any other unknown field.
func TestOldAgentIgnoresRunNow(t *testing.T) {
	type pushResponse036 struct {
		AssignmentVersion string      `json:"assignment_version"`
		Assignment        *Assignment `json:"assignment,omitempty"`
		NeedInventory     bool        `json:"need_inventory,omitempty"`
		PushIntervalMS    int         `json:"push_interval_ms"`
	}
	var old pushResponse036
	require.NoError(t, json.Unmarshal([]byte(`{"assignment_version":"v","push_interval_ms":15000,"need_inventory":true,"run_now":["h:pm2:api"],"future":{"x":1}}`), &old))
	require.Equal(t, pushResponse036{AssignmentVersion: "v", PushIntervalMS: 15000, NeedInventory: true}, old)
}

func TestInventoryHashOrderIndependent(t *testing.T) {
	a := InventoryItem{Kind: "java", Identity: "a.jar", Display: "a", State: "running"}
	b := InventoryItem{Kind: "node", Identity: "/srv/x/current/app.js", Display: "x", State: "running"}
	c := InventoryItem{Kind: "pm2", Identity: "api", Display: "api", State: "online"}
	h1 := InventoryHash([]InventoryItem{a, b, c})
	h2 := InventoryHash([]InventoryItem{c, a, b})
	require.Equal(t, h1, h2)
	require.Len(t, h1, 16)

	c2 := c
	c2.State = "stopped"
	require.NotEqual(t, h1, InventoryHash([]InventoryItem{a, b, c2}))

	require.Equal(t, "empty", InventoryHash(nil))
	require.Equal(t, "empty", InventoryHash([]InventoryItem{}))
}

func TestPackagesHash(t *testing.T) {
	a := Package{Name: "libc6", Version: "2.35-0ubuntu3.1", Arch: "amd64", Source: "glibc"}
	b := Package{Name: "libc6", Version: "2.35-0ubuntu3.1", Arch: "i386", Source: "glibc"}
	c := Package{Name: "bash", Version: "5.1-6ubuntu1.1", Arch: "amd64"}
	base := PackageReport{Format: "dpkg", OS: "ubuntu", Release: "22.04", Kernel: "5.15.0-1050-aws",
		Packages: []Package{a, b, c}}
	h := PackagesHash(base)
	require.Regexp(t, `^[0-9a-f]{16}$`, h)

	reordered := base
	reordered.Packages = []Package{c, b, a}
	require.Equal(t, h, PackagesHash(reordered))
	require.Equal(t, []Package{c, b, a}, reordered.Packages, "the caller's slice is not reordered")

	for name, mod := range map[string]func(r *PackageReport){
		"version": func(r *PackageReport) {
			r.Packages = []Package{a, b, {Name: "bash", Version: "5.1-6ubuntu1.2", Arch: "amd64"}}
		},
		"kernel":      func(r *PackageReport) { r.Kernel = "5.15.0-1066-aws" },
		"release":     func(r *PackageReport) { r.Release = "24.04" },
		"unsupported": func(r *PackageReport) { r.Unsupported = "x" },
		"truncated":   func(r *PackageReport) { r.Truncated = true },
	} {
		r := base
		r.Packages = append([]Package(nil), base.Packages...)
		mod(&r)
		require.NotEqual(t, h, PackagesHash(r), name)
	}
	require.Regexp(t, `^[0-9a-f]{16}$`, PackagesHash(PackageReport{}))
	require.Equal(t, PackagesHash(PackageReport{}), PackagesHash(PackageReport{Packages: []Package{}}))
}

func TestAssignmentVersionStable(t *testing.T) {
	x := CheckSpec{Name: "h:pm2:a", Kind: "pm2", Target: "a", IntervalMS: 30000, TimeoutMS: 10000}
	y := CheckSpec{Name: "h:tcp", Kind: "tcp", Target: "127.0.0.1:80", IntervalMS: 30000, TimeoutMS: 10000}
	v1 := Assignment{Checks: []CheckSpec{x, y}}.ComputeVersion()
	v2 := Assignment{Checks: []CheckSpec{y, x}}.ComputeVersion()
	require.Equal(t, v1, v2)
	require.Len(t, v1, 16)

	y2 := y
	y2.IntervalMS = 60000
	require.NotEqual(t, v1, Assignment{Checks: []CheckSpec{x, y2}}.ComputeVersion())

	d := CheckSpec{Name: "h:disk:var", Kind: "disk", Target: "/var", Disk: &DiskSpec{80, 90, 85, 95}}
	d2 := d
	d2.Disk = &DiskSpec{81, 90, 85, 95}
	require.NotEqual(t, Assignment{Checks: []CheckSpec{x, d}}.ComputeVersion(),
		Assignment{Checks: []CheckSpec{x, d2}}.ComputeVersion())

	h := CheckSpec{Name: "h:cpu", Kind: "cpu", Target: "cpu", Host: &HostSpec{90, 98, 300, 40}}
	h2 := h
	h2.Host = &HostSpec{90, 98, 600, 40}
	require.NotEqual(t, Assignment{Checks: []CheckSpec{x, h}}.ComputeVersion(),
		Assignment{Checks: []CheckSpec{x, h2}}.ComputeVersion())
}

func TestDefaultHostSpec(t *testing.T) {
	require.Equal(t, HostSpec{90, 95, 300, 40}, DefaultHostSpec("cpu"))
	require.Equal(t, HostSpec{90, 95, 300, 40}, DefaultHostSpec("memory"))
	require.Equal(t, HostSpec{90, 95, 300, 40}, DefaultHostSpec("io"))
	require.Equal(t, HostSpec{}, DefaultHostSpec("disk"))
	require.True(t, IsHostKind("io"))
	require.True(t, IsHostKind("cpu"))
	require.True(t, IsHostKind("memory"))
	require.False(t, IsHostKind("disk"))
	require.Equal(t, []string{"cpu", "memory", "io"}, HostKinds)
}

func TestNormalizeAndEvalDiskHostSpecs(t *testing.T) {
	require.Equal(t, DefaultDiskSpec, NormalizeDiskSpec(nil))
	require.Equal(t, DefaultDiskSpec, NormalizeDiskSpec(&DiskSpec{WarnPct: 95, CritPct: 90, InodeWarnPct: 0, InodeCritPct: 105}))
	ds := NormalizeDiskSpec(&DiskSpec{WarnPct: 90, CritPct: 95, InodeWarnPct: 80, InodeCritPct: 90})
	require.Equal(t, check.StatusUp, EvalDiskStatus(check.DiskInfo{UsedPct: 89, InodesUsedPct: new(79)}, ds))
	require.Equal(t, check.StatusWarning, EvalDiskStatus(check.DiskInfo{UsedPct: 90, InodesUsedPct: new(79)}, ds))
	require.Equal(t, check.StatusDown, EvalDiskStatus(check.DiskInfo{UsedPct: 85, InodesUsedPct: new(90)}, ds))

	require.Equal(t, DefaultHostSpec("cpu"), NormalizeHostSpec("cpu", nil))
	require.Equal(t, DefaultHostSpec("memory"), NormalizeHostSpec("memory", &HostSpec{WarnPct: 95, CritPct: 90, WindowS: 10, PressureWarnPct: 105}))
	hs := NormalizeHostSpec("cpu", &HostSpec{WarnPct: 85, CritPct: 92, WindowS: 300, PressureWarnPct: 40})
	require.Equal(t, check.StatusUp, EvalHostStatus(check.HostInfo{Pct: new(84), PressurePct: new(39)}, hs))
	require.Equal(t, check.StatusWarning, EvalHostStatus(check.HostInfo{Pct: new(85), PressurePct: new(10)}, hs))
	require.Equal(t, check.StatusDown, EvalHostStatus(check.HostInfo{Pct: new(92)}, hs))
}

func splitCamel(s string) []string {
	var out []string
	var cur []rune
	rs := []rune(s)
	for i, r := range rs {
		if i > 0 && unicode.IsUpper(r) &&
			(unicode.IsLower(rs[i-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]))) {
			out = append(out, string(cur))
			cur = nil
		}
		cur = append(cur, r)
	}
	if len(cur) > 0 {
		out = append(out, string(cur))
	}
	return out
}

func TestNoCommandFields(t *testing.T) {
	banned := map[string]bool{"cmd": true, "command": true, "exec": true, "script": true, "argv": true, "shell": true}
	types := []reflect.Type{
		reflect.TypeOf(EnrollRequest{}), reflect.TypeOf(EnrollResponse{}),
		reflect.TypeOf(InventoryItem{}), reflect.TypeOf(ResultMsg{}),
		reflect.TypeOf(PushRequest{}), reflect.TypeOf(PushResponse{}),
		reflect.TypeOf(Assignment{}), reflect.TypeOf(CheckSpec{}), reflect.TypeOf(Expect{}),
		reflect.TypeOf(DiskSpec{}), reflect.TypeOf(check.DiskInfo{}), reflect.TypeOf(ProbeSpec{}),
		reflect.TypeOf(HostSpec{}), reflect.TypeOf(check.HostInfo{}),
		reflect.TypeOf(UpgradeReport{}), reflect.TypeOf(UpgradeOutcome{}), reflect.TypeOf(UpgradeOrder{}),
		reflect.TypeOf(Package{}), reflect.TypeOf(PackageReport{}),
		reflect.TypeOf(ContainerItem{}), reflect.TypeOf(ContainerReplica{}), reflect.TypeOf(ContainerSpec{}),
		reflect.TypeOf(check.ContainerInfo{}), reflect.TypeOf(check.ContainerReplicaInfo{}),
	}
	require.Equal(t, []string{"assignment", "version"}, lower(splitCamel("AssignmentVersion")))
	for _, ty := range types {
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			tokens := lower(splitCamel(f.Name))
			if name, _, _ := strings.Cut(f.Tag.Get("json"), ","); name != "" {
				tokens = append(tokens, lower(strings.Split(name, "_"))...)
			}
			for _, tok := range tokens {
				require.False(t, banned[tok], "%s.%s has banned token %q", ty.Name(), f.Name, tok)
			}
		}
	}
}

func TestUpgradeWireNames(t *testing.T) {
	b, err := json.Marshal(PushResponse{Upgrade: &UpgradeOrder{Version: "0.8.1"}})
	require.NoError(t, err)
	require.Contains(t, string(b), `"upgrade":{"version":"0.8.1"}`)
	b, err = json.Marshal(PushResponse{})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"upgrade"`)
	b, err = json.Marshal(PushRequest{})
	require.NoError(t, err)
	require.NotContains(t, string(b), `"upgrade"`)

	at := time.Date(2026, 11, 10, 14, 0, 0, 0, time.UTC)
	in := PushRequest{AgentID: "a", Upgrade: &UpgradeReport{Auto: true, Supported: false, Reason: "not installed from the deb",
		Last: &UpgradeOutcome{Version: "0.8.1", State: "failed", Error: "E: boom", At: at}}}
	b, err = json.Marshal(in)
	require.NoError(t, err)
	require.Contains(t, string(b), `"upgrade":{"auto":true,"supported":false,"reason":"not installed from the deb","last":{"version":"0.8.1","state":"failed","error":"E: boom","at":"2026-11-10T14:00:00Z"}}`)
	var out PushRequest
	require.NoError(t, json.Unmarshal(b, &out))
	require.Equal(t, in, out)
	require.Equal(t, []string{"ok", "failed", "held", "not_in_repo", "locked", "invalid", "rolled_back"}, UpgradeStates)

	// method is omitted when empty (agents before 0.10.0 never send it).
	require.NotContains(t, string(b), `"method"`)
	b, err = json.Marshal(UpgradeReport{Auto: true, Supported: true, Method: UpgradeMethodSelf})
	require.NoError(t, err)
	require.Equal(t, `{"auto":true,"supported":true,"method":"self"}`, string(b))
	var old struct {
		Auto, Supported bool
	}
	require.NoError(t, json.Unmarshal(b, &old), "a report with method still decodes where method is unknown")
	require.Equal(t, "apt", UpgradeMethodApt)
}

func lower(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.ToLower(s)
	}
	return out
}

func TestFactKeys(t *testing.T) {
	for _, k := range []string{"os", "os_version", "os_name", "kernel", "arch", "virt", "instance_type", "availability_zone",
		"ip", "ips", "ec2.local_ipv4", "ec2.public_ipv4"} {
		require.True(t, IsFactKey(k), k)
	}
	require.Len(t, FactKeys, 12)
	for _, k := range []string{"region", "role", "ec2.os", "", "ec2.name", "ec2.local_ipv4x"} {
		require.False(t, IsFactKey(k), k)
	}
	require.Equal(t, 256, MaxTagLen)
}

func TestCheckSpecCertWarnDaysJSON(t *testing.T) {
	b, err := json.Marshal(CheckSpec{Name: "a"})
	require.NoError(t, err)
	require.NotContains(t, string(b), "cert_warn_days")
	b, err = json.Marshal(CheckSpec{Name: "a", CertWarnDays: 9})
	require.NoError(t, err)
	require.Contains(t, string(b), `"cert_warn_days":9`)
}

func TestProbeSpecJSON(t *testing.T) {
	in := PushResponse{AssignmentVersion: "v", Assignment: &Assignment{Version: "v", Checks: []CheckSpec{{
		Name: "billing-internal", Kind: "probe", IntervalMS: 60000, TimeoutMS: 10000,
		Probe: &ProbeSpec{
			Check:        json.RawMessage(`{"Name":"billing-internal","Type":"http","URL":"http://x/"}`),
			MaxRedirects: 10, CertWarnDays: 5,
		},
	}}}}
	b, err := json.Marshal(in)
	require.NoError(t, err)
	require.Contains(t, string(b), `"probe":{"check":{"Name":"billing-internal"`)
	require.Contains(t, string(b), `"cert_warn_days":5`)
	var out PushResponse
	require.NoError(t, json.Unmarshal(b, &out))
	require.Equal(t, in, out)
}
