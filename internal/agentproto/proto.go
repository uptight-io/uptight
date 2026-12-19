// Package agentproto defines the wire types shared by the Uptight agent and
// central. No type here carries a command, script or argv field: nothing
// central sends can make the agent run anything.
package agentproto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"time"

	"uptight.io/uptight/internal/check"
)

// ProtocolVersion is the wire protocol version.
const ProtocolVersion = 1

// MaxTagLen is the longest tag key or value central keeps, in bytes.
const MaxTagLen = 256

// FactKeys are the reported tag keys that carry host facts. Central
// ranks them below every other tag, gating each key by the version of the
// agent that reports it (agents.isReportedFact): ip, ips, ec2.local_ipv4 and
// ec2.public_ipv4 are facts only from agents that report them.
var FactKeys = []string{"os", "os_version", "os_name", "kernel", "arch", "virt", "instance_type", "availability_zone",
	"ip", "ips", "ec2.local_ipv4", "ec2.public_ipv4"}

// IsFactKey reports whether k is one of FactKeys.
func IsFactKey(k string) bool {
	return slices.Contains(FactKeys, k)
}

type EnrollRequest struct {
	Token    string            `json:"token"`
	AgentID  string            `json:"agent_id"`
	Hostname string            `json:"hostname"`
	Version  string            `json:"version"`
	Tags     map[string]string `json:"tags,omitempty"`
}

type EnrollResponse struct {
	AgentKey    string `json:"agent_key"`
	DisplayHost string `json:"display_host"`
	// Capabilities are what this central supports beyond the base protocol
	// (capabilities.go). Centrals before containers shipped never
	// send it; agents that predate a capability ignore it.
	Capabilities []string `json:"capabilities,omitempty"`
}

// InventoryItem is a discovered process, unit, disk, host resource,
// container or container runtime. Kind is
// pm2|java|node|systemd|disk|cpu|memory|io|container|container-runtime; a
// disk's Identity is its mount point, a host resource's Identity equals
// its Kind, and a container's is described at ContainerKind.
type InventoryItem struct {
	Kind        string `json:"kind"`
	Identity    string `json:"identity"`
	Display     string `json:"display"`
	User        string `json:"user,omitempty"`
	State       string `json:"state"`
	Description string `json:"description,omitempty"`
	// Vendor, Version and VendorSource describe the Java runtime of a java
	// item (that of the identity's lowest-PID process): Vendor is a label
	// such as "Eclipse Temurin" ("" when unknown), Version its Java
	// version when known, and VendorSource how the vendor was found
	// (VendorSourceRelease, VendorSourcePath, or "" when unknown). They
	// are omitted when empty, so an item without them hashes as before.
	// Agents 0.9.2 and older never set them; centrals 0.9.2 and older
	// ignore them, and later centrals drop them on other kinds.
	Vendor       string `json:"vendor,omitempty"`
	Version      string `json:"version,omitempty"`
	VendorSource string `json:"vendor_source,omitempty"`
	// Container describes a container or container-runtime item (nil on
	// every other kind; centrals drop it there). It is omitted when nil,
	// so items without it hash as before.
	Container *ContainerItem `json:"container,omitempty"`
}

// The VendorSource values of a java InventoryItem.
const (
	// VendorSourceRelease: the JDK's release file named the implementor
	// (the install path may refine the label, such as Oracle JDK rather
	// than Oracle).
	VendorSourceRelease = "release"
	// VendorSourcePath: only the java executable's install path told.
	VendorSourcePath = "path"
)

// MaxRuntimeField is the longest Vendor or Version of an InventoryItem, in
// bytes; the agent cuts them and central drops longer ones.
const MaxRuntimeField = 64

// StateIgnoredBuiltin is the State of an inventory item the agent never
// watches (a build-tool daemon or uptight-agent's own upgrade unit).
// Central lists it as ignored.
const StateIgnoredBuiltin = "ignored-builtin"

// BuiltinIgnoredJava are the java identities (main classes) of build-tool
// daemons: Gradle, Kotlin compile and Maven. The agent inventories them with
// StateIgnoredBuiltin, and tag rule runs entries never count them.
var BuiltinIgnoredJava = []string{
	"org.gradle.launcher.daemon.bootstrap.GradleDaemon",
	"org.jetbrains.kotlin.daemon.KotlinCompileDaemon",
	"org.codehaus.plexus.classworlds.launcher.Launcher",
}

// IsBuiltinIgnoredJava reports whether a java identity is one of
// BuiltinIgnoredJava.
func IsBuiltinIgnoredJava(identity string) bool {
	return slices.Contains(BuiltinIgnoredJava, identity)
}

type ResultMsg struct {
	Check     string             `json:"check"`
	Status    check.Status       `json:"status"`
	Message   string             `json:"message"`
	LatencyMS int                `json:"latency_ms"`
	At        time.Time          `json:"at"`
	Steps     []check.StepResult `json:"steps,omitempty"`
	Disk      *check.DiskInfo    `json:"disk,omitempty"`
	// Certs are the certificates a probe saw. Agents before 0.5.0 never
	// set it.
	Certs []check.CertInfo `json:"certs,omitempty"`
	// Host is a cpu, memory or io measurement. Agents before 0.6.0 never
	// set it.
	Host *check.HostInfo `json:"host,omitempty"`
	// Container is a container or container-runtime check's detail.
	// Agents before containers shipped never set it.
	Container *check.ContainerInfo `json:"container,omitempty"`
	// Timing is the HTTP phase durations and download size when measured.
	// Older centrals ignore it; older agents omit it.
	Timing *check.HTTPTiming `json:"timing,omitempty"`
}

type PushRequest struct {
	AgentID           string            `json:"agent_id"`
	Hostname          string            `json:"hostname"`
	Version           string            `json:"version"`
	Tags              map[string]string `json:"tags,omitempty"`
	AssignmentVersion string            `json:"assignment_version"`
	InventoryHash     string            `json:"inventory_hash"`
	Inventory         []InventoryItem   `json:"inventory,omitempty"`
	Results           []ResultMsg       `json:"results"`
	// SentAt is the agent's clock when the request is sent; central uses it
	// to correct results for clock skew.
	SentAt time.Time `json:"sent_at"`
	// Upgrade is what the agent reports about upgrading itself. Agents
	// before 0.8.0 never send it; centrals before 0.8.0 ignore it.
	Upgrade *UpgradeReport `json:"upgrade,omitempty"`
	// PackagesHash is PackagesHash of the agent's current package report,
	// sent on every push; Packages carries the report only when the hash
	// changed or central asked (PushResponse.NeedPackages). Agents before
	// 0.9.0 never send them; centrals before 0.9.0 ignore them.
	PackagesHash string         `json:"packages_hash,omitempty"`
	Packages     *PackageReport `json:"packages,omitempty"`
	// Remediation is what the agent reports about vulnerability
	// remediation (remediation.go). Agents before 0.10.0 never send it;
	// centrals before 0.10.0 ignore it.
	Remediation *RemediationReport `json:"remediation,omitempty"`
	// BuiltinCounts counts, by reason (the Builtin* keys), the items the
	// agent saw but never inventories, such as Kubernetes-managed or
	// docker run --rm containers. It is sent on every push by an agent
	// that has any, is not part of InventoryHash, and changes nothing
	// central assigns. Agents before containers shipped never send it;
	// older centrals ignore it.
	BuiltinCounts map[string]int `json:"builtin_counts,omitempty"`
}

type PushResponse struct {
	AssignmentVersion string      `json:"assignment_version"`
	Assignment        *Assignment `json:"assignment,omitempty"`
	NeedInventory     bool        `json:"need_inventory,omitempty"`
	PushIntervalMS    int         `json:"push_interval_ms"`
	// RunNow names assigned checks central asks the agent to run at
	// once, outside their schedule (Run now in the UI). Names only;
	// unknown names are ignored. Agents before 0.3.8 ignore the field.
	RunNow []string `json:"run_now,omitempty"`
	// Upgrade asks the agent to install a version through the host's
	// upgrade unit. Centrals before 0.8.0 never send it; agents before
	// 0.8.0 ignore it (and central never sends it to them).
	Upgrade *UpgradeOrder `json:"upgrade,omitempty"`
	// NeedPackages asks the agent to send its full package report with the
	// next push. Centrals before 0.9.0 never send it; agents before 0.9.0
	// ignore it.
	NeedPackages bool `json:"need_packages,omitempty"`
	// Remediation asks the agent to upgrade packages through the host's
	// remediation unit, and RemediationAck names the results central has
	// recorded (the agent then forgets them). Central sends them only to
	// agents that send a RemediationReport; agents before 0.10.0 ignore
	// them.
	Remediation    *RemediationOrder `json:"remediation,omitempty"`
	RemediationAck []string          `json:"remediation_ack,omitempty"`
	// Capabilities are what this central supports beyond the base protocol
	// (capabilities.go), sent with every response so an agent
	// learns of a central upgrade or downgrade. Centrals before containers
	// shipped never send it; agents that predate a capability ignore it.
	Capabilities []string `json:"capabilities,omitempty"`
}

// Package is one installed OS package. Keys are short: a host reports
// thousands.
type Package struct {
	Name          string `json:"n"`
	Version       string `json:"v"`
	Arch          string `json:"a,omitempty"`
	Source        string `json:"s,omitempty"`  // dpkg source package; "" when it equals Name
	SourceVersion string `json:"sv,omitempty"` // dpkg source version; "" when it equals Version
}

// PackageReport is what an agent (0.9.0+) reports about its OS packages.
type PackageReport struct {
	Format      string    `json:"format"`             // "dpkg" | "nix" | ""
	OS          string    `json:"os"`                 // os-release ID
	Release     string    `json:"release"`            // VERSION_ID
	Codename    string    `json:"codename,omitempty"` // VERSION_CODENAME
	Kernel      string    `json:"kernel"`             // /proc/sys/kernel/osrelease
	Unsupported string    `json:"unsupported,omitempty"`
	Truncated   bool      `json:"truncated,omitempty"`
	Packages    []Package `json:"packages"`
}

// Package report limits, kept by both the agent and central: at most
// MaxPackages packages; name, version, source and source version at most
// MaxPackageField bytes, arch at most MaxPackageArch.
const (
	MaxPackages     = 20000
	MaxPackageField = 256
	MaxPackageArch  = 32
)

// UpgradeStates are the outcome states of an upgrade: the states the deb's
// upgrade script writes, and rolled_back, written by a self-updating agent
// (0.10.0) whose new version did not reach central in time or kept failing
// to start. A self-update also writes ok, failed, invalid (a refused order,
// or a release whose signature, version, OS or architecture does not check
// out) and not_in_repo (the release is not published at the download URL).
// Centrals before 0.10.0 drop an outcome in rolled_back.
var UpgradeStates = []string{"ok", "failed", "held", "not_in_repo", "locked", "invalid", "rolled_back"}

// Upgrade methods an agent reports (UpgradeReport.Method).
const (
	// UpgradeMethodApt is a deb install: the deb's upgrade unit runs apt.
	UpgradeMethodApt = "apt"
	// UpgradeMethodSelf is any other install: the agent replaces its own
	// binary with a release signed by the key compiled into it.
	UpgradeMethodSelf = "self"
)

// UpgradeOutcome is the last result of the host's upgrade script
// (status.json), or of the agent's self-update. At is the agent's clock.
type UpgradeOutcome struct {
	Version string    `json:"version"`
	State   string    `json:"state"`
	Error   string    `json:"error,omitempty"` // the tail of the apt output, <= 2 KiB
	At      time.Time `json:"at"`
}

// UpgradeReport is what an agent (0.8.0+) reports about upgrading itself.
type UpgradeReport struct {
	Auto      bool            `json:"auto"`      // agent.yaml auto_upgrade
	Supported bool            `json:"supported"` // Method works on this host now
	Reason    string          `json:"reason,omitempty"`
	Last      *UpgradeOutcome `json:"last,omitempty"`
	// Method is how this agent upgrades: UpgradeMethodApt,
	// UpgradeMethodSelf, or "" for an install the agent never upgrades
	// itself (Nix, containers). Reason says why when Supported is false.
	// Agents before 0.10.0 never send it (they upgrade only by apt);
	// centrals before 0.10.0 ignore it.
	Method string `json:"method,omitempty"`
}

// UpgradeOrder asks the agent to install Version (strict x.y.z) through
// the host's upgrade unit, or (0.10.0, UpgradeMethodSelf) by replacing its
// own binary with that version's signed release. The agent applies its own checks (including
// its 1h backoff) to every order alike. Agents before 0.8.0 never
// receive one.
type UpgradeOrder struct {
	Version string `json:"version"`
}

type Assignment struct {
	Version string      `json:"version"`
	Checks  []CheckSpec `json:"checks"`
}

// CheckSpec describes one check for the agent to run. Kind is
// pm2|java|node|systemd|disk|cpu|memory|io|tcp|http|probe|container|container-runtime.
// Target is the pm2 app name, the java/node identity, the systemd unit, the
// mount point for disk, the kind itself for cpu, memory and io, host:port
// for tcp, the URL for http, empty for probe (Probe carries the check), the
// container identity for container, or the runtime name for
// container-runtime.
type CheckSpec struct {
	Name            string    `json:"name"`
	Kind            string    `json:"kind"`
	Target          string    `json:"target"`
	IntervalMS      int       `json:"interval_ms"`
	RetryIntervalMS int       `json:"retry_interval_ms,omitempty"`
	TimeoutMS       int       `json:"timeout_ms"`
	HealthURL  string    `json:"health_url,omitempty"`
	Expect     *Expect   `json:"expect,omitempty"`
	Disk       *DiskSpec `json:"disk,omitempty"`
	// CertWarnDays is central's effective certificate warn days for an http
	// check or a health URL; 0 means the agent's built-in default. Agents
	// <= 0.4.2 ignore it.
	CertWarnDays int `json:"cert_warn_days,omitempty"`
	// Probe is the outside check of a probe spec (Kind "probe"). Agents
	// before 0.5.0 never receive one.
	Probe *ProbeSpec `json:"probe,omitempty"`
	// Host holds a cpu, memory or io check's settings. Agents before 0.6.0
	// never receive one.
	Host *HostSpec `json:"host,omitempty"`
	// Container holds a container check's settings. Agents before
	// containers shipped never receive a container or container-runtime
	// spec (the version gate).
	Container *ContainerSpec `json:"container,omitempty"`
}

// ProbeSpec is an outside check central runs from this agent (CheckSpec
// Kind "probe"). Check is the config check's JSON (encoding/json of
// config.Check with only type and target fields set), un-interpolated:
// a ${secret:x} resolves on the agent. MaxRedirects and CertWarnDays are
// central's effective settings.
type ProbeSpec struct {
	Check        json.RawMessage `json:"check"`
	MaxRedirects int             `json:"max_redirects"`
	CertWarnDays int             `json:"cert_warn_days"`
}

// DiskSpec holds a disk check's thresholds, in percent used: warning at
// WarnPct, down at CritPct, and the same for inodes.
type DiskSpec struct {
	WarnPct      int `json:"warn_pct"`
	CritPct      int `json:"crit_pct"`
	InodeWarnPct int `json:"inode_warn_pct"`
	InodeCritPct int `json:"inode_crit_pct"`
}

// DefaultDiskSpec are the built-in disk thresholds.
var DefaultDiskSpec = DiskSpec{WarnPct: 85, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}

// NormalizeDiskSpec returns s with invalid or absent threshold pairs replaced
// by DefaultDiskSpec.
func NormalizeDiskSpec(s *DiskSpec) DiskSpec {
	def := DefaultDiskSpec
	if s == nil {
		return def
	}
	out := *s
	valid := func(w, c int) bool { return 1 <= w && w < c && c <= 100 }
	if !valid(out.WarnPct, out.CritPct) {
		out.WarnPct, out.CritPct = def.WarnPct, def.CritPct
	}
	if !valid(out.InodeWarnPct, out.InodeCritPct) {
		out.InodeWarnPct, out.InodeCritPct = def.InodeWarnPct, def.InodeCritPct
	}
	return out
}

func pctLevel(pct, warn, crit int) check.Status {
	switch {
	case pct >= crit:
		return check.StatusDown
	case pct >= warn:
		return check.StatusWarning
	}
	return check.StatusUp
}

// EvalDiskStatus evaluates d against th.
func EvalDiskStatus(d check.DiskInfo, th DiskSpec) check.Status {
	status := pctLevel(d.UsedPct, th.WarnPct, th.CritPct)
	if d.InodesUsedPct != nil {
		status = check.Worst(status, pctLevel(*d.InodesUsedPct, th.InodeWarnPct, th.InodeCritPct))
	}
	return status
}

// HostKinds are the host resource check kinds; an item's Identity equals
// its Kind.
var HostKinds = []string{"cpu", "memory", "io"}

// IsHostKind reports whether k is one of HostKinds.
func IsHostKind(k string) bool {
	return slices.Contains(HostKinds, k)
}

// HostSpec holds a cpu, memory or io check's settings: warning at WarnPct,
// down at CritPct (both of the window average), the window in seconds, and
// the PSI share that makes the check at least a warning (0: off).
type HostSpec struct {
	WarnPct         int `json:"warn_pct"`
	CritPct         int `json:"crit_pct"`
	WindowS         int `json:"window_s"`
	PressureWarnPct int `json:"pressure_warn_pct"`
}

// NormalizeHostSpec returns s for kind with invalid fields replaced by
// DefaultHostSpec(kind).
func NormalizeHostSpec(kind string, s *HostSpec) HostSpec {
	def := DefaultHostSpec(kind)
	if s == nil {
		return def
	}
	out := *s
	if !(1 <= out.WarnPct && out.WarnPct < out.CritPct && out.CritPct <= 100) {
		out.WarnPct, out.CritPct = def.WarnPct, def.CritPct
	}
	if out.WindowS < 60 || out.WindowS > 1800 {
		out.WindowS = def.WindowS
	}
	if out.PressureWarnPct < 0 || out.PressureWarnPct > 100 {
		out.PressureWarnPct = def.PressureWarnPct
	}
	return out
}

// EvalHostStatus evaluates h against sp (ignoring OOMKills and warm-up).
func EvalHostStatus(h check.HostInfo, sp HostSpec) check.Status {
	status := check.StatusUp
	if h.Pct != nil && !h.HostDevice {
		status = pctLevel(*h.Pct, sp.WarnPct, sp.CritPct)
	}
	if h.PressurePct != nil && sp.PressureWarnPct > 0 && *h.PressurePct >= sp.PressureWarnPct {
		status = check.Worst(status, check.StatusWarning)
	}
	return status
}

// DefaultHostSpec is the built-in spec of kind (cpu, memory and io all
// {90,95,300,40}); the zero HostSpec for any other kind.
func DefaultHostSpec(kind string) HostSpec {
	switch kind {
	case "cpu", "memory", "io":
		return HostSpec{WarnPct: 90, CritPct: 95, WindowS: 300, PressureWarnPct: 40}
	}
	return HostSpec{}
}

type Expect struct {
	Status       []string `json:"status,omitempty"`
	BodyContains string   `json:"body_contains,omitempty"`
	MaxMS        int      `json:"max_ms,omitempty"`
}

func hash16(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}

// InventoryHash is order independent. A nil or empty list hashes to "empty".
func InventoryHash(items []InventoryItem) string {
	if len(items) == 0 {
		return "empty"
	}
	s := append([]InventoryItem(nil), items...)
	sort.Slice(s, func(i, j int) bool {
		if s[i].Kind != s[j].Kind {
			return s[i].Kind < s[j].Kind
		}
		return s[i].Identity < s[j].Identity
	})
	return hash16(s)
}

// PackagesHash hashes the report with Packages sorted by (Name, Arch,
// Version), so it is order independent. It is never "".
func PackagesHash(r PackageReport) string {
	pkgs := append([]Package{}, r.Packages...) // never nil: nil and empty hash alike
	sort.Slice(pkgs, func(i, j int) bool {
		a, b := pkgs[i], pkgs[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Arch != b.Arch {
			return a.Arch < b.Arch
		}
		return a.Version < b.Version
	})
	r.Packages = pkgs
	return hash16(r)
}

// ComputeVersion hashes the checks, ordered by Name.
func (a Assignment) ComputeVersion() string {
	s := append([]CheckSpec(nil), a.Checks...)
	sort.Slice(s, func(i, j int) bool { return s[i].Name < s[j].Name })
	return hash16(s)
}
