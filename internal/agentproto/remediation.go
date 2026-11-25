package agentproto

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/debversion"
)

// Vulnerability remediation: central may ask an agent to upgrade installed
// Debian/Ubuntu packages to at least a given version. The order is data
// only (a request id and package/version pairs, validated by
// ValidateRemediationOrder on both ends and again by the root helper); the
// agent refuses it unless agent.yaml enables remediation and every package
// passes the host's own lists, and the host's apt installs the candidate
// version from its own signed sources. Agents before 0.10.0 never send a
// RemediationReport, and central never sends them an order.

const (
	// MaxRemediationPackages is the most packages one order may name.
	MaxRemediationPackages = 50
	// MaxRemediationResults is the most results one push carries.
	MaxRemediationResults = 20
	// MaxRemediationText caps a result's reason and each package reason.
	MaxRemediationText = 512
	// MaxRemediationOutput caps a result's output (the tail of apt's).
	MaxRemediationOutput = 4096
)

// Remediation states: the outcome of a whole request.
const (
	// RemediationSucceeded: every package is now at or above its target.
	RemediationSucceeded = "succeeded"
	// RemediationFailed: apt ran, or was meant to, and at least one
	// package is not at its target.
	RemediationFailed = "failed"
	// RemediationRefused: the host refused the request before apt ran
	// (remediation off, or every package refused by its lists or checks).
	RemediationRefused = "refused"
)

// RemediationStates are the states of a RemediationResult.
var RemediationStates = []string{RemediationSucceeded, RemediationFailed, RemediationRefused}

// Package outcomes of a remediation.
const (
	PkgUpgraded     = "upgraded"      // installed a newer version at or above the target
	PkgUpToDate     = "up_to_date"    // already at or above the target: nothing to do
	PkgRefused      = "refused"       // the host's lists or checks refused it (Reason says why)
	PkgHeld         = "held"          // apt-mark hold is set
	PkgNotAvailable = "not_available" // no candidate at or above the target in the host's apt sources
	PkgFailed       = "failed"        // apt did not install it
)

// RemediationPackageStates are the states of a RemediationPackageResult.
var RemediationPackageStates = []string{PkgUpgraded, PkgUpToDate, PkgRefused, PkgHeld, PkgNotAvailable, PkgFailed}

// RemediationPackage is one package of an order: Name (a Debian binary
// package name, no architecture) is to be upgraded to Version or later.
type RemediationPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// RemediationOrder asks the agent to remediate. ID is central's request id.
type RemediationOrder struct {
	ID       string               `json:"id"`
	Packages []RemediationPackage `json:"packages"`
}

// RemediationPackageResult is the outcome of one package. From is the
// version installed before, To the one after (both "" when unknown).
type RemediationPackageResult struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// RemediationResult is the outcome of one request (written by the root
// helper, or by the agent for a request it refused itself). At is the
// host's clock.
type RemediationResult struct {
	ID             string                     `json:"id"`
	State          string                     `json:"state"`
	Reason         string                     `json:"reason,omitempty"`
	Packages       []RemediationPackageResult `json:"packages"`
	RebootRequired bool                       `json:"reboot_required"`
	// Retryable: the failure looks transient (apt locked by another
	// process, or the package lists could not be refreshed), so trying
	// again soon may well succeed.
	Retryable bool      `json:"retryable,omitempty"`
	Output    string    `json:"output,omitempty"`
	At        time.Time `json:"at"`
}

// RemediationReport is what an agent (0.10.0+) reports about remediation
// on every push. Running is the id of the request handed to the root
// helper that has no result yet. Results are the outcomes central has not
// acknowledged (PushResponse.RemediationAck), oldest first.
type RemediationReport struct {
	Enabled     bool                `json:"enabled"`   // agent.yaml remediation.enabled
	Supported   bool                `json:"supported"` // a deb install with the remediation units
	Reason      string              `json:"reason,omitempty"`
	AllowKernel bool                `json:"allow_kernel,omitempty"`
	Running     string              `json:"running,omitempty"`
	Results     []RemediationResult `json:"results,omitempty"`
}

var (
	remediationIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	// debPackageRe is a Debian binary package name (Debian policy 5.6.7):
	// lower case letters, digits, + - . , starting alphanumeric, two or
	// more characters; capped at 100.
	debPackageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,99}$`)
)

// ValidRemediationID reports whether s may be a remediation request id.
func ValidRemediationID(s string) bool { return remediationIDRe.MatchString(s) }

// ValidDebPackage reports whether s is a valid Debian binary package name
// (no architecture qualifier).
func ValidDebPackage(s string) bool { return debPackageRe.MatchString(s) }

// BuiltinRemediationDeny are packages remediation never touches: Uptight's
// own (the agent upgrades through its own unit).
var BuiltinRemediationDeny = []string{"uptight", "uptight-agent", "uptight-web"}

// notKernel are linux-* packages that are not the kernel.
var notKernel = []string{"linux-libc-dev", "linux-base", "linux-doc", "linux-tools-common",
	"linux-cloud-tools-common", "linux-sound-base"}

// IsKernelPackage reports whether a package is (part of) the Linux kernel:
// its images, modules, headers, meta-packages, signed images and firmware
// (every linux-* package but a few user space ones). Remediation upgrades
// them only when agent.yaml sets allow_kernel, and never reboots.
func IsKernelPackage(name string) bool {
	return strings.HasPrefix(name, "linux-") && !slices.Contains(notKernel, name)
}

// ValidateRemediationOrder checks an order's shape: a valid id, 1 to
// MaxRemediationPackages packages with valid, distinct names and valid
// Debian versions.
func ValidateRemediationOrder(o RemediationOrder) error {
	if !ValidRemediationID(o.ID) {
		return errors.New("invalid request id")
	}
	if len(o.Packages) == 0 {
		return errors.New("no packages")
	}
	if len(o.Packages) > MaxRemediationPackages {
		return fmt.Errorf("more than %d packages", MaxRemediationPackages)
	}
	seen := map[string]bool{}
	for _, p := range o.Packages {
		if !ValidDebPackage(p.Name) {
			return errors.New("invalid package name")
		}
		if !debversion.Valid(p.Version) {
			return fmt.Errorf("%s: invalid version", p.Name)
		}
		if seen[p.Name] {
			return fmt.Errorf("%s: named twice", p.Name)
		}
		seen[p.Name] = true
	}
	return nil
}

// headUTF8 cuts s to at most n bytes on a rune boundary.
func headUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// tailUTF8 keeps the last at most n bytes of s, from a rune boundary.
func tailUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// SanitizeRemediationResult checks a result's id, states and package names
// and cleans and caps its text (check.CleanText; the output keeps its
// tail). A version that is not a valid Debian version is blanked. The agent
// applies it to the result files, central to what agents send.
func SanitizeRemediationResult(res RemediationResult) (RemediationResult, error) {
	if !ValidRemediationID(res.ID) {
		return res, errors.New("invalid request id")
	}
	if !slices.Contains(RemediationStates, res.State) {
		return res, errors.New("unknown state")
	}
	if len(res.Packages) > MaxRemediationPackages {
		return res, errors.New("too many packages")
	}
	res.Reason = headUTF8(check.CleanText(res.Reason), MaxRemediationText)
	res.Output = tailUTF8(check.CleanText(res.Output), MaxRemediationOutput)
	pkgs := make([]RemediationPackageResult, 0, len(res.Packages))
	for _, p := range res.Packages {
		if !ValidDebPackage(p.Name) || !slices.Contains(RemediationPackageStates, p.State) {
			return res, errors.New("invalid package result")
		}
		for _, v := range []*string{&p.Target, &p.From, &p.To} {
			if *v != "" && !debversion.Valid(*v) {
				*v = ""
			}
		}
		p.Reason = headUTF8(check.CleanText(p.Reason), MaxRemediationText)
		pkgs = append(pkgs, p)
	}
	res.Packages = pkgs
	return res, nil
}
