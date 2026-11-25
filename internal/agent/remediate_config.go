package agent

import (
	"errors"
	"fmt"
	"path"
	"slices"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// RemediationConfig is agent.yaml's remediation key: whether central may
// ask this host to upgrade vulnerable packages, and which. Off by default;
// both this switch and central's vulnerability_remediation must be on.
type RemediationConfig struct {
	// Enabled lets central ask for package upgrades (default false).
	Enabled bool `yaml:"enabled"`
	// Packages, when not empty, is the allow-list: only packages matching
	// one of these globs (path.Match: * ? [...]) may be upgraded.
	Packages []string `yaml:"packages"`
	// Deny are globs of packages never upgraded; deny wins over Packages.
	Deny []string `yaml:"deny"`
	// AllowKernel lets remediation upgrade kernel packages (linux-*,
	// agentproto.IsKernelPackage). The host is never rebooted.
	AllowKernel bool `yaml:"allow_kernel"`
}

// maxRemediationGlobs caps each of remediation.packages and .deny.
const maxRemediationGlobs = 200

// validate checks the globs.
func (c RemediationConfig) validate() error {
	for _, l := range []struct {
		key   string
		globs []string
	}{{"remediation.packages", c.Packages}, {"remediation.deny", c.Deny}} {
		if len(l.globs) > maxRemediationGlobs {
			return fmt.Errorf("%s: more than %d entries", l.key, maxRemediationGlobs)
		}
		for _, g := range l.globs {
			if g == "" || len(g) > 128 {
				return fmt.Errorf("%s: empty or too long glob %q", l.key, g)
			}
			if _, err := path.Match(g, ""); err != nil {
				return fmt.Errorf("%s: invalid glob %q", l.key, g)
			}
		}
	}
	return nil
}

// matchAny reports whether name matches one of globs.
func matchAny(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
	}
	return false
}

// errRemediationOff is the refusal of a host with remediation off.
var errRemediationOff = errors.New("remediation is off on this host (set remediation.enabled: true in agent.yaml)")

// packageRefusal is why the host's lists refuse to upgrade name, or "".
// dep is true for a package apt would upgrade or install as a dependency of
// the requested ones: the allow-list does not apply to it, everything else
// does.
func (c RemediationConfig) packageRefusal(name string, dep bool) string {
	switch {
	case !agentproto.ValidDebPackage(name):
		return "not a valid Debian package name"
	case slices.Contains(agentproto.BuiltinRemediationDeny, name):
		return "Uptight's own packages upgrade through auto_upgrade, never through remediation"
	case matchAny(c.Deny, name):
		return "matches remediation.deny in agent.yaml"
	case agentproto.IsKernelPackage(name) && !c.AllowKernel:
		return "a kernel package; set remediation.allow_kernel: true in agent.yaml to allow it"
	case !dep && len(c.Packages) > 0 && !matchAny(c.Packages, name):
		return "not in remediation.packages in agent.yaml"
	}
	return ""
}
