package config

import (
	"fmt"
	"slices"
)

// Remediation thresholds of vulnerability_remediation.auto.min, loosest
// last: kev (known exploited only), critical (and kev), high (and
// critical and kev).
const (
	RemediateMinKEV      = "kev"
	RemediateMinCritical = "critical"
	RemediateMinHigh     = "high"
)

// VulnerabilityRemediation is the config-dir key vulnerability_remediation
// (git only, one file): central's switch for Uptight Pro's vulnerability
// remediation. Absent or enabled: false, central never asks an agent to
// upgrade a package. Each host must also enable it in its own agent.yaml
// (remediation.enabled). The Community edition accepts the key and has no
// remediation.
type VulnerabilityRemediation struct {
	// Enabled lets operators queue remediations (Fix now; default false).
	Enabled bool `yaml:"enabled"`
	// Auto queues remediations by itself (default off).
	Auto *RemediationAuto `yaml:"auto"`
	File string           `yaml:"-"`
}

// RemediationAuto is vulnerability_remediation.auto: remediations queued
// without an operator for open, fixable matches at or above Min, on the
// servers of Envs.
type RemediationAuto struct {
	Enabled bool       `yaml:"enabled"`
	Min     string     `yaml:"min"`  // kev (default) | critical | high
	Envs    StringList `yaml:"envs"` // empty: every env
}

// On reports whether remediation is on at central.
func (v *VulnerabilityRemediation) On() bool { return v != nil && v.Enabled }

// AutoOn reports whether automatic remediation is on.
func (v *VulnerabilityRemediation) AutoOn() bool {
	return v.On() && v.Auto != nil && v.Auto.Enabled
}

// AutoMin is the automatic threshold: "kev" unless set.
func (v *VulnerabilityRemediation) AutoMin() string {
	if v == nil || v.Auto == nil || v.Auto.Min == "" {
		return RemediateMinKEV
	}
	return v.Auto.Min
}

// AutoCovers reports whether automatic remediation covers env (the raw env
// tag, "none" for servers without one).
func (v *VulnerabilityRemediation) AutoCovers(env string) bool {
	if !v.AutoOn() {
		return false
	}
	return len(v.Auto.Envs) == 0 || slices.Contains(v.Auto.Envs, env)
}

// cloneVulnerabilityRemediation returns a copy of v sharing nothing with it.
func cloneVulnerabilityRemediation(v *VulnerabilityRemediation) *VulnerabilityRemediation {
	if v == nil {
		return nil
	}
	out := *v
	if v.Auto != nil {
		a := *v.Auto
		a.Envs = slices.Clone(v.Auto.Envs)
		out.Auto = &a
	}
	return &out
}

// validateVulnerabilityRemediation checks the vulnerability_remediation key.
func (v *validator) validateVulnerabilityRemediation(vr *VulnerabilityRemediation) {
	if vr == nil || vr.Auto == nil {
		return
	}
	p := func(msg string) { v.problems = append(v.problems, "vulnerability_remediation: "+msg) }
	a := vr.Auto
	switch a.Min {
	case "", RemediateMinKEV, RemediateMinCritical, RemediateMinHigh:
	default:
		p("auto.min must be kev, critical or high")
	}
	if a.Enabled && !vr.Enabled {
		p("auto.enabled needs enabled: true")
	}
	for _, e := range a.Envs {
		switch {
		case e == "":
			p("auto.envs: empty env")
		case len(e) > maxVulnAlertEnv:
			p(fmt.Sprintf("auto.envs: %q longer than %d bytes", e, maxVulnAlertEnv))
		}
	}
}
