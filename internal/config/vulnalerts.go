package config

import (
	"fmt"
	"slices"
)

// VulnerabilityCheckType is the type of the central-owned vulnerability
// alert checks (vuln:<env>:<CVE>). It is not in KnownCheckTypes: no git or
// UI check may declare it.
const VulnerabilityCheckType = "vulnerability"

// maxVulnAlertEnv caps one env of vulnerability_alerts.envs.
const maxVulnAlertEnv = 256

// VulnerabilityAlerts is the config-dir key vulnerability_alerts (git only,
// one file). Absent, it is off: an upgraded central opens no vulnerability
// alert until the key is committed.
type VulnerabilityAlerts struct {
	Enabled  *bool      `yaml:"enabled"`  // default true when the key is present
	Severity string     `yaml:"severity"` // warning (default) | critical
	Envs     StringList `yaml:"envs"`     // empty: every env
	File     string     `yaml:"-"`
}

// On reports whether vulnerability alerts are on: the key is present and
// enabled is not false.
func (v *VulnerabilityAlerts) On() bool {
	return v != nil && (v.Enabled == nil || *v.Enabled)
}

// CheckSeverity is the severity of the alert checks: "critical" when set
// so, else "warning".
func (v *VulnerabilityAlerts) CheckSeverity() string {
	if v != nil && v.Severity == "critical" {
		return "critical"
	}
	return "warning"
}

// Covers reports whether alerts are on for env (the raw env tag, "none"
// for servers without one).
func (v *VulnerabilityAlerts) Covers(env string) bool {
	if !v.On() {
		return false
	}
	return len(v.Envs) == 0 || slices.Contains(v.Envs, env)
}

// cloneVulnerabilityAlerts returns a copy of v sharing nothing with it.
func cloneVulnerabilityAlerts(v *VulnerabilityAlerts) *VulnerabilityAlerts {
	if v == nil {
		return nil
	}
	out := *v
	if v.Enabled != nil {
		out.Enabled = new(*v.Enabled)
	}
	out.Envs = slices.Clone(v.Envs)
	return &out
}

// validateVulnerabilityAlerts checks the vulnerability_alerts key.
func (v *validator) validateVulnerabilityAlerts(va *VulnerabilityAlerts) {
	if va == nil {
		return
	}
	p := func(msg string) { v.problems = append(v.problems, "vulnerability_alerts: "+msg) }
	if va.Severity != "" && va.Severity != "warning" && va.Severity != "critical" {
		p("severity must be warning or critical")
	}
	for _, e := range va.Envs {
		switch {
		case e == "":
			p("envs: empty env")
		case len(e) > maxVulnAlertEnv:
			p(fmt.Sprintf("envs: %q longer than %d bytes", e, maxVulnAlertEnv))
		}
	}
}
