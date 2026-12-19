package config

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/ohler55/ojg/jp"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check/extract"
	"uptight.io/uptight/internal/kinds"
	"uptight.io/uptight/internal/secrets"
)

var (
	KnownCheckTypes   = []string{"http", "http-flow", "tcp", "ping", "cert", "dns"}
	KnownChannelTypes = []string{"slack", "email", "pushover", "ntfy", "webhook"}

	// AgentCheckTypes are the check types central assigns to agents (from
	// the kinds registry, with the heartbeat's).
	AgentCheckTypes = kinds.AgentCheckTypes()

	// ResourceCheckTypes are the agent check types that measure how full or
	// busy a resource is. Their down level reads CRITICAL in alerts and the
	// UI; the status, routing level and escalation level stay "down". The web
	// UI's twin is RESOURCE_TYPES in web/src/view.js. Built from the host
	// kinds so a new host kind reads CRITICAL too.
	ResourceCheckTypes = append([]string{"disk"}, agentproto.HostKinds...)

	// discoveryKinds and agentCheckKinds are the kinds a discovery rule (or
	// discovery.severity key) and an agent check may name, from the kinds
	// registry.
	discoveryKinds  = kinds.DiscoveryKinds()
	agentCheckKinds = kinds.AgentCheckKinds()
)

// IsResourceType reports whether checkType is in ResourceCheckTypes (exact,
// case-sensitive).
func IsResourceType(checkType string) bool { return contains(ResourceCheckTypes, checkType) }

// criticalLevelHint follows an unknown level "critical": the word people see
// for a resource check's down level is not a routing or escalation level.
const criticalLevelHint = "disk, cpu, memory and io checks show their down level as critical, so use down"

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	anyVarRe  = regexp.MustCompile(`\$\{[^}]*\}`)
	flowVarRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
)

const reservedName = "uptight-config"

var (
	severities = []string{"critical", "warning", "info"}
	dnsRecords = []string{"A", "AAAA", "CNAME", "MX", "TXT"}
)

// ValidationError lists every problem found in a config.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string { return strings.Join(e.Problems, "\n") }

// ValidateOptions tunes Validate.
type ValidateOptions struct {
	Secrets       secrets.Resolver
	StrictSecrets bool // unresolvable secrets are problems instead of warnings
	SkipRefs      bool // skip channel-reference checks (uptight test)
}

type validator struct {
	opts     ValidateOptions
	problems []string
	warnings []string
}

// item identifies the config element a message is about.
type item struct{ file, kind, name string }

func (v *validator) problem(it item, field, msg string) {
	if field != "" {
		msg = field + ": " + msg
	}
	v.problems = append(v.problems, fmt.Sprintf("%s: %s %q: %s", it.file, it.kind, it.name, msg))
}

func (v *validator) warn(it item, msg string) {
	v.warnings = append(v.warnings, fmt.Sprintf("%s: %s %q: %s", it.file, it.kind, it.name, msg))
}

// Validate checks cfg and returns warnings plus a *ValidationError when
// there are problems.
func Validate(cfg *Config, opts ValidateOptions) (warnings []string, err error) {
	v := &validator{opts: opts}

	v.validateDefaults(cfg.Defaults)

	channelNames := map[string]bool{}
	for _, ch := range cfg.Channels {
		channelNames[ch.Name] = true
	}

	seen := map[string]map[string]string{"check": {}, "channel": {}, "rule": {},
		"service": {}, "tag_rule": {}, "discovery_rule": {}, "agent_check": {}, "maintenance": {}, "status_page": {},
		"escalation": {}, "oncall": {}}
	serviceNames := map[string]bool{}
	for _, svc := range cfg.Services {
		serviceNames[svc.Name] = true
	}
	escalationNames := map[string]bool{}
	for _, e := range cfg.Escalations {
		escalationNames[e.Name] = true
	}
	rotationNames := map[string]bool{}
	for _, r := range cfg.OnCall {
		rotationNames[r.Name] = true
	}
	checkName := func(it item, name string) {
		if !nameRe.MatchString(name) {
			v.problem(it, "name", "name must match ^[a-z0-9][a-z0-9._-]{0,62}$")
		}
		if name == reservedName {
			v.problem(it, "name", `name "uptight-config" is reserved`)
		}
		if first, dup := seen[it.kind][name]; dup {
			v.problem(it, "name", fmt.Sprintf("duplicate name (also in %s)", first))
		} else {
			seen[it.kind][name] = it.file
		}
	}

	for _, c := range cfg.Checks {
		it := item{c.File, "check", c.Name}
		checkName(it, c.Name)
		v.validateCheck(it, c)
		for i, s := range c.Services {
			if !nameRe.MatchString(s) {
				v.problem(it, fmt.Sprintf("services[%d]", i), "name must match ^[a-z0-9][a-z0-9._-]{0,62}$")
			}
		}
		if !opts.SkipRefs {
			for _, svc := range c.Services {
				if !serviceNames[svc] {
					v.problem(it, "services", fmt.Sprintf("unknown service %q", svc))
				}
			}
			for i, ch := range c.ExtraChannels {
				if !channelNames[ch] {
					v.problem(it, fmt.Sprintf("extra_channels[%d]", i), fmt.Sprintf("channels: unknown channel %q", ch))
				}
			}
		}
		// An agents-only check's secrets resolve on the probing agents.
		if !c.AgentsOnly() {
			v.validateSecrets(it, c)
		}
	}
	for _, ch := range cfg.Channels {
		it := item{ch.File, "channel", ch.Name}
		checkName(it, ch.Name)
		v.validateChannel(it, ch)
		v.validateSecrets(it, ch)
	}
	hasCatchAll := false
	for _, r := range cfg.AlertRules {
		it := item{r.File, "rule", r.Name}
		checkName(it, r.Name)
		if r.Match.IsEmpty() && len(r.Channels) > 0 {
			hasCatchAll = true
		}
		v.matchValues(matchRules, "match.", r.Match.Type, r.Match.Severity, r.Match.Level, func(field, msg string) { v.warn(it, field+": "+msg) })
		if len(r.Channels) == 0 {
			if !r.Replace {
				v.problem(it, "", "channels: at least one channel is required")
			} else {
				if r.Escalation != "" {
					v.problem(it, "escalation", "cannot set an escalation on a silence rule (channels is empty)")
				}
				if r.RemindEvery.Duration > 0 {
					v.warn(it, "remind_every: ignored on a silence rule (channels is empty)")
				}
				if r.Match.IsEmpty() {
					v.warn(it, "match: empty match silences every non-internal check; internal alerts are never silenced")
				}
			}
		}
		if !opts.SkipRefs {
			for _, svc := range r.Match.Service {
				if !serviceNames[svc] {
					v.problem(it, "match.service", fmt.Sprintf("unknown service %q", svc))
				}
			}
			for _, ch := range r.Channels {
				if !channelNames[ch] {
					v.problem(it, "", fmt.Sprintf("channels: unknown channel %q", ch))
				}
			}
			if r.Escalation != "" && !escalationNames[r.Escalation] {
				v.problem(it, "escalation", fmt.Sprintf("unknown escalation %q", r.Escalation))
			}
		}
	}
	for _, e := range cfg.Escalations {
		it := item{e.File, "escalation", e.Name}
		checkName(it, e.Name)
		v.validateEscalation(it, e, channelNames, rotationNames)
	}
	for _, r := range cfg.OnCall {
		it := item{r.File, "oncall", r.Name}
		checkName(it, r.Name)
		v.validateOnCall(it, r, channelNames)
	}
	for _, svc := range cfg.Services {
		it := item{svc.File, "service", svc.Name}
		checkName(it, svc.Name)
		v.validateService(it, svc)
	}
	for _, tr := range cfg.TagRules {
		it := item{tr.File, "tag_rule", tr.Name}
		checkName(it, tr.Name)
		v.validateTagRule(it, tr)
	}
	v.validateDiscoverySeverity(cfg.Discovery)
	v.validateDiscoveryDisk(cfg.Discovery)
	v.validateDiscoveryHost(cfg.Discovery)
	for _, r := range cfg.Discovery.Rules {
		it := item{r.File, "discovery_rule", r.Name}
		checkName(it, r.Name)
		v.validateDiscoveryRule(it, r, cfg.Discovery)
	}
	for i := range cfg.AgentChecks {
		ac := &cfg.AgentChecks[i]
		// A systemd target without a unit suffix names a service: systemctl
		// show answers for nginx.service when asked for "nginx".
		if ac.Kind == "systemd" && ac.Target != "" && !strings.Contains(ac.Target, ".") && !strings.Contains(ac.Target, "${") {
			ac.Target += ".service"
		}
	}
	for _, ac := range cfg.AgentChecks {
		it := item{ac.File, "agent_check", ac.Name}
		checkName(it, ac.Name)
		if ac.Name == "agent" {
			v.problem(it, "name", `name "agent" is reserved`)
		}
		v.validateAgentCheck(it, ac, opts.SkipRefs, channelNames, cfg.Discovery)
	}
	v.validateIntermittent(cfg)
	v.validateAgentUpgrades(cfg.AgentUpgrades)
	v.validateVulnerabilityAlerts(cfg.VulnerabilityAlerts)
	v.validateVulnerabilityRemediation(cfg.VulnerabilityRemediation)
	v.validateDailyDigest(cfg.DailyDigest, channelNames)
	v.validateSources(cfg)
	for _, m := range cfg.Maintenance {
		it := item{m.File, "maintenance", m.Name}
		checkName(it, m.Name)
		v.validateMaintenance(it, m, serviceNames)
	}
	v.validateMaintenanceAnnounce(cfg.MaintenanceAnnounce, channelNames)
	for _, p := range cfg.StatusPages {
		it := item{p.File, "status_page", p.Name}
		checkName(it, p.Name)
		v.validateStatusPage(it, p, serviceNames)
	}
	v.warnMaxMS(cfg)
	v.warnRetryInterval(cfg)
	v.warnProcessTagSelectors(cfg)
	v.warnServiceGroupOverlap(cfg, opts.SkipRefs)
	if !hasCatchAll {
		v.warnings = append(v.warnings, "alert_rules: no rule with an empty match; uptight's own alerts will go to every channel")
	}

	if len(v.problems) > 0 {
		return v.warnings, &ValidationError{Problems: v.problems}
	}
	return v.warnings, nil
}

func (v *validator) validateDefaults(d Defaults) {
	emit := func(field, msg string) { v.problems = append(v.problems, "defaults: "+field+": "+msg) }
	warn := func(field, msg string) { v.warnings = append(v.warnings, "defaults: "+field+": "+msg) }
	warnBlockRetry := func(p SettingsPatch, prefix string) {
		if p.RetryInterval != nil && p.RetryInterval.Duration > 0 && p.Interval != nil && p.Interval.Duration > 0 &&
			p.RetryInterval.Duration >= p.Interval.Duration {
			warn(prefix+"retry_interval", fmt.Sprintf("retry_interval %s is not below interval %s, so failing checks will keep interval",
				p.RetryInterval.Duration, p.Interval.Duration))
		}
	}
	v.patch(d.SettingsPatch, "", emit)
	warnBlockRetry(d.SettingsPatch, "")
	types := make([]string, 0, len(d.ByType))
	for t := range d.ByType {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		v.patch(d.ByType[t], "by_type."+t+".", emit)
		warnBlockRetry(d.ByType[t], "by_type."+t+".")
		if d.ByType[t].ForecastWarnDays != nil && t != "disk" {
			warn("by_type."+t+".forecast_warn_days", "acts on disk checks only; it does nothing here")
		}
		if d.ByType[t].RetryInterval != nil && t == kinds.HeartbeatType {
			warn("by_type."+t+".retry_interval", "heartbeat checks are evaluated on central sweep, not scheduled; it does nothing here")
		}
		if t == "internal" {
			warn("by_type."+t, `type "internal" (uptight-config) takes no defaults; this entry applies to nothing`)
		} else if t == VulnerabilityCheckType {
			warn("by_type."+t, `type "vulnerability" (vulnerability alerts) has fixed settings; it applies to no check`)
		} else if !knownMatchType(t) {
			warn("by_type."+t, fmt.Sprintf("unknown check type %q; it applies to no check", t))
		}
	}
	for i, o := range d.Overrides {
		prefix := fmt.Sprintf("overrides[%d].", i)
		v.patch(o.SettingsPatch, prefix, emit)
		warnBlockRetry(o.SettingsPatch, prefix)
		v.matchValues(matchDefaults, prefix+"match.", o.Match.Type, o.Match.Severity, nil, warn)
		if len(o.Match.Service) > 0 {
			emit(prefix+"match.service", "not supported here")
		}
		if len(o.Match.Level) > 0 {
			emit(prefix+"match.level", "not supported here")
		}
	}
}

func (v *validator) patch(p SettingsPatch, prefix string, emit func(field, msg string)) {
	if p.Interval != nil && p.Interval.Duration <= 0 {
		emit(prefix+"interval", "interval must be > 0")
	}
	if p.Timeout != nil && p.Timeout.Duration <= 0 {
		emit(prefix+"timeout", "timeout must be > 0")
	}
	if p.FailThreshold != nil && *p.FailThreshold < 1 {
		emit(prefix+"fail_threshold", "fail_threshold must be >= 1")
	}
	if p.RecoveryThreshold != nil && *p.RecoveryThreshold < 1 {
		emit(prefix+"recovery_threshold", "recovery_threshold must be >= 1")
	}
	if p.CertWarnDays != nil && !validCertWarnDays(*p.CertWarnDays) {
		emit(prefix+"cert_warn_days", fmt.Sprintf("cert_warn_days must be between 1 and %d", MaxCertWarnDays))
	}
	if p.MaxMS != nil && (*p.MaxMS < 1 || *p.MaxMS > MaxMSLimit) {
		emit(prefix+"max_ms", fmt.Sprintf("max_ms must be between 1 and %d", MaxMSLimit))
	}
	if p.ConfigQuiet != nil && (p.ConfigQuiet.Duration < 0 || p.ConfigQuiet.Duration > MaxConfigQuiet) {
		emit(prefix+"config_quiet", fmt.Sprintf("config_quiet must be between 0s and %s", MaxConfigQuiet))
	}
	if p.ForecastWarnDays != nil && (*p.ForecastWarnDays < 0 || *p.ForecastWarnDays > MaxForecastWarnDays) {
		emit(prefix+"forecast_warn_days", fmt.Sprintf("forecast_warn_days must be between 0 (off) and %d", MaxForecastWarnDays))
	}
	if p.RetryInterval != nil && p.RetryInterval.Duration < 0 {
		emit(prefix+"retry_interval", "retry_interval must be >= 0 (0s turns it off)")
	}
	if ip := p.Intermittent; ip != nil {
		if ip.Of != nil && !validIntermittentOf(*ip.Of) {
			emit(prefix+"intermittent.of", fmt.Sprintf("intermittent.of must be between %d and %d", MinIntermittentOf, MaxIntermittentOf))
		}
		if ip.Failures != nil && !validIntermittentFailures(*ip.Failures) {
			emit(prefix+"intermittent.failures", fmt.Sprintf("intermittent.failures must be between %d and %d", MinIntermittentFailures, MaxIntermittentOf-1))
		}
		if ip.Of != nil && ip.Failures != nil && *ip.Failures >= *ip.Of {
			emit(prefix+"intermittent.failures", "intermittent.failures must be below intermittent.of")
		}
	}
}

func validIntermittentOf(n int) bool { return n >= MinIntermittentOf && n <= MaxIntermittentOf }

func validIntermittentFailures(n int) bool {
	return n >= MinIntermittentFailures && n <= MaxIntermittentOf-1
}

// validateIntermittent checks the effective failures/of pair of every config
// check and agent check (after defaults, by_type and overrides). A pair with
// a value out of range, or one the object's own block already reports
// (both set there), is left to the per-level problems. Overrides matching
// on tags or on an agent check's runtime <host>:<name> cannot be evaluated
// here; saneIntermittent clamps such a pair at runtime.
func (v *validator) validateIntermittent(cfg *Config) {
	check := func(it item, d Defaults, c Check) {
		if own := c.Intermittent; own != nil && own.Failures != nil && own.Of != nil && *own.Failures >= *own.Of {
			return
		}
		m := mergeIntermittent(d, c)
		if !validIntermittentOf(m.Of) || !validIntermittentFailures(m.Failures) || m.Failures < m.Of {
			return
		}
		v.problem(it, "intermittent", fmt.Sprintf("failures %d must be below of %d (after defaults, by_type and overrides)", m.Failures, m.Of))
	}
	for _, c := range cfg.Checks {
		check(item{c.File, "check", c.Name}, cfg.Defaults, c)
	}
	for _, ac := range cfg.AgentChecks {
		check(item{ac.File, "agent_check", ac.Name}, cfg.Defaults,
			Check{Name: ac.Name, Type: agentCheckType(ac.Kind), Severity: ac.Severity, SettingsPatch: ac.SettingsPatch})
	}
}

func validCertWarnDays(n int) bool { return n >= 1 && n <= MaxCertWarnDays }

// alertLevels are the levels an incident (and so an alert rule's
// match.level) can have.
var alertLevels = []string{"warning", "down"}

// knownMatchType reports whether t is a central or agent check type, or
// the type of the central vulnerability alert checks (routable by alert
// rules and mutes, though no git or UI check may declare it).
func knownMatchType(t string) bool {
	return contains(KnownCheckTypes, t) || contains(AgentCheckTypes, t) || t == VulnerabilityCheckType
}

// Where a match selects checks, which decides what type "internal" (the
// uptight-config check) means there.
const (
	matchServices = iota // services members.match: internal is a real member
	matchRules           // alert_rules: internal is routed only by empty-match rules
	matchDefaults        // defaults: internal takes no defaults
)

// matchValues warns about match values that can never match: an unknown
// check type, severity or alert level. Selectors are exact lists with no
// wildcard, so a value like "any" silently matches nothing; leaving the key
// out is what matches everything. These are warnings, not problems, so a
// config that applied before still applies.
func (v *validator) matchValues(where int, prefix string, types, sevs, levels []string, warn func(field, msg string)) {
	for _, t := range types {
		if t == "internal" {
			switch where {
			case matchRules:
				warn(prefix+"type", `type "internal" (uptight-config) is routed only by rules with an empty match; this rule never sends it`)
			case matchDefaults:
				warn(prefix+"type", `type "internal" (uptight-config) takes no defaults; this override applies to nothing`)
			}
			continue
		}
		if t == VulnerabilityCheckType && where == matchDefaults {
			warn(prefix+"type", `type "vulnerability" (vulnerability alerts) has fixed settings; this override applies to no check`)
			continue
		}
		if !knownMatchType(t) {
			warn(prefix+"type", fmt.Sprintf("unknown check type %q matches no check; leave type out to match every type", t))
		}
	}
	for _, s := range sevs {
		if !contains(severities, s) {
			warn(prefix+"severity", fmt.Sprintf("unknown severity %q matches no check (severities are %s)", s, strings.Join(severities, ", ")))
		}
	}
	for _, l := range levels {
		if !contains(alertLevels, l) {
			hint := ""
			if l == "critical" {
				hint = "; " + criticalLevelHint
			}
			warn(prefix+"level", fmt.Sprintf("unknown level %q matches no alert (levels are %s%s)", l, strings.Join(alertLevels, ", "), hint))
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (v *validator) validateCheck(it item, c Check) {
	if c.Env == "" {
		v.problem(it, "", "env is required")
	}
	if c.Severity == "" {
		v.problem(it, "", "severity is required")
	} else if !contains(severities, c.Severity) {
		v.problem(it, "", "severity must be one of critical, warning, info")
	}
	// A check spells its warn days cert.warn_days; cert_warn_days (inlined
	// from SettingsPatch) gets one problem, not a second range message.
	if c.SettingsPatch.CertWarnDays != nil {
		v.problem(it, "cert_warn_days", "set cert_warn_days under defaults; on a check use cert.warn_days")
	}
	// Likewise max_ms: a check spells it expect.max_ms.
	if c.SettingsPatch.MaxMS != nil {
		v.problem(it, "max_ms", "set max_ms under defaults; on a check use expect.max_ms (in a flow, on each step)")
	}
	own := c.SettingsPatch
	own.CertWarnDays = nil
	own.MaxMS = nil
	v.patch(own, "", func(field, msg string) { v.problem(it, "", msg) })
	if c.Cert != nil && c.Cert.WarnDays != nil && !validCertWarnDays(*c.Cert.WarnDays) {
		v.problem(it, "cert.warn_days", fmt.Sprintf("warn_days must be between 1 and %d", MaxCertWarnDays))
	}
	if c.MaxRedirects != nil && *c.MaxRedirects < 0 {
		v.problem(it, "", "max_redirects must be >= 0")
	}
	if c.RunFrom != nil {
		v.runFrom(it, c)
	}
	if !contains(KnownCheckTypes, c.Type) {
		v.problem(it, "", fmt.Sprintf("unknown type %q (known: %s)", c.Type, strings.Join(KnownCheckTypes, ", ")))
		return
	}
	if c.BasicAuth != nil && c.Type != "http" && c.Type != "http-flow" {
		v.problem(it, "basic_auth", "only http and http-flow checks support basic_auth")
	}
	if c.Expect.Zip && c.Type != "http" {
		if c.Type == "http-flow" {
			v.problem(it, "expect.zip", "set expect.zip on a step in an http-flow check")
		} else {
			v.problem(it, "expect.zip", "only http and http-flow checks support expect.zip")
		}
	}
	switch c.Type {
	case "http":
		v.validateStep(it, "", c.HTTPSteps()[0], nil)
	case "http-flow":
		if len(c.Steps) == 0 {
			v.problem(it, "steps", "at least one step is required")
		}
		v.flowBasicAuth(it, c)
		extracted := map[string]bool{}
		for i, s := range c.Steps {
			v.validateStep(it, fmt.Sprintf("steps[%d].", i), s, extracted)
			for name := range s.Extract {
				extracted[name] = true
			}
		}
	case "tcp":
		v.requireHost(it, c)
		v.requirePort(it, c.Port)
	case "cert":
		v.requireHost(it, c)
		port := c.Port
		if port == 0 {
			port = 443
		}
		v.requirePort(it, port)
	case "ping":
		v.requireHost(it, c)
	case "dns":
		v.requireHost(it, c)
		if c.Record != "" && !contains(dnsRecords, c.Record) {
			v.problem(it, "record", "record must be one of A, AAAA, CNAME, MX, TXT")
		}
	}
}

// runFrom checks a check's run_from and warns about literal credentials,
// which central sends to the probing agents as written.
func (v *validator) runFrom(it item, c Check) {
	rf := c.RunFrom
	if !rf.Central && rf.Agents.IsEmpty() {
		v.problem(it, "run_from.agents", "set host or tags, or central: true")
	}
	if rf.Quorum != nil && *rf.Quorum < 1 {
		v.problem(it, "run_from.quorum", "quorum must be >= 1")
	}
	for i, g := range rf.Agents.Host {
		if _, err := path.Match(g, ""); errors.Is(err, path.ErrBadPattern) {
			v.problem(it, fmt.Sprintf("run_from.agents.host[%d]", i), "invalid glob")
		}
	}
	// Only agents are sent the check: a central-only run_from sends nothing.
	if !rf.Agents.IsEmpty() {
		for _, f := range literalCredentials(c) {
			v.warn(it, "run_from: literal credential in "+f+" is sent to the probing agents; use ${secret:name}")
		}
	}
}

var credKeyRe = regexp.MustCompile(`(?i)pass|token|secret|key`)

// isLiteral reports whether s is a non-empty value with neither a
// ${secret:x} nor a flow variable ${x}.
func isLiteral(s string) bool {
	return s != "" && len(secrets.Refs(s)) == 0 && !flowVarRe.MatchString(s)
}

// literalCredentials returns the fields of c that hold a literal credential,
// once each, in field order: basic_auth passwords, Authorization,
// Proxy-Authorization and Cookie headers, URL userinfo, and form or json
// values whose key looks like a credential.
func literalCredentials(c Check) []string {
	var out []string
	seen := map[string]bool{}
	add := func(field string) {
		if !seen[field] {
			seen[field] = true
			out = append(out, field)
		}
	}
	ba := func(prefix string, b *BasicAuth) {
		if b != nil && b.Password != nil && *b.Password != Redacted && isLiteral(*b.Password) {
			add(prefix + "basic_auth.password")
		}
	}
	req := func(prefix, rawURL string, headers, form map[string]string, js any) {
		if isLiteral(urlUserinfo(rawURL)) {
			add(prefix + "url")
		}
		for _, k := range sortedKeys(headers) {
			if (strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Proxy-Authorization") ||
				strings.EqualFold(k, "Cookie")) && isLiteral(headers[k]) {
				add(prefix + "headers." + k)
			}
		}
		for _, k := range sortedKeys(form) {
			if credKeyRe.MatchString(k) && isLiteral(form[k]) {
				add(prefix + "form." + k)
			}
		}
		literalJSON(prefix+"json", js, add)
	}
	ba("", c.BasicAuth)
	switch c.Type {
	case "http":
		req("", c.URL, c.Headers, c.Form, c.JSON)
	case "http-flow":
		for i, s := range c.Steps {
			prefix := fmt.Sprintf("steps[%d].", i)
			ba(prefix, s.BasicAuth)
			req(prefix, s.URL, s.Headers, s.Form, s.JSON)
		}
	}
	return out
}

// literalJSON calls add for every key of a decoded JSON/YAML value that
// looks like a credential and holds a literal scalar.
func literalJSON(path string, v any, add func(string)) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(t)) {
			p := path + "." + k
			switch x := t[k].(type) {
			case map[string]any, []any:
				literalJSON(p, x, add)
			case nil:
			case string:
				if credKeyRe.MatchString(k) && isLiteral(x) {
					add(p)
				}
			default:
				if credKeyRe.MatchString(k) {
					add(p)
				}
			}
		}
	case []any:
		for i, x := range t {
			literalJSON(fmt.Sprintf("%s[%d]", path, i), x, add)
		}
	}
}

// urlUserinfo returns the userinfo of an http(s) URL ("" when none),
// without parsing, so ${...} references in it survive.
func urlUserinfo(raw string) string {
	_, rest, ok := strings.Cut(raw, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		return rest[:i]
	}
	return ""
}

func (v *validator) requireHost(it item, c Check) {
	if c.Host == "" {
		v.problem(it, "host", "host is required")
	}
}

func (v *validator) requirePort(it item, port int) {
	if port < 1 || port > 65535 {
		v.problem(it, "port", "port must be 1-65535")
	}
}

// validateStep checks one http request. prefix is "" for a plain http check
// or "steps[i]." for a flow step; extracted is nil when variables don't apply.
func (v *validator) validateStep(it item, prefix string, s Step, extracted map[string]bool) {
	if u := anyVarRe.ReplaceAllString(s.URL, "x"); !isHTTPURL(u) {
		v.problem(it, prefix+"url", "url must be an absolute http or https URL")
	}
	if s.MaxRedirects != nil && *s.MaxRedirects < 0 && prefix != "" {
		v.problem(it, prefix+"max_redirects", "max_redirects must be >= 0")
	}
	if re := s.Expect.BodyRegex; re != "" {
		if _, err := regexp.Compile(re); err != nil {
			v.problem(it, prefix+"expect.body_regex", err.Error())
		}
	}
	if s.Expect.Zip && strings.EqualFold(s.Method, "HEAD") {
		v.problem(it, prefix+"expect.zip", "HEAD requests have no response body to validate as a zip")
	}
	keys := make([]string, 0, len(s.Expect.JSON))
	for k := range s.Expect.JSON {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, err := jp.ParseString(k); err != nil {
			v.problem(it, prefix+"expect.json."+strconv.Quote(k), err.Error())
		}
	}
	names := sortedKeys(s.Extract)
	for _, name := range names {
		if _, err := extract.Parse(s.Extract[name]); err != nil {
			v.problem(it, prefix+"extract."+name, err.Error())
		}
	}
	v.basicAuth(it, prefix, s.BasicAuth, s.Headers)
	for _, k := range sortedKeys(s.Headers) {
		val := strings.TrimSpace(s.Headers[k])
		if strings.EqualFold(k, "Authorization") && len(val) >= 6 && strings.EqualFold(val[:6], "Basic ") &&
			len(secrets.Refs(val)) == 0 {
			v.warn(it, prefix+"headers."+k+": hand-encoded Basic credentials; use basic_auth (uptight encodes it)")
		}
	}
	if extracted != nil {
		v.checkVars(it, prefix, s, extracted)
	}
}

// basicAuth checks one basic_auth sent together with headers; prefix is ""
// or "steps[i].". A nil ba is fine.
func (v *validator) basicAuth(it item, prefix string, ba *BasicAuth, headers map[string]string) {
	if ba == nil {
		return
	}
	field := prefix + "basic_auth"
	if ba.Username == "" {
		v.problem(it, field+".username", "username is required")
	} else if strings.Contains(anyVarRe.ReplaceAllString(ba.Username, ""), ":") {
		v.problem(it, field+".username", `username must not contain ":"`)
	}
	if ba.Password == nil {
		v.problem(it, field+".password", `password is required (write password: "" for a username-only login)`)
	} else if *ba.Password == Redacted {
		v.problem(it, field+".password", `"[redacted]" stands for a stored password; it is kept only when you edit the same UI check with the same username and URL host, so type the password or use ${secret:name}`)
	}
	if hasAuthorization(headers) {
		v.problem(it, field, "use basic_auth or an Authorization header, not both")
	}
	if p := ba.Password; p != nil && *p != "" && *p != Redacted && len(secrets.Refs(*p)) == 0 && !flowVarRe.MatchString(*p) {
		v.warn(it, field+".password: literal password; store it as a secret and write ${secret:name}")
	}
}

// flowBasicAuth checks an http-flow's check-level basic_auth: every step
// without its own sends it, step 0 first, so no flow variable is extracted
// yet and no such step may also send an Authorization header.
func (v *validator) flowBasicAuth(it item, c Check) {
	ba := c.BasicAuth
	if ba == nil {
		return
	}
	v.basicAuth(it, "", ba, nil)
	for i, s := range c.Steps {
		if s.BasicAuth == nil && hasAuthorization(s.Headers) {
			v.problem(it, fmt.Sprintf("steps[%d].headers", i),
				"use basic_auth or an Authorization header, not both (basic_auth is set on the check)")
		}
	}
	vars := func(field, str string) {
		for _, m := range flowVarRe.FindAllStringSubmatch(str, -1) {
			v.problem(it, field, fmt.Sprintf("variable %q is not extracted by an earlier step; flow variables only work in a step's own basic_auth", m[1]))
		}
	}
	vars("basic_auth.username", ba.Username)
	if ba.Password != nil {
		vars("basic_auth.password", *ba.Password)
	}
}

func isHTTPURL(u string) bool {
	rest, ok := strings.CutPrefix(u, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(u, "http://")
	}
	return ok && rest != "" && !strings.HasPrefix(rest, "/")
}

// checkVars reports ${var} uses in a step that no earlier step extracts.
func (v *validator) checkVars(it item, prefix string, s Step, extracted map[string]bool) {
	check := func(field, str string) {
		for _, m := range flowVarRe.FindAllStringSubmatch(str, -1) {
			if !extracted[m[1]] {
				v.problem(it, prefix+field, fmt.Sprintf("variable %q is not extracted by an earlier step", m[1]))
			}
		}
	}
	check("url", s.URL)
	check("body", s.Body)
	for _, k := range sortedKeys(s.Headers) {
		check("headers."+k, s.Headers[k])
	}
	for _, k := range sortedKeys(s.Form) {
		check("form."+k, s.Form[k])
	}
	walkStrings(reflect.ValueOf(s.JSON), "json", func(path, str string) { check(path, str) })
	if ba := s.BasicAuth; ba != nil {
		check("basic_auth.username", ba.Username)
		if ba.Password != nil {
			check("basic_auth.password", *ba.Password)
		}
	}
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (v *validator) validateChannel(it item, ch Channel) {
	if !contains(KnownChannelTypes, ch.Type) {
		v.problem(it, "", fmt.Sprintf("unknown type %q (known: %s)", ch.Type, strings.Join(KnownChannelTypes, ", ")))
		return
	}
	req := func(field, val string) {
		if val == "" {
			v.problem(it, "", field+" is required")
		}
	}
	switch ch.Type {
	case "slack":
		req("webhook_url", ch.WebhookURL)
	case "webhook":
		req("url", ch.URL)
	case "email":
		req("smtp_host", ch.SMTPHost)
		req("from", ch.From)
		if len(ch.To) == 0 {
			v.problem(it, "", "to is required")
		}
		// tls defaults to true on port 465 (alert/email.go), so starttls: true
		// there would be silently ignored: refuse it the same way.
		implicit := ch.SMTPPort == 465
		if ch.TLS != nil {
			implicit = *ch.TLS
		}
		if implicit && ch.StartTLS != nil && *ch.StartTLS {
			v.problem(it, "", "tls and starttls cannot both be true (tls is TLS from the start, port 465; starttls upgrades a plain connection, port 587)")
		}
	case "pushover":
		req("token", ch.Token)
		req("user_key", ch.UserKey)
		if ch.Priority != nil && (*ch.Priority < -2 || *ch.Priority > 2) {
			v.problem(it, "priority", "priority must be between -2 and 2")
		}
	case "ntfy":
		v.validateNtfy(it, ch)
	}
}

// ntfyTopicRe is the topic names ntfy accepts.
var ntfyTopicRe = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)

// validateNtfy checks an ntfy channel: a topic, an http(s) server, at most
// one kind of login, and a priority ntfy knows (1 min to 5 urgent). A value
// holding a ${secret:name} is checked by ntfy, once resolved.
func (v *validator) validateNtfy(it item, ch Channel) {
	plain := func(s string) bool { return !strings.Contains(s, "${") }
	v.secretSyntax(it, "server", ch.Server)
	v.secretSyntax(it, "topic", ch.Topic)
	v.secretSyntax(it, "token", ch.Token)
	v.secretSyntax(it, "password", ch.Password)
	switch {
	case ch.Topic == "":
		v.problem(it, "", "topic is required")
	case plain(ch.Topic) && !ntfyTopicRe.MatchString(ch.Topic):
		v.problem(it, "topic", "topic must be 1 to 64 letters, digits, - or _")
	}
	if ch.Server != "" && plain(ch.Server) {
		u, err := url.Parse(ch.Server)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			v.problem(it, "server", "server must be an http or https URL such as https://ntfy.sh, without a query or user")
		}
	}
	if ch.Token != "" && (ch.Username != "" || ch.Password != "") {
		v.problem(it, "", "token and username/password cannot both be set (use an access token, or a username and password)")
	}
	if ch.Username != "" && ch.Password == "" {
		v.problem(it, "", "password is required with username")
	}
	if ch.Password != "" && ch.Username == "" {
		v.problem(it, "", "username is required with password")
	}
	for _, f := range []struct{ name, val string }{{"token", ch.Token}, {"password", ch.Password}} {
		if f.val != "" && plain(f.val) {
			v.warn(it, f.name+": literal "+f.name+"; store it as a secret and write ${secret:name}")
		}
	}
	if ch.Priority != nil && (*ch.Priority < 1 || *ch.Priority > 5) {
		v.problem(it, "priority", "priority must be between 1 (min) and 5 (urgent)")
	}
}

// validateSecrets reports ${secret:x} references the resolver can't supply.
func (v *validator) validateSecrets(it item, val any) {
	reported := map[string]bool{}
	walkStrings(reflect.ValueOf(val), "", func(path, s string) {
		for _, name := range secrets.Refs(s) {
			if reported[name] {
				continue
			}
			if v.opts.Secrets != nil {
				if _, ok := v.opts.Secrets.Lookup(name); ok {
					continue
				}
			}
			reported[name] = true
			msg := fmt.Sprintf("secret %q not available here", name)
			if v.opts.StrictSecrets {
				v.problem(it, path, msg)
			} else {
				v.warn(it, msg)
			}
		}
	})
}

// walkStrings calls f for every string reachable from val with its field
// path (yaml names, map keys, [i] indexes). Map keys are visited in order.
func walkStrings(val reflect.Value, path string, f func(path, s string)) {
	join := func(p, n string) string {
		if p == "" {
			return n
		}
		if n == "" {
			return p
		}
		return p + "." + n
	}
	switch val.Kind() {
	case reflect.String:
		f(path, val.String())
	case reflect.Interface, reflect.Pointer:
		if !val.IsNil() {
			walkStrings(val.Elem(), path, f)
		}
	case reflect.Struct:
		t := val.Type()
		for i := 0; i < t.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() {
				continue
			}
			name := strings.Split(sf.Tag.Get("yaml"), ",")[0]
			if name == "-" {
				continue
			}
			walkStrings(val.Field(i), join(path, name), f)
		}
	case reflect.Slice:
		for i := 0; i < val.Len(); i++ {
			walkStrings(val.Index(i), fmt.Sprintf("%s[%d]", path, i), f)
		}
	case reflect.Map:
		keys := val.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		for _, k := range keys {
			walkStrings(val.MapIndex(k), join(path, fmt.Sprint(k)), f)
		}
	}
}

func (v *validator) validateService(it item, s Service) {
	if s.Display == "" {
		v.problem(it, "", "display is required")
	}
	if len(s.Members.Checks) == 0 && len(s.Members.Match) == 0 {
		v.problem(it, "members", "at least one of checks or match is required")
	}
	if s.MinUp < 0 {
		v.problem(it, "", "min_up must be >= 0")
	}
	for i, m := range s.Members.Match {
		v.matchValues(matchServices, fmt.Sprintf("members.match[%d].", i), m.Type, nil, nil, func(field, msg string) { v.warn(it, field+": "+msg) })
	}
	for _, m := range s.CriticalMembers {
		if !contains(s.Members.Checks, m) {
			v.problem(it, "critical_members", fmt.Sprintf("%q is not listed in members.checks", m))
		}
	}
}

func (v *validator) warnServiceGroupOverlap(cfg *Config, skipRefs bool) {
	if skipRefs {
		return
	}
	var grouped []Service
	for _, svc := range cfg.Services {
		if svc.GroupAlerts {
			grouped = append(grouped, svc)
		}
	}
	if len(grouped) < 2 {
		return
	}
	sort.Slice(grouped, func(i, j int) bool { return grouped[i].Name < grouped[j].Name })
	for _, c := range cfg.Checks {
		var matches []string
		for _, svc := range grouped {
			if svc.HasMember(c) {
				matches = append(matches, svc.Name)
			}
		}
		if len(matches) > 1 {
			v.warn(item{c.File, "check", c.Name}, fmt.Sprintf("matches multiple group_alerts services (%s); grouped alerts use %q",
				strings.Join(matches, ", "), matches[0]))
		}
	}
}

func (v *validator) validateTagRule(it item, r TagRule) {
	if r.Match.IsEmpty() {
		v.problem(it, "match", "at least one of host, tags or runs is required")
	}
	for i, s := range r.Match.Runs {
		field := fmt.Sprintf("match.runs[%d]", i)
		e := ParseRunsEntry(s)
		switch {
		case s == "":
			v.problem(it, field, "entry is empty")
		case e.Kind == "disk":
			v.problem(it, field, `"disk" is not allowed: every host has disks`)
		case agentproto.IsHostKind(e.Kind):
			v.problem(it, field, fmt.Sprintf("%q is not allowed: every agent reports it", e.Kind))
		case !slices.Contains(RunsKinds, e.Kind):
			v.problem(it, field, fmt.Sprintf("unknown kind %q (%s)", e.Kind, runsKindsHint()))
		case s != e.Kind && !slices.Contains(kinds.RunsGlobKinds(), e.Kind):
			v.problem(it, field, fmt.Sprintf("%q: %s takes no pattern; name the bare kind %q", s, e.Kind, e.Kind))
		case e.Glob == "" && s != e.Kind:
			v.problem(it, field, fmt.Sprintf("%q has an empty pattern", s))
		case e.Glob != "":
			if _, err := path.Match(e.Glob, ""); err != nil {
				v.problem(it, field, fmt.Sprintf("bad pattern %q: %v", e.Glob, err))
			} else if e.Kind == "systemd" && e.Glob == "*" {
				v.warn(it, fmt.Sprintf("%s: %q matches every host that runs systemd; name a unit, for example systemd:nginx.service", field, s))
			} else if e.Kind == "java" && e.Glob != "*" {
				var daemons []string
				for _, id := range agentproto.BuiltinIgnoredJava {
					if ok, _ := path.Match(e.Glob, id); ok {
						daemons = append(daemons, id)
					}
				}
				if len(daemons) > 0 {
					v.warn(it, fmt.Sprintf("%s: %q matches build-tool daemons (%s); the agent lists them as ignored-builtin and runs never counts them", field, s, strings.Join(daemons, ", ")))
				}
			}
		case e.Kind == "systemd":
			v.warn(it, fmt.Sprintf("%s: %q matches every host that runs systemd; name a unit, for example systemd:nginx.service", field, s))
		}
	}
	if len(r.Tags) == 0 {
		v.problem(it, "tags", "at least one tag is required")
	}
	for _, k := range []string{"agent", "host"} {
		if _, ok := r.Tags[k]; ok {
			v.problem(it, "tags", fmt.Sprintf("%q cannot be set by a rule", k))
		}
	}
}

func (v *validator) validateDiscoverySeverity(d Discovery) {
	keys := make([]string, 0, len(d.Severity))
	for k := range d.Severity {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k != kinds.HeartbeatType && !contains(discoveryKinds, k) {
			v.problems = append(v.problems, fmt.Sprintf("discovery: severity: unknown kind %q", k))
		}
		if !contains(severities, d.Severity[k]) {
			v.problems = append(v.problems, fmt.Sprintf("discovery: severity.%s: severity must be one of critical, warning, info", k))
		}
	}
}

// secretSyntax reports a problem for any ${ in s that does not start a
// well-formed ${secret:name}. Agent secrets stay raw on central.
func (v *validator) secretSyntax(it item, field, s string) {
	if strings.Count(s, "${") != len(secrets.Refs(s)) {
		v.problem(it, field, "malformed secret reference, want ${secret:name}")
	}
}

// agentExpect rejects expect keys the agent protocol cannot carry.
func (v *validator) agentExpect(it item, e *Expect) {
	if e == nil {
		return
	}
	for _, f := range []struct {
		key string
		set bool
	}{
		{"body_not_contains", e.BodyNotContains != ""},
		{"body_regex", e.BodyRegex != ""},
		{"json", len(e.JSON) > 0},
		{"headers", len(e.Headers) > 0},
		{"values", len(e.Values) > 0},
		{"zip", e.Zip},
	} {
		if f.set {
			v.problem(it, "", "expect."+f.key+" is not supported for agent checks")
		}
	}
}

// diskProblems returns the problems of one disk block: each set value must
// be 1..100, and the effective pairs (p over base) must have warn < crit.
func diskProblems(base, p *DiskPatch) []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, f := range []struct {
		name string
		val  *int
	}{
		{"warn_pct", p.WarnPct},
		{"crit_pct", p.CritPct},
		{"inode_warn_pct", p.InodeWarnPct},
		{"inode_crit_pct", p.InodeCritPct},
	} {
		if f.val != nil && (*f.val < 1 || *f.val > 100) {
			out = append(out, "disk: "+f.name+" must be between 1 and 100")
		}
	}
	t := EffectiveDisk(base, p)
	if t.WarnPct >= t.CritPct {
		out = append(out, fmt.Sprintf("disk: warn_pct (%d) must be below crit_pct (%d)", t.WarnPct, t.CritPct))
	}
	if t.InodeWarnPct >= t.InodeCritPct {
		out = append(out, fmt.Sprintf("disk: inode_warn_pct (%d) must be below inode_crit_pct (%d)", t.InodeWarnPct, t.InodeCritPct))
	}
	return out
}

// diskBlock validates the disk block of a rule or agent check against the
// discovery.disk level below it. It is checked only when the item sets one.
func (v *validator) diskBlock(it item, base, p *DiskPatch) {
	for _, msg := range diskProblems(base, p) {
		v.problem(it, "", msg)
	}
}

func (v *validator) validateDiscoveryDisk(d Discovery) {
	for _, msg := range diskProblems(nil, d.Disk) {
		v.problems = append(v.problems, "discovery: "+msg)
	}
}

// Host threshold bounds: a window shorter than a minute follows spikes, one
// longer than 30 minutes hides real trouble and costs agent memory.
const (
	minHostWindow = time.Minute
	maxHostWindow = 30 * time.Minute
)

// hostProblems returns the problems of one cpu, memory or io block: set
// percentages must be 1..100 (pressure 0..100, 0 disables), a set window
// 1m..30m, and the effective pair (p over base) must have warn < crit.
func hostProblems(kind string, base, p *HostPatch) []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, f := range []struct {
		name string
		val  *int
	}{
		{"warn_pct", p.WarnPct},
		{"crit_pct", p.CritPct},
	} {
		if f.val != nil && (*f.val < 1 || *f.val > 100) {
			out = append(out, kind+": "+f.name+" must be between 1 and 100")
		}
	}
	if p.PressureWarnPct != nil && (*p.PressureWarnPct < 0 || *p.PressureWarnPct > 100) {
		out = append(out, kind+": pressure_warn_pct must be between 0 and 100")
	}
	if p.Window != nil && (p.Window.Duration < minHostWindow || p.Window.Duration > maxHostWindow) {
		out = append(out, kind+": window must be between 1m and 30m")
	}
	t := EffectiveHost(kind, base, p)
	if t.WarnPct >= t.CritPct {
		out = append(out, fmt.Sprintf("%s: warn_pct (%d) must be below crit_pct (%d)", kind, t.WarnPct, t.CritPct))
	}
	return out
}

// hostBlock validates the host block of a rule or agent check against the
// discovery.<kind> level below it. It is checked only when the item sets one.
func (v *validator) hostBlock(it item, kind string, base, p *HostPatch) {
	for _, msg := range hostProblems(kind, base, p) {
		v.problem(it, "", msg)
	}
}

func (v *validator) validateDiscoveryHost(d Discovery) {
	for _, k := range agentproto.HostKinds {
		for _, msg := range hostProblems(k, nil, d.Host(k)) {
			v.problems = append(v.problems, "discovery: "+msg)
		}
	}
}

func (v *validator) validateDiscoveryRule(it item, r DiscoveryRule, d Discovery) {
	if r.Action != "watch" && r.Action != "ignore" {
		v.problem(it, "", "action must be watch or ignore")
	}
	k, known := kinds.Get(r.Kind)
	if !contains(discoveryKinds, r.Kind) {
		v.problem(it, "", "kind must be one of "+kinds.List(discoveryKinds))
	} else {
		if r.HealthURL != "" && !k.HealthURL {
			v.problem(it, "", "health_url is not supported for "+r.Kind+" checks")
		}
		if r.Expect != nil && !k.Expect {
			v.problem(it, "", "expect is not supported for "+r.Kind+" checks")
		}
	}
	// A host item's identity always equals its kind, so a rule has nothing
	// to select on there.
	if known && k.FixedIdentity && len(r.Identity) > 0 && (len(r.Identity) != 1 || r.Identity[0] != r.Kind) {
		v.problem(it, "", "identity is not used for "+r.Kind+" checks; leave it out")
	}
	v.ruleImage(it, r)
	if r.Disk != nil {
		switch {
		case r.Kind != "disk":
			v.problem(it, "", "disk is only allowed for kind disk")
		case r.Action == "ignore":
			v.problem(it, "", "disk is only allowed on watch rules")
		default:
			v.diskBlock(it, d.Disk, r.Disk)
		}
	}
	for _, k := range agentproto.HostKinds {
		p := r.Host(k)
		if p == nil {
			continue
		}
		switch {
		case r.Kind != k:
			v.problem(it, "", k+" is only allowed for kind "+k)
		case r.Action == "ignore":
			v.problem(it, "", k+" is only allowed on watch rules")
		default:
			v.hostBlock(it, k, d.Host(k), p)
		}
	}
	if r.Severity != "" && !contains(severities, r.Severity) {
		v.problem(it, "", "severity must be one of critical, warning, info")
	}
	if r.Action == "ignore" && (r.HealthURL != "" || r.Expect != nil) {
		v.problem(it, "", "health_url and expect are only allowed on watch rules")
	}
	v.secretSyntax(it, "health_url", r.HealthURL)
	v.agentExpect(it, r.Expect)
}

func (v *validator) validateAgentCheck(it item, c AgentCheck, skipRefs bool, channelNames map[string]bool, d Discovery) {
	k, _ := kinds.Get(c.Kind)
	known := contains(agentCheckKinds, c.Kind)
	host := known && k.FixedIdentity
	if !known {
		v.problem(it, "", "kind must be one of "+kinds.List(agentCheckKinds))
	}
	// An entry of another kind named like a host kind takes the discovered
	// item's <host>:<name>, so that item becomes <host>:<name>-2. An entry
	// of the same kind covers the discovered item instead.
	if agentproto.IsHostKind(c.Name) && c.Kind != c.Name {
		v.warn(it, fmt.Sprintf("name %q is also the name of each host's discovered %s check, which then becomes <host>:%s-2", c.Name, c.Name, c.Name))
	}
	if c.On.IsEmpty() {
		v.problem(it, "on", "a selector is required")
	}
	if c.Severity == "" {
		v.problem(it, "", "severity is required")
	} else if !contains(severities, c.Severity) {
		v.problem(it, "", "severity must be one of critical, warning, info")
	}
	v.patch(c.SettingsPatch, "", func(field, msg string) { v.problem(it, "", msg) })
	switch {
	case host:
		if c.Target != "" {
			v.problem(it, "", "target is not used for "+c.Kind+" checks")
		}
	case c.Target == "":
		v.problem(it, "", "target is required")
	case c.Kind == "tcp":
		host, port, err := net.SplitHostPort(anyVarRe.ReplaceAllString(c.Target, "x"))
		if err != nil || host == "" || port == "" {
			v.problem(it, "", "target must be host:port")
		} else if !strings.Contains(c.Target, "${") {
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				v.problem(it, "", "target must be host:port")
			}
		}
	case c.Kind == "http":
		if !isHTTPURL(anyVarRe.ReplaceAllString(c.Target, "x")) {
			v.problem(it, "", "target must be an absolute http or https URL")
		}
	case c.Kind == "disk":
		// A mount point is matched literally against the mount table, so it
		// must already be in clean form and carry no variables.
		if !strings.HasPrefix(c.Target, "/") || path.Clean(c.Target) != c.Target || strings.Contains(c.Target, "${") {
			v.problem(it, "", "target must be an absolute mount point path, like /var")
		}
	case c.Kind == agentproto.ContainerKind:
		// An identity is matched literally against the agent's container
		// items: the uptight.name label, <project>/<service>, or the
		// container name.
		if strings.Contains(c.Target, "|") || strings.Contains(c.Target, "${") || len(c.Target) > agentproto.MaxContainerField {
			v.problem(it, "", "target must be a container identity (an uptight.name label, <project>/<service> or a container name), without | or variables")
		}
	}
	if known && c.HealthURL != "" && !k.HealthURL {
		v.problem(it, "", "health_url is only allowed for "+kinds.ListAnd(healthURLKinds()))
	}
	if known && c.Expect != nil && !k.Expect {
		v.problem(it, "", "expect is not supported for "+c.Kind+" checks")
	}
	if c.Disk != nil {
		if c.Kind != "disk" {
			v.problem(it, "", "disk is only allowed for kind disk")
		} else {
			v.diskBlock(it, d.Disk, c.Disk)
		}
	}
	for _, k := range agentproto.HostKinds {
		p := c.Host(k)
		if p == nil {
			continue
		}
		if c.Kind != k {
			v.problem(it, "", k+" is only allowed for kind "+k)
		} else {
			v.hostBlock(it, k, d.Host(k), p)
		}
	}
	v.secretSyntax(it, "target", c.Target)
	v.secretSyntax(it, "health_url", c.HealthURL)
	v.agentExpect(it, c.Expect)
	if !skipRefs {
		for i, ch := range c.ExtraChannels {
			if !channelNames[ch] {
				v.problem(it, fmt.Sprintf("extra_channels[%d]", i), fmt.Sprintf("channels: unknown channel %q", ch))
			}
		}
	}
}

// maxMaintenanceReason caps a maintenance window's reason, in bytes.
const maxMaintenanceReason = 500

// maxOneOff is the longest one-off maintenance window.
const maxOneOff = 30 * 24 * time.Hour

func (v *validator) validateMaintenance(it item, m Maintenance, serviceNames map[string]bool) {
	if len(m.Reason) > maxMaintenanceReason {
		v.problem(it, "reason", "at most 500 bytes")
	}
	refs := serviceNames
	if v.opts.SkipRefs {
		refs = nil
	}
	for _, p := range ValidateMaintenanceTargets(m.Targets, refs) {
		v.problem(it, p.Field, p.Msg)
	}
	oneOff := m.Start != nil && m.End != nil
	repeats := m.Repeat != nil && m.Start == nil && m.End == nil
	if !(oneOff && m.Repeat == nil) && !repeats {
		v.problem(it, "", "set either start and end, or repeat")
	}
	if oneOff {
		switch d := m.End.Sub(m.Start.Time); {
		case d <= 0:
			v.problem(it, "", "end must be after start")
		case d > maxOneOff:
			v.problem(it, "", "a one-off window is at most 30 days")
		}
	}
	if m.Repeat != nil {
		v.repeat(it, "repeat.", m.Repeat)
	}
}

// repeat checks a weekly schedule: a maintenance repeat (prefix
// "repeat.") or an agent_upgrades window (prefix "window.").
func (v *validator) repeat(it item, prefix string, r *Repeat) {
	for _, d := range r.Days {
		if _, ok := weekdays[d]; !ok {
			v.problem(it, prefix+"days", fmt.Sprintf("unknown day %q", d))
		}
	}
	if !hhmmRe.MatchString(r.At) {
		v.problem(it, prefix+"at", "must be HH:MM (24h)")
	}
	if r.Duration.Duration <= 0 || r.Duration.Duration > 168*time.Hour {
		v.problem(it, prefix+"duration", "must be > 0 and <= 168h")
	}
	if _, err := loadLocation(r.Timezone); err != nil {
		v.problem(it, prefix+"timezone", fmt.Sprintf("unknown time zone %q", r.Timezone))
	}
}

// validateMaintenanceAnnounce checks the default announce channels of
// maintenance windows started through the API.
func (v *validator) validateMaintenanceAnnounce(names []string, channelNames map[string]bool) {
	seen := map[string]bool{}
	for _, ch := range names {
		switch {
		case seen[ch]:
			v.problems = append(v.problems, fmt.Sprintf("maintenance_announce: duplicate channel %q", ch))
		case !v.opts.SkipRefs && !channelNames[ch]:
			v.problems = append(v.problems, fmt.Sprintf("maintenance_announce: unknown channel %q", ch))
		}
		seen[ch] = true
	}
}

// Status page limits.
const (
	maxStatusPageText     = 100 // runes, for title and display
	maxStatusPageServices = 50
)

// reservedStatusPages are names a status page cannot take: the public
// listener's health path, the browser and crawler paths it answers itself,
// and the internal /status-pages/new route.
var reservedStatusPages = []string{"healthz", "new", "favicon.ico", "robots.txt"}

func (v *validator) validateStatusPage(it item, p StatusPage, serviceNames map[string]bool) {
	if slices.Contains(reservedStatusPages, p.Name) {
		v.problem(it, "name", fmt.Sprintf("%q is reserved for status pages", p.Name))
	}
	switch {
	case p.Title == "":
		v.problem(it, "", "title is required")
	case utf8.RuneCountInString(p.Title) > maxStatusPageText:
		v.problem(it, "title", "at most 100 characters")
	}
	if n := len(p.Services); n < 1 || n > maxStatusPageServices {
		v.problem(it, "services", "between 1 and 50 services are required")
	}
	listed := map[string]bool{}
	for i, s := range p.Services {
		field := fmt.Sprintf("services[%d]", i)
		if !v.opts.SkipRefs && !serviceNames[s.Service] {
			v.problem(it, field, fmt.Sprintf("unknown service %q", s.Service))
		}
		if listed[s.Service] {
			v.problem(it, field, fmt.Sprintf("duplicate service %q", s.Service))
		}
		listed[s.Service] = true
		if utf8.RuneCountInString(s.Display) > maxStatusPageText {
			v.problem(it, field+".display", "at most 100 characters")
		}
	}
	if p.LogoURL != "" {
		if problem := logoURLProblem(p.LogoURL); problem != "" {
			v.problem(it, "logo_url", problem)
		}
	}
}

// logoHostRe and logoPortRe are the hosts and ports the public status app
// accepts as a logo origin (web/src/statusapp.js ORIGIN_RE): a plain DNS name
// or IPv4 address and an optional numeric port.
var (
	logoHostRe = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)
	logoPortRe = regexp.MustCompile(`^[0-9]{1,5}$`)
)

// logoURLProblem returns why raw cannot be a status page logo, or "". It must
// be an https URL that is safe to place in the status app's img src and CSP
// img-src (none of ; ' " < > , or whitespace anywhere in it), with a plain
// host and port and no user info, so the status app shows it instead of
// dropping it.
func logoURLProblem(raw string) string {
	const notHTTPS = "must be an https URL"
	if strings.ContainsAny(raw, `;'"<>,`) || strings.ContainsFunc(raw, unicode.IsSpace) {
		return notHTTPS
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return notHTTPS
	}
	if u.User != nil || !logoHostRe.MatchString(u.Hostname()) || (u.Port() != "" && !logoPortRe.MatchString(u.Port())) ||
		strings.HasPrefix(u.Host, "[") {
		return "must be an https URL with a plain host"
	}
	return ""
}

// processRunsKind reports whether a tag rule has a java or node runs entry.
// Those processes leave the inventory while they are down or restarting, so
// a tag set from them comes and goes.
func processRunsKind(r TagRule) bool {
	for _, s := range r.Match.Runs {
		if k := ParseRunsEntry(s).Kind; k == "java" || k == "node" {
			return true
		}
	}
	return false
}

// warnProcessTagSelectors warns, once per tag key and selecting object, when
// a tag rule, discovery rule, agent check or alert rule selects on a tag that
// comes and goes with java/node processes: a tag set by a tag rule with a
// java/node runs entry, or by a later tag rule whose match.tags selects on
// such a tag (tag rules apply in order, each seeing the tags set before it).
// It runs over the whole merged config, so it sees objects from every file
// and UI row.
func (v *validator) warnProcessTagSelectors(cfg *Config) {
	type origin struct {
		it  item
		via string // the unstable tag the setting rule selects on; "" for a java/node runs entry
	}
	setBy := map[string]origin{} // tag key -> first tag rule setting it
	type selecting struct {
		kind, name string
		tags       map[string]StringList
	}
	ruleSels := map[string][]selecting{} // tag key -> later tag rules selecting on it
	for _, tr := range cfg.TagRules {
		via := ""
		for _, k := range slices.Sorted(maps.Keys(tr.Match.Tags)) {
			if _, ok := setBy[k]; ok {
				ruleSels[k] = append(ruleSels[k], selecting{"tag_rule", tr.Name, nil})
				if via == "" {
					via = k
				}
			}
		}
		if !processRunsKind(tr) && via == "" {
			continue
		}
		if processRunsKind(tr) {
			via = ""
		}
		for k := range tr.Tags {
			if _, ok := setBy[k]; !ok {
				setBy[k] = origin{item{tr.File, "tag_rule", tr.Name}, via}
			}
		}
	}
	if len(setBy) == 0 {
		return
	}
	var sels []selecting
	for _, r := range cfg.Discovery.Rules {
		sels = append(sels, selecting{"discovery_rule", r.Name, r.On.Tags})
	}
	for _, ac := range cfg.AgentChecks {
		sels = append(sels, selecting{"agent_check", ac.Name, ac.On.Tags})
	}
	for _, r := range cfg.AgentUpgrades {
		sels = append(sels, selecting{"agent_upgrade", r.Name, r.On.Tags})
	}
	for _, r := range cfg.AlertRules {
		sels = append(sels, selecting{"alert_rule", r.Name, r.Match.Tags})
	}
	for _, c := range cfg.Checks {
		if c.RunFrom != nil {
			sels = append(sels, selecting{"check", c.Name, c.RunFrom.Agents.Tags})
		}
	}
	for _, k := range slices.Sorted(maps.Keys(setBy)) {
		o := setBy[k]
		cause := "is set from java/node processes, which leave the inventory when they stop or restart"
		if o.via != "" {
			cause = fmt.Sprintf("is set by a rule that selects on tag %q, which comes and goes with java/node processes", o.via)
		}
		warn := func(s selecting) {
			v.warn(o.it, fmt.Sprintf("tag %q %s; %s %q selects on it", k, cause, s.kind, s.name))
		}
		for _, s := range ruleSels[k] {
			warn(s)
		}
		for _, s := range sels {
			if _, ok := s.tags[k]; ok {
				warn(s)
			}
		}
	}
}

// maxMSHint ends every never-fires warning.
const maxMSHint = "so slow responses time out (down) instead of being degraded; raise timeout or lower max_ms"

// maxMSGroupMax is the largest number of git objects with the same
// explicit never-firing expect.max_ms that still get one line each.
const maxMSGroupMax = 5

// maxMSKinds are the object kinds of never-fires warnings, in emit order.
var maxMSKinds = []string{"checks", "agent checks", "discovery rules"}

// maxMSObject is one check, agent check or discovery rule whose latency
// limit can never fire.
type maxMSObject struct {
	it      item
	kind    int // index into maxMSKinds
	timeout time.Duration
	// line is the explicit per-object message ("" when only inherited).
	line string
	// plain marks a line that is just "expect.max_ms <ms> is not below
	// timeout <t>, ...", which may be grouped; ms is that value.
	plain bool
	ms    int
	// inherited is the never-firing inherited value (0 = none); set only
	// when line is "".
	inherited int
}

// warnMaxMS warns about every latency limit that can never fire: an
// effective max_ms (own expect.max_ms, or the inherited default) at or
// above the effective timeout of a check, flow step, agent check or
// discovery rule with a health URL.
func (v *validator) warnMaxMS(cfg *Config) {
	var objs []maxMSObject
	add := func(o maxMSObject) {
		if o.line != "" || o.inherited > 0 {
			objs = append(objs, o)
		}
	}
	explicit := func(ms int, t time.Duration) string {
		return fmt.Sprintf("expect.max_ms %d is not below timeout %s, %s", ms, t, maxMSHint)
	}
	// A negative expect.max_ms meant "no limit" before 0.6.1 and is still
	// accepted, but it now counts as unset: say so when a default applies.
	notPositive := func(it item, field string, own, def int) {
		if own < 0 && def > 0 {
			v.warn(it, fmt.Sprintf("%s %d is not positive, so the default max_ms %d applies; set a positive %s to override it", field, own, def, field))
		}
	}

	for _, c := range cfg.Checks {
		if c.Type != "http" && c.Type != "http-flow" && c.Type != "tcp" && c.Type != "ping" {
			continue
		}
		s := Effective(cfg.Defaults, c)
		if s.Timeout <= 0 {
			continue // already a problem
		}
		limit := s.Timeout.Milliseconds()
		never := func(ms int) bool { return ms > 0 && int64(ms) >= limit }
		o := maxMSObject{it: item{c.File, "check", c.Name}, kind: 0, timeout: s.Timeout}
		if c.Type != "http-flow" {
			notPositive(o.it, "expect.max_ms", c.Expect.MaxMS, s.MaxMS)
			if c.Expect.MaxMS > 0 {
				if never(c.Expect.MaxMS) {
					o.line, o.plain, o.ms = explicit(c.Expect.MaxMS, s.Timeout), true, c.Expect.MaxMS
				}
			} else if never(s.MaxMS) {
				o.inherited = s.MaxMS
			}
			add(o)
			continue
		}
		var bad []int
		inheritBad := false
		for i, st := range c.Steps {
			notPositive(o.it, fmt.Sprintf("steps[%d].expect.max_ms", i), st.Expect.MaxMS, s.MaxMS)
			switch {
			case st.Expect.MaxMS > 0:
				if never(st.Expect.MaxMS) {
					bad = append(bad, i)
				}
			case never(s.MaxMS):
				inheritBad = true
			}
		}
		if len(bad) == 0 {
			if inheritBad {
				o.inherited = s.MaxMS
			}
			add(o)
			continue
		}
		first := bad[0]
		msg := fmt.Sprintf("steps[%d].expect.max_ms %d", first, c.Steps[first].Expect.MaxMS)
		if n := len(bad) - 1; n == 1 {
			msg += " (and 1 more step)"
		} else if n > 1 {
			msg += fmt.Sprintf(" (and %d more steps)", n)
		}
		msg += fmt.Sprintf(" is not below timeout %s", s.Timeout)
		if inheritBad {
			msg += fmt.Sprintf(" (steps without their own max_ms inherit %d, also not below)", s.MaxMS)
		}
		o.line = msg + ", " + maxMSHint
		add(o)
	}

	// Agent checks and discovery rules run under a host's env, tags and
	// name, unknown here: evaluate them with only the overrides that do
	// not depend on the host, and skip an object a host-dependent
	// override could change (Judgment call g).
	hubOnly, hostDep := hubOnlyDefaults(cfg.Defaults)
	agentObject := func(it item, kind int, sc Check, ownTimeout bool, own *Expect) {
		ownMS := 0
		if own != nil && own.MaxMS > 0 {
			ownMS = own.MaxMS
		}
		if own != nil && own.MaxMS < 0 {
			notPositive(it, "expect.max_ms", own.MaxMS, Effective(hubOnly, sc).MaxMS)
		}
		for _, o := range hostDep {
			if !(Match{Type: o.Match.Type, Severity: o.Match.Severity}).MatchesCheck(sc) {
				continue
			}
			if (o.MaxMS != nil && ownMS == 0) || (o.Timeout != nil && !ownTimeout) {
				return // its value depends on the host
			}
		}
		s := Effective(hubOnly, sc)
		if s.Timeout <= 0 {
			return
		}
		limit := s.Timeout.Milliseconds()
		obj := maxMSObject{it: it, kind: kind, timeout: s.Timeout}
		if ownMS > 0 {
			if int64(ownMS) >= limit {
				obj.line, obj.plain, obj.ms = explicit(ownMS, s.Timeout), true, ownMS
			}
		} else if s.MaxMS > 0 && int64(s.MaxMS) >= limit {
			obj.inherited = s.MaxMS
		}
		add(obj)
	}
	healthKind := func(k string) bool { return k == "pm2" || k == "java" || k == "node" || k == "systemd" }
	for _, ac := range cfg.AgentChecks {
		typ := agentCheckType(ac.Kind)
		if typ != "agent-http" && typ != "agent-tcp" && !(healthKind(ac.Kind) && ac.HealthURL != "") {
			continue
		}
		sc := Check{Name: ac.Name, Type: typ, Severity: ac.Severity, SettingsPatch: ac.SettingsPatch}
		agentObject(item{ac.File, "agent_check", ac.Name}, 1, sc, ac.Timeout != nil, ac.Expect)
	}
	for _, r := range cfg.Discovery.Rules {
		if r.Action != "watch" || r.HealthURL == "" || !healthKind(r.Kind) {
			continue
		}
		sev := r.Severity
		if sev == "" {
			sev = cfg.Discovery.Severity[r.Kind]
		}
		if sev == "" {
			sev = "critical"
		}
		agentObject(item{r.File, "discovery_rule", r.Name}, 2, Check{Type: r.Kind, Severity: sev}, false, r.Expect)
	}

	v.emitMaxMS(objs)
}

// emitMaxMS turns never-fires objects into warnings: per-object lines
// first, in object order, then the groups (Judgment call f).
func (v *validator) emitMaxMS(objs []maxMSObject) {
	type key struct {
		kind    int
		inherit bool
		ms      int
		timeout time.Duration
	}
	groups := map[key][]maxMSObject{}
	var keys []key
	addTo := func(k key, o maxMSObject) {
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], o)
	}
	for _, o := range objs {
		switch {
		case o.it.file == UIFile:
		case o.line != "" && o.plain:
			addTo(key{o.kind, false, o.ms, o.timeout}, o)
		case o.line == "":
			addTo(key{o.kind, true, o.inherited, o.timeout}, o)
		}
	}
	inheritedLine := func(o maxMSObject) string {
		return fmt.Sprintf("max_ms %d (inherited from defaults) is not below timeout %s, %s", o.inherited, o.timeout, maxMSHint)
	}
	// Per-object lines: UI objects, unplain explicit lines and explicit
	// groups small enough to name each object.
	for _, o := range objs {
		switch {
		case o.it.file == UIFile && o.line == "":
			v.warn(o.it, inheritedLine(o))
		case o.it.file == UIFile || (o.line != "" && !o.plain):
			v.warn(o.it, o.line)
		case o.line != "" && len(groups[key{o.kind, false, o.ms, o.timeout}]) <= maxMSGroupMax:
			v.warn(o.it, o.line)
		}
	}
	slices.SortFunc(keys, func(a, b key) int {
		switch {
		case a.kind != b.kind:
			return a.kind - b.kind
		case a.inherit != b.inherit:
			if a.inherit {
				return 1
			}
			return -1
		case a.ms != b.ms:
			return cmp.Compare(a.ms, b.ms)
		}
		return cmp.Compare(a.timeout, b.timeout)
	})
	names := func(g []maxMSObject) string {
		var ns []string
		for _, o := range g[:min(len(g), maxMSGroupMax)] {
			ns = append(ns, o.it.name)
		}
		out := strings.Join(ns, ", ")
		if len(g) > maxMSGroupMax {
			out += fmt.Sprintf(" and %d more", len(g)-maxMSGroupMax)
		}
		return out
	}
	for _, k := range keys {
		g := groups[k]
		kind := maxMSKinds[k.kind]
		switch {
		case !k.inherit && len(g) <= maxMSGroupMax:
			// already named one by one
		case !k.inherit:
			v.warnings = append(v.warnings, fmt.Sprintf("%s: expect.max_ms %d is not below timeout %s for %d %s (%s), %s",
				kind, k.ms, k.timeout, len(g), kind, names(g), maxMSHint))
		case len(g) == 1:
			v.warn(g[0].it, inheritedLine(g[0]))
		default:
			v.warnings = append(v.warnings, fmt.Sprintf("defaults: max_ms %d is not below timeout %s for %d %s (%s), %s",
				k.ms, k.timeout, len(g), kind, names(g), maxMSHint))
		}
	}
}

func hubOnlyDefaults(d Defaults) (hubOnly Defaults, hostDep []Override) {
	hubOnly = d
	hubOnly.Overrides = nil
	for _, o := range d.Overrides {
		if len(o.Match.Env) == 0 && len(o.Match.Tags) == 0 && len(o.Match.Check) == 0 {
			hubOnly.Overrides = append(hubOnly.Overrides, o)
		} else {
			hostDep = append(hostDep, o)
		}
	}
	return hubOnly, hostDep
}

func agentCheckType(kind string) string {
	switch kind {
	case "tcp":
		return "agent-tcp"
	case "http":
		return "agent-http"
	}
	return kind
}

// warnRetryInterval warns when an effective positive retry_interval is not
// below the effective interval (so failing checks will not rerun sooner).
func (v *validator) warnRetryInterval(cfg *Config) {
	type retryObj struct {
		it       item
		kind     int // 0=checks, 1=agent checks, 2=discovery rules
		explicit bool
		retry    time.Duration
		interval time.Duration
	}
	var objs []retryObj
	checkOne := func(it item, kind int, explicit bool, s Settings) {
		if s.Interval <= 0 || s.RetryInterval <= 0 || s.RetryInterval < s.Interval {
			return
		}
		objs = append(objs, retryObj{it: it, kind: kind, explicit: explicit, retry: s.RetryInterval, interval: s.Interval})
	}
	for _, c := range cfg.Checks {
		explicit := c.RetryInterval != nil && c.RetryInterval.Duration > 0
		checkOne(item{c.File, "check", c.Name}, 0, explicit, Effective(cfg.Defaults, c))
	}
	hubOnly, hostDep := hubOnlyDefaults(cfg.Defaults)
	agentOne := func(it item, kind int, sc Check) {
		ownRetry := sc.RetryInterval != nil
		ownInterval := sc.Interval != nil
		for _, o := range hostDep {
			if !(Match{Type: o.Match.Type, Severity: o.Match.Severity}).MatchesCheck(sc) {
				continue
			}
			if (o.RetryInterval != nil && !ownRetry) || (o.Interval != nil && !ownInterval) {
				return
			}
		}
		explicit := sc.RetryInterval != nil && sc.RetryInterval.Duration > 0
		checkOne(it, kind, explicit, Effective(hubOnly, sc))
	}
	for _, ac := range cfg.AgentChecks {
		sc := Check{Name: ac.Name, Type: agentCheckType(ac.Kind), Severity: ac.Severity, SettingsPatch: ac.SettingsPatch}
		agentOne(item{ac.File, "agent_check", ac.Name}, 1, sc)
	}
	for _, r := range cfg.Discovery.Rules {
		if r.Action != "watch" {
			continue
		}
		sev := r.Severity
		if sev == "" {
			sev = cfg.Discovery.Severity[r.Kind]
		}
		if sev == "" {
			sev = "critical"
		}
		agentOne(item{r.File, "discovery_rule", r.Name}, 2, Check{Type: r.Kind, Severity: sev})
	}

	type key struct {
		kind     int
		inherit  bool
		retry    time.Duration
		interval time.Duration
	}
	groups := map[key][]retryObj{}
	var keys []key
	for _, o := range objs {
		if o.it.file == UIFile || (o.explicit && o.kind != 0) {
			v.warn(o.it, fmt.Sprintf("retry_interval %s is not below interval %s, so failing checks keep %s (set a shorter retry_interval, or 0s to turn it off)",
				o.retry, o.interval, o.interval))
			continue
		}
		k := key{o.kind, !o.explicit, o.retry, o.interval}
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], o)
	}
	slices.SortFunc(keys, func(a, b key) int {
		switch {
		case a.kind != b.kind:
			return a.kind - b.kind
		case a.inherit != b.inherit:
			if a.inherit {
				return 1
			}
			return -1
		case a.retry != b.retry:
			return cmp.Compare(a.retry, b.retry)
		}
		return cmp.Compare(a.interval, b.interval)
	})
	for _, k := range keys {
		g := groups[k]
		if !k.inherit || len(g) == 1 {
			for _, o := range g {
				src := ""
				if k.inherit {
					src = " (inherited from defaults)"
				}
				v.warn(o.it, fmt.Sprintf("retry_interval %s%s is not below interval %s, so failing checks keep %s (set a shorter retry_interval, or 0s to turn it off)",
					o.retry, src, o.interval, o.interval))
			}
			continue
		}
		var ns []string
		for _, o := range g[:min(len(g), maxMSGroupMax)] {
			ns = append(ns, o.it.name)
		}
		names := strings.Join(ns, ", ")
		if len(g) > maxMSGroupMax {
			names += fmt.Sprintf(" and %d more", len(g)-maxMSGroupMax)
		}
		v.warnings = append(v.warnings, fmt.Sprintf("defaults: retry_interval %s is not below interval %s for %d %s (%s), so failing checks keep %s (set a shorter retry_interval, or 0s to turn it off)",
			k.retry, k.interval, len(g), maxMSKinds[k.kind], names, k.interval))
	}
}

// runsKindsHint lists what a runs entry may name, for a message: "want
// pm2, java, node or systemd, optionally followed by :glob, or container
// or container-runtime".
func runsKindsHint() string {
	var bare []string
	for _, k := range RunsKinds {
		if !slices.Contains(kinds.RunsGlobKinds(), k) {
			bare = append(bare, k)
		}
	}
	hint := "want " + kinds.ListOr(kinds.RunsGlobKinds()) + ", optionally followed by :glob"
	if len(bare) > 0 {
		hint += ", or " + kinds.ListOr(bare)
	}
	return hint
}

// healthURLKinds are the agent check kinds that take a health_url.
func healthURLKinds() []string {
	var out []string
	for _, n := range agentCheckKinds {
		if k, _ := kinds.Get(n); k.HealthURL {
			out = append(out, n)
		}
	}
	return out
}
