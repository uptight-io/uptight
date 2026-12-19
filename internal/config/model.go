package config

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/kinds"
)

type SettingsPatch struct {
	Interval          *Duration `yaml:"interval,omitempty"`
	Timeout           *Duration `yaml:"timeout,omitempty"`
	FailThreshold     *int      `yaml:"fail_threshold,omitempty"`
	RecoveryThreshold *int      `yaml:"recovery_threshold,omitempty"`
	// CertWarnDays is the certificate warn days of defaults, by_type and
	// overrides; on a check the spelling is cert.warn_days.
	CertWarnDays *int `yaml:"cert_warn_days,omitempty"`
	// MaxMS is the latency limit (milliseconds) of defaults, by_type and
	// overrides: slower is a warning (degraded). On a check the spelling
	// is expect.max_ms (in a flow, each step's). The json tag keeps the
	// JSON of a check without max_ms unchanged (stored specs, probe JSON).
	MaxMS *int `yaml:"max_ms,omitempty" json:",omitempty"`
	// Intermittent is the intermittent-failure detection block; it is
	// accepted at every level (defaults, by_type, overrides, a check and an
	// agent check) and merges field by field. The json tag keeps the JSON
	// of a check without the key unchanged (stored specs).
	Intermittent *IntermittentPatch `yaml:"intermittent,omitempty" json:",omitempty"`
	// ConfigQuiet is how long a check added or changed by a config reload
	// holds its alerts (0 turns the quiet off). It is accepted at every
	// level (defaults, by_type, overrides and a check). The json tag keeps
	// the JSON of a check without the key unchanged (stored specs).
	ConfigQuiet *Duration `yaml:"config_quiet,omitempty" json:",omitempty"`
	// ForecastWarnDays turns an up disk into a warning when its fill-time
	// forecast expects the critical threshold within this many days
	// (1..MaxForecastWarnDays; unset or 0 is off). It acts on disk checks
	// only and needs the Team edition. The json tag keeps the JSON of a
	// check without the key unchanged (stored specs).
	ForecastWarnDays *int `yaml:"forecast_warn_days,omitempty" json:",omitempty"`
	// RetryInterval is how often a failing (down) check reruns instead of
	// waiting for Interval (0s turns the faster retry off). Warnings and
	// unknown results keep Interval. The json tag keeps the JSON of a check
	// without the key unchanged (stored specs).
	RetryInterval *Duration `yaml:"retry_interval,omitempty" json:",omitempty"`
}

// MaxForecastWarnDays is the largest forecast_warn_days: the forecast's
// horizon.
const MaxForecastWarnDays = 90

// IntermittentPatch is the intermittent block of defaults, by_type,
// overrides, a check and an agent check. Nil fields inherit.
type IntermittentPatch struct {
	Enabled  *bool `yaml:"enabled,omitempty" json:",omitempty"`
	Failures *int  `yaml:"failures,omitempty" json:",omitempty"`
	Of       *int  `yaml:"of,omitempty" json:",omitempty"`
}

func (p *IntermittentPatch) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "enabled", "failures", "of"); err != nil {
		return err
	}
	type plain IntermittentPatch
	return n.Decode((*plain)(p))
}

// MaxMSLimit is the largest max_ms (one hour).
const MaxMSLimit = 3_600_000

// MaxMSTypes are the check types with a latency expectation; every other
// type ignores max_ms. Process kinds act on it only with a health URL.
var MaxMSTypes = []string{"http", "http-flow", "tcp", "ping", "agent-http", "agent-tcp", "pm2", "java", "node", "systemd"}

type Match struct {
	Env      StringList            `yaml:"env,omitempty"`
	Severity StringList            `yaml:"severity,omitempty"`
	Type     StringList            `yaml:"type,omitempty"`
	Level    StringList            `yaml:"level,omitempty"`
	Check    StringList            `yaml:"check,omitempty"`
	Tags     map[string]StringList `yaml:"tags,omitempty"`
	// Service is resolved by the alert router; MatchesCheck ignores it.
	Service StringList `yaml:"service,omitempty"`
}

func (m Match) IsEmpty() bool {
	return len(m.Env) == 0 && len(m.Severity) == 0 && len(m.Type) == 0 &&
		len(m.Level) == 0 && len(m.Check) == 0 && len(m.Tags) == 0 && len(m.Service) == 0
}

type Defaults struct {
	SettingsPatch `yaml:",inline"`
	ByType        map[string]SettingsPatch `yaml:"by_type,omitempty"`
	Overrides     []Override               `yaml:"overrides,omitempty"`
}

type Override struct {
	Match         Match `yaml:"match,omitempty"`
	SettingsPatch `yaml:",inline"`
}

type Expect struct {
	Status          StatusSet         `yaml:"status,omitempty"`
	BodyContains    string            `yaml:"body_contains,omitempty"`
	BodyNotContains string            `yaml:"body_not_contains,omitempty"`
	BodyRegex       string            `yaml:"body_regex,omitempty"`
	JSON            map[string]any    `yaml:"json,omitempty"`
	Headers         map[string]string `yaml:"headers,omitempty"`
	MaxMS           int               `yaml:"max_ms,omitempty"`
	Values          []string          `yaml:"values,omitempty"`
	Zip             bool              `yaml:"zip,omitempty" json:",omitempty"`
}

func (e *Expect) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "status", "body_contains", "body_not_contains", "body_regex",
		"json", "headers", "max_ms", "values", "zip"); err != nil {
		return err
	}
	type plain Expect
	return n.Decode((*plain)(e))
}

type Step struct {
	Name            string            `yaml:"name,omitempty"`
	Method          string            `yaml:"-"`
	URL             string            `yaml:"-"`
	Headers         map[string]string `yaml:"headers,omitempty"`
	Body            string            `yaml:"body,omitempty"`
	Form            map[string]string `yaml:"form,omitempty"`
	JSON            any               `yaml:"json,omitempty"`
	Expect          Expect            `yaml:"expect,omitempty"`
	Extract         map[string]string `yaml:"extract,omitempty"`
	FollowRedirects *bool             `yaml:"follow_redirects,omitempty"`
	MaxRedirects    *int              `yaml:"max_redirects,omitempty"`
	BasicAuth       *BasicAuth        `yaml:"basic_auth,omitempty"`
}

// BasicAuth is HTTP Basic authentication for a request. Both values may
// hold ${secret:name} and flow variables; uptight encodes them. A nil
// Password means the password key is missing.
type BasicAuth struct {
	Username string  `yaml:"username"`
	Password *string `yaml:"password,omitempty"`
}

// UnmarshalYAML allows only username and password. An unquoted
// password: [redacted] is a YAML sequence; it gets a message of its own.
func (b *BasicAuth) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "username", "password"); err != nil {
		return err
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if v := n.Content[i+1]; n.Content[i].Value == "password" && v.Kind == yaml.SequenceNode {
			return fmt.Errorf("line %d: basic_auth.password: write '%s' in quotes to keep the stored password, or type the password", v.Line, Redacted)
		}
	}
	type plain BasicAuth
	return n.Decode((*plain)(b))
}

var stepMethods = []string{"get", "post", "put", "patch", "delete", "head"}

func (s *Step) UnmarshalYAML(n *yaml.Node) error {
	allowed := append([]string{"name", "headers", "body", "form", "json", "expect",
		"extract", "follow_redirects", "max_redirects", "basic_auth"}, stepMethods...)
	if err := checkKeys(n, allowed...); err != nil {
		return err
	}
	var method, url string
	count := 0
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		for _, m := range stepMethods {
			if k.Value == m {
				count++
				method = strings.ToUpper(m)
				if v.Kind != yaml.ScalarNode {
					return errors.New("step " + m + " must be a URL string")
				}
				url = v.Value
			}
		}
	}
	if count != 1 {
		return errors.New("step must have exactly one of get/post/put/patch/delete/head")
	}
	type plain Step
	if err := n.Decode((*plain)(s)); err != nil {
		return err
	}
	s.Method, s.URL = method, url
	return nil
}

// MarshalYAML writes the method key (lower case) with the URL first, the
// inverse of UnmarshalYAML.
func (s Step) MarshalYAML() (any, error) {
	type plain Step
	body := &yaml.Node{}
	if err := body.Encode((*plain)(&s)); err != nil {
		return nil, err
	}
	key := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: strings.ToLower(s.Method)}
	val := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s.URL}
	body.Content = append([]*yaml.Node{key, val}, body.Content...)
	return body, nil
}

type CertOpts struct {
	// WarnDays is the check's own warn days; nil inherits the levels.
	WarnDays *int `yaml:"warn_days,omitempty"`
}

// DefaultCertWarnDays is the built-in effective warn days: a certificate
// warning starts this many days before expiry.
const DefaultCertWarnDays = 5

// MaxCertWarnDays is the largest cert_warn_days and cert.warn_days.
const MaxCertWarnDays = 3650

// DefaultConfigQuiet is the built-in config_quiet: a check added or changed
// by a config reload holds its alerts this long, so a check that is wrong
// the moment it lands (a typo in a URL, a threshold set too tight) does not
// page anyone while its author is still looking at it.
const DefaultConfigQuiet = 5 * time.Minute

// MaxConfigQuiet is the largest config_quiet.
const MaxConfigQuiet = time.Hour

type Check struct {
	Name     string            `yaml:"name"`
	Type     string            `yaml:"type"`
	Env      string            `yaml:"env,omitempty"`
	Severity string            `yaml:"severity,omitempty"`
	Tags     map[string]string `yaml:"tags,omitempty"`
	Services []string          `yaml:"services,omitempty"`

	SettingsPatch `yaml:",inline"`
	ExtraChannels []string `yaml:"extra_channels,omitempty"`

	// http
	URL                string            `yaml:"url,omitempty"`
	Method             string            `yaml:"method,omitempty"`
	Headers            map[string]string `yaml:"headers,omitempty"`
	BasicAuth          *BasicAuth        `yaml:"basic_auth,omitempty"`
	Body               string            `yaml:"body,omitempty"`
	Form               map[string]string `yaml:"form,omitempty"`
	JSON               any               `yaml:"json,omitempty"`
	Expect             Expect            `yaml:"expect,omitempty"`
	FollowRedirects    *bool             `yaml:"follow_redirects,omitempty"`
	MaxRedirects       *int              `yaml:"max_redirects,omitempty"`
	InsecureSkipVerify bool              `yaml:"insecure_skip_verify,omitempty"`

	// http-flow
	Steps []Step `yaml:"steps,omitempty"`

	// TLS
	Cert *CertOpts `yaml:"cert,omitempty"`

	// tcp / ping / cert / dns
	Host         string `yaml:"host,omitempty"`
	Port         int    `yaml:"port,omitempty"`
	ServerName   string `yaml:"server_name,omitempty"`
	Send         string `yaml:"send,omitempty"`
	ExpectBanner string `yaml:"expect_banner,omitempty"`
	Count        int    `yaml:"count,omitempty"`
	Record       string `yaml:"record,omitempty"`
	Resolver     string `yaml:"resolver,omitempty"`

	// RunFrom runs the check from agents (and optionally central).
	RunFrom *RunFrom `yaml:"run_from,omitempty"`

	File string `yaml:"-"`
}

// RunFrom runs an outside check from agents (and optionally central).
type RunFrom struct {
	Agents  Selector `yaml:"agents,omitempty"`
	Central bool     `yaml:"central,omitempty"`
	Quorum  *int     `yaml:"quorum,omitempty"`
}

func (r *RunFrom) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "agents", "central", "quorum"); err != nil {
		return err
	}
	type plain RunFrom
	return n.Decode((*plain)(r))
}

// AgentsOnly reports whether c runs only on agents: run_from set and
// central false.
func (c Check) AgentsOnly() bool { return c.RunFrom != nil && !c.RunFrom.Central }

// HasZipExpect reports whether c or any of its http-flow steps validates a zip download.
func (c Check) HasZipExpect() bool {
	if c.Type == "http-flow" {
		return slices.ContainsFunc(c.Steps, func(st Step) bool { return st.Expect.Zip })
	}
	return c.Expect.Zip
}

// HTTPSteps returns the steps an http or http-flow check runs. Each step
// carries the basic_auth it sends: its own, else the check's.
func (c Check) HTTPSteps() []Step {
	if c.Type == "http-flow" {
		if c.BasicAuth == nil {
			return c.Steps
		}
		steps := slices.Clone(c.Steps)
		for i := range steps {
			if steps[i].BasicAuth == nil {
				steps[i].BasicAuth = c.BasicAuth
			}
		}
		return steps
	}
	method := c.Method
	if method == "" {
		method = "GET"
	}
	return []Step{{
		Method:          method,
		URL:             c.URL,
		Headers:         c.Headers,
		Body:            c.Body,
		Form:            c.Form,
		JSON:            c.JSON,
		Expect:          c.Expect,
		FollowRedirects: c.FollowRedirects,
		MaxRedirects:    c.MaxRedirects,
		BasicAuth:       c.BasicAuth,
	}}
}

type Channel struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"`
	File string `yaml:"-"`

	// slack
	WebhookURL string `yaml:"webhook_url,omitempty"`

	// webhook
	URL     string            `yaml:"url,omitempty"`
	Headers map[string]string `yaml:"headers,omitempty"`

	// email
	SMTPHost string     `yaml:"smtp_host,omitempty"`
	SMTPPort int        `yaml:"smtp_port,omitempty"`
	Username string     `yaml:"username,omitempty"`
	Password string     `yaml:"password,omitempty"`
	From     string     `yaml:"from,omitempty"`
	To       StringList `yaml:"to,omitempty"`
	StartTLS *bool      `yaml:"starttls,omitempty"`
	TLS      *bool      `yaml:"tls,omitempty"` // TLS from the first byte (SMTPS); default: smtp_port is 465

	// pushover (ntfy also uses token and priority, and username and
	// password from email)
	Token    string `yaml:"token,omitempty"`
	UserKey  string `yaml:"user_key,omitempty"`
	Priority *int   `yaml:"priority,omitempty"`
	APIURL   string `yaml:"api_url,omitempty"`

	// ntfy
	Server string `yaml:"server,omitempty"` // default https://ntfy.sh
	Topic  string `yaml:"topic,omitempty"`
}

// DefaultNtfyServer is where an ntfy channel without server publishes.
const DefaultNtfyServer = "https://ntfy.sh"

type AlertRule struct {
	Name        string   `yaml:"name"`
	Match       Match    `yaml:"match,omitempty"`
	Channels    []string `yaml:"channels"`
	Replace     bool     `yaml:"replace,omitempty"`
	RemindEvery Duration `yaml:"remind_every,omitempty"`
	Escalation  string   `yaml:"escalation,omitempty"`
	File        string   `yaml:"-"`
}

type Config struct {
	Defaults    Defaults
	Checks      []Check
	Channels    []Channel
	AlertRules  []AlertRule
	Services    []Service
	TagRules    []TagRule
	Discovery   Discovery
	AgentChecks []AgentCheck
	Maintenance []Maintenance
	StatusPages []StatusPage
	Escalations []Escalation
	OnCall      []OnCall
	// MaintenanceAnnounce is the default announce channels of maintenance
	// windows started through the API (git only, one file).
	MaintenanceAnnounce []string
	// AgentUpgrades is the ordered list of agent upgrade rings (git only,
	// one file).
	AgentUpgrades []AgentUpgradeRing
	// VulnerabilityAlerts is the vulnerability_alerts key (git only, one
	// file); nil when absent, which means off.
	VulnerabilityAlerts *VulnerabilityAlerts
	// VulnerabilityRemediation is the vulnerability_remediation key (git
	// only, one file); nil when absent, which means off.
	VulnerabilityRemediation *VulnerabilityRemediation
	// DailyDigest configures a daily summary of open down incidents and
	// source/config errors (git only, one file); nil when absent (off).
	DailyDigest *DailyDigest
	// Sources are the host data sources (git only; see sources.go).
	Sources []Source
}

// StatusPageService is one service shown on a status page.
type StatusPageService struct {
	Service string `yaml:"service"`
	Display string `yaml:"display,omitempty"` // default: the service's display
}

// StatusPage is a public status page listing services. Name is also the
// page's public slug.
type StatusPage struct {
	Name     string              `yaml:"name"` // also the public slug
	Title    string              `yaml:"title"`
	LogoURL  string              `yaml:"logo_url,omitempty"`
	Services []StatusPageService `yaml:"services"`
	File     string              `yaml:"-"`
}

// Selector picks agents by display host glob and effective tags. Every
// non-empty field must match.
type Selector struct {
	Host StringList            `yaml:"host,omitempty"`
	Tags map[string]StringList `yaml:"tags,omitempty"`
}

func (s *Selector) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "host", "tags"); err != nil {
		return err
	}
	type plain Selector
	return n.Decode((*plain)(s))
}

func (s Selector) IsEmpty() bool { return len(s.Host) == 0 && len(s.Tags) == 0 }

// Matches reports whether an agent with this display host and tags is
// selected. A tag key that is missing never matches.
func (s Selector) Matches(host string, tags map[string]string) bool {
	if len(s.Host) > 0 && !globAny(s.Host, host) {
		return false
	}
	for k, want := range s.Tags {
		v, ok := tags[k]
		if !ok || !slices.Contains(want, v) {
			return false
		}
	}
	return true
}

func globAny(globs []string, s string) bool {
	for _, g := range globs {
		if ok, err := path.Match(g, s); err == nil && ok {
			return true
		}
	}
	return false
}

// TagMatch selects the agents a tag rule applies to. Every set field must
// match: host and tags as in Selector, and runs against the agent's raw
// inventory.
//
// TagMatch has no embedded Selector on purpose: Selector.UnmarshalYAML would
// be promoted into the plain type below and reject the runs key.
type TagMatch struct {
	Host StringList            `yaml:"host,omitempty"`
	Tags map[string]StringList `yaml:"tags,omitempty"`
	Runs StringList            `yaml:"runs,omitempty"`
}

// UnmarshalYAML allows host, tags and runs. A runs key whose value is null
// or an empty sequence is an error, because after decoding an empty runs
// list could not be told apart from an absent one.
func (m *TagMatch) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "host", "tags", "runs"); err != nil {
		return err
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if k, val := n.Content[i], n.Content[i+1]; k.Value == "runs" {
			if val.ShortTag() == "!!null" || (val.Kind == yaml.SequenceNode && len(val.Content) == 0) {
				return fmt.Errorf("line %d: runs: at least one entry is required", k.Line)
			}
		}
	}
	type plain TagMatch
	return n.Decode((*plain)(m))
}

// Selector returns the host and tags part of the match.
func (m TagMatch) Selector() Selector { return Selector{Host: m.Host, Tags: m.Tags} }

// IsEmpty reports whether no host, tags or runs are set.
func (m TagMatch) IsEmpty() bool { return m.Selector().IsEmpty() && len(m.Runs) == 0 }

// RunsKinds are the inventory kinds a runs entry may name (from the kinds
// registry). disk, cpu, memory and io are left out: every host has them.
// Of these, only kinds.RunsGlobKinds take a ":glob"; the others are named
// bare.
var RunsKinds = kinds.RunsKinds()

// RunsEntry is one runs entry; Glob "" matches every identity.
type RunsEntry struct{ Kind, Glob string }

// ParseRunsEntry cuts s at its first ':'.
func ParseRunsEntry(s string) RunsEntry {
	kind, glob, _ := strings.Cut(s, ":")
	return RunsEntry{Kind: kind, Glob: glob}
}

// RunsMatch reports whether an inventory item of kind and identity matches
// any runs entry. An entry whose kind is not in RunsKinds (disk and the host
// kinds included), whose glob is malformed or empty after a colon, or that
// has a glob where the kind takes none, never matches.
func (m TagMatch) RunsMatch(kind, identity string) bool {
	for _, s := range m.Runs {
		e := ParseRunsEntry(s)
		if e.Kind != kind || !slices.Contains(RunsKinds, e.Kind) {
			continue
		}
		if s == e.Kind {
			return true
		}
		if e.Glob == "" || !slices.Contains(kinds.RunsGlobKinds(), e.Kind) {
			continue // "kind:" with an empty pattern, or a pattern the kind does not take
		}
		if ok, err := path.Match(e.Glob, identity); err == nil && ok {
			return true
		}
	}
	return false
}

// TagRule adds tags to agents whose host/tags/runs match.
type TagRule struct {
	Name  string            `yaml:"name"`
	Match TagMatch          `yaml:"match,omitempty"`
	Tags  map[string]string `yaml:"tags,omitempty"`
	File  string            `yaml:"-"`
}

// DiscoveryRule decides what happens to discovered inventory items.
type DiscoveryRule struct {
	Name      string     `yaml:"name"`
	Action    string     `yaml:"action,omitempty"` // watch|ignore
	Kind      string     `yaml:"kind,omitempty"`   // pm2|java|node|systemd|disk|cpu|memory|io
	Identity  StringList `yaml:"identity,omitempty"`
	Image     StringList `yaml:"image,omitempty"` // container image name patterns (rules_image.go)
	On        Selector   `yaml:"on,omitempty"`
	Severity  string     `yaml:"severity,omitempty"`
	HealthURL string     `yaml:"health_url,omitempty"`
	Expect    *Expect    `yaml:"expect,omitempty"`
	Disk      *DiskPatch `yaml:"disk,omitempty"`
	CPU       *HostPatch `yaml:"cpu,omitempty"`
	Memory    *HostPatch `yaml:"memory,omitempty"`
	IO        *HostPatch `yaml:"io,omitempty"`
	File      string     `yaml:"-"`
}

func (r *DiscoveryRule) UnmarshalYAML(n *yaml.Node) error {
	if err := rejectBasicAuth(n, "discovery rules"); err != nil {
		return err
	}
	if err := checkKeys(n, "name", "action", "kind", "identity", "image", "on", "severity",
		"health_url", "expect", "disk", "cpu", "memory", "io"); err != nil {
		return err
	}
	type plain DiscoveryRule
	return n.Decode((*plain)(r))
}

// Host returns the rule's threshold block of host kind, or nil.
func (r DiscoveryRule) Host(kind string) *HostPatch { return hostOf(kind, r.CPU, r.Memory, r.IO) }

// Discovery holds per-kind default severities, the disk, cpu, memory and
// io thresholds every check of that kind starts from, and the ordered rules.
type Discovery struct {
	Severity map[string]string `yaml:"severity,omitempty"`
	Disk     *DiskPatch        `yaml:"disk,omitempty"`
	CPU      *HostPatch        `yaml:"cpu,omitempty"`
	Memory   *HostPatch        `yaml:"memory,omitempty"`
	IO       *HostPatch        `yaml:"io,omitempty"`
	Rules    []DiscoveryRule   `yaml:"rules,omitempty"`
}

// Host returns the discovery-level threshold block of host kind, or nil.
func (d Discovery) Host(kind string) *HostPatch { return hostOf(kind, d.CPU, d.Memory, d.IO) }

// setHost sets the discovery-level block of host kind.
func (d *Discovery) setHost(kind string, p *HostPatch) {
	switch kind {
	case "cpu":
		d.CPU = p
	case "memory":
		d.Memory = p
	case "io":
		d.IO = p
	}
}

// hostOf picks the block of kind among the cpu, memory and io blocks.
func hostOf(kind string, cpu, memory, io *HostPatch) *HostPatch {
	switch kind {
	case "cpu":
		return cpu
	case "memory":
		return memory
	case "io":
		return io
	}
	return nil
}

// HostPatch sets cpu, memory or io thresholds; nil fields inherit from the
// level below.
type HostPatch struct {
	WarnPct         *int      `yaml:"warn_pct,omitempty"`
	CritPct         *int      `yaml:"crit_pct,omitempty"`
	Window          *Duration `yaml:"window,omitempty"`
	PressureWarnPct *int      `yaml:"pressure_warn_pct,omitempty"`
}

func (p *HostPatch) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "warn_pct", "crit_pct", "window", "pressure_warn_pct"); err != nil {
		return err
	}
	type plain HostPatch
	return n.Decode((*plain)(p))
}

// HostThresholds are the effective thresholds of a cpu, memory or io check:
// warning at WarnPct and down at CritPct of the Window average, and at
// least a warning at PressureWarnPct of stalled time (0: off).
type HostThresholds struct {
	WarnPct, CritPct int
	Window           time.Duration
	PressureWarnPct  int
}

// DefaultHosts are the built-in thresholds by kind (equal to
// agentproto.DefaultHostSpec).
var DefaultHosts = map[string]HostThresholds{
	"cpu":    {WarnPct: 90, CritPct: 95, Window: 5 * time.Minute, PressureWarnPct: 40},
	"memory": {WarnPct: 90, CritPct: 95, Window: 5 * time.Minute, PressureWarnPct: 40},
	"io":     {WarnPct: 90, CritPct: 95, Window: 5 * time.Minute, PressureWarnPct: 40},
}

// DefaultHostSeverity is the severity of a discovered host check when no
// rule or discovery.severity sets one (from the kinds registry): critical
// for all three, so crit_pct (95%, down) reaches the critical routes while
// warn_pct (90%) is a warning.
var DefaultHostSeverity = func() map[string]string {
	out := map[string]string{}
	for _, k := range agentproto.HostKinds {
		out[k] = kinds.DefaultSeverity(k)
	}
	return out
}()

// EffectiveHost applies levels in order over DefaultHosts[kind], field by
// field; nil levels are skipped.
func EffectiveHost(kind string, levels ...*HostPatch) HostThresholds {
	t := DefaultHosts[kind]
	set := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	for _, p := range levels {
		if p == nil {
			continue
		}
		set(&t.WarnPct, p.WarnPct)
		set(&t.CritPct, p.CritPct)
		set(&t.PressureWarnPct, p.PressureWarnPct)
		if p.Window != nil {
			t.Window = p.Window.Duration
		}
	}
	return t
}

// DiskPatch sets disk thresholds; nil fields inherit from the level below.
type DiskPatch struct {
	WarnPct      *int `yaml:"warn_pct,omitempty"`
	CritPct      *int `yaml:"crit_pct,omitempty"`
	InodeWarnPct *int `yaml:"inode_warn_pct,omitempty"`
	InodeCritPct *int `yaml:"inode_crit_pct,omitempty"`
}

func (p *DiskPatch) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "warn_pct", "crit_pct", "inode_warn_pct", "inode_crit_pct"); err != nil {
		return err
	}
	type plain DiskPatch
	return n.Decode((*plain)(p))
}

// DiskThresholds are the effective disk thresholds, in percent used.
type DiskThresholds struct{ WarnPct, CritPct, InodeWarnPct, InodeCritPct int }

// DefaultDisk are the built-in disk thresholds.
var DefaultDisk = DiskThresholds{WarnPct: 85, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}

// EffectiveDisk applies levels in order over DefaultDisk, field by field;
// nil levels are skipped.
func EffectiveDisk(levels ...*DiskPatch) DiskThresholds {
	t := DefaultDisk
	set := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	for _, p := range levels {
		if p == nil {
			continue
		}
		set(&t.WarnPct, p.WarnPct)
		set(&t.CritPct, p.CritPct)
		set(&t.InodeWarnPct, p.InodeWarnPct)
		set(&t.InodeCritPct, p.InodeCritPct)
	}
	return t
}

// AgentCheck is a check configured on central and run by matching agents.
type AgentCheck struct {
	Name          string   `yaml:"name"`
	Kind          string   `yaml:"kind,omitempty"`
	Target        string   `yaml:"target,omitempty"`
	Severity      string   `yaml:"severity,omitempty"`
	On            Selector `yaml:"on,omitempty"`
	SettingsPatch `yaml:",inline"`
	Expect        *Expect    `yaml:"expect,omitempty"`
	HealthURL     string     `yaml:"health_url,omitempty"`
	ExtraChannels []string   `yaml:"extra_channels,omitempty"`
	Disk          *DiskPatch `yaml:"disk,omitempty"`
	CPU           *HostPatch `yaml:"cpu,omitempty"`
	Memory        *HostPatch `yaml:"memory,omitempty"`
	IO            *HostPatch `yaml:"io,omitempty"`
	File          string     `yaml:"-"`
}

func (c *AgentCheck) UnmarshalYAML(n *yaml.Node) error {
	if err := rejectBasicAuth(n, "agent checks"); err != nil {
		return err
	}
	if err := checkKeys(n, "name", "kind", "target", "severity", "on", "interval", "timeout",
		"fail_threshold", "recovery_threshold", "retry_interval", "intermittent", "expect", "health_url", "extra_channels",
		"disk", "cpu", "memory", "io"); err != nil {
		return err
	}
	type plain AgentCheck
	return n.Decode((*plain)(c))
}

// Host returns the check's threshold block of host kind, or nil.
func (c AgentCheck) Host(kind string) *HostPatch { return hostOf(kind, c.CPU, c.Memory, c.IO) }

type ServiceMatch struct {
	Type  StringList            `yaml:"type,omitempty"`
	Check StringList            `yaml:"check,omitempty"` // check name globs
	Tags  map[string]StringList `yaml:"tags,omitempty"`
}

func (m *ServiceMatch) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "type", "check", "tags"); err != nil {
		return err
	}
	type plain ServiceMatch
	return n.Decode((*plain)(m))
}

type ServiceMembers struct {
	Checks StringList     `yaml:"checks,omitempty"`
	Match  []ServiceMatch `yaml:"match,omitempty"`
}

func (m *ServiceMembers) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "checks", "match"); err != nil {
		return err
	}
	type plain ServiceMembers
	return n.Decode((*plain)(m))
}

// Service groups checks into one unit for status and alert routing.
type Service struct {
	Name            string         `yaml:"name"`
	Display         string         `yaml:"display,omitempty"`
	Members         ServiceMembers `yaml:"members,omitempty"`
	MinUp           int            `yaml:"min_up,omitempty"`
	CriticalMembers StringList     `yaml:"critical_members,omitempty"`
	GroupAlerts     bool           `yaml:"group_alerts,omitempty"`
	File            string         `yaml:"-"`
}

func (s *Service) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "name", "display", "members", "min_up", "critical_members", "group_alerts"); err != nil {
		return err
	}
	type plain Service
	return n.Decode((*plain)(s))
}

// NameMatches reports whether name equals pattern or matches it as a path glob.
func NameMatches(pattern, name string) bool {
	if pattern == name {
		return true
	}
	ok, err := path.Match(pattern, name)
	return err == nil && ok
}

func matchServiceCheck(m ServiceMatch, c Check) bool {
	if len(m.Type) > 0 && !contains(m.Type, c.Type) {
		return false
	}
	if len(m.Check) > 0 && !globAny(m.Check, c.Name) {
		return false
	}
	for k, want := range m.Tags {
		v, ok := c.Tags[k]
		if !ok || !contains(want, v) {
			return false
		}
	}
	return true
}

// HasMember reports whether c belongs to s. A vulnerability alert check never
// does: those are per (CVE, env) and would leak fleet CVEs onto service views.
func (s Service) HasMember(c Check) bool {
	if c.Type == VulnerabilityCheckType {
		return false
	}
	if contains(c.Services, s.Name) {
		return true
	}
	for _, p := range s.Members.Checks {
		if NameMatches(p, c.Name) {
			return true
		}
	}
	for _, m := range s.Members.Match {
		if matchServiceCheck(m, c) {
			return true
		}
	}
	return false
}

// rejectBasicAuth refuses a basic_auth key on a mapping with a specific
// message: agents cannot send credentials yet.
func rejectBasicAuth(n *yaml.Node, what string) error {
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == "basic_auth" {
			return fmt.Errorf("line %d: basic_auth is not supported on %s: agents cannot send credentials yet", n.Content[i].Line, what)
		}
	}
	return nil
}
