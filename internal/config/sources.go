package config

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Host data sources feed cpu, memory, io and disk checks for hosts that do
// not run the Uptight agent. A push source receives metrics on the API
// (any script, cron job or Telegraf's http output). The Pro edition adds
// pull sources that read Prometheus (node_exporter metrics) and InfluxDB
// (Telegraf metrics). The checks they make work like an agent's: the same
// names (<host>:cpu, <host>:disk:<mount>), thresholds, incidents and
// alerts.

// Source types.
const (
	SourcePush       = "push"
	SourcePrometheus = "prometheus"
	SourceInfluxDB   = "influxdb"
	// The agentless sources poll each of their targets directly.
	SourceSNMP    = "snmp"
	SourceSSH     = "ssh"
	SourceNetdata = "netdata"
	SourceGlances = "glances"
)

// SourceTypes are the valid source types. Every type but push is polled
// and needs the Pro edition to run; the Community edition accepts them in
// config, so one config works with both, and reports them as not running.
var SourceTypes = []string{SourcePush, SourcePrometheus, SourceInfluxDB, SourceSNMP, SourceSSH, SourceNetdata, SourceGlances}

// TargetedSourceTypes poll a list of targets, one host each, instead of
// one url that reports every host.
var TargetedSourceTypes = []string{SourceSNMP, SourceSSH, SourceNetdata, SourceGlances}

// MaxSourceTargets caps the targets of one source.
const MaxSourceTargets = 500

// SourceMetrics are the metric names of a pull source's queries.
var SourceMetrics = []string{"cpu", "memory", "io", "disk", "inodes"}

// Source defaults and bounds.
const (
	DefaultSourceStale    = 5 * time.Minute
	DefaultSourceForget   = 24 * time.Hour
	DefaultSourceInterval = time.Minute
	MinSourceInterval     = 10 * time.Second
	MaxSourceInterval     = time.Hour
	// MinSourceToken is the shortest push token: it is the only thing
	// between the internet and the checks it feeds.
	MinSourceToken = 16
	// MaxSourceHosts caps the hosts one source may feed, so a mistaken
	// query or a runaway script cannot create thousands of checks.
	MaxSourceHosts = 2000
)

// Source is one entry of the config key sources (git only).
type Source struct {
	Name string `yaml:"name"`
	Type string `yaml:"type"`
	// Env and Severity are given to the source's checks; Severity defaults
	// to critical, like discovered host checks.
	Env      string `yaml:"env"`
	Severity string `yaml:"severity,omitempty"`
	// Hosts are globs on the host name; a host matching none is dropped.
	// Empty accepts every host.
	Hosts StringList `yaml:"hosts,omitempty"`
	// Tags are added to every check of the source, after the built-in
	// host and source tags.
	Tags map[string]string `yaml:"tags,omitempty"`
	// StaleAfter: a metric not reported for this long is unknown (a
	// "no data" warning after fail_threshold). ForgetAfter: a host not
	// reported for this long has its checks retired.
	StaleAfter  *Duration `yaml:"stale_after,omitempty"`
	ForgetAfter *Duration `yaml:"forget_after,omitempty"`

	// Token is the bearer token of a push source; use ${secret:name}.
	Token string `yaml:"token,omitempty"`

	// URL, Headers and Interval are a pull source's endpoint, extra
	// request headers (${secret:name} allowed) and polling interval.
	URL      string            `yaml:"url,omitempty"`
	Headers  map[string]string `yaml:"headers,omitempty"`
	Interval *Duration         `yaml:"interval,omitempty"`
	// Database is the InfluxDB database (InfluxDB 2 and 3: the bucket's
	// v1 mapping).
	Database string `yaml:"database,omitempty"`
	// HostLabel is the Prometheus label (default "instance", its :port
	// dropped) or InfluxDB tag (default "host") naming the host.
	HostLabel string `yaml:"host_label,omitempty"`
	// Queries replace the built-in query of a metric (cpu, memory, io,
	// disk, inodes); see the README for what each must return.
	Queries map[string]string `yaml:"queries,omitempty"`

	// Targets are the hosts an snmp, ssh, netdata or glances source polls.
	Targets []SourceTarget `yaml:"targets,omitempty"`
	// Community is an snmp source's SNMPv2c community (${secret:name}).
	Community string `yaml:"community,omitempty"`
	// User, PrivateKey and KnownHosts are an ssh source's login: the user,
	// the PEM private key (${secret:name}) and the known_hosts file every
	// target's host key must be in.
	User       string `yaml:"user,omitempty"`
	PrivateKey string `yaml:"private_key,omitempty"`
	KnownHosts string `yaml:"known_hosts,omitempty"`

	// Thresholds: over discovery.cpu/memory/io/disk, then these.
	CPU    *HostPatch `yaml:"cpu,omitempty"`
	Memory *HostPatch `yaml:"memory,omitempty"`
	IO     *HostPatch `yaml:"io,omitempty"`
	Disk   *DiskPatch `yaml:"disk,omitempty"`

	File string `yaml:"-"`
}

func (s *Source) UnmarshalYAML(n *yaml.Node) error {
	if err := checkKeys(n, "name", "type", "env", "severity", "hosts", "tags", "stale_after", "forget_after",
		"token", "url", "headers", "interval", "database", "host_label", "queries",
		"targets", "community", "user", "private_key", "known_hosts",
		"cpu", "memory", "io", "disk"); err != nil {
		return err
	}
	type plain Source
	return n.Decode((*plain)(s))
}

// Pull reports whether s is polled (prometheus, influxdb) rather than
// pushed to.
func (s Source) Pull() bool { return s.Type != SourcePush && slices.Contains(SourceTypes, s.Type) }

// Targeted reports whether s polls a list of targets.
func (s Source) Targeted() bool { return slices.Contains(TargetedSourceTypes, s.Type) }

// SourceTarget is one host a targeted source polls. Name is the host's name
// in Uptight (its checks are <name>:cpu...), Address where it is reached:
// host[:port] for snmp (161) and ssh (22), a URL for netdata and glances.
type SourceTarget struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
}

func (t *SourceTarget) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		// A bare address names the host after it: "db-01.example.com".
		t.Address = n.Value
		return nil
	}
	if err := checkKeys(n, "name", "address"); err != nil {
		return err
	}
	type plain SourceTarget
	return n.Decode((*plain)(t))
}

// TargetName is t's host name: Name, else the address without a scheme,
// port or path.
func (t SourceTarget) TargetName() string {
	if t.Name != "" {
		return t.Name
	}
	a := t.Address
	if u, err := url.Parse(a); err == nil && u.Host != "" {
		a = u.Host
	}
	if h, _, err := net.SplitHostPort(a); err == nil {
		a = h
	}
	return strings.Trim(a, "[]")
}

// CheckSeverity is the severity of s's checks.
func (s Source) CheckSeverity() string {
	if s.Severity == "" {
		return "critical"
	}
	return s.Severity
}

// Stale is the effective stale_after.
func (s Source) Stale() time.Duration { return durOr(s.StaleAfter, DefaultSourceStale) }

// Forget is the effective forget_after.
func (s Source) Forget() time.Duration { return durOr(s.ForgetAfter, DefaultSourceForget) }

// PollInterval is the effective interval of a pull source.
func (s Source) PollInterval() time.Duration { return durOr(s.Interval, DefaultSourceInterval) }

// AcceptsHost reports whether host matches s.Hosts (empty: any host).
func (s Source) AcceptsHost(host string) bool {
	if len(s.Hosts) == 0 {
		return true
	}
	return slices.ContainsFunc(s.Hosts, func(g string) bool { return globMatch(g, host) })
}

// HostThresholds is s's effective thresholds of kind (cpu, memory, io)
// over d's discovery block of that kind.
func (s Source) HostThresholds(d Discovery, kind string) HostThresholds {
	return EffectiveHost(kind, d.Host(kind), hostOf(kind, s.CPU, s.Memory, s.IO))
}

// DiskThresholds is s's effective disk thresholds over d's.
func (s Source) DiskThresholds(d Discovery) DiskThresholds {
	return EffectiveDisk(d.Disk, s.Disk)
}

func durOr(d *Duration, def time.Duration) time.Duration {
	if d == nil {
		return def
	}
	return d.Duration
}

// globMatch is path.Match that treats a bad pattern as no match.
func globMatch(pattern, s string) bool {
	ok, err := path.Match(pattern, s)
	return err == nil && ok
}

func (v *validator) validateSources(cfg *Config) {
	seen := map[string]string{}
	for _, s := range cfg.Sources {
		it := item{s.File, "source", s.Name}
		if !nameRe.MatchString(s.Name) {
			v.problem(it, "name", "name must match ^[a-z0-9][a-z0-9._-]{0,62}$")
		}
		if first, dup := seen[s.Name]; dup {
			v.problem(it, "name", fmt.Sprintf("duplicate name (also in %s)", first))
		} else {
			seen[s.Name] = s.File
		}
		if !slices.Contains(SourceTypes, s.Type) {
			v.problem(it, "type", "type must be one of push, prometheus, influxdb")
		}
		if s.Env == "" {
			v.problem(it, "env", "env is required")
		}
		if s.Severity != "" && !contains(severities, s.Severity) {
			v.problem(it, "severity", "severity must be one of critical, warning, info")
		}
		for i, g := range s.Hosts {
			if _, err := path.Match(g, ""); err != nil {
				v.problem(it, fmt.Sprintf("hosts[%d]", i), "invalid glob")
			}
		}
		for k := range s.Tags {
			if k == "" || k == "host" || k == "source" {
				v.problem(it, "tags", fmt.Sprintf("tag %q is reserved", k))
			}
		}
		if s.StaleAfter != nil && (s.StaleAfter.Duration < time.Minute || s.StaleAfter.Duration > 24*time.Hour) {
			v.problem(it, "stale_after", "stale_after must be between 1m and 24h")
		}
		if s.ForgetAfter != nil && (s.ForgetAfter.Duration < time.Hour || s.ForgetAfter.Duration > 90*24*time.Hour) {
			v.problem(it, "forget_after", "forget_after must be between 1h and 2160h")
		}
		if s.Forget() <= s.Stale() {
			v.problem(it, "forget_after", "forget_after must be longer than stale_after")
		}
		switch {
		case s.Type == SourcePush:
			v.validatePushSource(it, s)
		case s.Targeted():
			v.validateTargetedSource(it, s)
		case s.Pull():
			v.validatePullSource(it, s)
		}
		for _, k := range []string{"cpu", "memory", "io"} {
			for _, msg := range hostProblems(k, cfg.Discovery.Host(k), hostOf(k, s.CPU, s.Memory, s.IO)) {
				v.problem(it, "", msg)
			}
		}
		for _, msg := range diskProblems(cfg.Discovery.Disk, s.Disk) {
			v.problem(it, "", msg)
		}
	}
}

func (v *validator) validatePushSource(it item, s Source) {
	if len(s.Targets) > 0 || s.Community != "" || s.User != "" || s.PrivateKey != "" || s.KnownHosts != "" {
		v.problem(it, "", "targets, community, user, private_key and known_hosts are for the snmp and ssh sources")
	}
	switch {
	case s.Token == "":
		v.problem(it, "token", "a push source needs a token (use ${secret:name})")
	case !strings.Contains(s.Token, "${") && len(s.Token) < MinSourceToken:
		v.problem(it, "token", fmt.Sprintf("token must be at least %d characters", MinSourceToken))
	}
	for _, f := range []struct {
		name string
		set  bool
	}{{"url", s.URL != ""}, {"headers", len(s.Headers) > 0}, {"interval", s.Interval != nil},
		{"database", s.Database != ""}, {"host_label", s.HostLabel != ""}, {"queries", len(s.Queries) > 0}} {
		if f.set {
			v.problem(it, f.name, "not used by a push source")
		}
	}
}

func (v *validator) validatePullSource(it item, s Source) {
	if len(s.Targets) > 0 {
		v.problem(it, "targets", "a "+s.Type+" source has a url, not targets")
	}
	if s.Token != "" {
		v.problem(it, "token", "only a push source has a token; send credentials in headers")
	}
	if u, err := url.Parse(s.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		v.problem(it, "url", "url must be an http or https URL")
	} else if u.User != nil {
		v.problem(it, "url", "put credentials in headers (with ${secret:name}), not in the URL")
	}
	if s.Interval != nil && (s.Interval.Duration < MinSourceInterval || s.Interval.Duration > MaxSourceInterval) {
		v.problem(it, "interval", fmt.Sprintf("interval must be between %s and %s", MinSourceInterval, MaxSourceInterval))
	}
	if s.Type == SourceInfluxDB && s.Database == "" {
		v.problem(it, "database", "an influxdb source needs a database")
	}
	if s.Type == SourcePrometheus && s.Database != "" {
		v.problem(it, "database", "not used by a prometheus source")
	}
	for k, q := range s.Queries {
		if !slices.Contains(SourceMetrics, k) {
			v.problem(it, "queries", fmt.Sprintf("unknown metric %q (cpu, memory, io, disk, inodes)", k))
		}
		if strings.TrimSpace(q) == "" {
			v.problem(it, "queries."+k, "query is empty")
		}
	}
}

// cloneSources returns a deep copy of ss.
func cloneSources(ss []Source) []Source {
	out := make([]Source, len(ss))
	for i, s := range ss {
		s.Hosts = slices.Clone(s.Hosts)
		s.Targets = slices.Clone(s.Targets)
		s.Tags = maps.Clone(s.Tags)
		s.Headers = maps.Clone(s.Headers)
		s.Queries = maps.Clone(s.Queries)
		out[i] = s
	}
	return out
}

// validateTargetedSource checks an snmp, ssh, netdata or glances source.
func (v *validator) validateTargetedSource(it item, s Source) {
	if len(s.Targets) == 0 {
		v.problem(it, "targets", "list at least one target")
	}
	if len(s.Targets) > MaxSourceTargets {
		v.problem(it, "targets", fmt.Sprintf("at most %d targets", MaxSourceTargets))
	}
	seen := map[string]bool{}
	for i, t := range s.Targets {
		f := fmt.Sprintf("targets[%d]", i)
		name := t.TargetName()
		switch {
		case t.Address == "":
			v.problem(it, f, "address is required")
		case name == "" || !targetNameRe.MatchString(name):
			v.problem(it, f, "name must be a host name ([A-Za-z0-9._-], at most 63 characters)")
		case seen[strings.ToLower(name)]:
			v.problem(it, f, fmt.Sprintf("host %q listed twice", name))
		}
		seen[strings.ToLower(name)] = true
		web := s.Type == SourceNetdata || s.Type == SourceGlances
		if u, err := url.Parse(t.Address); web && (err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "") {
			v.problem(it, f, "address must be an http or https URL")
		} else if !web && strings.Contains(t.Address, "://") {
			v.problem(it, f, "address is host or host:port, not a URL")
		}
	}
	for _, f := range []struct {
		name string
		set  bool
	}{{"token", s.Token != ""}, {"url", s.URL != ""}, {"database", s.Database != ""},
		{"host_label", s.HostLabel != ""}, {"queries", len(s.Queries) > 0}} {
		if f.set {
			v.problem(it, f.name, "not used by a "+s.Type+" source")
		}
	}
	if s.Interval != nil && (s.Interval.Duration < MinSourceInterval || s.Interval.Duration > MaxSourceInterval) {
		v.problem(it, "interval", fmt.Sprintf("interval must be between %s and %s", MinSourceInterval, MaxSourceInterval))
	}
	if s.Community != "" && s.Type != SourceSNMP {
		v.problem(it, "community", "only an snmp source has a community")
	}
	switch s.Type {
	case SourceSNMP:
		if s.Community == "" {
			v.problem(it, "community", "an snmp source needs a community (use ${secret:name})")
		}
	case SourceSSH:
		if s.User == "" {
			v.problem(it, "user", "an ssh source needs a user")
		}
		if s.PrivateKey == "" {
			v.problem(it, "private_key", "an ssh source needs a private key (use ${secret:name})")
		}
		if s.KnownHosts == "" {
			v.problem(it, "known_hosts", "an ssh source needs a known_hosts file: host keys are always checked")
		}
	}
	if s.Type != SourceSSH {
		for _, f := range []struct {
			name string
			set  bool
		}{{"user", s.User != ""}, {"private_key", s.PrivateKey != ""}, {"known_hosts", s.KnownHosts != ""}} {
			if f.set {
				v.problem(it, f.name, "only an ssh source has "+f.name)
			}
		}
	}
}

// targetNameRe is a target's host name.
var targetNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)
