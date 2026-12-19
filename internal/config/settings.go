package config

import (
	"cmp"
	"path"
	"slices"
	"time"

	"uptight.io/uptight/internal/kinds"
)

// Settings are the effective per-check settings after all defaults apply.
type Settings struct {
	Interval          time.Duration
	Timeout           time.Duration
	FailThreshold     int
	RecoveryThreshold int
	MaxRedirects      int
	// CertWarnDays is the effective certificate warn days (>= 1 after Effective).
	CertWarnDays int
	// MaxMS is the effective latency limit in milliseconds, 0 = none. For
	// http, tcp and ping the check's own expect.max_ms wins; for http-flow
	// it is the default that steps without their own expect.max_ms
	// inherit; types outside MaxMSTypes get 0.
	MaxMS int
	// Intermittent is the effective intermittent-failure detection,
	// sanitised so that 2 <= Failures < Of <= MaxIntermittentOf.
	Intermittent Intermittent
	// ConfigQuiet is how long the check holds its alerts after a config
	// reload adds or changes it; 0 is no quiet.
	ConfigQuiet time.Duration
	// ForecastWarnDays is the disk forecast warning's horizon in days; 0
	// is off (the default). Only disk checks act on it.
	ForecastWarnDays int
	// RetryInterval is how often a failing (down) check reruns instead of
	// waiting for Interval; 0 is off (the default).
	RetryInterval time.Duration
}

// Intermittent is a check's effective intermittent-failure detection.
// eval.IntermittentSpec has the same fields (Task 2 converts).
type Intermittent struct {
	Enabled  bool
	Failures int
	Of       int
}

const (
	DefaultIntermittentFailures = 3
	DefaultIntermittentOf       = 10
	MinIntermittentFailures     = 2
	MinIntermittentOf           = 4
	MaxIntermittentOf           = 50
)

// IntermittentTypes are the check types with detection on by default.
var IntermittentTypes = []string{"http-flow"}

// mergeIntermittent overlays the intermittent blocks field by field over
// the built-in setting: defaults, defaults.by_type[type], each matching
// override in order, then the check's own block. No range checks.
func mergeIntermittent(d Defaults, c Check) Intermittent {
	m := Intermittent{
		Enabled:  slices.Contains(IntermittentTypes, c.Type),
		Failures: DefaultIntermittentFailures,
		Of:       DefaultIntermittentOf,
	}
	apply := func(p *IntermittentPatch) {
		if p == nil {
			return
		}
		if p.Enabled != nil {
			m.Enabled = *p.Enabled
		}
		if p.Failures != nil {
			m.Failures = *p.Failures
		}
		if p.Of != nil {
			m.Of = *p.Of
		}
	}
	apply(d.Intermittent)
	apply(d.ByType[c.Type].Intermittent)
	for _, o := range d.Overrides {
		if o.Match.MatchesCheck(c) {
			apply(o.Intermittent)
		}
	}
	apply(c.Intermittent)
	return m
}

// saneIntermittent replaces out-of-range values with the defaults and
// clamps Failures below Of, so an unvalidated (discovered) check still gets
// a usable setting.
func saneIntermittent(m Intermittent) Intermittent {
	if m.Of < MinIntermittentOf || m.Of > MaxIntermittentOf {
		m.Of = DefaultIntermittentOf
	}
	if m.Failures < MinIntermittentFailures {
		m.Failures = DefaultIntermittentFailures
	}
	m.Failures = min(m.Failures, m.Of-1)
	return m
}

func (s *Settings) apply(p SettingsPatch) {
	if p.Interval != nil {
		s.Interval = p.Interval.Duration
	}
	if p.Timeout != nil {
		s.Timeout = p.Timeout.Duration
	}
	if p.FailThreshold != nil {
		s.FailThreshold = *p.FailThreshold
	}
	if p.RecoveryThreshold != nil {
		s.RecoveryThreshold = *p.RecoveryThreshold
	}
	if p.CertWarnDays != nil && *p.CertWarnDays > 0 {
		s.CertWarnDays = *p.CertWarnDays
	}
	if p.MaxMS != nil && *p.MaxMS > 0 && *p.MaxMS <= MaxMSLimit {
		s.MaxMS = *p.MaxMS
	}
	if p.ConfigQuiet != nil && p.ConfigQuiet.Duration >= 0 && p.ConfigQuiet.Duration <= MaxConfigQuiet {
		s.ConfigQuiet = p.ConfigQuiet.Duration
	}
	if p.ForecastWarnDays != nil && *p.ForecastWarnDays >= 0 && *p.ForecastWarnDays <= MaxForecastWarnDays {
		s.ForecastWarnDays = *p.ForecastWarnDays
	}
	if p.RetryInterval != nil && p.RetryInterval.Duration >= 0 {
		s.RetryInterval = p.RetryInterval.Duration
	}
}

// Effective resolves a check's settings: built-ins, then defaults,
// defaults.by_type[type], each matching defaults.overrides entry in order,
// then the check itself. CertWarnDays is the one source of a check's
// certificate warn days; nothing else may compute it: the check's own
// cert.warn_days wins over every level, and non-positive (unvalidated)
// values are ignored, so it is always >= 1. MaxMS comes from the levels
// only (a check's own max_ms key is ignored; it spells it expect.max_ms,
// which wins for http, tcp and ping) and is 0 outside MaxMSTypes.
// Intermittent merges field by field over the built-in (on for
// IntermittentTypes only) and is sanitised (saneIntermittent).
func Effective(d Defaults, c Check) Settings {
	s := Settings{
		Interval:          60 * time.Second,
		Timeout:           10 * time.Second,
		FailThreshold:     2,
		RecoveryThreshold: 2,
		MaxRedirects:      10,
		CertWarnDays:      DefaultCertWarnDays,
		ConfigQuiet:       DefaultConfigQuiet,
	}
	if slices.Contains(AgentCheckTypes, c.Type) {
		s.Interval = 30 * time.Second
		s.FailThreshold = 3
		if c.Type == kinds.HeartbeatType {
			s.FailThreshold, s.RecoveryThreshold = 1, 1
		}
		// A kind's own built-ins (resource checks: 60s, down after 2).
		if k, ok := kinds.ByCheckType(c.Type); ok {
			s.Interval = cmp.Or(k.Interval, s.Interval)
			s.FailThreshold = cmp.Or(k.FailThreshold, s.FailThreshold)
			s.RecoveryThreshold = cmp.Or(k.RecoveryThreshold, s.RecoveryThreshold)
		}
	}
	s.apply(d.SettingsPatch)
	s.apply(d.ByType[c.Type])
	for _, o := range d.Overrides {
		if o.Match.MatchesCheck(c) {
			s.apply(o.SettingsPatch)
		}
	}
	own := c.SettingsPatch
	own.MaxMS = nil
	s.apply(own)
	s.Intermittent = saneIntermittent(mergeIntermittent(d, c))
	if c.MaxRedirects != nil {
		s.MaxRedirects = *c.MaxRedirects
	}
	if c.Cert != nil && c.Cert.WarnDays != nil && *c.Cert.WarnDays > 0 {
		s.CertWarnDays = *c.Cert.WarnDays
	}
	switch {
	case !slices.Contains(MaxMSTypes, c.Type):
		s.MaxMS = 0
	case c.Type == "http" || c.Type == "tcp" || c.Type == "ping":
		if c.Expect.MaxMS > 0 {
			s.MaxMS = c.Expect.MaxMS
		}
	}
	return s
}

// WithMaxMS returns c with def filled into every latency expectation that
// has none (expect.max_ms <= 0): the check's expect for http, tcp and
// ping, each step's expect for http-flow. Other types, and def <= 0,
// return c unchanged. c.Steps is never modified: the result has its own
// copy.
func (c Check) WithMaxMS(def int) Check {
	if def <= 0 {
		return c
	}
	switch c.Type {
	case "http", "tcp", "ping":
		if c.Expect.MaxMS <= 0 {
			c.Expect.MaxMS = def
		}
	case "http-flow":
		c.Steps = slices.Clone(c.Steps)
		for i := range c.Steps {
			if c.Steps[i].Expect.MaxMS <= 0 {
				c.Steps[i].Expect.MaxMS = def
			}
		}
	}
	return c
}

// MatchesCheck reports whether c satisfies every non-empty selector in m.
// Level is ignored: it only applies to alert routing.
func (m Match) MatchesCheck(c Check) bool {
	if len(m.Env) > 0 && !slices.Contains(m.Env, c.Env) {
		return false
	}
	if len(m.Severity) > 0 && !slices.Contains(m.Severity, c.Severity) {
		return false
	}
	if len(m.Type) > 0 && !slices.Contains(m.Type, c.Type) {
		return false
	}
	if len(m.Check) > 0 {
		ok := false
		for _, g := range m.Check {
			if matched, err := path.Match(g, c.Name); err == nil && matched {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	for k, want := range m.Tags {
		if !slices.Contains(want, c.Tags[k]) {
			return false
		}
	}
	return true
}
