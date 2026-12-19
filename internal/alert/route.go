// Package alert routes incident events to channels and renders notification text.
package alert

import (
	"path"
	"slices"
	"time"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// Subject describes what an alert is about, for rule matching.
type Subject struct {
	Check, Type, Env, Severity string
	Tags                       map[string]string
	// Services are the names of the services the check belongs to.
	Services []string
	Level    check.Status
}

func matchesSubject(m config.Match, s Subject) bool {
	if len(m.Env) > 0 && !slices.Contains(m.Env, s.Env) {
		return false
	}
	if len(m.Severity) > 0 && !slices.Contains(m.Severity, s.Severity) {
		return false
	}
	if len(m.Type) > 0 && !slices.Contains(m.Type, s.Type) {
		return false
	}
	if len(m.Level) > 0 && !slices.Contains(m.Level, s.Level.String()) {
		return false
	}
	if len(m.Check) > 0 {
		ok := false
		for _, g := range m.Check {
			if matched, err := path.Match(g, s.Check); err == nil && matched {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(m.Service) > 0 && !slices.ContainsFunc(m.Service, func(svc string) bool { return slices.Contains(s.Services, svc) }) {
		return false
	}
	for k, vals := range m.Tags {
		v, present := s.Tags[k]
		if !present || !slices.Contains(vals, v) {
			return false
		}
	}
	return true
}

// Matches reports whether rule match m selects subject s, as the router
// decides it.
func Matches(m config.Match, s Subject) bool { return matchesSubject(m, s) }

// Route is the delivery plan for one alert.
type Route struct {
	Channels    []string
	RemindEvery time.Duration
	// Escalations are the escalation names of the counted rules, sorted
	// and deduplicated; nil when none.
	Escalations []string
}

// Router maps subjects to channels using alert rules.
type Router struct {
	rules       []config.AlertRule
	allChannels []string
}

func NewRouter(rules []config.AlertRule, allChannels []string) *Router {
	return &Router{rules: rules, allChannels: allChannels}
}

func (r *Router) Route(s Subject, extra []string) Route {
	_, rt := r.Explain(s, extra)
	return rt
}

// IsSilenceRule reports whether r replaces matched rules with no channels.
func IsSilenceRule(r config.AlertRule) bool {
	return r.Replace && len(r.Channels) == 0
}

// Explain is Route plus the names of the counted rules (after replace
// filtering), in config order.
func (r *Router) Explain(s Subject, extra []string) (rules []string, route Route) {
	var counted []config.AlertRule
	if s.Type == "internal" {
		for _, rule := range r.rules {
			// Silence rules (replace: true with no channels) never silence uptight's
			// own internal alerts.
			if rule.Match.IsEmpty() && !IsSilenceRule(rule) {
				counted = append(counted, rule)
			}
		}
	} else {
		var replace bool
		for _, rule := range r.rules {
			if matchesSubject(rule.Match, s) {
				counted = append(counted, rule)
				replace = replace || rule.Replace
			}
		}
		if replace {
			counted = slices.DeleteFunc(counted, func(rule config.AlertRule) bool { return !rule.Replace })
		}
	}
	var out Route
	chans := slices.Clone(extra)
	for _, rule := range counted {
		rules = append(rules, rule.Name)
		chans = append(chans, rule.Channels...)
		if rule.Escalation != "" {
			out.Escalations = append(out.Escalations, rule.Escalation)
		}
		if d := rule.RemindEvery.Duration; d > 0 && (out.RemindEvery == 0 || d < out.RemindEvery) {
			out.RemindEvery = d
		}
	}
	if s.Type == "internal" && len(chans) == 0 {
		chans = slices.Clone(r.allChannels)
	}
	slices.Sort(chans)
	out.Channels = slices.Compact(chans)
	if len(out.Channels) == 0 {
		out.RemindEvery = 0
		out.Escalations = nil
		return rules, out
	}
	slices.Sort(out.Escalations)
	out.Escalations = slices.Compact(out.Escalations)
	return rules, out
}
