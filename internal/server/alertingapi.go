package server

import (
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
)

// The alerting API explains the live routing: which rules and channels
// exist, how many checks each reaches, what looks wrong, where one check's
// alert goes, and what a draft rule would change. It reads the live runtime
// only and writes nothing.

// AlertingMatch is an alert rule's match, as JSON.
type AlertingMatch struct {
	Env      []string            `json:"env,omitempty"`
	Severity []string            `json:"severity,omitempty"`
	Type     []string            `json:"type,omitempty"`
	Level    []string            `json:"level,omitempty"`
	Check    []string            `json:"check,omitempty"`
	Service  []string            `json:"service,omitempty"`
	Tags     map[string][]string `json:"tags,omitempty"`
}

// AlertingRule is one alert rule, in evaluation order, with how many live
// checks it is counted for when they go down and when they go to warning.
type AlertingRule struct {
	Name          string        `json:"name"`
	Owner         string        `json:"owner"` // git|ui
	File          string        `json:"file"`
	Match         AlertingMatch `json:"match"`
	Channels      []string      `json:"channels"`
	Replace       bool          `json:"replace"`
	RemindEveryMS int64         `json:"remind_every_ms"`
	ChecksDown    int           `json:"checks_down"`
	ChecksWarning int           `json:"checks_warning"`
}

// AlertingChannel is one channel with the rules that list it and how many
// live checks reach it when they go down.
type AlertingChannel struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Owner      string   `json:"owner"`
	File       string   `json:"file"`
	Rules      []string `json:"rules"`
	ChecksDown int      `json:"checks_down"`
}

// AlertingCoverage is one thing to look at. Kind is unrouted (checks no
// channel hears about), critical_not_paged (critical checks that reach no
// pager, a pushover or ntfy channel, while one is configured), single_failure (checks that
// alert on one failed result), rule_no_match or unused_channel. Items are
// check, rule or channel names, sorted, at most coverageItems of them.
type AlertingCoverage struct {
	Kind  string   `json:"kind"`
	Count int      `json:"count"`
	Items []string `json:"items"`
}

// coverageItems caps the names listed per coverage entry.
const coverageItems = 20

// AlertingFacets are the distinct env, type and service values of the live
// checks, sorted: what a rule's match can usefully name.
type AlertingFacets struct {
	Envs     []string `json:"envs"`
	Types    []string `json:"types"`
	Services []string `json:"services"`
}

// AlertingDigestRun is the latest recorded daily digest run.
type AlertingDigestRun struct {
	Date         string    `json:"date"`
	SentAt       time.Time `json:"sent_at"`
	Incidents    int       `json:"incidents"`
	SourceErrors int       `json:"source_errors"`
	Channels     []string  `json:"channels"`
}

// AlertingDigest is the configured daily digest schedule and latest run.
type AlertingDigest struct {
	Enabled  bool               `json:"enabled"`
	At       string             `json:"at"`
	Timezone string             `json:"timezone"`
	Channels []string           `json:"channels"`
	File     string             `json:"file"`
	NextAt   *time.Time         `json:"next_at,omitempty"`
	Last     *AlertingDigestRun `json:"last,omitempty"`
}

// AlertingView is the GET /api/v1/alerting response.
type AlertingView struct {
	Revision    string             `json:"revision"`
	Checks      int                `json:"checks"`
	Facets      AlertingFacets     `json:"facets"`
	Channels    []AlertingChannel  `json:"channels"`
	Rules       []AlertingRule     `json:"rules"`
	Coverage    []AlertingCoverage `json:"coverage"`
	DailyDigest *AlertingDigest    `json:"daily_digest,omitempty"`
}

// RouteExplanation is the GET /api/v1/alerting/explain response: where one
// check's alert goes at a level, and how long a failure takes to alert.
type RouteExplanation struct {
	Check         string   `json:"check"`
	Type          string   `json:"type"`
	Env           string   `json:"env"`
	Severity      string   `json:"severity"`
	Owner         string   `json:"owner"`
	Services      []string `json:"services"`
	Level         string   `json:"level"`
	Rules         []string `json:"rules"`
	Channels      []string `json:"channels"`
	RemindEveryMS   int64    `json:"remind_every_ms"`
	IntervalMS      int64    `json:"interval_ms"`
	RetryIntervalMS int64    `json:"retry_interval_ms,omitempty"`
	FailThreshold   int      `json:"fail_threshold"`
	// AlertAfterMS is about how long the check must keep failing before the
	// alert goes out (accounting for retry_interval_ms when level is down).
	AlertAfterMS int64 `json:"alert_after_ms"`
	// Escalations are the chains of the matched rules, in name order.
	Escalations []ExplainEscalation `json:"escalations"`
}

// ExplainEscalation is one escalation chain a check's incident would run.
// Levels are a threshold: the chain runs while the incident is at
// StartsAt or worse, and Applies is false when the explained level is
// below it.
type ExplainEscalation struct {
	Name              string                  `json:"name"`
	Levels            []string                `json:"levels"`
	StartsAt          string                  `json:"starts_at"`
	Applies           bool                    `json:"applies"`
	Steps             []ExplainEscalationStep `json:"steps"`
	RepeatLastEveryMS int64                   `json:"repeat_last_every_ms"`
	// NotRunning says why the chain would not run, when the running
	// edition lacks escalations; its steps' NowGoesTo are then empty.
	NotRunning string `json:"not_running,omitempty"`
}

// ExplainEscalationStep is one step: after AfterMS without an ack, Notify
// (as configured) is sent. NowGoesTo is Notify with every oncall:<rotation>
// replaced by the channel on call now (overrides included); a rotation with
// nobody on call reaches nobody. AlreadyTold are the NowGoesTo channels a
// step at 0s skips because the incident's own open already notified them.
type ExplainEscalationStep struct {
	AfterMS     int64    `json:"after_ms"`
	Notify      []string `json:"notify"`
	NowGoesTo   []string `json:"now_goes_to"`
	AlreadyTold []string `json:"already_told"`
}

// RulePreview is the POST /api/v1/alerting/preview response. Matches counts
// the live checks the draft's match selects at either level, Sample names up
// to coverageItems of them, and Changed counts the checks whose channels or
// reminder would differ with the draft added (or replacing the live rule of
// the same name).
type RulePreview struct {
	Problems []string `json:"problems"`
	Matches  int      `json:"matches"`
	Sample   []string `json:"sample"`
	Changed  int      `json:"changed"`
}

var alertLevels = []check.Status{check.StatusDown, check.StatusWarning}

func routeSubject(lc LiveCheck, level check.Status) alert.Subject {
	return alert.Subject{Check: lc.Name, Type: lc.Check.Type, Env: lc.Check.Env, Severity: lc.Check.Severity,
		Tags: lc.Check.Tags, Services: lc.Services, Level: level}
}

func owner(file string) string {
	if file == config.UIFile {
		return "ui"
	}
	return "git"
}

func alertingMatch(m config.Match) AlertingMatch {
	out := AlertingMatch{Env: m.Env, Severity: m.Severity, Type: m.Type, Level: m.Level, Check: m.Check, Service: m.Service}
	if len(m.Tags) > 0 {
		out.Tags = make(map[string][]string, len(m.Tags))
		for k, v := range m.Tags {
			out.Tags[k] = v
		}
	}
	return out
}

func coverage(kind string, items []string) AlertingCoverage {
	slices.Sort(items)
	c := AlertingCoverage{Kind: kind, Count: len(items), Items: items}
	if len(c.Items) > coverageItems {
		c.Items = c.Items[:coverageItems]
	}
	return c
}

// sortedSet returns the non-empty keys of set, sorted; never nil.
func sortedSet(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		if k != "" {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// isPager reports whether ch pushes to a phone: a pushover or ntfy channel.
func isPager(ch config.Channel) bool { return ch.Type == "pushover" || ch.Type == "ntfy" }

// buildAlerting computes the view for rt's rules and channels over lcs.
func buildAlerting(rt *Runtime, lcs []LiveCheck) AlertingView {
	return buildAlertingAt(rt, lcs, time.Now())
}

func buildAlertingAt(rt *Runtime, lcs []LiveCheck, now time.Time) AlertingView {
	v := AlertingView{Revision: rt.Revision, Checks: len(lcs), Channels: []AlertingChannel{}, Rules: []AlertingRule{},
		Coverage: []AlertingCoverage{}}
	ruleIdx := map[string]int{}
	for _, r := range rt.Config.AlertRules {
		ruleIdx[r.Name] = len(v.Rules)
		v.Rules = append(v.Rules, AlertingRule{Name: r.Name, Owner: owner(r.File), File: r.File, Match: alertingMatch(r.Match),
			Channels: slices.Clone(r.Channels), Replace: r.Replace, RemindEveryMS: r.RemindEvery.Milliseconds()})
	}
	chIdx := map[string]int{}
	pager := map[string]bool{}
	for _, ch := range rt.Config.Channels {
		chIdx[ch.Name] = len(v.Channels)
		pager[ch.Name] = isPager(ch)
		c := AlertingChannel{Name: ch.Name, Type: ch.Type, Owner: owner(ch.File), File: ch.File, Rules: []string{}}
		for _, r := range rt.Config.AlertRules {
			if slices.Contains(r.Channels, ch.Name) {
				c.Rules = append(c.Rules, r.Name)
			}
		}
		v.Channels = append(v.Channels, c)
	}
	hasPager := slices.ContainsFunc(rt.Config.Channels, isPager)

	var unrouted, notPaged, single []string
	extraUse := map[string]bool{}
	envs, types, services := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, lc := range lcs {
		envs[lc.Check.Env], types[lc.Check.Type] = true, true
		for _, svc := range lc.Services {
			services[svc] = true
		}
		for _, ch := range lc.Check.ExtraChannels {
			extraUse[ch] = true
		}
		for _, level := range alertLevels {
			rules, route := rt.Router.Explain(routeSubject(lc, level), lc.Check.ExtraChannels)
			for _, name := range rules {
				if i, ok := ruleIdx[name]; ok {
					if level == check.StatusDown {
						v.Rules[i].ChecksDown++
					} else {
						v.Rules[i].ChecksWarning++
					}
				}
			}
			if level != check.StatusDown {
				continue
			}
			paged := false
			for _, ch := range route.Channels {
				if i, ok := chIdx[ch]; ok {
					v.Channels[i].ChecksDown++
				}
				paged = paged || pager[ch]
			}
			if len(route.Channels) == 0 && len(rules) == 0 {
				unrouted = append(unrouted, lc.Name)
			} else if len(route.Channels) > 0 && hasPager && lc.Check.Severity == "critical" && !paged {
				notPaged = append(notPaged, lc.Name)
			}
		}
		if lc.Settings.FailThreshold == 1 && lc.Source != "heartbeat" && lc.Source != "internal" {
			single = append(single, lc.Name)
		}
	}
	v.Facets = AlertingFacets{Envs: sortedSet(envs), Types: sortedSet(types), Services: sortedSet(services)}
	var noMatch, unused []string
	for _, r := range v.Rules {
		if r.ChecksDown == 0 && r.ChecksWarning == 0 {
			noMatch = append(noMatch, r.Name)
		}
	}
	// A channel that only hears deploy window announcements or the daily
	// digest is in use.
	for _, ch := range rt.MaintenanceAnnounce {
		extraUse[ch] = true
	}
	if rt.Config != nil && rt.Config.DailyDigest != nil {
		dd := rt.Config.DailyDigest
		ad := &AlertingDigest{
			Enabled:  dd.On(),
			At:       dd.At,
			Timezone: dd.ZoneName(),
			Channels: slices.Clone([]string(dd.Channels)),
			File:     dd.File,
		}
		if ad.Channels == nil {
			ad.Channels = []string{}
		}
		if dd.On() {
			if next, ok := dd.Next(now); ok {
				nextUTC := next.UTC()
				ad.NextAt = &nextUTC
			}
			for _, ch := range dd.Channels {
				extraUse[ch] = true
			}
		}
		v.DailyDigest = ad
	}
	for _, ch := range v.Channels {
		if len(ch.Rules) == 0 && !extraUse[ch.Name] {
			unused = append(unused, ch.Name)
		}
	}
	for _, c := range []AlertingCoverage{coverage("unrouted", unrouted), coverage("critical_not_paged", notPaged),
		coverage("single_failure", single), coverage("rule_no_match", noMatch), coverage("unused_channel", unused)} {
		if c.Count > 0 {
			v.Coverage = append(v.Coverage, c)
		}
	}
	return v
}

// explainRoute explains where name's alert goes at level; ok is false when
// no live check has that name. oncall resolves a rotation to the channel on
// call now (false: nobody); nil resolves none.
func explainRoute(rt *Runtime, lcs []LiveCheck, name string, level check.Status,
	oncall func(rotation string) (string, bool)) (RouteExplanation, bool) {
	i := slices.IndexFunc(lcs, func(lc LiveCheck) bool { return lc.Name == name })
	if i < 0 {
		return RouteExplanation{}, false
	}
	lc := lcs[i]
	rules, route := rt.Router.Explain(routeSubject(lc, level), lc.Check.ExtraChannels)
	ex := RouteExplanation{Check: lc.Name, Type: lc.Check.Type, Env: lc.Check.Env, Severity: lc.Check.Severity,
		Owner: lc.Owner, Services: lc.Services, Level: level.String(), Rules: rules, Channels: route.Channels,
		RemindEveryMS: route.RemindEvery.Milliseconds(), IntervalMS: lc.Settings.Interval.Milliseconds(),
		FailThreshold: lc.Settings.FailThreshold}
	ex.AlertAfterMS = ex.IntervalMS * int64(ex.FailThreshold)
	if level == check.StatusDown {
		if retryMS := detailRetryIntervalMS(lc); retryMS > 0 {
			ex.RetryIntervalMS = retryMS
			if ex.FailThreshold > 1 {
				ex.AlertAfterMS = ex.IntervalMS + int64(ex.FailThreshold-1)*retryMS
			}
		}
	}
	if ex.Rules == nil {
		ex.Rules = []string{}
	}
	if ex.Channels == nil {
		ex.Channels = []string{}
	}
	if ex.Services == nil {
		ex.Services = []string{}
	}
	ex.Escalations = explainEscalations(rt, route.Escalations, level, ex.Channels, oncall)
	return ex, true
}

// explainEscalations describes the named chains (route.Escalations order)
// at level; names missing from the config are skipped.
func explainEscalations(rt *Runtime, names []string, level check.Status, opened []string,
	oncall func(rotation string) (string, bool)) []ExplainEscalation {
	out := []ExplainEscalation{}
	for _, name := range names {
		i := slices.IndexFunc(rt.Config.Escalations, func(e config.Escalation) bool { return e.Name == name })
		if i < 0 {
			continue
		}
		esc := rt.Config.Escalations[i]
		starts := esc.LowestLevel()
		applies := level == check.StatusDown || starts == "warning"
		ee := ExplainEscalation{Name: esc.Name, Levels: esc.EffectiveLevels(), StartsAt: starts, Applies: applies,
			Steps: []ExplainEscalationStep{}, RepeatLastEveryMS: esc.RepeatLastEvery.Milliseconds()}
		for _, st := range esc.Steps {
			step := ExplainEscalationStep{AfterMS: st.After.Milliseconds(), Notify: slices.Clone([]string(st.Notify)),
				NowGoesTo: []string{}, AlreadyTold: []string{}}
			if step.Notify == nil {
				step.Notify = []string{}
			}
			for _, n := range st.Notify {
				t := config.ParseNotify(n)
				ch := t.Channel
				if t.Rotation != "" {
					ch = ""
					if oncall != nil {
						if c, ok := oncall(t.Rotation); ok {
							ch = c
						}
					}
				}
				if ch != "" && !slices.Contains(step.NowGoesTo, ch) {
					step.NowGoesTo = append(step.NowGoesTo, ch)
					if step.AfterMS == 0 && slices.Contains(opened, ch) {
						step.AlreadyTold = append(step.AlreadyTold, ch)
					}
				}
			}
			ee.Steps = append(ee.Steps, step)
		}
		out = append(out, ee)
	}
	return out
}

// previewRule decodes one draft alert rule (YAML or JSON, no top-level key)
// and reports what it would match and change over lcs.
func previewRule(rt *Runtime, lcs []LiveCheck, spec []byte) RulePreview {
	p := RulePreview{Problems: []string{}, Sample: []string{}}
	cfg, err := config.DecodeObject("alert_rule", spec)
	if err != nil {
		p.Problems = append(p.Problems, strings.TrimPrefix(err.Error(), config.UIFile+": "))
		return p
	}
	if len(cfg.AlertRules) != 1 {
		p.Problems = append(p.Problems, "one alert rule is expected")
		return p
	}
	draft := cfg.AlertRules[0]
	if draft.Name == "" {
		p.Problems = append(p.Problems, "name is required")
	}
	if len(draft.Channels) == 0 && !draft.Replace {
		p.Problems = append(p.Problems, "channels: at least one channel is required")
	}
	if len(draft.Channels) == 0 && draft.Escalation != "" {
		p.Problems = append(p.Problems, "escalation: cannot set an escalation on a silence rule (channels is empty)")
	}
	var all []string
	for _, ch := range rt.Config.Channels {
		all = append(all, ch.Name)
	}
	for _, ch := range draft.Channels {
		if !slices.Contains(all, ch) {
			p.Problems = append(p.Problems, "channels: unknown channel \""+ch+"\"")
		}
	}
	if len(p.Problems) > 0 {
		return p
	}

	rules := slices.Clone(rt.Config.AlertRules)
	if i := slices.IndexFunc(rules, func(r config.AlertRule) bool { return r.Name == draft.Name }); i >= 0 {
		rules[i] = draft
	} else {
		rules = append(rules, draft)
	}
	slices.Sort(all)
	next := alert.NewRouter(rules, all)
	for _, lc := range lcs {
		matched, changed := false, false
		for _, level := range alertLevels {
			subj := routeSubject(lc, level)
			// The uptight-config check is routed only by non-silence rules with an empty match.
			if lc.Check.Type != "internal" || (draft.Match.IsEmpty() && !alert.IsSilenceRule(draft)) {
				matched = matched || alert.Matches(draft.Match, subj)
			}
			was, now := rt.Router.Route(subj, lc.Check.ExtraChannels), next.Route(subj, lc.Check.ExtraChannels)
			changed = changed || !slices.Equal(was.Channels, now.Channels) || was.RemindEvery != now.RemindEvery || !slices.Equal(was.Escalations, now.Escalations)
		}
		if matched {
			p.Matches++
			if len(p.Sample) < coverageItems {
				p.Sample = append(p.Sample, lc.Name)
			}
		}
		if changed {
			p.Changed++
		}
	}
	return p
}

func (s *Server) alertingRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/alerting", s.handleAlerting)
	api.HandleFunc("GET /api/v1/alerting/explain", s.handleAlertingExplain)
	api.HandleFunc("POST /api/v1/alerting/preview", s.handleAlertingPreview)
}

// alertingRuntime returns the live runtime, or answers 503 and false while
// there is none.
func (s *Server) alertingRuntime(w http.ResponseWriter) (*Runtime, bool) {
	rt := s.runtime()
	if rt == nil || rt.Router == nil || rt.Config == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "not ready"})
		return nil, false
	}
	return rt, true
}

func (s *Server) handleAlerting(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.alertingRuntime(w)
	if !ok {
		return
	}
	v := buildAlerting(rt, s.liveChecks())
	if v.DailyDigest != nil && s.st != nil {
		last, err := s.st.LatestDailyDigest(r.Context())
		if err != nil {
			slog.Warn("load latest daily digest", "error", err)
		} else if last != nil {
			chans := last.Channels
			if chans == nil {
				chans = []string{}
			}
			v.DailyDigest.Last = &AlertingDigestRun{
				Date:         last.Date,
				SentAt:       last.CreatedAt.UTC(),
				Incidents:    last.Incidents,
				SourceErrors: last.SourceErrors,
				Channels:     chans,
			}
		}
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleAlertingExplain(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.alertingRuntime(w)
	if !ok {
		return
	}
	level := check.StatusDown
	switch r.URL.Query().Get("level") {
	case "", "down":
	case "warning":
		level = check.StatusWarning
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "level must be down or warning"})
		return
	}
	now := time.Now().UTC()
	overrides, err := s.st.OnCallOverrides(r.Context(), now)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	oncall := func(rotation string) (string, bool) {
		i := slices.IndexFunc(rt.Config.OnCall, func(o config.OnCall) bool { return o.Name == rotation })
		if i < 0 {
			return "", false
		}
		sh, err := rt.Config.OnCall[i].Effective(overrides, rt.ChannelSet, now)
		if err != nil || sh.Channel == "" {
			return "", false
		}
		return sh.Channel, true
	}
	off := notRunning(edition.Escalations)
	if off != "" {
		oncall = nil
	}
	ex, found := explainRoute(rt, s.liveChecks(), r.URL.Query().Get("check"), level, oncall)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "check not found"})
		return
	}
	if off != "" {
		// Nothing past the rule's own channels is told: no step is sent.
		for i := range ex.Escalations {
			ex.Escalations[i].NotRunning = off
			for j := range ex.Escalations[i].Steps {
				ex.Escalations[i].Steps[j].NowGoesTo = []string{}
				ex.Escalations[i].Steps[j].AlreadyTold = []string{}
			}
		}
	}
	writeJSON(w, http.StatusOK, ex)
}

func (s *Server) handleAlertingPreview(w http.ResponseWriter, r *http.Request) {
	rt, ok := s.alertingRuntime(w)
	if !ok {
		return
	}
	var req struct {
		Spec string `json:"spec"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	writeJSON(w, http.StatusOK, previewRule(rt, s.liveChecks(), []byte(req.Spec)))
}
