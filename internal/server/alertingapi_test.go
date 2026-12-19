package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
)

// alertingFixture is three checks under the three-tier routing the README
// recommends, plus a rule that matches nothing and a channel nothing uses.
func alertingFixture() (*Runtime, []LiveCheck) {
	cfg := &config.Config{
		Channels: []config.Channel{
			{Name: "slack-uptight", Type: "slack"},
			{Name: "slack-incidents", Type: "slack"},
			{Name: "pushover-oncall", Type: "pushover"},
			{Name: "unused-hook", Type: "webhook", File: config.UIFile},
		},
		AlertRules: []config.AlertRule{
			{Name: "everything", Channels: []string{"slack-uptight"}, File: "uptight.yaml"},
			{Name: "prod", Match: config.Match{Env: config.StringList{"prod"}}, Channels: []string{"slack-incidents"}, File: "uptight.yaml"},
			{Name: "page", Match: config.Match{Env: config.StringList{"prod"}, Severity: config.StringList{"critical"},
				Level: config.StringList{"down"}}, Channels: []string{"pushover-oncall"},
				RemindEvery: config.Duration{Duration: 30 * time.Minute}, File: "uptight.yaml"},
			{Name: "dead", Match: config.Match{Env: config.StringList{"nope"}}, Channels: []string{"slack-uptight"}, File: config.UIFile},
		},
	}
	rt := &Runtime{Config: cfg, Revision: "abc123",
		Router: alert.NewRouter(cfg.AlertRules, []string{"pushover-oncall", "slack-uptight", "slack-incidents", "unused-hook"})}
	lc := func(name, env, sev string, fail int) LiveCheck {
		return LiveCheck{Name: name, Owner: "git", Services: []string{},
			Check:    config.Check{Name: name, Type: "http", Env: env, Severity: sev},
			Settings: config.Settings{Interval: 20 * time.Second, FailThreshold: fail}}
	}
	return rt, []LiveCheck{lc("a", "prod", "critical", 3), lc("b", "prod", "warning", 3), lc("c", "staging", "critical", 1)}
}

// An ntfy channel pages as a pushover channel does.
func TestBuildAlertingNtfyPages(t *testing.T) {
	rt, lcs := alertingFixture()
	rt.Config.Channels[2] = config.Channel{Name: "pushover-oncall", Type: "ntfy"}
	cov := map[string][]string{}
	for _, c := range buildAlerting(rt, lcs).Coverage {
		cov[c.Kind] = c.Items
	}
	require.Equal(t, []string{"c"}, cov["critical_not_paged"], "a prod critical check reaches the ntfy channel")

	rt.Config.Channels[2].Type = "webhook"
	cov = map[string][]string{}
	for _, c := range buildAlerting(rt, lcs).Coverage {
		cov[c.Kind] = c.Items
	}
	require.NotContains(t, cov, "critical_not_paged", "no pager configured")
}

func TestBuildAlertingCountsAndCoverage(t *testing.T) {
	rt, lcs := alertingFixture()
	v := buildAlerting(rt, lcs)
	require.Equal(t, "abc123", v.Revision)
	require.Equal(t, 3, v.Checks)

	require.Len(t, v.Rules, 4)
	require.Equal(t, "everything", v.Rules[0].Name)
	require.Equal(t, 3, v.Rules[0].ChecksDown)
	require.Equal(t, 3, v.Rules[0].ChecksWarning)
	page := v.Rules[2]
	require.Equal(t, "git", page.Owner)
	require.Equal(t, "uptight.yaml", page.File)
	require.Equal(t, []string{"down"}, page.Match.Level)
	require.Equal(t, int64(30*time.Minute/time.Millisecond), page.RemindEveryMS)
	require.Equal(t, 1, page.ChecksDown, "only the prod critical check")
	require.Zero(t, page.ChecksWarning, "level: down never matches a warning")
	require.Equal(t, "ui", v.Rules[3].Owner)

	require.Len(t, v.Channels, 4)
	require.Equal(t, "slack-uptight", v.Channels[0].Name)
	require.Equal(t, []string{"everything", "dead"}, v.Channels[0].Rules)
	require.Equal(t, 3, v.Channels[0].ChecksDown)
	require.Equal(t, 1, v.Channels[2].ChecksDown, "pushover-oncall")

	cov := map[string][]string{}
	for _, c := range v.Coverage {
		cov[c.Kind] = c.Items
	}
	require.Equal(t, []string{"c"}, cov["critical_not_paged"], "staging critical reaches no pushover channel")
	require.Equal(t, []string{"unused-hook"}, cov["unused_channel"])
	require.Equal(t, []string{"dead"}, cov["rule_no_match"])
	require.Equal(t, []string{"c"}, cov["single_failure"])
	require.NotContains(t, cov, "unrouted")

	// What the rule form offers: the values live checks actually have.
	require.Equal(t, []string{"prod", "staging"}, v.Facets.Envs)
	require.Equal(t, []string{"http"}, v.Facets.Types)
	require.Equal(t, []string{}, v.Facets.Services)
}

func TestBuildAlertingMaintenanceAnnounceChannelIsUsed(t *testing.T) {
	rt, lcs := alertingFixture()
	rt.MaintenanceAnnounce = []string{"unused-hook"}
	v := buildAlerting(rt, lcs)
	for _, c := range v.Coverage {
		require.NotEqual(t, "unused_channel", c.Kind, "a channel named in maintenance_announce is not unused: %v", c.Items)
	}
}

func TestExplainRoute(t *testing.T) {
	rt, lcs := alertingFixture()
	ex, ok := explainRoute(rt, lcs, "a", check.StatusDown, nil)
	require.True(t, ok)
	require.Equal(t, []string{"everything", "prod", "page"}, ex.Rules)
	require.Equal(t, []string{"pushover-oncall", "slack-incidents", "slack-uptight"}, ex.Channels)
	require.Equal(t, int64(30*time.Minute/time.Millisecond), ex.RemindEveryMS)
	require.Equal(t, int64(60_000), ex.AlertAfterMS, "3 failures 20s apart")
	require.Equal(t, "down", ex.Level)

	ex, ok = explainRoute(rt, lcs, "a", check.StatusWarning, nil)
	require.True(t, ok)
	require.Equal(t, []string{"everything", "prod"}, ex.Rules, "a warning does not page")

	_, ok = explainRoute(rt, lcs, "nope", check.StatusDown, nil)
	require.False(t, ok)
}

func TestPreviewRule(t *testing.T) {
	rt, lcs := alertingFixture()
	p := previewRule(rt, lcs, []byte("name: page-staging\nmatch: {env: staging, severity: critical, level: down}\nchannels: [pushover-oncall]\n"))
	require.Empty(t, p.Problems)
	require.Equal(t, 1, p.Matches)
	require.Equal(t, []string{"c"}, p.Sample)
	require.Equal(t, 1, p.Changed, "c gains pushover-oncall")

	// A rule that only repeats what its checks already get changes nothing.
	p = previewRule(rt, lcs, []byte("name: again\nmatch: {env: prod}\nchannels: [slack-uptight]\n"))
	require.Empty(t, p.Problems)
	require.Equal(t, 2, p.Matches)
	require.Zero(t, p.Changed)

	p = previewRule(rt, lcs, []byte("name: bad\nchannels: [nope]\n"))
	require.Equal(t, []string{`channels: unknown channel "nope"`}, p.Problems)

	p = previewRule(rt, lcs, []byte("name: bad\nmatch: {colour: red}\nchannels: [slack-uptight]\n"))
	require.NotEmpty(t, p.Problems, "strict decoding")

	p = previewRule(rt, lcs, []byte("name: silence-staging\nmatch: {env: staging}\nchannels: []\nreplace: true\n"))
	require.Empty(t, p.Problems)
	require.Equal(t, 1, p.Matches)
	require.Equal(t, []string{"c"}, p.Sample)
	require.Equal(t, 1, p.Changed, "c is silenced instead of reaching slack-uptight")

	p = previewRule(rt, lcs, []byte("name: quiet-no-replace\nmatch: {env: staging}\nchannels: []\n"))
	require.Equal(t, []string{"channels: at least one channel is required"}, p.Problems)

	p = previewRule(rt, lcs, []byte("name: quiet-esc\nmatch: {env: staging}\nchannels: []\nreplace: true\nescalation: prod-critical\n"))
	require.Equal(t, []string{"escalation: cannot set an escalation on a silence rule (channels is empty)"}, p.Problems)

	withInternal := append(append([]LiveCheck(nil), lcs...), LiveCheck{
		Name: "uptight-config", Owner: "git", Source: "internal", Services: []string{},
		Check: config.Check{Name: "uptight-config", Type: "internal", Severity: "critical"},
	})
	p = previewRule(rt, withInternal, []byte("name: quiet-all\nmatch: {}\nchannels: []\nreplace: true\n"))
	require.Empty(t, p.Problems)
	require.Equal(t, len(lcs), p.Matches, "catch-all silence rule must not match uptight-config")
	require.NotContains(t, p.Sample, "uptight-config")
	require.Equal(t, len(lcs), p.Changed)
}

func TestBuildAlertingSilenceRule(t *testing.T) {
	rt, lcs := alertingFixture()
	rt.Config.AlertRules = append(rt.Config.AlertRules, config.AlertRule{
		Name: "silence-staging", Match: config.Match{Env: config.StringList{"staging"}}, Replace: true,
	})
	rt.Router = alert.NewRouter(rt.Config.AlertRules, []string{"pushover-oncall", "slack-uptight", "slack-incidents", "unused-hook"})

	v := buildAlerting(rt, lcs)
	cov := map[string][]string{}
	for _, c := range v.Coverage {
		cov[c.Kind] = c.Items
	}
	require.NotContains(t, cov, "unrouted", "silenced checks are not reported as unrouted")
	require.NotContains(t, cov, "critical_not_paged", "silenced critical check does not warn about missing pager")
	silencedRule := v.Rules[len(v.Rules)-1]
	require.Equal(t, "silence-staging", silencedRule.Name)
	require.Equal(t, 1, silencedRule.ChecksDown)
	require.Equal(t, 1, silencedRule.ChecksWarning)

	ex, ok := explainRoute(rt, lcs, "c", check.StatusDown, nil)
	require.True(t, ok)
	require.Equal(t, []string{"silence-staging"}, ex.Rules)
	require.Empty(t, ex.Channels)
	require.Zero(t, ex.RemindEveryMS)
}

func TestAlertingAPI(t *testing.T) {
	m := newMuteEnv(t, catchAll, nil)

	var v AlertingView
	getJSON(t, m.url, "/api/v1/alerting", &v)
	require.NotEmpty(t, v.Rules)
	require.NotEmpty(t, v.Channels)
	require.GreaterOrEqual(t, v.Checks, 1)

	var ex RouteExplanation
	getJSON(t, m.url, "/api/v1/alerting/explain?check=site", &ex)
	require.Equal(t, "site", ex.Check)
	require.Equal(t, "down", ex.Level)
	require.NotEmpty(t, ex.Channels)

	code, body := admin(t, http.MethodGet, m.url+"/api/v1/alerting/explain?check=nope", "")
	require.Equal(t, http.StatusNotFound, code, body)
	code, body = admin(t, http.MethodGet, m.url+"/api/v1/alerting/explain?check=site&level=up", "")
	require.Equal(t, http.StatusBadRequest, code, body)

	code, body = admin(t, http.MethodPost, m.url+"/api/v1/alerting/preview",
		`{"spec":"name: draft\nmatch: {env: prod}\nchannels: [`+v.Channels[0].Name+`]\n"}`)
	require.Equal(t, http.StatusOK, code, body)
	var p RulePreview
	require.NoError(t, json.Unmarshal([]byte(body), &p))
	require.Empty(t, p.Problems)
}

func TestExplainRouteEscalations(t *testing.T) {
	rt, lcs := alertingFixture()
	rt.Config.Escalations = []config.Escalation{{
		Name: "prod-critical",
		Steps: []config.EscalationStep{
			{After: config.Duration{}, Notify: config.StringList{"slack-incidents", "oncall:sre-primary"}},
			{After: config.Duration{Duration: 15 * time.Minute}, Notify: config.StringList{"oncall:sre-secondary"}},
			{After: config.Duration{Duration: 30 * time.Minute}, Notify: config.StringList{"slack-uptight"}},
		},
		RepeatLastEvery: config.Duration{Duration: time.Hour},
	}}
	rt.Config.AlertRules[2].Escalation = "prod-critical"
	rt.Router = alert.NewRouter(rt.Config.AlertRules, []string{"pushover-oncall", "slack-uptight", "slack-incidents", "unused-hook"})
	oncall := func(rotation string) (string, bool) {
		if rotation == "sre-primary" {
			return "pushover-oncall", true
		}
		return "", false
	}

	ex, ok := explainRoute(rt, lcs, "a", check.StatusDown, oncall)
	require.True(t, ok)
	require.Len(t, ex.Escalations, 1)
	e := ex.Escalations[0]
	require.Equal(t, "prod-critical", e.Name)
	require.Equal(t, []string{"down"}, e.Levels)
	require.True(t, e.Applies)
	require.Equal(t, int64(time.Hour/time.Millisecond), e.RepeatLastEveryMS)
	require.Len(t, e.Steps, 3)
	require.Equal(t, int64(0), e.Steps[0].AfterMS)
	require.Equal(t, []string{"slack-incidents", "oncall:sre-primary"}, e.Steps[0].Notify)
	require.Equal(t, []string{"slack-incidents", "pushover-oncall"}, e.Steps[0].NowGoesTo, "oncall resolved to who is on call now")
	require.Equal(t, []string{"slack-incidents", "pushover-oncall"}, e.Steps[0].AlreadyTold, "a 0s step skips what the open reached")
	require.Equal(t, "down", e.StartsAt)
	require.Equal(t, []string{}, e.Steps[2].AlreadyTold, "only a 0s step skips")
	require.Equal(t, int64(15*time.Minute/time.Millisecond), e.Steps[1].AfterMS)
	require.Equal(t, []string{}, e.Steps[1].NowGoesTo, "a rotation with nobody on call reaches nobody")
	require.Equal(t, []string{"slack-uptight"}, e.Steps[2].NowGoesTo)

	// At warning the chain (levels [down]) does not start; it is still shown.
	ex, ok = explainRoute(rt, lcs, "a", check.StatusWarning, oncall)
	require.True(t, ok)
	require.Empty(t, ex.Escalations, "the paging rule does not match a warning, so no chain")

	// A check whose rules carry no escalation lists none, as an empty list.
	ex, ok = explainRoute(rt, lcs, "c", check.StatusDown, nil)
	require.True(t, ok)
	require.NotNil(t, ex.Escalations)
	require.Empty(t, ex.Escalations)

	// A chain whose levels exclude the explained level is listed as not applying.
	rt.Config.AlertRules[1].Escalation = "prod-critical"
	rt.Router = alert.NewRouter(rt.Config.AlertRules, []string{"pushover-oncall", "slack-uptight", "slack-incidents", "unused-hook"})
	ex, ok = explainRoute(rt, lcs, "a", check.StatusWarning, nil)
	require.True(t, ok)
	require.Len(t, ex.Escalations, 1)
	require.False(t, ex.Escalations[0].Applies, "levels [down] do not start at warning")
	require.Equal(t, []string{"slack-incidents"}, ex.Escalations[0].Steps[0].NowGoesTo, "with no resolver, rotations reach nobody")

	// Levels are a threshold, as the sweep treats them: [warning] runs at down too.
	rt.Config.Escalations[0].Levels = config.StringList{"warning"}
	ex, ok = explainRoute(rt, lcs, "a", check.StatusDown, nil)
	require.True(t, ok)
	require.Len(t, ex.Escalations, 1)
	require.True(t, ex.Escalations[0].Applies, "a [warning] chain runs while the incident is down")
	require.Equal(t, "warning", ex.Escalations[0].StartsAt)
	ex, ok = explainRoute(rt, lcs, "a", check.StatusWarning, nil)
	require.True(t, ok)
	require.True(t, ex.Escalations[0].Applies)
}

func TestAlertingExplainEscalationFollowsOverride(t *testing.T) {
	editiontest.With(t, edition.Escalations)
	e := newConfigEnvYAML(t, func(tg string) string {
		return oncallYAML("", false) +
			"escalations:\n  - name: esc\n    steps:\n      - after: 0s\n        notify: [a]\n" +
			"      - after: 15m\n        notify: [\"oncall:primary\"]\n" +
			"alert_rules:\n  - name: r\n    match: {}\n    channels: [a]\n    escalation: esc\n" +
			"checks:\n  - name: site\n    type: http\n    url: " + tg + "\n    env: prod\n    severity: critical\n"
	})
	explain := func() RouteExplanation {
		t.Helper()
		code, body := e.do(t, http.MethodGet, "/api/v1/alerting/explain?check=site", "")
		require.Equal(t, http.StatusOK, code, body)
		var ex RouteExplanation
		require.NoError(t, json.Unmarshal([]byte(body), &ex), body)
		return ex
	}
	sh, err := primary("").ShiftAt(time.Now())
	require.NoError(t, err)

	ex := explain()
	require.Len(t, ex.Escalations, 1)
	require.True(t, ex.Escalations[0].Applies)
	require.Equal(t, []string{"oncall:primary"}, ex.Escalations[0].Steps[1].Notify)
	require.Equal(t, []string{sh.Channel}, ex.Escalations[0].Steps[1].NowGoesTo)

	now := time.Now()
	code, body := e.postOverride(t, "primary", map[string]string{"channel": "c",
		"starts_at": rfc(now.Add(-time.Minute)), "ends_at": rfc(now.Add(time.Hour)), "reason": "swap"})
	require.Equal(t, http.StatusCreated, code, body)
	require.Equal(t, []string{"c"}, explain().Escalations[0].Steps[1].NowGoesTo, "the override is who is on call now")
}

func TestExplainRouteRetryInterval(t *testing.T) {
	rt, lcs := alertingFixture()
	for i := range lcs {
		if lcs[i].Name == "a" {
			lcs[i].Settings.Interval = 5 * time.Minute
			lcs[i].Settings.RetryInterval = 30 * time.Second
			lcs[i].Settings.FailThreshold = 3
		}
	}
	down, ok := explainRoute(rt, lcs, "a", check.StatusDown, nil)
	require.True(t, ok)
	require.Equal(t, int64(30000), down.RetryIntervalMS)
	require.Equal(t, int64((5*time.Minute+2*30*time.Second)/time.Millisecond), down.AlertAfterMS)

	warn, ok := explainRoute(rt, lcs, "a", check.StatusWarning, nil)
	require.True(t, ok)
	require.Zero(t, warn.RetryIntervalMS, "warnings never retry")
	require.Equal(t, int64((3*5*time.Minute)/time.Millisecond), warn.AlertAfterMS)
}

func TestBuildAlertingDailyDigestChannelIsUsed(t *testing.T) {
	rt, lcs := alertingFixture()
	rt.Config.DailyDigest = &config.DailyDigest{
		At:       "09:00",
		Timezone: "America/Los_Angeles",
		Channels: config.StringList{"unused-hook"},
		File:     "alerting.yaml",
	}
	now := time.Date(2026, 12, 19, 16, 0, 0, 0, time.UTC) // 08:00 PST
	v := buildAlertingAt(rt, lcs, now)
	require.NotNil(t, v.DailyDigest)
	require.True(t, v.DailyDigest.Enabled)
	require.Equal(t, "09:00", v.DailyDigest.At)
	require.Equal(t, "America/Los_Angeles", v.DailyDigest.Timezone)
	require.Equal(t, []string{"unused-hook"}, v.DailyDigest.Channels)
	require.Equal(t, "alerting.yaml", v.DailyDigest.File)
	require.NotNil(t, v.DailyDigest.NextAt)
	require.Equal(t, time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC), *v.DailyDigest.NextAt)
	for _, c := range v.Coverage {
		require.NotEqual(t, "unused_channel", c.Kind, "a channel named in daily_digest is not unused: %v", c.Items)
	}

	// Disabled digest leaves unused-hook flagged and omits NextAt.
	rt.Config.DailyDigest.Enabled = new(false)
	v = buildAlertingAt(rt, lcs, now)
	require.NotNil(t, v.DailyDigest)
	require.False(t, v.DailyDigest.Enabled)
	require.Nil(t, v.DailyDigest.NextAt)
	var kinds []string
	for _, c := range v.Coverage {
		kinds = append(kinds, c.Kind)
	}
	require.Contains(t, kinds, "unused_channel")
}
