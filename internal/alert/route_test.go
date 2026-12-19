package alert

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

func TestRouteUnionAndReplace(t *testing.T) {
	r := NewRouter([]config.AlertRule{
		{Name: "default", Channels: []string{"slack-alerts"}},
		{Name: "prod-critical", Match: config.Match{Env: config.StringList{"prod"}, Severity: config.StringList{"critical"}},
			Channels: []string{"email-ops", "slack-alerts-prod", "pushover-oncall"}, RemindEvery: config.Duration{Duration: 30 * time.Minute}},
		{Name: "staging-quiet", Match: config.Match{Env: config.StringList{"staging"}}, Channels: []string{"slack-staging"}, Replace: true},
	}, []string{"email-ops", "pushover-oncall", "slack-alerts", "slack-alerts-prod", "slack-staging"})
	got := r.Route(Subject{Env: "prod", Severity: "critical", Level: check.StatusDown}, nil)
	require.Equal(t, []string{"email-ops", "pushover-oncall", "slack-alerts", "slack-alerts-prod"}, got.Channels)
	require.Equal(t, 30*time.Minute, got.RemindEvery)
	require.Equal(t, []string{"slack-staging"}, r.Route(Subject{Env: "staging", Severity: "critical"}, nil).Channels)
	require.Equal(t, []string{"extra", "slack-alerts"}, r.Route(Subject{Env: "dev"}, []string{"extra"}).Channels)
}

func TestRouteInternalFallsBackToAllChannels(t *testing.T) {
	r := NewRouter([]config.AlertRule{{Name: "p", Match: config.Match{Env: config.StringList{"prod"}}, Channels: []string{"a"}}}, []string{"a", "b"})
	require.Equal(t, []string{"a", "b"}, r.Route(Subject{Check: "uptight-config", Type: "internal", Env: "uptight", Severity: "critical"}, nil).Channels)
}

func TestRouteInternalUsesEmptyMatchRules(t *testing.T) {
	r := NewRouter([]config.AlertRule{
		{Name: "all", Channels: []string{"c", "a"}, RemindEvery: config.Duration{Duration: time.Hour}},
		{Name: "all2", Channels: []string{"a"}, RemindEvery: config.Duration{Duration: 10 * time.Minute}},
		{Name: "p", Match: config.Match{Env: config.StringList{"uptight"}}, Channels: []string{"z"}, Replace: true},
	}, []string{"a", "b", "c", "z"})
	got := r.Route(Subject{Type: "internal", Env: "uptight"}, []string{"x"})
	require.Equal(t, []string{"a", "c", "x"}, got.Channels)
	require.Equal(t, 10*time.Minute, got.RemindEvery)
}

func TestRouteMatchLevelAndTags(t *testing.T) {
	r := NewRouter([]config.AlertRule{
		{Name: "warn", Match: config.Match{Level: config.StringList{"warning"}}, Channels: []string{"w"}},
		{Name: "web", Match: config.Match{Tags: map[string]config.StringList{"team": {"web"}}}, Channels: []string{"t"}},
		{Name: "glob", Match: config.Match{Check: config.StringList{"portal-*"}}, Channels: []string{"g"}},
	}, nil)
	require.Equal(t, []string{"w"}, r.Route(Subject{Level: check.StatusWarning}, nil).Channels)
	require.Empty(t, r.Route(Subject{Level: check.StatusDown}, nil).Channels)
	require.Equal(t, []string{"t"}, r.Route(Subject{Tags: map[string]string{"team": "web"}}, nil).Channels)
	require.Empty(t, r.Route(Subject{Tags: map[string]string{"team": "db"}}, nil).Channels)
	require.Empty(t, r.Route(Subject{}, nil).Channels)
	require.Equal(t, []string{"g"}, r.Route(Subject{Check: "portal-orders"}, nil).Channels)
	require.Empty(t, r.Route(Subject{Check: "other"}, nil).Channels)
}

func TestRouteMatchesService(t *testing.T) {
	r := NewRouter([]config.AlertRule{
		{Name: "orders", Match: config.Match{Service: config.StringList{"order-processing"}}, Channels: []string{"o"}},
	}, nil)
	require.Equal(t, []string{"o"}, r.Route(Subject{Services: []string{"order-processing"}}, nil).Channels)
	require.Equal(t, []string{"o"}, r.Route(Subject{Services: []string{"billing", "order-processing"}}, nil).Channels)
	require.Empty(t, r.Route(Subject{Services: []string{}}, nil).Channels)
	require.Empty(t, r.Route(Subject{Services: []string{"billing"}}, nil).Channels)
}

func TestRouterExplain(t *testing.T) {
	r := NewRouter([]config.AlertRule{
		{Name: "default", Channels: []string{"s"}},
		{Name: "prod", Match: config.Match{Env: config.StringList{"prod"}}, Channels: []string{"e"}},
		{Name: "quiet", Match: config.Match{Env: config.StringList{"staging"}}, Channels: []string{"q"}, Replace: true},
	}, []string{"e", "q", "s"})
	rules, rt := r.Explain(Subject{Env: "prod"}, nil)
	require.Equal(t, []string{"default", "prod"}, rules)
	require.Equal(t, []string{"e", "s"}, rt.Channels)
	rules, rt = r.Explain(Subject{Env: "staging"}, nil)
	require.Equal(t, []string{"quiet"}, rules)
	require.Equal(t, []string{"q"}, rt.Channels)
	r = NewRouter([]config.AlertRule{{Name: "prod", Match: config.Match{Env: config.StringList{"prod"}}, Channels: []string{"e"}}}, []string{"e", "q", "s"})
	rules, rt = r.Explain(Subject{Type: "internal", Env: "uptight"}, nil)
	require.Nil(t, rules)
	require.Equal(t, []string{"e", "q", "s"}, rt.Channels)
}

func TestRouteEscalations(t *testing.T) {
	prod := config.Match{Env: config.StringList{"prod"}}
	rules := []config.AlertRule{
		{Name: "r1", Channels: []string{"s"}, Escalation: "e1"},
		{Name: "r2", Match: prod, Channels: []string{"e"}, Escalation: "e2"},
		{Name: "r3", Match: prod, Channels: []string{"e"}},
	}
	all := []string{"e", "s"}
	r := NewRouter(rules, all)
	require.Equal(t, []string{"e1", "e2"}, r.Route(Subject{Env: "prod"}, nil).Escalations)
	require.Equal(t, []string{"e1"}, r.Route(Subject{Env: "staging"}, nil).Escalations)
	require.Equal(t, []string{"e1"}, r.Route(Subject{Type: "internal", Env: "prod"}, nil).Escalations)

	r = NewRouter(append(rules, config.AlertRule{Name: "r4", Match: prod, Channels: []string{"e"}, Replace: true, Escalation: "e3"}), all)
	require.Equal(t, []string{"e3"}, r.Route(Subject{Env: "prod"}, nil).Escalations)

	r = NewRouter([]config.AlertRule{
		{Name: "a", Channels: []string{"s"}, Escalation: "e1"},
		{Name: "b", Channels: []string{"e"}, Escalation: "e1"},
	}, all)
	require.Equal(t, []string{"e1"}, r.Route(Subject{Env: "prod"}, nil).Escalations)

	r = NewRouter([]config.AlertRule{{Name: "a", Channels: []string{"s"}}}, all)
	require.Nil(t, r.Route(Subject{Env: "prod"}, nil).Escalations)
}

func TestSilenceRules(t *testing.T) {
	rules := []config.AlertRule{
		{Name: "default", Channels: []string{"s"}, RemindEvery: config.Duration{Duration: time.Hour}},
		{Name: "prod", Match: config.Match{Env: config.StringList{"prod"}}, Channels: []string{"e"},
			RemindEvery: config.Duration{Duration: 30 * time.Minute}, Escalation: "e1"},
		{Name: "silence-info", Match: config.Match{Severity: config.StringList{"info"}}, Replace: true,
			RemindEvery: config.Duration{Duration: 10 * time.Minute}},
		{Name: "silence-all", Replace: true},
	}
	r := NewRouter(rules[:3], []string{"e", "s"})

	matched, got := r.Explain(Subject{Env: "prod", Severity: "critical"}, nil)
	require.Equal(t, []string{"default", "prod"}, matched)
	require.Equal(t, []string{"e", "s"}, got.Channels)
	require.Equal(t, 30*time.Minute, got.RemindEvery)
	require.Equal(t, []string{"e1"}, got.Escalations)

	matched, got = r.Explain(Subject{Env: "prod", Severity: "info"}, nil)
	require.Equal(t, []string{"silence-info"}, matched)
	require.Empty(t, got.Channels)
	require.Zero(t, got.RemindEvery, "silence clears reminder interval when no channel receives it")
	require.Nil(t, got.Escalations)

	// Per-check extra_channels still receive notifications when present.
	matched, got = r.Explain(Subject{Env: "prod", Severity: "info"}, []string{"extra"})
	require.Equal(t, []string{"silence-info"}, matched)
	require.Equal(t, []string{"extra"}, got.Channels)

	// Internal alerts are never silenced, even by an empty-match silence rule.
	rInternal := NewRouter(rules, []string{"e", "s"})
	matched, got = rInternal.Explain(Subject{Type: "internal", Env: "uptight"}, nil)
	require.Equal(t, []string{"default"}, matched)
	require.Equal(t, []string{"s"}, got.Channels)
}
