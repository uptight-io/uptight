package agents

import (
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

func TestServicesOfAndRollup(t *testing.T) {
	s := CompileServices([]config.Service{
		{Name: "portal", Display: "Customer Portal", Members: config.ServiceMembers{Checks: config.StringList{"portal-orders"}}},
		{Name: "queue", Display: "Queue", Members: config.ServiceMembers{Checks: config.StringList{"*:pm2:worker-queue"}}},
		{Name: "web", Display: "Web", Members: config.ServiceMembers{Match: []config.ServiceMatch{
			{Type: config.StringList{"node"}, Tags: map[string]config.StringList{"role": {"web"}}},
		}}},
		{Name: "orders", Display: "Orders"},
		{Name: "pool", Display: "Pool", MinUp: 2, Members: config.ServiceMembers{Checks: config.StringList{"p1", "p2", "p3"}}},
		{Name: "crit", Display: "Crit", CriticalMembers: config.StringList{"db"},
			Members: config.ServiceMembers{Checks: config.StringList{"db", "w1", "w2"}}},
	})

	// membership
	require.Equal(t, []string{"portal"}, s.Of(config.Check{Name: "portal-orders", Type: "http"}))
	require.Empty(t, s.Of(config.Check{Name: "portal-orders-2", Type: "http"}))
	require.Equal(t, []string{"queue"}, s.Of(config.Check{Name: "web1:pm2:worker-queue", Type: "pm2"}))
	require.Empty(t, s.Of(config.Check{Name: "web1:pm2:worker-mail", Type: "pm2"}))
	require.Equal(t, []string{"web"}, s.Of(config.Check{Name: "web1:node:app", Type: "node",
		Tags: map[string]string{"role": "web"}}))
	require.Empty(t, s.Of(config.Check{Name: "web1:node:app", Type: "node", Tags: map[string]string{"role": "db"}}))
	require.Empty(t, s.Of(config.Check{Name: "web1:node:app", Type: "node"}))
	require.Empty(t, s.Of(config.Check{Name: "web1:java:app", Type: "java", Tags: map[string]string{"role": "web"}}))
	require.Equal(t, []string{"orders", "portal"}, s.Of(config.Check{Name: "portal-orders", Type: "http",
		Services: []string{"orders"}}))
	require.Equal(t, []string{"orders", "queue", "web"}, s.Of(config.Check{Name: "web1:pm2:worker-queue", Type: "node",
		Tags: map[string]string{"role": "web"}, Services: []string{"orders"}}))

	var nilS *Services
	require.Empty(t, nilS.Of(config.Check{Name: "portal-orders", Services: []string{"orders"}}))

	// roll-up
	up, down, warn, unknown := check.StatusUp, check.StatusDown, check.StatusWarning, check.StatusUnknown
	ms := func(sts ...check.Status) []MemberStatus {
		out := make([]MemberStatus, len(sts))
		for i, st := range sts {
			out[i] = MemberStatus{Check: []string{"p1", "p2", "p3"}[i], Status: st}
		}
		return out
	}
	for _, tc := range []struct {
		name, svc   string
		members     []MemberStatus
		want        string
		wantUp, tot int
	}{
		{"all up", "portal", ms(up, up, up), "up", 3, 3},
		{"one down of three", "portal", ms(up, down, up), "degraded", 2, 3},
		{"all down", "portal", ms(down, down, down), "down", 0, 3},
		{"warning is not down", "portal", ms(warn, warn), "degraded", 0, 2},
		{"min_up 2 with 2/3 up", "pool", ms(up, down, up), "degraded", 2, 3},
		{"min_up 2 with 3/3 up", "pool", ms(up, up, up), "up", 3, 3},
		{"min_up 2 with 1/3 up", "pool", ms(up, down, warn), "down", 1, 3},
		{"critical member down", "crit", []MemberStatus{{"db", down}, {"w1", up}, {"w2", up}}, "down", 2, 3},
		{"critical member warning", "crit", []MemberStatus{{"db", warn}, {"w1", up}, {"w2", up}}, "degraded", 2, 3},
		{"empty", "portal", nil, "unknown", 0, 0},
		{"all unknown", "portal", ms(unknown, unknown, unknown), "unknown", 0, 3},
		{"all unknown with min_up", "pool", ms(unknown, unknown), "unknown", 0, 2},
		{"some unknown", "portal", ms(up, unknown), "degraded", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := s.Rollup(tc.svc, tc.members)
			require.Equal(t, tc.want, got.Status)
			require.Equal(t, tc.svc, got.Name)
			require.Equal(t, tc.wantUp, got.Up)
			require.Equal(t, tc.tot, got.Total)
			require.Equal(t, tc.members, got.Members)
		})
	}
	require.Equal(t, "Customer Portal", s.Rollup("portal", ms(up)).Display)
}

func TestServicesSkipVulnerabilityChecks(t *testing.T) {
	s := CompileServices([]config.Service{
		{Name: "prod", Display: "Prod", Members: config.ServiceMembers{
			Checks: config.StringList{"vuln:*"},
			Match:  []config.ServiceMatch{{Tags: map[string]config.StringList{"env": {"prod"}}}},
		}},
	})
	vc := config.Check{Name: "vuln:prod:CVE-2024-6387", Type: config.VulnerabilityCheckType, Env: "prod",
		Tags: map[string]string{"env": "prod"}}
	require.Empty(t, s.Of(vc))
	require.Equal(t, []string{"prod"}, s.Of(config.Check{Name: "web1:node:app", Type: "node",
		Tags: map[string]string{"env": "prod"}}))
}

func TestServicesGroupingAndByName(t *testing.T) {
	s := CompileServices([]config.Service{
		{Name: "beta", Display: "Beta", GroupAlerts: true, Members: config.ServiceMembers{Checks: config.StringList{"api"}}},
		{Name: "alpha", Display: "Alpha", GroupAlerts: false, Members: config.ServiceMembers{Checks: config.StringList{"api", "other"}}},
		{Name: "gamma", Display: "Gamma", GroupAlerts: true, Members: config.ServiceMembers{Checks: config.StringList{"api"}}},
	})
	svc, ok := s.ByName("beta")
	require.True(t, ok)
	require.Equal(t, "Beta", svc.Display)
	_, ok = s.ByName("missing")
	require.False(t, ok)

	// alpha does not group alerts; beta sorts ahead of gamma.
	got, ok := s.GroupingService(config.Check{Name: "api", Type: "http"})
	require.True(t, ok)
	require.Equal(t, "beta", got.Name)

	_, ok = s.GroupingService(config.Check{Name: "other", Type: "http"})
	require.False(t, ok)

	var nilS *Services
	_, ok = nilS.GroupingService(config.Check{Name: "api", Type: "http"})
	require.False(t, ok)
}
