package store_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/store"
)

var t0 = time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

func agent(id, host, hash string) store.Agent {
	return store.Agent{ID: id, Hostname: host, KeyHash: hash, TokenName: "tok", EnrolledAt: t0}
}

func arow(name string) store.AgentCheckRow {
	return store.AgentCheckRow{Name: name, Type: "pm2", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{"source":"discovered"}`)}
}

func enroll(t *testing.T, s *store.Store, id, host, hash string) store.Agent {
	t.Helper()
	a, err := s.EnrollAgent(context.Background(), agent(id, host, hash))
	require.NoError(t, err)
	return a
}

func TestSyncChecksDoesNotTakeOverAgentRows(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "h1", "k1")
	_, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("h1:pm2:x")}, t0)
	require.NoError(t, err)

	_, err = s.SyncChecks(ctx, []store.CheckRow{row("h1:pm2:x")}, t0)
	require.ErrorContains(t, err, "owned by agent")

	_, err = s.SyncChecks(ctx, []store.CheckRow{row("other")}, t0.Add(time.Minute))
	require.NoError(t, err)
	var retired *time.Time
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT retired_at FROM checks WHERE name='h1:pm2:x'`).Scan(&retired))
	require.Nil(t, retired)
}

func TestSyncAgentChecksScopedToAgent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "a", "ka")
	enroll(t, s, "bbbbbb1", "b", "kb")
	_, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("a:1"), arow("a:2")}, t0)
	require.NoError(t, err)
	_, err = s.SyncAgentChecks(ctx, "bbbbbb1", []store.AgentCheckRow{arow("b:1"), arow("b:2")}, t0)
	require.NoError(t, err)

	r, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("a:1")}, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, []string{"a:2"}, r.Retired)
	names, err := s.AgentCheckNames(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"a:1", "a:2", "b:1", "b:2"}, names)
	ids, err := s.AgentCheckIDs(ctx)
	require.NoError(t, err)
	require.Len(t, ids, 3)
	require.Equal(t, "bbbbbb1", ids["b:1"].AgentID)

	_, err = s.SyncAgentChecks(ctx, "bbbbbb1", []store.AgentCheckRow{arow("a:1")}, t0)
	require.ErrorContains(t, err, "belongs to agent aaaaaa1")
}

func TestSyncAgentChecksTakesOverRetired(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "a", "ka")
	enroll(t, s, "bbbbbb1", "b", "kb")
	r1, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("app-01:pm2:worker")}, t0)
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `INSERT INTO check_state (check_name,status,candidate,streak) VALUES ('app-01:pm2:worker',0,0,0)`)
	require.NoError(t, err)
	retired, err := s.RetireAgent(ctx, "aaaaaa1", t0)
	require.NoError(t, err)
	require.Equal(t, []string{"app-01:pm2:worker"}, retired)

	r2, err := s.SyncAgentChecks(ctx, "bbbbbb1", []store.AgentCheckRow{arow("app-01:pm2:worker")}, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, r1.IDs["app-01:pm2:worker"], r2.IDs["app-01:pm2:worker"])
	var agentID string
	var ret *time.Time
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT agent_id, retired_at FROM checks WHERE name='app-01:pm2:worker'`).Scan(&agentID, &ret))
	require.Equal(t, "bbbbbb1", agentID)
	require.Nil(t, ret)
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM check_state WHERE check_name='app-01:pm2:worker'`).Scan(&n))
	require.Zero(t, n)

	_, err = s.SyncChecks(ctx, []store.CheckRow{row("g")}, t0)
	require.NoError(t, err)
	enroll(t, s, "cccccc1", "c", "kc")
	_, err = s.SyncAgentChecks(ctx, "cccccc1", []store.AgentCheckRow{arow("g")}, t0)
	require.ErrorContains(t, err, "owned by git")
}

func TestEnrollAndDisplayHostCollision(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a := enroll(t, s, "aaaaaa111", "App-01", "k1")
	require.Equal(t, "app-01", a.DisplayHost)
	b := enroll(t, s, "bbbbbb222", "App-01", "k2")
	require.Equal(t, "app-01-bbbbbb", b.DisplayHost)
	_, err := s.RetireAgent(ctx, "aaaaaa111", t0)
	require.NoError(t, err)
	c := enroll(t, s, "cccccc333", "app-01", "k3")
	require.Equal(t, "app-01", c.DisplayHost)
	got, err := s.AgentByKeyHash(ctx, "k3")
	require.NoError(t, err)
	require.Equal(t, "cccccc333", got.ID)
}

func TestEnrollDisplayHostTrimmedAndCapped(t *testing.T) {
	s := newStore(t)
	a := enroll(t, s, "aaaaaa111", "--Web_01--"+strings.Repeat("a", 100), "k1")
	require.LessOrEqual(t, len(a.DisplayHost), 63)
	require.True(t, strings.HasPrefix(a.DisplayHost, "web-01--a"), a.DisplayHost)
	require.False(t, strings.HasSuffix(a.DisplayHost, "-"), a.DisplayHost)
	b := enroll(t, s, "bbbbbb222", "___", "k2")
	require.Equal(t, "unknown-host", b.DisplayHost)
}

func TestEnrollActiveAgentRefused(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "x", "first")
	_, err := s.EnrollAgent(ctx, agent("xxxxxx1", "x", "second"))
	require.ErrorIs(t, err, store.ErrAgentEnrolled)
	a, err := s.AgentByKeyHash(ctx, "first")
	require.NoError(t, err)
	require.Equal(t, "xxxxxx1", a.ID)
	_, err = s.AgentByKeyHash(ctx, "second")
	require.ErrorIs(t, err, store.ErrAgentNotFound)
	_, err = s.AgentByKeyHash(ctx, "")
	require.ErrorIs(t, err, store.ErrAgentNotFound)
}

func TestReenrollRevokedFails(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "x", "k")
	require.NoError(t, s.RevokeAgent(ctx, "xxxxxx1", t0))
	a, err := s.AgentByKeyHash(ctx, "k")
	require.NoError(t, err)
	require.NotNil(t, a.RevokedAt)
	_, err = s.EnrollAgent(ctx, agent("xxxxxx1", "x", "k2"))
	require.ErrorIs(t, err, store.ErrAgentRevoked)
}

func TestRetireAgentRetiresChecks(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "x", "k")
	_, err := s.SyncAgentChecks(ctx, "xxxxxx1", []store.AgentCheckRow{arow("x:1"), arow("x:2")}, t0)
	require.NoError(t, err)
	names, err := s.RetireAgent(ctx, "xxxxxx1", t0)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"x:1", "x:2"}, names)
	ids, err := s.AgentCheckIDs(ctx)
	require.NoError(t, err)
	require.Empty(t, ids)
	_, err = s.AgentByKeyHash(ctx, "k")
	require.ErrorIs(t, err, store.ErrAgentNotFound)
	_, err = s.EnrollAgent(ctx, agent("xxxxxx1", "x", "k2"))
	require.ErrorIs(t, err, store.ErrAgentRetired)
	got, err := s.AgentByID(ctx, "xxxxxx1")
	require.NoError(t, err)
	require.NotNil(t, got.RetiredAt)
	require.Equal(t, "", got.KeyHash)
	list, err := s.ListAgents(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestResetAgentKey(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	enroll(t, s, "aaaaaa1", "other", "ka")
	require.NoError(t, s.ResetAgentKey(ctx, "aaaaaa1"))
	_, err := s.AgentByKeyHash(ctx, "ka")
	require.ErrorIs(t, err, store.ErrAgentNotFound)
	a, err := s.EnrollAgent(ctx, agent("aaaaaa1", "other", "ka2"))
	require.NoError(t, err)
	require.Equal(t, "ka2", a.KeyHash)

	// retired agent whose display host is now taken
	enroll(t, s, "rrrrrr1", "app-01", "kr")
	_, err = s.RetireAgent(ctx, "rrrrrr1", t0)
	require.NoError(t, err)
	holder := enroll(t, s, "hhhhhh1", "app-01", "kh")
	require.Equal(t, "app-01", holder.DisplayHost)
	require.NoError(t, s.ResetAgentKey(ctx, "rrrrrr1"))
	got, err := s.AgentByID(ctx, "rrrrrr1")
	require.NoError(t, err)
	require.Equal(t, "app-01-rrrrrr", got.DisplayHost)
	require.Nil(t, got.RetiredAt)
	_, err = s.RetireAgent(ctx, "hhhhhh1", t0)
	require.NoError(t, err)
	re, err := s.EnrollAgent(ctx, agent("rrrrrr1", "app-01", "kr2"))
	require.NoError(t, err)
	require.Equal(t, "app-01", re.DisplayHost)
	got, err = s.AgentByID(ctx, "rrrrrr1")
	require.NoError(t, err)
	require.Equal(t, "app-01", got.DisplayHost)

	// reactivating an active agent recomputes display host
	enroll(t, s, "xxxxxx1", "App-01x", "kx")
	require.NoError(t, s.ResetAgentKey(ctx, "xxxxxx1"))
	re, err = s.EnrollAgent(ctx, agent("xxxxxx1", "App-02", "kx2"))
	require.NoError(t, err)
	require.Equal(t, "app-02", re.DisplayHost)

	require.ErrorIs(t, s.ResetAgentKey(ctx, "nope"), store.ErrAgentNotFound)
}

func TestRevokeRetireUnknown(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.ErrorIs(t, s.RevokeAgent(ctx, "nope", t0), store.ErrAgentNotFound)
	_, err := s.RetireAgent(ctx, "nope", t0)
	require.ErrorIs(t, err, store.ErrAgentNotFound)
	enroll(t, s, "xxxxxx1", "x", "k")
	_, err = s.RetireAgent(ctx, "xxxxxx1", t0)
	require.NoError(t, err)
	_, err = s.RetireAgent(ctx, "xxxxxx1", t0)
	require.ErrorIs(t, err, store.ErrAgentNotFound)
}

func TestDecisionsUpsertByScope(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "x", "k")
	g, err := s.PutDecision(ctx, store.Decision{Kind: "pm2", Identity: "api", Action: "watch", CreatedBy: "me", CreatedAt: t0})
	require.NoError(t, err)
	p, err := s.PutDecision(ctx, store.Decision{AgentID: "xxxxxx1", Kind: "pm2", Identity: "api", Action: "ignore", CreatedAt: t0})
	require.NoError(t, err)
	require.NotEqual(t, g.ID, p.ID)
	p2, err := s.PutDecision(ctx, store.Decision{AgentID: "xxxxxx1", Kind: "pm2", Identity: "api", Action: "watch", CreatedAt: t0})
	require.NoError(t, err)
	require.Equal(t, p.ID, p2.ID)
	list, err := s.ListDecisions(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	require.Equal(t, "", list[0].AgentID)
	require.Equal(t, "watch", list[1].Action)
	_, err = s.DeleteDecision(ctx, g.ID, "")
	require.NoError(t, err)
	list, err = s.ListDecisions(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
}

func TestPutDecisionPrevious(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "x", "k")
	g, err := s.PutDecision(ctx, store.Decision{Kind: "pm2", Identity: "api", Action: "watch", CreatedBy: "alice", CreatedAt: t0})
	require.NoError(t, err)
	require.Equal(t, "", g.Previous)
	g2, err := s.PutDecision(ctx, store.Decision{Kind: "pm2", Identity: "api", Action: "ignore", CreatedBy: "bob",
		CreatedAt: t0.Add(time.Minute)})
	require.NoError(t, err)
	require.Equal(t, g.ID, g2.ID)
	require.Equal(t, "watch", g2.Previous)
	list, err := s.ListDecisions(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "ignore", list[0].Action)
	require.Equal(t, "bob", list[0].CreatedBy)
	require.Equal(t, "", list[0].Previous, "Previous is never read from the table")

	p, err := s.PutDecision(ctx, store.Decision{AgentID: "xxxxxx1", Kind: "pm2", Identity: "api", Action: "ignore",
		CreatedBy: "carol", CreatedAt: t0})
	require.NoError(t, err)
	require.NotEqual(t, g.ID, p.ID)
	require.Equal(t, "", p.Previous)
}

func TestDeleteDecisionGuards(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "x", "k")
	_, err := s.DeleteDecision(ctx, 999999, "")
	require.ErrorIs(t, err, store.ErrDecisionNotFound)

	d, err := s.PutDecision(ctx, store.Decision{AgentID: "xxxxxx1", Kind: "systemd", Identity: "nginx.service",
		Action: "ignore", CreatedBy: "alice", CreatedAt: t0})
	require.NoError(t, err)
	_, err = s.DeleteDecision(ctx, d.ID, "watch")
	require.ErrorIs(t, err, store.ErrDecisionChanged)
	list, err := s.ListDecisions(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1, "a guarded delete that does not match leaves the row")

	got, err := s.DeleteDecision(ctx, d.ID, "ignore")
	require.NoError(t, err)
	require.Equal(t, d.ID, got.ID)
	require.Equal(t, "xxxxxx1", got.AgentID)
	require.Equal(t, "systemd", got.Kind)
	require.Equal(t, "nginx.service", got.Identity)
	require.Equal(t, "ignore", got.Action)
	require.Equal(t, "alice", got.CreatedBy)
	list, err = s.ListDecisions(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
	_, err = s.DeleteDecision(ctx, d.ID, "ignore")
	require.ErrorIs(t, err, store.ErrDecisionNotFound)

	w, err := s.PutDecision(ctx, store.Decision{Kind: "pm2", Identity: "api", Action: "watch", CreatedAt: t0})
	require.NoError(t, err)
	got, err = s.DeleteDecision(ctx, w.ID, "")
	require.NoError(t, err)
	require.Equal(t, "", got.AgentID)
	require.Equal(t, "watch", got.Action)
	list, err = s.ListDecisions(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}

func TestIgnoreEverywhere(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "a1", "k1")
	enroll(t, s, "xxxxxx2", "a2", "k2")
	enroll(t, s, "xxxxxx3", "a3", "k3")
	put := func(agentID, identity, action string) store.Decision {
		d, err := s.PutDecision(ctx, store.Decision{AgentID: agentID, Kind: "pm2", Identity: identity, Action: action,
			CreatedBy: "alice", CreatedAt: t0})
		require.NoError(t, err)
		return d
	}
	// created out of agent-id order, so the returned order is the sort's
	put("xxxxxx2", "api", "watch")
	put("xxxxxx1", "api", "watch")
	put("xxxxxx3", "api", "ignore")
	put("xxxxxx1", "other", "watch")
	g := put("", "api", "watch")

	d, cleared, err := s.IgnoreEverywhere(ctx, store.Decision{Kind: "pm2", Identity: "api", Action: "ignore",
		CreatedBy: "carol", CreatedAt: t0.Add(time.Minute)})
	require.NoError(t, err)
	require.Equal(t, g.ID, d.ID)
	require.Equal(t, "ignore", d.Action)
	require.Equal(t, "watch", d.Previous)
	require.Len(t, cleared, 2)
	require.Equal(t, "xxxxxx1", cleared[0].AgentID)
	require.Equal(t, "xxxxxx2", cleared[1].AgentID)
	for _, c := range cleared {
		require.Equal(t, "pm2", c.Kind)
		require.Equal(t, "api", c.Identity)
		require.Equal(t, "watch", c.Action)
		require.NotZero(t, c.ID)
	}

	summary := func() []string {
		list, err := s.ListDecisions(ctx)
		require.NoError(t, err)
		var out []string
		for _, l := range list {
			out = append(out, l.AgentID+" "+l.Action+" "+l.Identity)
		}
		return out
	}
	want := []string{" ignore api", "xxxxxx1 watch other", "xxxxxx3 ignore api"}
	require.Equal(t, want, summary())

	for _, bad := range []store.Decision{
		{AgentID: "xxxxxx1", Kind: "pm2", Identity: "other", Action: "ignore", CreatedAt: t0},
		{Kind: "pm2", Identity: "other", Action: "watch", CreatedAt: t0},
	} {
		_, _, err = s.IgnoreEverywhere(ctx, bad)
		require.ErrorContains(t, err, "IgnoreEverywhere needs a global ignore")
		require.Equal(t, want, summary())
	}
}

func TestAgentHosts(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "xxxxxx1", "a1", "k1")
	enroll(t, s, "xxxxxx2", "a2", "k2")
	_, err := s.RetireAgent(ctx, "xxxxxx2", t0)
	require.NoError(t, err)
	hosts, err := s.AgentHosts(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]store.AgentHost{
		"xxxxxx1": {DisplayHost: "a1", Retired: false},
		"xxxxxx2": {DisplayHost: "a2", Retired: true},
	}, hosts)
}

func TestAgentTextCleaned(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a := enroll(t, s, "xxxxxx1", "ho\x00st", "k")
	require.Equal(t, "ho�st", a.Hostname)
	require.NoError(t, s.TouchAgent(ctx, "xxxxxx1", t0, "v\x001", "ho\x00st", map[string]string{"k\x00": "v\x00"}))
	require.NoError(t, s.SetInventory(ctx, "xxxxxx1", nil, "empty"))
	got, err := s.AgentByID(ctx, "xxxxxx1")
	require.NoError(t, err)
	require.Equal(t, "v�1", got.Version)
	require.Equal(t, map[string]string{"k�": "v�"}, got.ReportedTags)
	require.NotNil(t, got.LastSeenAt)
}

func TestListAgentSummaries(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "bbbbbb1", "b", "kb")
	enroll(t, s, "aaaaaa1", "a", "ka")
	enroll(t, s, "cccccc1", "c", "kc")
	items := []agentproto.InventoryItem{{Kind: "pm2", Identity: "x"},
		{Kind: "java", Identity: "a.jar", Vendor: "Azul\x00Zulu", Version: "17", VendorSource: "path"}}
	require.NoError(t, s.SetInventory(ctx, "aaaaaa1", items, "hash"))
	stored, serr := s.AgentByID(ctx, "aaaaaa1")
	require.NoError(t, serr)
	require.Equal(t, agentproto.InventoryItem{Kind: "java", Identity: "a.jar", Vendor: "Azul�Zulu", Version: "17", VendorSource: "path"},
		stored.Inventory[1], "the java runtime is stored, cleaned")
	require.NoError(t, s.TouchAgent(ctx, "aaaaaa1", t0, "2", "a", map[string]string{"role": "web"}))
	require.NoError(t, s.SetAssignmentVersion(ctx, "aaaaaa1", "v1"))
	require.NoError(t, s.RevokeAgent(ctx, "bbbbbb1", t0))
	_, err := s.RetireAgent(ctx, "cccccc1", t0)
	require.NoError(t, err)

	list, err := s.ListAgentSummaries(ctx)
	require.NoError(t, err)
	full, err := s.ListAgents(ctx)
	require.NoError(t, err)
	require.Len(t, list, 2)
	for i, a := range list {
		want := full[i]
		want.KeyHash, want.Inventory, want.InventoryHash = "", nil, ""
		require.Equal(t, want, a)
	}
	require.Equal(t, "aaaaaa1", list[0].ID)
	require.Equal(t, map[string]string{"role": "web"}, list[0].ReportedTags)
	require.Equal(t, "v1", list[0].AssignmentVersion)
	require.NotNil(t, list[1].RevokedAt)
}

func TestTouchAgentVersionSince(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a := agent("aaaaaa1", "a", "ka")
	a.Version = "0.8.0"
	got, err := s.EnrollAgent(ctx, a)
	require.NoError(t, err)
	require.True(t, got.VersionSince.Equal(t0), got.VersionSince)

	since := func() time.Time {
		t.Helper()
		got, err := s.AgentByID(ctx, "aaaaaa1")
		require.NoError(t, err)
		list, err := s.ListAgentSummaries(ctx)
		require.NoError(t, err)
		require.Len(t, list, 1)
		require.True(t, list[0].VersionSince.Equal(got.VersionSince), "summary %s, by id %s", list[0].VersionSince, got.VersionSince)
		return got.VersionSince
	}
	t1, t2, t3 := t0.Add(time.Hour), t0.Add(2*time.Hour), t0.Add(3*time.Hour)
	require.NoError(t, s.TouchAgent(ctx, "aaaaaa1", t1, "0.8.1", "a", nil))
	require.True(t, since().Equal(t1))
	require.NoError(t, s.TouchAgent(ctx, "aaaaaa1", t2, "0.8.1", "a", nil))
	require.True(t, since().Equal(t1))
	require.NoError(t, s.TouchAgent(ctx, "aaaaaa1", t3, "0.8.2", "a", nil))
	require.True(t, since().Equal(t3))
}

func TestEnrollAgentVersionSince(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	a := agent("aaaaaa1", "a", "ka")
	a.Version = "0.8.0"
	_, err := s.EnrollAgent(ctx, a)
	require.NoError(t, err)

	require.NoError(t, s.ResetAgentKey(ctx, "aaaaaa1"))
	a.KeyHash, a.Version, a.EnrolledAt = "kb", "0.8.1", t1
	got, err := s.EnrollAgent(ctx, a)
	require.NoError(t, err)
	require.True(t, got.VersionSince.Equal(t1), got.VersionSince)

	require.NoError(t, s.ResetAgentKey(ctx, "aaaaaa1"))
	a.KeyHash, a.EnrolledAt = "kc", t2
	got, err = s.EnrollAgent(ctx, a)
	require.NoError(t, err)
	require.True(t, got.VersionSince.Equal(t1), got.VersionSince)
}

func TestSetUpgradeReportAndRequest(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	fresh := enroll(t, s, "aaaaaa1", "a", "ka")
	require.Nil(t, fresh.Upgrade)
	require.Nil(t, fresh.UpgradeRequested)
	list, err := s.ListAgentSummaries(ctx)
	require.NoError(t, err)
	require.Nil(t, list[0].Upgrade)
	require.Nil(t, list[0].UpgradeRequested)

	t1, t2 := t0.Add(time.Hour), t0.Add(2*time.Hour)
	require.NoError(t, s.SetUpgradeReport(ctx, "aaaaaa1", store.UpgradeState{
		UpgradeReport: agentproto.UpgradeReport{Auto: true, Supported: true, Reason: "a\x00b", Method: "self",
			Last: &agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", Error: "E\x00x", At: t1}},
		LastSeenAt: &t2,
	}))
	want := &store.UpgradeState{
		UpgradeReport: agentproto.UpgradeReport{Auto: true, Supported: true, Reason: "a�b", Method: "self",
			Last: &agentproto.UpgradeOutcome{Version: "0.8.1", State: "failed", Error: "E�x", At: t1}},
		LastSeenAt: &t2,
	}
	got, err := s.AgentByID(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Equal(t, want, got.Upgrade)
	list, err = s.ListAgentSummaries(ctx)
	require.NoError(t, err)
	require.Equal(t, want, list[0].Upgrade)

	req := store.UpgradeRequest{Version: "0.8.1", At: t2, Attempt: 2, Manual: true, Canary: true, Done: true}
	require.NoError(t, s.SetUpgradeRequest(ctx, "aaaaaa1", req))
	got, err = s.AgentByID(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Equal(t, &req, got.UpgradeRequested)
	list, err = s.ListAgentSummaries(ctx)
	require.NoError(t, err)
	require.Equal(t, &req, list[0].UpgradeRequested)
	all, err := s.ListAgents(ctx)
	require.NoError(t, err)
	require.Equal(t, &req, all[0].UpgradeRequested)
	require.Equal(t, want, all[0].Upgrade)

	// A report without an outcome clears the old one.
	require.NoError(t, s.SetUpgradeReport(ctx, "aaaaaa1", store.UpgradeState{UpgradeReport: agentproto.UpgradeReport{Auto: false}}))
	got, err = s.AgentByID(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Equal(t, &store.UpgradeState{}, got.Upgrade)

	require.ErrorIs(t, s.SetUpgradeReport(ctx, "nope", store.UpgradeState{}), store.ErrAgentNotFound)
	require.ErrorIs(t, s.SetUpgradeRequest(ctx, "nope", req), store.ErrAgentNotFound)
}
