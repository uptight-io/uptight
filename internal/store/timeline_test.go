package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

func syncRows(t *testing.T, s *store.Store, rows ...store.CheckRow) {
	t.Helper()
	_, err := s.SyncChecks(context.Background(), rows, t0)
	require.NoError(t, err)
}

func ids(list []store.IncidentSummary) []int64 {
	out := []int64{}
	for _, i := range list {
		out = append(out, i.ID)
	}
	return out
}

func TestReleaseIncident(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	id := apply(t, s, muted(openEv("api", t0, check.StatusDown, "a", "b"))).ID
	require.Empty(t, outboxRows(t, s))
	held, err := s.HeldIncidents(ctx)
	require.NoError(t, err)
	require.Len(t, held, 1)
	require.Equal(t, id, held[0].ID)

	t1 := t0.Add(time.Hour)
	ok, err := s.ReleaseIncident(ctx, id, t1, "https://w/checks/api", "", nil)
	require.NoError(t, err)
	require.True(t, ok)
	rows := outboxRows(t, s)
	require.Len(t, rows, 2)
	for _, r := range rows {
		require.Equal(t, "opened", r.Event)
		require.Equal(t, "https://w/checks/api", r.Payload.Link)
		require.Equal(t, check.StatusDown, r.Payload.Level)
		require.Equal(t, "open msg", r.Payload.Message)
		require.Equal(t, "http", r.Payload.Type)
	}
	require.Equal(t, []string{"a", "b"}, []string{rows[0].Channel, rows[1].Channel})
	inc, err := s.IncidentByID(ctx, id)
	require.NoError(t, err)
	require.True(t, t1.Equal(inc.LastNotifiedAt))
	require.Equal(t, "", inc.HeldEvent)
	kinds := eventKinds(t, s, id)
	require.Equal(t, "released", kinds[len(kinds)-1])
	held, err = s.HeldIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, held)

	ok, err = s.ReleaseIncident(ctx, id, t1.Add(time.Minute), "https://w/checks/api", "", nil)
	require.NoError(t, err)
	require.False(t, ok)
	require.Len(t, outboxRows(t, s), 2)
}

func TestListIncidentsFiltersAndCursor(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	b := row("b")
	b.Env, b.Severity = "staging", "warning"
	syncRows(t, s, row("a"), b)
	var aIDs []int64
	for i := range 3 {
		at := t0.Add(time.Duration(i) * time.Minute)
		aIDs = append(aIDs, apply(t, s, openEv("a", at, check.StatusDown, "x")).ID)
		apply(t, s, resEv("a", at.Add(30*time.Second)))
	}
	bID := apply(t, s, openEv("b", t0.Add(3*time.Minute), check.StatusWarning, "x")).ID

	list := func(f store.IncidentFilter) []store.IncidentSummary {
		t.Helper()
		got, err := s.ListIncidents(ctx, f)
		require.NoError(t, err)
		return got
	}

	open := list(store.IncidentFilter{State: "open"})
	require.Equal(t, []int64{bID}, ids(open))
	require.Equal(t, "staging", open[0].Env)
	require.Equal(t, "warning", open[0].Severity)
	require.Equal(t, "http", open[0].Type)
	require.Equal(t, "b", open[0].Check)

	all := list(store.IncidentFilter{State: "all", Check: "a"})
	require.Equal(t, []int64{aIDs[2], aIDs[1], aIDs[0]}, ids(all))
	require.Equal(t, "prod", all[0].Env)
	require.NotNil(t, all[0].ResolvedAt)

	page := list(store.IncidentFilter{State: "all", Check: "a", BeforeID: all[1].ID})
	require.Equal(t, []int64{aIDs[0]}, ids(page))

	limited := list(store.IncidentFilter{State: "all", Check: "a", Limit: 2})
	require.Equal(t, []int64{aIDs[2], aIDs[1]}, ids(limited))

	recent := list(store.IncidentFilter{State: "recent", Since: t0.Add(time.Minute)})
	require.Equal(t, []int64{bID, aIDs[2], aIDs[1]}, ids(recent))

	require.Equal(t, []int64{bID}, ids(list(store.IncidentFilter{State: "all", Env: "staging"})))
	require.Equal(t, []int64{bID}, ids(list(store.IncidentFilter{State: "all", Severity: "warning"})))
	require.Equal(t, []int64{aIDs[2], aIDs[1], aIDs[0]}, ids(list(store.IncidentFilter{State: "all", Severity: "critical"})))

	_, err := s.ListIncidents(ctx, store.IncidentFilter{State: "bogus"})
	require.Error(t, err)
}

func TestListIncidentsCursorOldOpenOnce(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncRows(t, s, row("c"), row("a"))
	cID := apply(t, s, openEv("c", t0, check.StatusDown, "x")).ID
	for i := range 2 {
		at := t0.Add(time.Duration(i+1) * time.Minute)
		apply(t, s, openEv("a", at, check.StatusDown, "x"))
		apply(t, s, resEv("a", at.Add(30*time.Second)))
	}

	var seen []int64
	var before int64
	for range 10 {
		page, err := s.ListIncidents(ctx, store.IncidentFilter{State: "all", Limit: 1, BeforeID: before})
		require.NoError(t, err)
		if len(page) == 0 {
			break
		}
		require.Len(t, page, 1)
		seen = append(seen, page[0].ID)
		before = page[0].ID
	}
	require.Len(t, seen, 3)
	require.Greater(t, seen[0], seen[1])
	require.Greater(t, seen[1], seen[2])
	require.Equal(t, cID, seen[2])
}

// sortEnv is four checks with incidents for the type, host and sort tests:
//
//   - web1:disk:/ on agent aaaaaa1 (display host web1): disk, down at t0,
//     open;
//   - db-01:cpu, a data source check tagged host=DB-01: cpu, warning at
//     t0+1m, open;
//   - site (http, no host) down at t0+2m, resolved at t0+3m (1m long);
//   - db-01:memory tagged host=db-01: memory, warning at t0+4m, open.
//
// It returns the incident ids in that order.
func sortEnv(t *testing.T, s *store.Store) (disk, cpu, site, mem int64) {
	t.Helper()
	ctx := context.Background()
	enroll(t, s, "aaaaaa1", "web1", "k1")
	dr := arow("web1:disk:/")
	dr.Type = "disk"
	_, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{dr}, t0)
	require.NoError(t, err)
	cpuRow, memRow := row("db-01:cpu"), row("db-01:memory")
	cpuRow.Type, memRow.Type = "cpu", "memory"
	syncRows(t, s, cpuRow, memRow, row("site"))

	ev := func(name, typ, host string, at time.Time, level check.Status) store.Evaluation {
		e := openEv(name, at, level)
		e.Subject.Type = typ
		if host != "" {
			e.Subject.Tags = map[string]string{"host": host}
		}
		return e
	}
	// The agent's own host tag is stale: the display host wins.
	disk = apply(t, s, ev("web1:disk:/", "disk", "old-web1", t0, check.StatusDown)).ID
	cpu = apply(t, s, ev("db-01:cpu", "cpu", "DB-01", t0.Add(time.Minute), check.StatusWarning)).ID
	site = apply(t, s, ev("site", "http", "", t0.Add(2*time.Minute), check.StatusDown)).ID
	apply(t, s, resEv("site", t0.Add(3*time.Minute)))
	mem = apply(t, s, ev("db-01:memory", "memory", "db-01", t0.Add(4*time.Minute), check.StatusWarning)).ID
	return disk, cpu, site, mem
}

func TestListIncidentsTypeAndHost(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	disk, cpu, site, mem := sortEnv(t, s)
	list := func(f store.IncidentFilter) []int64 {
		t.Helper()
		got, err := s.ListIncidents(ctx, f)
		require.NoError(t, err)
		return ids(got)
	}

	all, err := s.ListIncidents(ctx, store.IncidentFilter{})
	require.NoError(t, err)
	hosts := map[int64]string{}
	for _, i := range all {
		hosts[i.ID] = i.Host
	}
	require.Equal(t, map[int64]string{disk: "web1", cpu: "DB-01", site: "", mem: "db-01"}, hosts)

	require.Equal(t, []int64{disk}, list(store.IncidentFilter{Types: []string{"disk"}}))
	require.Equal(t, []int64{mem, cpu}, list(store.IncidentFilter{Types: []string{"cpu", "memory"}}))
	require.Empty(t, list(store.IncidentFilter{Types: []string{"pm2"}}))

	// A case-insensitive prefix of the host.
	require.Equal(t, []int64{mem, cpu}, list(store.IncidentFilter{HostPrefix: "db"}))
	require.Equal(t, []int64{mem, cpu}, list(store.IncidentFilter{HostPrefix: "DB-01"}))
	require.Equal(t, []int64{disk}, list(store.IncidentFilter{HostPrefix: "web1"}))
	require.Empty(t, list(store.IncidentFilter{HostPrefix: "old-web1"}), "the stale tag loses to the display host")
	require.Empty(t, list(store.IncidentFilter{HostPrefix: "b-01"}), "a prefix, not a substring")
	require.Empty(t, list(store.IncidentFilter{HostPrefix: "%"}), "LIKE wildcards are plain text")
	require.Empty(t, list(store.IncidentFilter{HostPrefix: "_b"}))

	require.Equal(t, []int64{cpu}, list(store.IncidentFilter{Types: []string{"cpu"}, HostPrefix: "db"}))
	require.Equal(t, []int64{mem, disk}, list(store.IncidentFilter{State: "open", ExcludeIDs: []int64{cpu}}))
}

func TestListIncidentsSorts(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	disk, cpu, site, mem := sortEnv(t, s)
	list := func(f store.IncidentFilter) []int64 {
		t.Helper()
		got, err := s.ListIncidents(ctx, f)
		require.NoError(t, err)
		return ids(got)
	}
	now := t0.Add(10 * time.Minute)

	require.Equal(t, []int64{mem, site, cpu, disk}, list(store.IncidentFilter{}))
	require.Equal(t, []int64{mem, site, cpu, disk}, list(store.IncidentFilter{Sort: store.IncidentSortNewest}))
	require.Equal(t, []int64{disk, cpu, site, mem}, list(store.IncidentFilter{Sort: store.IncidentSortOldest}))
	// Down before warning, each newest first.
	require.Equal(t, []int64{site, disk, mem, cpu}, list(store.IncidentFilter{Sort: store.IncidentSortLevel}))
	// Open ones last until now (10m, 9m, 6m); site lasted 1m.
	require.Equal(t, []int64{disk, cpu, mem, site}, list(store.IncidentFilter{Sort: store.IncidentSortDuration, Now: now}))
	require.Equal(t, []int64{disk, cpu, mem}, list(store.IncidentFilter{State: "open", Sort: store.IncidentSortDuration, Now: now}))

	// Offset pages any sort; it composes with Limit.
	require.Equal(t, []int64{disk, mem}, list(store.IncidentFilter{Sort: store.IncidentSortLevel, Offset: 1, Limit: 2}))
	require.Equal(t, []int64{cpu}, list(store.IncidentFilter{Sort: store.IncidentSortLevel, Offset: 3, Limit: 2}))
	require.Empty(t, list(store.IncidentFilter{Sort: store.IncidentSortLevel, Offset: 4}))
	require.Equal(t, []int64{cpu, disk}, list(store.IncidentFilter{Offset: 2}))
	// The newest cursor still works, alone or with an offset.
	require.Equal(t, []int64{cpu, disk}, list(store.IncidentFilter{BeforeID: site}))
	require.Equal(t, []int64{disk}, list(store.IncidentFilter{BeforeID: site, Offset: 1}))

	_, err := s.ListIncidents(ctx, store.IncidentFilter{Sort: store.IncidentSortLevel, BeforeID: site})
	require.Error(t, err, "a cursor needs newest")
	_, err = s.ListIncidents(ctx, store.IncidentFilter{Sort: "value"})
	require.Error(t, err)
}

func TestIncidentByIDAgentCheck(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web1", "k1")
	_, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("web1:pm2:worker")}, t0)
	require.NoError(t, err)
	id := apply(t, s, openEv("web1:pm2:worker", t0, check.StatusDown, "x")).ID

	inc, err := s.IncidentByID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "web1:pm2:worker", inc.Check)
	require.Equal(t, "pm2", inc.Type)
	require.Equal(t, "aaaaaa1", inc.AgentID)
	require.Equal(t, "web1", inc.DisplayHost)

	_, err = s.IncidentByID(ctx, 999)
	require.ErrorIs(t, err, store.ErrIncidentNotFound)
}

func TestIncidentDeliveriesAndEvents(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	ev := openEv("api", t0, check.StatusDown, "a", "b")
	id := apply(t, s, ev).ID

	ds, err := s.IncidentDeliveries(ctx, id)
	require.NoError(t, err)
	require.Len(t, ds, 2)
	require.Equal(t, "a", ds[0].Channel)
	require.Equal(t, "b", ds[1].Channel)
	require.Less(t, ds[0].ID, ds[1].ID)
	for _, d := range ds {
		require.Equal(t, "opened", d.Event)
		require.Equal(t, "pending", d.Status)
		require.Equal(t, 0, d.Attempts)
		require.Equal(t, "", d.LastError)
		require.Nil(t, d.SentAt)
		require.True(t, t0.Equal(d.CreatedAt))
	}

	evs, err := s.IncidentEvents(ctx, id)
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, "opened", evs[0].Kind)
	require.Equal(t, ev.Action.Level, evs[0].Level)
	require.Equal(t, ev.Message, evs[0].Message)
	require.Equal(t, "", evs[0].Actor)
	require.True(t, t0.Equal(evs[0].At))
}

func TestChannelHealth(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	apply(t, s, openEv("api", t0, check.StatusDown, "a", "b"))
	items, err := s.ClaimOutbox(ctx, t0, 10, nil)
	require.NoError(t, err)
	require.Len(t, items, 2)
	byChan := map[string]int64{}
	for _, it := range items {
		byChan[it.Channel] = it.ID
	}
	require.NoError(t, s.MarkFailed(ctx, byChan["a"], 0, "slack 500"))
	require.NoError(t, s.MarkRetry(ctx, byChan["b"], 0, "smtp timeout", t0.Add(time.Minute)))

	h, err := s.ChannelHealth(ctx, t0.Add(time.Hour))
	require.NoError(t, err)
	require.Len(t, h, 2)
	require.Equal(t, 1, h["a"].Failed24h)
	require.Equal(t, 0, h["a"].Retrying)
	require.Equal(t, "failed", h["a"].LastStatus)
	require.Equal(t, "slack 500", h["a"].LastError)
	require.True(t, t0.Equal(h["a"].LastAt))
	require.Equal(t, 1, h["b"].Retrying)
	require.Equal(t, 0, h["b"].Failed24h)
	require.Equal(t, "pending", h["b"].LastStatus)
	require.Equal(t, "smtp timeout", h["b"].LastError)

	// A failure older than 24h no longer counts, but is still the last row.
	h, err = s.ChannelHealth(ctx, t0.Add(25*time.Hour))
	require.NoError(t, err)
	require.Equal(t, 0, h["a"].Failed24h)
	require.Equal(t, "failed", h["a"].LastStatus)
}

// The summary runs ChannelHealth on every uptight-web page and poll, so it
// must never scan the (never pruned) outbox.
func TestChannelHealthUsesIndexes(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, s.Migrate(ctx))
	syncOne(t, s, "api", t0)
	apply(t, s, openEv("api", t0, check.StatusDown, "a", "b", "c"))
	h, err := s.ChannelHealth(ctx, t0)
	require.NoError(t, err)
	require.Len(t, h, 3, "every channel is found by the index walk")

	conn, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close(ctx) })
	_, err = conn.Exec(ctx, "SET enable_seqscan = off")
	require.NoError(t, err)
	rows, err := conn.Query(ctx, "EXPLAIN "+store.ChannelHealthSQL, t0)
	require.NoError(t, err)
	var plan []string
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		plan = append(plan, line)
	}
	require.NoError(t, rows.Err())
	text := strings.Join(plan, "\n")
	require.NotContains(t, text, "Seq Scan on outbox", text)
}

func TestIncidentDeliveriesIncludeGroupRows(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 11, "lone")
	ids := formStorm(t, s, names)
	joined := apply(t, s, agentOpen(names[10], t0.Add(20*time.Second), "east"))

	ds, err := s.IncidentDeliveries(ctx, joined.ID)
	require.NoError(t, err)
	require.Len(t, ds, 2)
	for i, d := range ds {
		require.Equal(t, []string{"a", "b"}[i], d.Channel)
		require.Equal(t, "grouped", d.Event)
		require.Equal(t, joined.GroupID, d.GroupID)
		require.NotZero(t, d.GroupID)
	}

	// An announced member shows its own rows, then the group's.
	ds, err = s.IncidentDeliveries(ctx, ids[0])
	require.NoError(t, err)
	require.Len(t, ds, 4)
	require.Equal(t, []string{"opened", "opened", "grouped", "grouped"}, []string{ds[0].Event, ds[1].Event, ds[2].Event, ds[3].Event})
	require.Zero(t, ds[0].GroupID)
	require.Equal(t, joined.GroupID, ds[2].GroupID)

	// An incident in no group sees only its own rows.
	ev := agentOpen("lone", t0, "west")
	lone := apply(t, s, ev)
	ds, err = s.IncidentDeliveries(ctx, lone.ID)
	require.NoError(t, err)
	require.Len(t, ds, 2)
	for _, d := range ds {
		require.Zero(t, d.GroupID)
		require.Equal(t, "opened", d.Event)
	}
}

func TestChannelHealthIgnoresCancelled(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown))
	insertOutboxRow(t, s, inc.ID, 0, "x", "escalation", "sent")
	insertOutboxRow(t, s, inc.ID, 0, "x", "escalation", "cancelled")
	h, err := s.ChannelHealth(ctx, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, "sent", h["x"].LastStatus)
	require.Equal(t, 0, h["x"].Failed24h)
	require.Equal(t, 0, h["x"].Retrying)
}
