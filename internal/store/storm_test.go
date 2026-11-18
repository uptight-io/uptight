package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/noise"
	"github.com/brandonmc21/uptight/internal/store"
)

const groupLink = "https://uptight.example/incidents"

// agentOpen builds an open of an agent check with tags {dc, host, agent} on
// channels a and b.
func agentOpen(name string, at time.Time, dc string) store.Evaluation {
	return store.Evaluation{
		Subject: alert.Subject{Check: name, Type: "agent", Env: "prod", Severity: "critical",
			Tags: map[string]string{"dc": dc, "host": name, "agent": name}},
		At: at, Message: name + " down",
		State:     eval.State{Status: check.StatusDown, Candidate: check.StatusDown, Since: at, LastResultAt: at},
		Action:    eval.Action{Kind: eval.ActOpen, Level: check.StatusDown},
		Route:     alert.Route{Channels: []string{"a", "b"}, RemindEvery: 30 * time.Minute},
		Link:      "https://uptight.example/checks/" + name,
		GroupLink: groupLink,
	}
}

func agentResolve(name string, at time.Time) store.Evaluation {
	return store.Evaluation{Subject: alert.Subject{Check: name, Type: "agent", Env: "prod", Severity: "critical"},
		At: at, Action: eval.Action{Kind: eval.ActResolve}, State: eval.State{Status: check.StatusUp},
		Link: "https://uptight.example/checks/" + name, GroupLink: groupLink}
}

// agentNames returns n check names and syncs them (plus extra) as agent checks.
func agentNames(t *testing.T, s *store.Store, n int, extra ...string) []string {
	t.Helper()
	var names []string
	var rows []store.CheckRow
	for i := range n {
		names = append(names, fmt.Sprintf("host-%02d", i))
	}
	for _, name := range append(append([]string{}, names...), extra...) {
		rows = append(rows, store.CheckRow{Name: name, Type: "agent", Env: "prod", Severity: "critical",
			Spec: json.RawMessage(`{}`)})
	}
	_, err := s.SyncChecks(context.Background(), rows, t0)
	require.NoError(t, err)
	return names
}

// formStorm opens names[0..9] at t0+i s in dc east and returns their ids;
// the tenth open (at t0+9s) forms the storm.
func formStorm(t *testing.T, s *store.Store, names []string) []int64 {
	t.Helper()
	var ids []int64
	for i := range 10 {
		ids = append(ids, apply(t, s, agentOpen(names[i], t0.Add(time.Duration(i)*time.Second), "east")).ID)
	}
	return ids
}

type groupRow struct {
	ID                     int64
	Kind, Key, Value       string
	Level                  check.Status
	Channels               []string
	OpenedAt, LastMemberAt time.Time
	ResolvedAt             *time.Time
}

func groupRows(t *testing.T, s *store.Store) []groupRow {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT id, kind, tag_key, tag_value, level, channels,
		opened_at, last_member_at, resolved_at FROM alert_groups ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	var out []groupRow
	for rs.Next() {
		var g groupRow
		var level int16
		require.NoError(t, rs.Scan(&g.ID, &g.Kind, &g.Key, &g.Value, &level, &g.Channels, &g.OpenedAt, &g.LastMemberAt, &g.ResolvedAt))
		g.Level = check.Status(level)
		out = append(out, g)
	}
	require.NoError(t, rs.Err())
	return out
}

type ownedRow struct {
	ID, IncidentID, GroupID int64
	Channel, Event, Status  string
	Next                    time.Time
	Payload                 alert.Notification
}

func ownedRows(t *testing.T, s *store.Store) []ownedRow {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT id, COALESCE(incident_id, 0), COALESCE(group_id, 0),
		channel, event, status, next_attempt_at, payload FROM outbox ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	var out []ownedRow
	for rs.Next() {
		var r ownedRow
		var p []byte
		require.NoError(t, rs.Scan(&r.ID, &r.IncidentID, &r.GroupID, &r.Channel, &r.Event, &r.Status, &r.Next, &p))
		require.NoError(t, json.Unmarshal(p, &r.Payload))
		out = append(out, r)
	}
	require.NoError(t, rs.Err())
	return out
}

func rowsWhere(rows []ownedRow, keep func(ownedRow) bool) []ownedRow {
	var out []ownedRow
	for _, r := range rows {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

func incidentGroup(t *testing.T, s *store.Store, id int64) (groupID int64, held string) {
	t.Helper()
	inc, err := s.IncidentByID(context.Background(), id)
	require.NoError(t, err)
	return inc.GroupID, inc.HeldEvent
}

func TestStormFormsAtTenth(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	var ids []int64
	for i := range 9 {
		ids = append(ids, apply(t, s, agentOpen(names[i], t0.Add(time.Duration(i)*time.Second), "east")).ID)
	}
	rows := ownedRows(t, s)
	require.Len(t, rows, 18)
	for _, r := range rows {
		require.Equal(t, "opened", r.Event)
		require.Zero(t, r.GroupID)
	}
	require.Empty(t, groupRows(t, s))

	at := t0.Add(9 * time.Second)
	tenth := apply(t, s, agentOpen(names[9], at, "east"))
	ids = append(ids, tenth.ID)
	gs := groupRows(t, s)
	require.Len(t, gs, 1)
	g := gs[0]
	require.Equal(t, "storm", g.Kind)
	require.Equal(t, "dc", g.Key)
	require.Equal(t, "east", g.Value)
	require.Equal(t, check.StatusDown, g.Level)
	require.Equal(t, []string{"a", "b"}, g.Channels)
	require.True(t, at.Equal(g.OpenedAt))
	require.True(t, at.Equal(g.LastMemberAt))
	require.Nil(t, g.ResolvedAt)
	for _, id := range ids {
		gid, held := incidentGroup(t, s, id)
		require.Equal(t, g.ID, gid, "incident %d", id)
		if id == tenth.ID {
			require.Equal(t, "opened", held)
		} else {
			require.Equal(t, "", held)
		}
		require.Contains(t, eventKinds(t, s, id), "grouped")
	}
	require.Equal(t, g.ID, tenth.GroupID)
	require.Equal(t, "agent", tenth.Type)
	require.Equal(t, map[string]string{"dc": "east", "host": names[9], "agent": names[9]}, tenth.Tags)

	rows = ownedRows(t, s)
	require.Empty(t, rowsWhere(rows, func(r ownedRow) bool { return r.IncidentID == tenth.ID }))
	grouped := rowsWhere(rows, func(r ownedRow) bool { return r.GroupID != 0 })
	require.Len(t, grouped, 2)
	for i, r := range grouped {
		require.Equal(t, []string{"a", "b"}[i], r.Channel)
		require.Equal(t, "grouped", r.Event)
		require.Zero(t, r.IncidentID)
		require.Equal(t, g.ID, r.GroupID)
		require.True(t, at.Add(noise.StormSettle).Equal(r.Next), r.Next)
		require.NotNil(t, r.Payload.Group)
		require.Equal(t, 10, r.Payload.Group.Count)
		require.Equal(t, groupLink, r.Payload.Link)
		require.Equal(t, "STORM: 10 agent checks DOWN in dc=east", alert.Title(r.Payload))
	}

	sum, err := s.IncidentByID(context.Background(), ids[0])
	require.NoError(t, err)
	require.Equal(t, "storm", sum.GroupKind)
	require.Equal(t, "dc", sum.GroupKey)
	require.Equal(t, "east", sum.GroupValue)
}

func TestStormJoinsWithinWindow(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 12)
	formStorm(t, s, names)
	g := groupRows(t, s)[0]
	before := len(ownedRows(t, s))

	joinAt := t0.Add(time.Minute)
	j := apply(t, s, agentOpen(names[10], joinAt, "east"))
	require.Equal(t, g.ID, j.GroupID)
	require.Equal(t, "opened", j.HeldEvent)
	require.Equal(t, []string{"opened", "grouped"}, eventKinds(t, s, j.ID))
	require.Len(t, ownedRows(t, s), before)
	g = groupRows(t, s)[0]
	require.True(t, joinAt.Equal(g.LastMemberAt))

	late := apply(t, s, agentOpen(names[11], g.LastMemberAt.Add(noise.StormWindow+time.Second), "east"))
	require.Zero(t, late.GroupID)
	require.Equal(t, "", late.HeldEvent)
	mine := rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.IncidentID == late.ID })
	require.Len(t, mine, 2)
	require.Equal(t, "opened", mine[0].Event)
	require.Len(t, groupRows(t, s), 1)
}

// An out-of-order joiner never moves last_member_at back.
func TestStormJoinKeepsLatestMember(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 12)
	formStorm(t, s, names)
	apply(t, s, agentOpen(names[10], t0.Add(time.Minute), "east"))
	j := apply(t, s, agentOpen(names[11], t0.Add(30*time.Second), "east"))
	g := groupRows(t, s)[0]
	require.Equal(t, g.ID, j.GroupID)
	require.True(t, t0.Add(time.Minute).Equal(g.LastMemberAt))
}

func TestStormWindowExpires(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	for i := range 9 {
		apply(t, s, agentOpen(names[i], t0, "east"))
	}
	tenth := apply(t, s, agentOpen(names[9], t0.Add(3*time.Minute), "east"))
	require.Empty(t, groupRows(t, s))
	require.Zero(t, tenth.GroupID)
	require.Len(t, rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "opened" }), 20)
}

func TestStormExcludesMuted(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	for i := range 9 {
		apply(t, s, agentOpen(names[i], t0.Add(time.Duration(i)*time.Second), "east"))
	}
	m := apply(t, s, muted(agentOpen(names[9], t0.Add(9*time.Second), "east")))
	require.Empty(t, groupRows(t, s))
	require.Zero(t, m.GroupID)
	require.Equal(t, "opened", m.HeldEvent)
	require.Equal(t, []string{"opened", "held"}, eventKinds(t, s, m.ID))
	require.Len(t, ownedRows(t, s), 18)
}

func TestStormJoinNewChannelGetsGrouped(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 13)
	formStorm(t, s, names)
	g := groupRows(t, s)[0]
	before := ownedRows(t, s)

	joinAt := t0.Add(10 * time.Second)
	ev := agentOpen(names[10], joinAt, "east")
	ev.Route.Channels = []string{"a", "b", "c"}
	apply(t, s, ev)
	added := ownedRows(t, s)[len(before):]
	require.Len(t, added, 1)
	r := added[0]
	require.Equal(t, "c", r.Channel)
	require.Equal(t, "grouped", r.Event)
	require.Equal(t, g.ID, r.GroupID)
	require.Zero(t, r.IncidentID)
	require.True(t, g.OpenedAt.Add(noise.StormSettle).Equal(r.Next), r.Next) // max(at, opened_at + 30s)
	require.Equal(t, []string{"a", "b", "c"}, groupRows(t, s)[0].Channels)

	// A channel that already has its grouped row gets nothing.
	ev = agentOpen(names[11], joinAt.Add(time.Second), "east")
	ev.Route.Channels = []string{"c"}
	apply(t, s, ev)
	require.Len(t, ownedRows(t, s), len(before)+1)

	// After the settle delay the new channel's row is due at once.
	lateAt := g.OpenedAt.Add(time.Minute)
	ev = agentOpen(names[12], lateAt, "east")
	ev.Route.Channels = []string{"d"}
	apply(t, s, ev)
	added = ownedRows(t, s)[len(before)+1:]
	require.Len(t, added, 1)
	require.Equal(t, "d", added[0].Channel)
	require.True(t, lateAt.Equal(added[0].Next), added[0].Next)
	require.Equal(t, []string{"a", "b", "c", "d"}, groupRows(t, s)[0].Channels)
}

func TestStormMembersResolveSilentlyThenGroupResolves(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 10)
	ids := formStorm(t, s, names)
	g := groupRows(t, s)[0]
	before := len(ownedRows(t, s))

	for i := range 9 {
		apply(t, s, agentResolve(names[i], g.OpenedAt.Add(10*time.Minute)))
	}
	require.Len(t, ownedRows(t, s), before)
	require.Nil(t, groupRows(t, s)[0].ResolvedAt)

	at := g.OpenedAt.Add(14 * time.Minute)
	apply(t, s, agentResolve(names[9], at))
	gr := groupRows(t, s)[0]
	require.NotNil(t, gr.ResolvedAt)
	require.True(t, at.Equal(*gr.ResolvedAt))
	added := ownedRows(t, s)[before:]
	require.Len(t, added, 2)
	for i, r := range added {
		require.Equal(t, []string{"a", "b"}[i], r.Channel)
		require.Equal(t, "resolved", r.Event)
		require.Equal(t, g.ID, r.GroupID)
		require.Zero(t, r.IncidentID)
		require.True(t, at.Equal(r.Next))
		require.Equal(t, "RESOLVED after 14m: storm of 10 agent checks, dc=east", alert.Title(r.Payload))
		require.Equal(t, groupLink, r.Payload.Link)
		var got []int64
		for _, m := range r.Payload.Group.Members {
			got = append(got, m.IncidentID)
		}
		require.Subset(t, got, ids[:9])
		require.Equal(t, 10, r.Payload.Group.Count)
	}
	open, err := s.OpenIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, open)
}

func TestStormConcurrentLastResolvesResolveGroupOnce(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	formStorm(t, s, names)
	at := t0.Add(10 * time.Minute)
	var wg sync.WaitGroup
	errs := make([]error, len(names))
	for i, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.ApplyEvaluation(context.Background(), agentResolve(name, at))
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	require.NotNil(t, groupRows(t, s)[0].ResolvedAt)
	resolved := rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.GroupID != 0 && r.Event == "resolved" })
	require.Len(t, resolved, 2)
	require.Equal(t, "a", resolved[0].Channel)
	require.Equal(t, "b", resolved[1].Channel)
	require.Empty(t, rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.IncidentID != 0 && r.Event == "resolved" }))
}

func TestStormSuppressionOutlivesJoinWindow(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	var ids []int64
	for i := range 10 {
		ev := agentOpen(names[i], t0.Add(time.Duration(i)*time.Second), "east")
		if i == 0 {
			ev.Action.Level = check.StatusWarning
		}
		ids = append(ids, apply(t, s, ev).ID)
	}
	require.Len(t, groupRows(t, s), 1)
	before := len(ownedRows(t, s))

	at := t0.Add(5 * time.Minute)
	ev := agentOpen(names[0], at, "east")
	ev.Action = eval.Action{Kind: eval.ActEscalate, Level: check.StatusDown}
	inc := apply(t, s, ev)
	require.Equal(t, check.StatusDown, inc.Level)
	require.Equal(t, "escalated", inc.HeldEvent)
	require.Equal(t, []string{"opened", "grouped", "escalated", "held"}, eventKinds(t, s, ids[0]))
	apply(t, s, agentResolve(names[1], at))
	require.Len(t, ownedRows(t, s), before)
	require.Nil(t, groupRows(t, s)[0].ResolvedAt)
}

func TestStormClaimRendersLiveMembers(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 12)
	formStorm(t, s, names)
	at := t0.Add(9 * time.Second)
	apply(t, s, agentOpen(names[10], at.Add(time.Second), "east"))
	lastJoinAt := at.Add(2 * time.Second)
	apply(t, s, agentOpen(names[11], lastJoinAt, "east"))

	items, err := s.ClaimOutbox(ctx, lastJoinAt, 100, nil)
	require.NoError(t, err)
	require.Len(t, items, 18)
	for _, it := range items {
		require.Equal(t, alert.EventOpened, it.Notification.Event)
		require.NoError(t, s.MarkSent(ctx, it.ID, 0, lastJoinAt))
	}
	items, err = s.ClaimOutbox(ctx, at.Add(noise.StormSettle), 100, nil)
	require.NoError(t, err)
	require.Len(t, items, 2)
	for _, it := range items {
		n := it.Notification
		require.Equal(t, alert.EventGrouped, n.Event)
		require.NotNil(t, n.Group)
		require.Equal(t, 12, n.Group.Count)
		require.Len(t, n.Group.Members, 12)
		require.Equal(t, groupLink, n.Link)
		require.Equal(t, "STORM: 12 agent checks DOWN in dc=east", alert.Title(n))
		require.Equal(t, names[0], n.Group.Members[0].Check)
		require.Equal(t, names[11], n.Group.Members[11].Check)
		require.Equal(t, "critical", n.Severity)
		require.Equal(t, "prod", n.Group.Members[0].Env)
	}
}

func TestStormMembersSkipRemindersAndRelease(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 10)
	formStorm(t, s, names)
	n, err := s.EnqueueReminders(ctx, t0.Add(time.Hour), nil, nil)
	require.NoError(t, err)
	require.Zero(t, n)
	held, err := s.HeldIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, held)

	// Once the group has resolved, nothing is skipped any more: a member
	// still open after it (impossible for a storm, but the rule is the
	// group's) is reminded again.
	_, err = s.Pool().Exec(ctx, `UPDATE alert_groups SET resolved_at = $1`, t0.Add(time.Hour))
	require.NoError(t, err)
	n, err = s.EnqueueReminders(ctx, t0.Add(time.Hour), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 9, n)
	held, err = s.HeldIncidents(ctx)
	require.NoError(t, err)
	require.Len(t, held, 1)
}

func TestStormConcurrentOpensFormOneGroup(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 12)
	var wg sync.WaitGroup
	errs := make([]error, len(names))
	for i, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = s.ApplyEvaluation(ctx, agentOpen(name, t0.Add(time.Duration(i)*time.Second), "east"))
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	gs := groupRows(t, s)
	require.Len(t, gs, 1)
	var members int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM incidents WHERE group_id = $1`, gs[0].ID).Scan(&members))
	require.Equal(t, 12, members)
	var announced int
	require.NoError(t, s.Pool().QueryRow(ctx,
		`SELECT count(DISTINCT incident_id) FROM outbox WHERE incident_id IS NOT NULL AND event = 'opened'`).Scan(&announced))
	require.Equal(t, 9, announced)
	require.Len(t, rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "grouped" }), 2)
}

func TestClaimOrdersGroupRows(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	var gid int64
	require.NoError(t, s.Pool().QueryRow(ctx, `INSERT INTO alert_groups (kind, check_type, tag_key, tag_value, level,
		channels, opened_at, last_member_at) VALUES ('storm', 'agent', 'dc', 'east', 3, '{a}', $1, $1) RETURNING id`, t0).Scan(&gid))
	insert := func(event alert.Event, at time.Time) {
		p, err := json.Marshal(alert.Notification{Event: event, Type: "agent", At: at, Link: groupLink})
		require.NoError(t, err)
		_, err = s.Pool().Exec(ctx, `INSERT INTO outbox (group_id, channel, event, payload, next_attempt_at, created_at)
			VALUES ($1, 'a', $2, $3, $4, $4)`, gid, string(event), p, at)
		require.NoError(t, err)
	}
	insert(alert.EventGrouped, t0.Add(30*time.Second))
	insert(alert.EventResolved, t0.Add(time.Minute))

	now := t0.Add(2 * time.Minute)
	items, err := s.ClaimOutbox(ctx, now, 10, nil)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, alert.EventGrouped, items[0].Notification.Event)
	require.Equal(t, gid, items[0].Notification.Group.ID)
	require.Equal(t, 0, items[0].Notification.Group.Count)
	require.NoError(t, s.MarkSent(ctx, items[0].ID, 0, now))

	items, err = s.ClaimOutbox(ctx, now, 10, nil)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, alert.EventResolved, items[0].Notification.Event)
}

// The outbox must have exactly one owner.
func TestOutboxOneOwner(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	_, err := s.Pool().Exec(ctx, `INSERT INTO outbox (channel, event, payload, next_attempt_at, created_at)
		VALUES ('a', 'opened', '{}', $1, $1)`, t0)
	require.ErrorContains(t, err, "outbox_one_owner")
}

func TestReleasedOpensFormStorm(t *testing.T) {
	// A maintenance window over dc=east ends with 12 agent checks still
	// down: their held opens, released together, form one storm.
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 12)
	var ids []int64
	for i, n := range names {
		ids = append(ids, apply(t, s, muted(agentOpen(n, t0.Add(time.Duration(i)*time.Second), "east"))).ID)
	}
	require.Empty(t, ownedRows(t, s))

	at := t0.Add(time.Hour)
	for _, id := range ids {
		ok, err := s.ReleaseIncident(ctx, id, at, "https://uptight.example/checks/x", groupLink, nil)
		require.NoError(t, err)
		require.True(t, ok)
	}
	groups := groupRows(t, s)
	require.Len(t, groups, 1)
	require.Equal(t, "storm", groups[0].Kind)
	require.Equal(t, "dc", groups[0].Key)
	require.Equal(t, "east", groups[0].Value)

	rows := ownedRows(t, s)
	opened := map[int64]bool{}
	for _, r := range rowsWhere(rows, func(r ownedRow) bool { return r.Event == "opened" }) {
		require.Zero(t, r.GroupID)
		opened[r.IncidentID] = true
	}
	require.Len(t, opened, 9, "the first nine releases page, as live opens do")
	for _, id := range ids[:9] {
		require.True(t, opened[id])
	}
	grouped := rowsWhere(rows, func(r ownedRow) bool { return r.Event == "grouped" })
	require.Len(t, grouped, 2, "one grouped alert per channel")
	for _, id := range ids {
		gid, _ := incidentGroup(t, s, id)
		require.Equal(t, groups[0].ID, gid)
	}
	for _, id := range ids[9:] {
		_, held := incidentGroup(t, s, id)
		require.Equal(t, "opened", held, "the storm speaks for it")
		kinds := eventKinds(t, s, id)
		require.Contains(t, kinds, "grouped")
		require.NotContains(t, kinds, "released")
	}
}

func TestReleasedOpenNoTagsSendsOpened(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, muted(openEv("site", t0, check.StatusDown, "hook")))
	ok, err := s.ReleaseIncident(ctx, inc.ID, t0.Add(time.Hour), "", groupLink, nil)
	require.NoError(t, err)
	require.True(t, ok)
	rows := ownedRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "opened", rows[0].Event)
	require.Equal(t, "http", rows[0].Payload.Type)
	require.Equal(t, "prod", rows[0].Payload.Env)
}

func TestClaimOrdersGroupRowsAfterMemberRows(t *testing.T) {
	// A member's "opened" still retrying on a channel holds back the storm's
	// later "resolved" there, so receivers never get them out of order.
	ctx := context.Background()
	s := newStore(t)
	names := agentNames(t, s, 10)
	ids := formStorm(t, s, names)
	var first int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT min(id) FROM outbox WHERE incident_id = $1 AND channel = 'a'`, ids[0]).Scan(&first))
	// Everything but the first member's "opened" on a is sent; that one is
	// backing off.
	_, err := s.Pool().Exec(ctx, `UPDATE outbox SET status = 'sent' WHERE id <> $1`, first)
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `UPDATE outbox SET attempts = 3, next_attempt_at = $2 WHERE id = $1`, first, t0.Add(time.Hour))
	require.NoError(t, err)
	for i, n := range names {
		apply(t, s, agentResolve(n, t0.Add(time.Minute+time.Duration(i)*time.Second)))
	}
	resolved := rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.GroupID != 0 && r.Event == "resolved" })
	require.Len(t, resolved, 2)

	items, err := s.ClaimOutbox(ctx, t0.Add(10*time.Minute), 10, nil)
	require.NoError(t, err)
	require.Len(t, items, 1, "only channel b's resolved is due")
	require.Equal(t, "b", items[0].Channel)
	require.Equal(t, alert.EventResolved, items[0].Notification.Event)

	// b's resolved is due again (its lease lapsed); on a the member's opened
	// goes first and the storm's resolved still waits.
	items, err = s.ClaimOutbox(ctx, t0.Add(2*time.Hour), 10, nil)
	require.NoError(t, err)
	var onA []outboxRef
	for _, it := range items {
		if it.Channel == "a" {
			onA = append(onA, outboxRef{it.ID, it.Notification.Event})
		}
	}
	require.Equal(t, []outboxRef{{first, alert.EventOpened}}, onA)
}

type outboxRef struct {
	ID    int64
	Event alert.Event
}

func TestClaimOrdersMemberRowsAfterGroupRows(t *testing.T) {
	// A flapping group's "flapping" still retrying holds back its member's
	// later incident-owned "stable" on that channel.
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, openEv("site", t0, check.StatusDown, "hook"))
	ev := openEv("site", t0.Add(time.Minute), check.StatusDown, "hook")
	ev.Action = eval.Action{Kind: eval.ActNone}
	applyNone(t, s, flapStart(ev))
	_, err := s.Pool().Exec(ctx, `UPDATE outbox SET status = 'sent' WHERE incident_id = $1`, inc.ID)
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `UPDATE outbox SET attempts = 2, next_attempt_at = $1 WHERE group_id IS NOT NULL`, t0.Add(time.Hour))
	require.NoError(t, err)
	applyNone(t, s, flapEnd("site", t0.Add(32*time.Minute), check.StatusDown))
	stable := rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "stable" })
	require.Len(t, stable, 1)
	require.Equal(t, inc.ID, stable[0].IncidentID)

	items, err := s.ClaimOutbox(ctx, t0.Add(40*time.Minute), 10, nil)
	require.NoError(t, err)
	require.Empty(t, items, "stable waits for flapping")
	items, err = s.ClaimOutbox(ctx, t0.Add(2*time.Hour), 10, nil)
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, alert.EventFlapping, items[0].Notification.Event)
}

func TestStormResolveNotifiesChainChannels(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	ids := formStorm(t, s, names)
	gid, _ := incidentGroup(t, s, ids[0])
	require.NotZero(t, gid)
	groupChain := insertChain(t, s, 0, gid, "prod-critical", 2, "pager-b")
	insertOutboxRow(t, s, 0, gid, "pager-b", "escalation", "sent")
	insertOutboxRow(t, s, ids[3], 0, "pager-a", "escalation", "sent")

	var last time.Time
	for i, name := range names {
		last = t0.Add(time.Hour + time.Duration(i)*time.Second)
		apply(t, s, agentResolve(name, last))
	}
	g := groupRows(t, s)[0]
	require.NotNil(t, g.ResolvedAt)
	var resolved []string
	for _, r := range ownedRows(t, s) {
		if r.Event == "resolved" {
			require.Equal(t, gid, r.GroupID, "only the storm speaks")
			resolved = append(resolved, r.Channel)
		}
	}
	require.ElementsMatch(t, []string{"a", "b", "pager-a", "pager-b"}, resolved)
	requireStopped(t, s, groupChain, "resolved", "", last)
}
