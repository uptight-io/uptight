package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/store"
)

// flapStart marks ev as the result that starts flapping at its At.
func flapStart(ev store.Evaluation) store.Evaluation {
	ev.Flap = eval.FlapStart
	ev.State.FlappingSince = ev.At
	return ev
}

// flapping marks ev as evaluated while the check flaps since since.
func flapping(ev store.Evaluation, since time.Time) store.Evaluation {
	ev.State.FlappingSince = since
	return ev
}

// flapEnd is an unchanged result at at that ends name's flapping, with the
// check at status.
func flapEnd(name string, at time.Time, status check.Status) store.Evaluation {
	return store.Evaluation{Subject: subject(name), At: at, Message: "still",
		State:  eval.State{Status: status, Candidate: status, LastResultAt: at},
		Action: eval.Action{Kind: eval.ActNone}, Flap: eval.FlapEnd,
		Link: "https://uptight.example/checks/" + name, GroupLink: groupLink}
}

func applyNone(t *testing.T, s *store.Store, ev store.Evaluation) {
	t.Helper()
	_, err := s.ApplyEvaluation(context.Background(), ev)
	require.NoError(t, err)
}

type flapGroup struct {
	ID        int64
	Check     string
	Level     check.Status
	Channels  []string
	Announced bool
	Resolved  *time.Time
}

func flapGroups(t *testing.T, s *store.Store) []flapGroup {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT id, check_name, level, channels, announced, resolved_at
		FROM alert_groups WHERE kind = 'flapping' ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	var out []flapGroup
	for rs.Next() {
		var g flapGroup
		var level int16
		require.NoError(t, rs.Scan(&g.ID, &g.Check, &level, &g.Channels, &g.Announced, &g.Resolved))
		g.Level = check.Status(level)
		out = append(out, g)
	}
	require.NoError(t, rs.Err())
	return out
}

func TestFlapStartGroupsOpenIncidentAndNotifiesOnce(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, openEv("site", t0, check.StatusDown, "hook", "pager"))
	require.Len(t, ownedRows(t, s), 2)

	at := t0.Add(20 * time.Minute)
	ev := resEv("site", at)
	ev.Route = alert.Route{Channels: []string{"hook"}}
	ev.GroupLink = groupLink
	apply(t, s, flapStart(ev))

	gs := flapGroups(t, s)
	require.Len(t, gs, 1)
	g := gs[0]
	require.True(t, g.Announced)
	require.Equal(t, "site", g.Check)
	require.Equal(t, check.StatusDown, g.Level)
	require.Equal(t, []string{"hook", "pager"}, g.Channels)
	require.Nil(t, g.Resolved)

	rows := ownedRows(t, s)[2:]
	require.Empty(t, rowsWhere(rows, func(r ownedRow) bool { return r.Event == "resolved" }))
	require.Len(t, rows, 2)
	for i, r := range rows {
		require.Equal(t, []string{"hook", "pager"}[i], r.Channel)
		require.Equal(t, "flapping", r.Event)
		require.Equal(t, g.ID, r.GroupID)
		require.Zero(t, r.IncidentID)
		require.Equal(t, check.StatusDown, r.Payload.Level)
		require.Equal(t, "5 changes in 30m; notifications paused until stable for 30m", r.Payload.Message)
		require.Equal(t, "site", r.Payload.Check)
		require.Equal(t, "http", r.Payload.Type)
		require.Equal(t, "prod", r.Payload.Env)
		require.Equal(t, "critical", r.Payload.Severity)
		require.Equal(t, "FLAPPING: site [prod/critical]", alert.Title(r.Payload))
		require.True(t, at.Equal(r.Next))
	}

	gid, _ := incidentGroup(t, s, inc.ID)
	require.Equal(t, g.ID, gid)
	require.Contains(t, eventKinds(t, s, inc.ID), "flapping")
}

func TestFlapStartKeepsStormMembership(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	ids := formStorm(t, s, names)
	storm := groupRows(t, s)[0]
	for i := 1; i < 10; i++ {
		applyNone(t, s, agentResolve(names[i], t0.Add(time.Minute)))
	}
	require.Empty(t, rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "resolved" }))

	apply(t, s, flapStart(agentResolve(names[0], t0.Add(2*time.Minute))))
	gid, _ := incidentGroup(t, s, ids[0])
	require.Equal(t, storm.ID, gid)
	resolved := rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "resolved" })
	require.Len(t, resolved, 2)
	for _, r := range resolved {
		require.Equal(t, storm.ID, r.GroupID)
	}
	require.NotNil(t, groupRows(t, s)[0].ResolvedAt)
	require.Len(t, flapGroups(t, s), 1)
}

func TestApplyEvaluationNilChanges(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	_, err := s.ApplyEvaluation(context.Background(), store.Evaluation{Subject: subject("site"), At: t0,
		State: eval.State{Status: check.StatusUp}, Action: eval.Action{Kind: eval.ActNone}})
	require.NoError(t, err)
	states, err := s.LoadStates(context.Background())
	require.NoError(t, err)
	require.Len(t, states["site"].Changes, 0)
	require.True(t, states["site"].FlappingSince.IsZero())
}

func TestFlappingOpenIsHeldAndResolveSilent(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	since := t0.Add(-time.Minute)
	// The flap started on a recovery with no incident open.
	ev := resEv("site", since)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, flapStart(ev))
	g := flapGroups(t, s)[0]
	before := len(ownedRows(t, s))
	require.Equal(t, 1, before)

	inc := apply(t, s, flapping(openEv("site", t0, check.StatusDown, "hook"), since))
	require.Equal(t, g.ID, inc.GroupID)
	require.Equal(t, "opened", inc.HeldEvent)
	require.Equal(t, []string{"opened", "flapping"}, eventKinds(t, s, inc.ID))
	require.Len(t, ownedRows(t, s), before)

	apply(t, s, flapping(resEv("site", t0.Add(time.Minute)), since))
	require.Len(t, ownedRows(t, s), before)
}

func TestFlappingOpenNeverStorms(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	for i := range 9 {
		apply(t, s, agentOpen(names[i], t0.Add(time.Duration(i)*time.Second), "east"))
	}
	// The tenth open is of a flapping check: it joins its flapping group,
	// not a storm.
	ev := agentOpen(names[9], t0.Add(9*time.Second), "east")
	inc := apply(t, s, flapStart(ev))
	for _, g := range groupRows(t, s) {
		require.NotEqual(t, "storm", g.Kind)
	}
	require.Equal(t, flapGroups(t, s)[0].ID, inc.GroupID)
	require.Equal(t, "opened", inc.HeldEvent)
}

func TestFlapEndWithOpenIncidentSendsStable(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, openEv("site", t0, check.StatusDown, "hook"))
	ev := openEv("site", t0.Add(time.Minute), check.StatusDown, "hook")
	ev.Action = eval.Action{Kind: eval.ActNone}
	applyNone(t, s, flapStart(ev))
	before := len(ownedRows(t, s))
	require.Equal(t, 2, before) // opened + flapping

	end := t0.Add(31 * time.Minute)
	applyNone(t, s, flapEnd("site", end, check.StatusDown))
	rows := ownedRows(t, s)[before:]
	require.Len(t, rows, 1)
	r := rows[0]
	require.Equal(t, "stable", r.Event)
	require.Equal(t, inc.ID, r.IncidentID)
	require.Zero(t, r.GroupID)
	require.Equal(t, "hook", r.Channel)
	require.Equal(t, check.StatusDown, r.Payload.Level)
	require.Equal(t, "STABLE (DOWN): site [prod/critical]", alert.Title(r.Payload))
	_, held := incidentGroup(t, s, inc.ID)
	require.Equal(t, "", held)
	require.NotNil(t, flapGroups(t, s)[0].Resolved)
	require.Contains(t, eventKinds(t, s, inc.ID), "stable")

	apply(t, s, resEv("site", end.Add(time.Minute)))
	rows = ownedRows(t, s)[before+1:]
	require.Len(t, rows, 1)
	require.Equal(t, "resolved", rows[0].Event)
	require.Equal(t, inc.ID, rows[0].IncidentID)
}

func TestFlapEndNoIncidentSendsStableUp(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	apply(t, s, openEv("site", t0, check.StatusDown, "hook"))
	ev := resEv("site", t0.Add(time.Minute))
	ev.Route = alert.Route{Channels: []string{"hook"}}
	apply(t, s, flapStart(ev))
	before := len(ownedRows(t, s))
	require.Equal(t, 2, before) // opened + flapping

	applyNone(t, s, flapEnd("site", t0.Add(31*time.Minute), check.StatusUp))
	rows := ownedRows(t, s)[before:]
	require.Len(t, rows, 1)
	r := rows[0]
	require.Equal(t, "stable", r.Event)
	require.Equal(t, flapGroups(t, s)[0].ID, r.GroupID)
	require.Zero(t, r.IncidentID)
	require.Equal(t, check.StatusUp, r.Payload.Level)
	require.Equal(t, "STABLE (UP): site [prod/critical]", alert.Title(r.Payload))
	require.NotNil(t, flapGroups(t, s)[0].Resolved)
}

func TestFlapEndMutedLeavesHold(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, flapStart(ev))
	inc := apply(t, s, flapping(openEv("site", t0.Add(time.Minute), check.StatusDown, "hook"), t0))
	require.Equal(t, "opened", inc.HeldEvent)
	before := len(ownedRows(t, s))

	end := flapEnd("site", t0.Add(32*time.Minute), check.StatusDown)
	end.Muted = true
	applyNone(t, s, end)
	require.Len(t, ownedRows(t, s), before)
	_, held := incidentGroup(t, s, inc.ID)
	require.Equal(t, "opened", held)
	require.NotNil(t, flapGroups(t, s)[0].Resolved)
	heldIncs, err := s.HeldIncidents(context.Background())
	require.NoError(t, err)
	require.Len(t, heldIncs, 1)
	require.Equal(t, inc.ID, heldIncs[0].ID)
}

func TestFlapStartMutedSendsNothing(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	apply(t, s, muted(flapStart(openEv("site", t0, check.StatusDown, "hook"))))
	gs := flapGroups(t, s)
	require.Len(t, gs, 1)
	require.False(t, gs[0].Announced)
	require.Empty(t, ownedRows(t, s))
}

func TestFlapEndAfterMutedStartNoStable(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, muted(flapStart(ev)))
	applyNone(t, s, flapEnd("site", t0.Add(31*time.Minute), check.StatusUp))
	require.Empty(t, ownedRows(t, s))
	require.NotNil(t, flapGroups(t, s)[0].Resolved)
}

func TestFlapEndAfterMutedStartSendsOpened(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, muted(flapStart(ev)))
	// The open is still inside the mute (an unmuted open would announce the
	// group: TestFlapMutedStartAnnouncedByUnmutedOpen).
	inc := apply(t, s, muted(flapping(openEv("site", t0.Add(time.Minute), check.StatusDown, "hook", "pager"), t0)))
	require.Equal(t, "opened", inc.HeldEvent)
	require.Empty(t, ownedRows(t, s))

	applyNone(t, s, flapEnd("site", t0.Add(31*time.Minute), check.StatusDown))
	rows := ownedRows(t, s)
	require.Len(t, rows, 2)
	for i, r := range rows {
		require.Equal(t, []string{"hook", "pager"}[i], r.Channel)
		require.Equal(t, "opened", r.Event)
		require.Equal(t, inc.ID, r.IncidentID)
	}
	require.Empty(t, rowsWhere(rows, func(r ownedRow) bool { return r.Event == "stable" }))
	_, held := incidentGroup(t, s, inc.ID)
	require.Equal(t, "", held)
}

func TestFlappingMembersNeverStorm(t *testing.T) {
	s := newStore(t)
	names := agentNames(t, s, 10)
	// names[0] flaps: its open joins its flapping group.
	first := apply(t, s, flapStart(agentOpen(names[0], t0, "east")))
	require.NotZero(t, first.GroupID)
	for i := 1; i < 10; i++ {
		apply(t, s, agentOpen(names[i], t0.Add(time.Duration(i)*time.Second), "east"))
	}
	for _, g := range groupRows(t, s) {
		require.NotEqual(t, "storm", g.Kind)
	}
	require.Empty(t, rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "grouped" }))
}

func TestFlapStartRegroupsIncidentOfEndedFlap(t *testing.T) {
	// An incident still open from an earlier, ended flap joins the new
	// flapping group (its old group no longer suppresses it).
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, flapStart(ev))
	inc := apply(t, s, flapping(openEv("site", t0.Add(time.Minute), check.StatusDown, "hook"), t0))
	old := flapGroups(t, s)[0]
	require.Equal(t, old.ID, inc.GroupID)
	// The group resolves at a flap end while the incident stays open.
	applyNone(t, s, flapEnd("site", t0.Add(40*time.Minute), check.StatusDown))

	next := openEv("site", t0.Add(50*time.Minute), check.StatusDown, "hook")
	next.Action = eval.Action{Kind: eval.ActNone}
	applyNone(t, s, flapStart(next))
	gs := flapGroups(t, s)
	require.Len(t, gs, 2)
	gid, _ := incidentGroup(t, s, inc.ID)
	require.Equal(t, gs[1].ID, gid, "an incident of a resolved flapping group joins the new one")
}

func TestFlapStartResolvesStaleGroup(t *testing.T) {
	// A flapping group left unresolved (the check's state was reset while
	// it flapped) is resolved when the check starts flapping again, so a
	// check has at most one active flapping group.
	s := newStore(t)
	syncOne(t, s, "site", t0)
	for _, at := range []time.Time{t0, t0.Add(time.Hour)} {
		ev := resEv("site", at)
		ev.Action = eval.Action{Kind: eval.ActNone}
		ev.Route = alert.Route{Channels: []string{"hook"}}
		applyNone(t, s, flapStart(ev))
	}
	gs := flapGroups(t, s)
	require.Len(t, gs, 2)
	require.NotNil(t, gs[0].Resolved)
	require.True(t, t0.Add(time.Hour).Equal(*gs[0].Resolved))
	require.Nil(t, gs[1].Resolved)
}

func TestCheckStatePersistsFlapFields(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	changes := []time.Time{t0, t0.Add(time.Minute), t0.Add(2 * time.Minute)}
	since := t0.Add(2 * time.Minute)
	_, err := s.ApplyEvaluation(context.Background(), store.Evaluation{Subject: subject("site"), At: t0,
		State:  eval.State{Status: check.StatusUp, Changes: changes, FlappingSince: since},
		Action: eval.Action{Kind: eval.ActNone}})
	require.NoError(t, err)
	states, err := s.LoadStates(context.Background())
	require.NoError(t, err)
	require.Equal(t, changes, states["site"].Changes)
	require.Equal(t, since, states["site"].FlappingSince)
}

func TestFlapMutedStartResolveOfAnnouncedIncidentSendsResolved(t *testing.T) {
	// The incident's "opened" went out before the flap; the flap starts
	// muted (nothing announces it), so the group cannot speak for the
	// member and its resolve is sent as usual.
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, openEv("site", t0, check.StatusDown, "hook", "pager"))
	before := len(ownedRows(t, s))
	require.Equal(t, 2, before)

	ev := resEv("site", t0.Add(20*time.Minute))
	ev.Route = alert.Route{Channels: []string{"hook"}}
	apply(t, s, muted(flapStart(ev)))
	g := flapGroups(t, s)[0]
	require.False(t, g.Announced)
	gid, _ := incidentGroup(t, s, inc.ID)
	require.Equal(t, g.ID, gid)

	rows := ownedRows(t, s)[before:]
	require.Len(t, rows, 2)
	for i, r := range rows {
		require.Equal(t, []string{"hook", "pager"}[i], r.Channel)
		require.Equal(t, "resolved", r.Event)
		require.Equal(t, inc.ID, r.IncidentID)
	}

	applyNone(t, s, flapEnd("site", t0.Add(51*time.Minute), check.StatusUp))
	require.Len(t, ownedRows(t, s), before+2)
}

func TestFlapUnannouncedHeldOpenResolvesSilently(t *testing.T) {
	// In an unannounced flap an incident that opened (held) during the flap
	// was never seen: its resolve stays silent.
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, muted(flapStart(ev)))
	apply(t, s, muted(flapping(openEv("site", t0.Add(time.Minute), check.StatusDown, "hook"), t0)))
	apply(t, s, flapping(resEv("site", t0.Add(2*time.Minute)), t0))
	require.Empty(t, ownedRows(t, s))
}

// flappingGroupRows are the group-owned "flapping" rows.
func flappingGroupRows(t *testing.T, s *store.Store) []ownedRow {
	t.Helper()
	return rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.GroupID != 0 && r.Event == "flapping" })
}

func TestFlapMutedStartAnnouncedByUnmutedOpen(t *testing.T) {
	// The flap started inside a mute; once the mute is over the next open
	// announces the group once, and later flaps add nothing.
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, muted(flapStart(ev)))
	held := apply(t, s, muted(flapping(openEv("site", t0.Add(time.Minute), check.StatusDown, "hook"), t0)))
	require.Equal(t, "opened", held.HeldEvent)
	apply(t, s, flapping(resEv("site", t0.Add(2*time.Minute)), t0))
	require.Empty(t, ownedRows(t, s), "a resolve announces nothing")

	inc := apply(t, s, flapping(openEv("site", t0.Add(3*time.Minute), check.StatusDown, "hook", "pager"), t0))
	require.Equal(t, "opened", inc.HeldEvent, "the group speaks for the member")
	rows := ownedRows(t, s)
	require.Len(t, rows, 2)
	for i, r := range rows {
		require.Equal(t, []string{"hook", "pager"}[i], r.Channel)
		require.Equal(t, "flapping", r.Event)
		require.Equal(t, flapGroups(t, s)[0].ID, r.GroupID)
		require.Equal(t, check.StatusDown, r.Payload.Level)
	}
	require.True(t, flapGroups(t, s)[0].Announced)

	apply(t, s, flapping(resEv("site", t0.Add(4*time.Minute)), t0))
	apply(t, s, flapping(openEv("site", t0.Add(5*time.Minute), check.StatusDown, "hook"), t0))
	require.Len(t, ownedRows(t, s), 2, "later flaps add nothing")

	applyNone(t, s, flapEnd("site", t0.Add(36*time.Minute), check.StatusDown))
	stable := rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "stable" })
	require.Len(t, stable, 1, "the announced member gets stable")
}

func TestFlapMutedStartAnnouncedByUnmutedEscalation(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, muted(flapStart(ev)))
	apply(t, s, muted(flapping(openEv("site", t0.Add(time.Minute), check.StatusWarning, "hook"), t0)))
	require.Empty(t, ownedRows(t, s))

	esc := flapping(openEv("site", t0.Add(2*time.Minute), check.StatusDown, "hook"), t0)
	esc.Action = eval.Action{Kind: eval.ActEscalate, Level: check.StatusDown}
	apply(t, s, esc)
	rows := flappingGroupRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, check.StatusDown, rows[0].Payload.Level)
	require.Len(t, ownedRows(t, s), 1, "the member's escalation stays held")
}

func TestAnnounceFlappingAfterMute(t *testing.T) {
	// The flap started inside a mute and the check stays down with no
	// further change after it: the release sweep announces it once.
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, muted(flapStart(openEv("site", t0, check.StatusDown, "hook"))))
	require.Equal(t, "opened", inc.HeldEvent)
	heldIncs, err := s.HeldIncidents(ctx)
	require.NoError(t, err)
	require.Empty(t, heldIncs, "the flapping group holds it, not the mute")

	ok, err := s.AnnounceFlapping(ctx, "site", t0.Add(10*time.Minute), groupLink, nil)
	require.NoError(t, err)
	require.True(t, ok)
	rows := flappingGroupRows(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "hook", rows[0].Channel)
	require.Equal(t, groupLink, rows[0].Payload.Link)

	ok, err = s.AnnounceFlapping(ctx, "site", t0.Add(11*time.Minute), groupLink, nil)
	require.NoError(t, err)
	require.False(t, ok, "announced once")
	apply(t, s, flapping(resEv("site", t0.Add(12*time.Minute)), t0))
	apply(t, s, flapping(openEv("site", t0.Add(13*time.Minute), check.StatusDown, "hook"), t0))
	require.Len(t, ownedRows(t, s), 1, "later flaps add nothing")
}

func TestAnnounceFlappingNeedsOpenMember(t *testing.T) {
	// A check that is up again after the mute is not announced.
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, muted(flapStart(ev)))
	ok, err := s.AnnounceFlapping(ctx, "site", t0.Add(time.Minute), groupLink, nil)
	require.NoError(t, err)
	require.False(t, ok)
	require.Empty(t, ownedRows(t, s))
	require.False(t, flapGroups(t, s)[0].Announced)
}

func TestFlapEndMutedNoIncidentSendsStable(t *testing.T) {
	// An announced flap that ends inside a mute with nothing open still
	// tells receivers that heard "flapping" it is stable (UP).
	s := newStore(t)
	syncOne(t, s, "site", t0)
	ev := resEv("site", t0)
	ev.Action = eval.Action{Kind: eval.ActNone}
	ev.Route = alert.Route{Channels: []string{"hook"}}
	applyNone(t, s, flapStart(ev))
	require.Len(t, flappingGroupRows(t, s), 1)

	end := flapEnd("site", t0.Add(31*time.Minute), check.StatusUp)
	end.Muted = true
	applyNone(t, s, end)
	stable := rowsWhere(ownedRows(t, s), func(r ownedRow) bool { return r.Event == "stable" })
	require.Len(t, stable, 1)
	require.Equal(t, flapGroups(t, s)[0].ID, stable[0].GroupID)
	require.Equal(t, check.StatusUp, stable[0].Payload.Level)
}

// resolveEv is Engine.Resolve's evaluation of a retired check at at (no
// check config at hand: the store reads the checks row).
func resolveEv(name string, at time.Time, act eval.ActionKind) store.Evaluation {
	return store.Evaluation{Subject: alert.Subject{Check: name}, At: at, State: eval.State{},
		Action: eval.Action{Kind: act}, ResolveReason: "check removed from config",
		Flap: eval.FlapEnd, GroupLink: groupLink}
}

func TestRetireWhileFlappingEndsGroup(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, openEv("site", t0, check.StatusDown, "hook"))
	ev := openEv("site", t0.Add(time.Minute), check.StatusDown, "hook")
	ev.Action = eval.Action{Kind: eval.ActNone}
	applyNone(t, s, flapStart(ev))
	before := len(ownedRows(t, s))
	require.Equal(t, 2, before) // opened + flapping

	r := resolveEv("site", t0.Add(5*time.Minute), eval.ActResolve)
	apply(t, s, r)

	g := flapGroups(t, s)[0]
	require.NotNil(t, g.Resolved)
	rows := ownedRows(t, s)[before:]
	require.Len(t, rows, 1)
	require.Equal(t, "stable", rows[0].Event)
	require.Equal(t, g.ID, rows[0].GroupID)
	require.Equal(t, check.StatusUp, rows[0].Payload.Level)
	require.Equal(t, "check removed from config", rows[0].Payload.Message)
	require.Equal(t, "http", rows[0].Payload.Type)
	got, err := s.IncidentByID(context.Background(), inc.ID)
	require.NoError(t, err)
	require.NotNil(t, got.ResolvedAt)
}

func TestRetireWithoutFlapGroupSendsResolved(t *testing.T) {
	// FlapEnd on a check that is not flapping changes nothing.
	s := newStore(t)
	syncOne(t, s, "site", t0)
	apply(t, s, openEv("site", t0, check.StatusDown, "hook"))
	r := resolveEv("site", t0.Add(time.Minute), eval.ActResolve)
	apply(t, s, r)
	rows := ownedRows(t, s)
	require.Len(t, rows, 2)
	require.Equal(t, "resolved", rows[1].Event)
	require.Equal(t, "check removed from config", rows[1].Payload.Message)
	require.Empty(t, flapGroups(t, s))
}

func TestFlappingResolveNotifiesChainChannels(t *testing.T) {
	s := newStore(t)
	syncOne(t, s, "site", t0)
	inc := apply(t, s, openEv("site", t0, check.StatusDown, "hook"))
	insertOutboxRow(t, s, inc.ID, 0, "pager-a", "escalation", "sent")
	ev := openEv("site", t0.Add(time.Minute), check.StatusDown, "hook")
	ev.Action = eval.Action{Kind: eval.ActNone}
	applyNone(t, s, flapStart(ev))
	g := flapGroups(t, s)[0]
	require.Contains(t, g.Channels, "pager-a")
	require.Contains(t, g.Channels, "hook")

	// The member resolves silently (the announced group speaks for it); the
	// group's "stable" reaches the escalation channel too.
	apply(t, s, flapping(resEv("site", t0.Add(2*time.Minute)), t0.Add(time.Minute)))
	applyNone(t, s, flapEnd("site", t0.Add(30*time.Minute), check.StatusUp))
	var stable []string
	for _, r := range ownedRows(t, s) {
		if r.Event == "stable" {
			require.Equal(t, g.ID, r.GroupID)
			stable = append(stable, r.Channel)
		}
	}
	require.ElementsMatch(t, []string{"hook", "pager-a"}, stable)
}
