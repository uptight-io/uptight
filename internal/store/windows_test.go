package store_test

import (
	"context"
	"encoding/json"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/eval"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// w0 is a 30-minute window from t0 opened by jenkins.
func w0() store.MaintenanceWindow {
	return store.MaintenanceWindow{
		Targets: []config.MaintenanceTarget{{Service: "shop"}, {Tags: map[string]config.StringList{"role": {"web"}}}},
		Reason:  "Deploy shop #482", StartsAt: t0, EndsAt: t0.Add(30 * time.Minute),
		CreatedBy: "jenkins", Source: "api", Announce: []string{"deploys"}, CreatedAt: t0,
	}
}

// ann returns an announce func that queues a "started" notification of the
// window to chs.
func ann(chs ...string) func(store.MaintenanceWindow) store.WindowAnnouncement {
	return func(w store.MaintenanceWindow) store.WindowAnnouncement {
		return store.WindowAnnouncement{Channels: chs, Notification: alert.Notification{
			Event: alert.EventMaintenance, At: w.CreatedAt,
			Maintenance: &alert.MaintenanceInfo{ID: w.ID, Phase: "started", Targets: w.Targets, StartsAt: w.StartsAt, EndsAt: w.EndsAt},
		}}
	}
}

// endAnn returns end hooks covering checks and announcing "ended" to chs.
// It records the incidents it was given and counts its calls.
type endAnn struct {
	covered []string
	chs     []string
	calls   atomic.Int32
	mu      sync.Mutex
	incs    []store.WindowIncident
}

func (e *endAnn) hooks() store.WindowEndHooks {
	return store.WindowEndHooks{
		Covered: func(store.MaintenanceWindow) []string { return e.covered },
		Announce: func(w store.MaintenanceWindow, incs []store.WindowIncident) store.WindowAnnouncement {
			e.calls.Add(1)
			e.mu.Lock()
			e.incs = incs
			e.mu.Unlock()
			return store.WindowAnnouncement{Channels: e.chs, Notification: alert.Notification{
				Event: alert.EventMaintenance, At: w.End(),
				Maintenance: &alert.MaintenanceInfo{ID: w.ID, Phase: "ended", Expired: w.Expired, EndedBy: w.EndedBy},
			}}
		},
	}
}

func createWindow(t *testing.T, s *store.Store, w store.MaintenanceWindow, a func(store.MaintenanceWindow) store.WindowAnnouncement) store.MaintenanceWindow {
	t.Helper()
	if a == nil {
		a = ann()
	}
	out, err := s.CreateMaintenanceWindow(context.Background(), w, 50, a, nil)
	require.NoError(t, err)
	return out
}

func windowAudit(t *testing.T, s *store.Store) []store.AuditEntry {
	t.Helper()
	es, err := s.ListAudit(context.Background(), store.AuditFilter{TargetKind: "maintenance_window", Limit: 100})
	require.NoError(t, err)
	return es
}

func countAudit(t *testing.T, s *store.Store, action string) int {
	t.Helper()
	n := 0
	for _, e := range windowAudit(t, s) {
		if e.Action == action {
			n++
		}
	}
	return n
}

type windowRow struct {
	ID, Window          int64
	Channel, Event      string
	IncidentNil, GrpNil bool
	Payload             alert.Notification
}

func windowOutbox(t *testing.T, s *store.Store) []windowRow {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT id, maintenance_window_id, channel, event,
		incident_id IS NULL, group_id IS NULL, payload FROM outbox WHERE maintenance_window_id IS NOT NULL ORDER BY id`)
	require.NoError(t, err)
	defer rs.Close()
	out := []windowRow{}
	for rs.Next() {
		var r windowRow
		var p []byte
		require.NoError(t, rs.Scan(&r.ID, &r.Window, &r.Channel, &r.Event, &r.IncidentNil, &r.GrpNil, &p))
		require.NoError(t, json.Unmarshal(p, &r.Payload))
		out = append(out, r)
	}
	require.NoError(t, rs.Err())
	return out
}

func countWindows(t *testing.T, s *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM maintenance_windows`).Scan(&n))
	return n
}

func TestMaintenanceWindowLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := createWindow(t, s, w0(), nil)
	require.Positive(t, w.ID)
	require.Equal(t, w0().Targets, w.Targets)
	require.Equal(t, "Deploy shop #482", w.Reason)
	require.Equal(t, []string{"deploys"}, w.Announce)
	require.Nil(t, w.EndedAt)

	got, err := s.MaintenanceWindowByID(ctx, w.ID)
	require.NoError(t, err)
	require.Equal(t, w, got)
	require.True(t, got.StartsAt.Equal(t0))
	require.True(t, got.End().Equal(t0.Add(30*time.Minute)))

	require.True(t, got.ActiveAt(t0.Add(time.Minute)))
	require.False(t, got.ActiveAt(t0.Add(30*time.Minute)))
	require.False(t, got.ActiveAt(t0.Add(-time.Second)))

	act, err := s.ActiveMaintenanceWindows(ctx, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, act, 1)
	require.Equal(t, w.ID, act[0].ID)
	act, err = s.ActiveMaintenanceWindows(ctx, t0.Add(31*time.Minute))
	require.NoError(t, err)
	require.Empty(t, act)

	list, err := s.ListMaintenanceWindows(ctx, t0.Add(-time.Hour), t0.Add(time.Minute), 200)
	require.NoError(t, err)
	require.Len(t, list, 1)

	audit := windowAudit(t, s)
	require.Len(t, audit, 1)
	require.Equal(t, "maintenance.window.create", audit[0].Action)
	require.Equal(t, "jenkins", audit[0].Actor)
	require.Equal(t, "maintenance_window", audit[0].TargetKind)
	require.Equal(t, strconv.FormatInt(w.ID, 10), audit[0].Target)
	var detail map[string]any
	require.NoError(t, json.Unmarshal(audit[0].Detail, &detail))
	require.Equal(t, "api", detail["source"])
	require.Equal(t, "Deploy shop #482", detail["reason"])
	require.Equal(t, []any{"deploys"}, detail["announce"])
	require.Contains(t, detail, "targets")
	require.Contains(t, detail, "ends_at")

	_, err = s.MaintenanceWindowByID(ctx, 999)
	require.ErrorIs(t, err, store.ErrWindowNotFound)

	nilAnn := w0()
	nilAnn.Announce = nil
	w2 := createWindow(t, s, nilAnn, nil)
	got2, err := s.MaintenanceWindowByID(ctx, w2.ID)
	require.NoError(t, err)
	require.Equal(t, []string{}, got2.Announce)
}

func TestCreateMaintenanceWindowQueuesAnnouncement(t *testing.T) {
	s := newStore(t)
	w := createWindow(t, s, w0(), ann("deploys", "deploys", "ops"))
	rows := windowOutbox(t, s)
	require.Len(t, rows, 2)
	chans := []string{}
	for _, r := range rows {
		require.Equal(t, "maintenance", r.Event)
		require.Equal(t, w.ID, r.Window)
		require.True(t, r.IncidentNil)
		require.True(t, r.GrpNil)
		require.NotNil(t, r.Payload.Maintenance)
		require.Equal(t, w.ID, r.Payload.Maintenance.ID)
		chans = append(chans, r.Channel)
	}
	require.ElementsMatch(t, []string{"deploys", "ops"}, chans)

	createWindow(t, s, w0(), ann())
	require.Len(t, windowOutbox(t, s), 2)
}

func TestCreateMaintenanceWindowMaxActive(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	first, err := s.CreateMaintenanceWindow(ctx, w0(), 2, ann("deploys"), nil)
	require.NoError(t, err)
	_, err = s.CreateMaintenanceWindow(ctx, w0(), 2, ann("deploys"), nil)
	require.NoError(t, err)
	_, err = s.CreateMaintenanceWindow(ctx, w0(), 2, ann("deploys"), nil)
	require.ErrorIs(t, err, store.ErrTooManyWindows)
	require.Equal(t, 2, countWindows(t, s))
	require.Len(t, windowOutbox(t, s), 2)

	_, ended, err := s.EndMaintenanceWindow(ctx, first.ID, "alice", t0.Add(time.Minute), store.WindowEndHooks{}, nil)
	require.NoError(t, err)
	require.True(t, ended)
	_, err = s.CreateMaintenanceWindow(ctx, w0(), 2, ann("deploys"), nil)
	require.NoError(t, err)
}

func TestCreateMaintenanceWindowMaxActiveConcurrent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	createWindow(t, s, w0(), nil)
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := range errs {
		wg.Go(func() {
			_, errs[i] = s.CreateMaintenanceWindow(ctx, w0(), 2, ann("deploys"), nil)
		})
	}
	wg.Wait()
	ok, tooMany := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case err == store.ErrTooManyWindows:
			tooMany++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	require.Equal(t, 1, ok)
	require.Equal(t, 4, tooMany)
	act, err := s.ActiveMaintenanceWindows(ctx, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, act, 2)
}

func TestCreateMaintenanceWindowFenced(t *testing.T) {
	s := newStore(t)
	_, err := s.CreateMaintenanceWindow(context.Background(), w0(), 50, ann("deploys"),
		&store.Fence{Holder: "x", Epoch: 99})
	require.ErrorIs(t, err, store.ErrNotLeader)
	require.Equal(t, 0, countWindows(t, s))
	require.Empty(t, windowOutbox(t, s))
}

func TestChangeMaintenanceWindowEnd(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := createWindow(t, s, w0(), nil)

	var sawOld, sawCur store.MaintenanceWindow
	announce := func(old, cur store.MaintenanceWindow) store.WindowAnnouncement {
		sawOld, sawCur = old, cur
		return store.WindowAnnouncement{Channels: []string{"deploys"}, Notification: alert.Notification{
			Event: alert.EventMaintenance, At: t0.Add(5 * time.Minute),
			Maintenance: &alert.MaintenanceInfo{ID: cur.ID, Phase: "extended", EndsAt: cur.EndsAt}}}
	}
	cur, err := s.ChangeMaintenanceWindowEnd(ctx, w.ID, t0.Add(time.Hour), "jenkins", t0.Add(5*time.Minute), announce, nil)
	require.NoError(t, err)
	require.True(t, cur.EndsAt.Equal(t0.Add(time.Hour)))
	require.True(t, sawOld.EndsAt.Equal(t0.Add(30*time.Minute)))
	require.True(t, sawCur.EndsAt.Equal(t0.Add(time.Hour)))
	rows := windowOutbox(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "extended", rows[0].Payload.Maintenance.Phase)

	require.Equal(t, 1, countAudit(t, s, "maintenance.window.extend"))
	for _, e := range windowAudit(t, s) {
		if e.Action != "maintenance.window.extend" {
			continue
		}
		require.Equal(t, "jenkins", e.Actor)
		var d struct{ From, To time.Time }
		require.NoError(t, json.Unmarshal(e.Detail, &d))
		require.True(t, d.From.Equal(t0.Add(30*time.Minute)))
		require.True(t, d.To.Equal(t0.Add(time.Hour)))
	}

	_, err = s.ChangeMaintenanceWindowEnd(ctx, w.ID, t0.Add(3*time.Hour), "jenkins", t0.Add(2*time.Hour), announce, nil)
	require.ErrorIs(t, err, store.ErrWindowEnded)

	_, ended, err := s.EndMaintenanceWindow(ctx, w.ID, "jenkins", t0.Add(10*time.Minute), store.WindowEndHooks{}, nil)
	require.NoError(t, err)
	require.True(t, ended)
	_, err = s.ChangeMaintenanceWindowEnd(ctx, w.ID, t0.Add(time.Hour), "jenkins", t0.Add(11*time.Minute), announce, nil)
	require.ErrorIs(t, err, store.ErrWindowEnded)

	_, err = s.ChangeMaintenanceWindowEnd(ctx, 999, t0.Add(time.Hour), "jenkins", t0.Add(11*time.Minute), announce, nil)
	require.ErrorIs(t, err, store.ErrWindowNotFound)
	require.Equal(t, 1, countAudit(t, s, "maintenance.window.extend"))
}

// windowIncidents opens a (t0-1m), b (t0+1m, resolved at t0+4m), c (t0+2m,
// open) and d (t0+3m, not covered), and returns b and c.
func windowIncidents(t *testing.T, s *store.Store) (b, c *store.Incident) {
	t.Helper()
	for _, n := range []string{"a", "b", "c", "d"} {
		syncOne(t, s, n, t0.Add(-time.Hour))
	}
	apply(t, s, openEv("a", t0.Add(-time.Minute), check.StatusDown, "hook"))
	b = apply(t, s, openEv("b", t0.Add(time.Minute), check.StatusDown, "hook"))
	c = apply(t, s, openEv("c", t0.Add(2*time.Minute), check.StatusDown, "hook"))
	apply(t, s, openEv("d", t0.Add(3*time.Minute), check.StatusDown, "hook"))
	_, err := s.ApplyEvaluation(context.Background(), store.Evaluation{Subject: subject("b"), At: t0.Add(4 * time.Minute),
		Action: eval.Action{Kind: eval.ActResolve}})
	require.NoError(t, err)
	return b, c
}

func TestEndMaintenanceWindowCountsIncidents(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	b, c := windowIncidents(t, s)
	w := createWindow(t, s, w0(), nil)
	e := &endAnn{covered: []string{"a", "b", "c"}, chs: []string{"deploys"}}

	got, ended, err := s.EndMaintenanceWindow(ctx, w.ID, "jenkins", t0.Add(10*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.True(t, ended)
	require.NotNil(t, got.EndedAt)
	require.True(t, got.EndedAt.Equal(t0.Add(10*time.Minute)))
	require.Equal(t, "jenkins", got.EndedBy)
	require.False(t, got.Expired)
	require.False(t, got.ActiveAt(t0.Add(10*time.Minute)))

	require.EqualValues(t, 1, e.calls.Load())
	require.Len(t, e.incs, 2)
	require.Equal(t, store.WindowIncident{ID: b.ID, Check: "b", OpenedAt: t0.Add(time.Minute), Open: false}, e.incs[0])
	require.Equal(t, store.WindowIncident{ID: c.ID, Check: "c", OpenedAt: t0.Add(2 * time.Minute), Open: true}, e.incs[1])

	rows := windowOutbox(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, "ended", rows[0].Payload.Maintenance.Phase)
	require.Equal(t, "deploys", rows[0].Channel)
	require.Equal(t, 1, countAudit(t, s, "maintenance.window.end"))
	for _, a := range windowAudit(t, s) {
		if a.Action == "maintenance.window.end" {
			require.Equal(t, "jenkins", a.Actor)
			require.JSONEq(t, `{"expired":false}`, string(a.Detail))
		}
	}
}

func TestEndMaintenanceWindowIdempotent(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := createWindow(t, s, w0(), nil)
	e := &endAnn{covered: []string{"a"}, chs: []string{"deploys"}}
	_, ended, err := s.EndMaintenanceWindow(ctx, w.ID, "jenkins", t0.Add(10*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.True(t, ended)
	require.EqualValues(t, 1, e.calls.Load())

	got, ended, err := s.EndMaintenanceWindow(ctx, w.ID, "alice", t0.Add(11*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.False(t, ended)
	require.True(t, got.EndedAt.Equal(t0.Add(10*time.Minute)))
	require.Equal(t, "jenkins", got.EndedBy)
	require.Len(t, windowOutbox(t, s), 1)
	require.Equal(t, 1, countAudit(t, s, "maintenance.window.end"))
	require.EqualValues(t, 1, e.calls.Load())

	// Past its end but not swept yet: no change either.
	w2 := createWindow(t, s, w0(), nil)
	got, ended, err = s.EndMaintenanceWindow(ctx, w2.ID, "jenkins", t0.Add(31*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.False(t, ended)
	require.Nil(t, got.EndedAt)
	require.EqualValues(t, 1, e.calls.Load())

	_, _, err = s.EndMaintenanceWindow(ctx, 999, "jenkins", t0, e.hooks(), nil)
	require.ErrorIs(t, err, store.ErrWindowNotFound)
}

func TestEndMaintenanceWindowFenced(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := createWindow(t, s, w0(), nil)
	e := &endAnn{chs: []string{"deploys"}}
	_, _, err := s.EndMaintenanceWindow(ctx, w.ID, "jenkins", t0.Add(time.Minute), e.hooks(), &store.Fence{Holder: "x", Epoch: 99})
	require.ErrorIs(t, err, store.ErrNotLeader)
	got, err := s.MaintenanceWindowByID(ctx, w.ID)
	require.NoError(t, err)
	require.Nil(t, got.EndedAt)
	require.Empty(t, windowOutbox(t, s))
}

func TestExpireMaintenanceWindowsOnce(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a := createWindow(t, s, w0(), nil)
	bw := w0()
	bw.EndsAt = t0.Add(2 * time.Hour)
	createWindow(t, s, bw, nil)
	e := &endAnn{chs: []string{"deploys"}}

	got, err := s.ExpireMaintenanceWindows(ctx, t0.Add(31*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, a.ID, got[0].ID)
	require.True(t, got[0].Expired)
	require.NotNil(t, got[0].EndedAt)
	require.True(t, got[0].EndedAt.Equal(a.EndsAt))
	require.Equal(t, "", got[0].EndedBy)
	rows := windowOutbox(t, s)
	require.Len(t, rows, 1)
	require.Equal(t, a.ID, rows[0].Window)
	require.True(t, rows[0].Payload.Maintenance.Expired)

	stored, err := s.MaintenanceWindowByID(ctx, a.ID)
	require.NoError(t, err)
	require.Equal(t, got[0], stored)

	got, err = s.ExpireMaintenanceWindows(ctx, t0.Add(32*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.Empty(t, got)
	require.Len(t, windowOutbox(t, s), 1)

	require.Equal(t, 1, countAudit(t, s, "maintenance.window.end"))
	for _, en := range windowAudit(t, s) {
		if en.Action == "maintenance.window.end" {
			require.Equal(t, "expiry", en.Actor)
			require.JSONEq(t, `{"expired":true}`, string(en.Detail))
		}
	}
}

func TestExpireMaintenanceWindowsCountsIncidents(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	b, c := windowIncidents(t, s)
	short := w0()
	short.EndsAt = t0.Add(90 * time.Second) // covers b's open, not c's
	createWindow(t, s, short, nil)
	e := &endAnn{covered: []string{"a", "b", "c"}, chs: []string{"deploys"}}
	_, err := s.ExpireMaintenanceWindows(ctx, t0.Add(10*time.Minute), e.hooks(), nil)
	require.NoError(t, err)
	require.Len(t, e.incs, 1)
	require.Equal(t, b.ID, e.incs[0].ID)
	require.NotEqual(t, c.ID, e.incs[0].ID)
}

func TestExpireMaintenanceWindowsConcurrent(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s1 := openStore(t, url)
	require.NoError(t, s1.Migrate(ctx))
	s2 := openStore(t, url)
	for range 5 {
		createWindow(t, s1, w0(), nil)
	}
	e := &endAnn{chs: []string{"deploys"}}
	var wg sync.WaitGroup
	var r1, r2 []store.MaintenanceWindow
	var err1, err2 error
	wg.Go(func() { r1, err1 = s1.ExpireMaintenanceWindows(ctx, t0.Add(time.Hour), e.hooks(), nil) })
	wg.Go(func() { r2, err2 = s2.ExpireMaintenanceWindows(ctx, t0.Add(time.Hour), e.hooks(), nil) })
	wg.Wait()
	require.NoError(t, err1)
	require.NoError(t, err2)
	ids := map[int64]bool{}
	for _, w := range append(r1, r2...) {
		require.False(t, ids[w.ID], "window %d expired twice", w.ID)
		ids[w.ID] = true
	}
	require.Len(t, ids, 5)
	require.Len(t, windowOutbox(t, s1), 5)
}

func TestExpireMaintenanceWindowsFenced(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	w := createWindow(t, s, w0(), nil)
	e := &endAnn{chs: []string{"deploys"}}
	_, err := s.ExpireMaintenanceWindows(ctx, t0.Add(time.Hour), e.hooks(), &store.Fence{Holder: "x", Epoch: 99})
	require.ErrorIs(t, err, store.ErrNotLeader)
	got, err := s.MaintenanceWindowByID(ctx, w.ID)
	require.NoError(t, err)
	require.Nil(t, got.EndedAt)
	require.Empty(t, windowOutbox(t, s))
}

func TestActiveMaintenanceWindowsExcludesEndedAndExpired(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	ended := createWindow(t, s, w0(), nil)
	_, ok, err := s.EndMaintenanceWindow(ctx, ended.ID, "alice", t0.Add(time.Minute), store.WindowEndHooks{}, nil)
	require.NoError(t, err)
	require.True(t, ok)
	short := w0()
	short.EndsAt = t0.Add(5 * time.Minute)
	createWindow(t, s, short, nil)
	long := w0()
	long.EndsAt = t0.Add(time.Hour)
	live := createWindow(t, s, long, nil)

	act, err := s.ActiveMaintenanceWindows(ctx, t0.Add(6*time.Minute))
	require.NoError(t, err)
	require.Len(t, act, 1)
	require.Equal(t, live.ID, act[0].ID)

	// The list still shows all three (newest first).
	list, err := s.ListMaintenanceWindows(ctx, t0, t0.Add(6*time.Minute), 200)
	require.NoError(t, err)
	require.Len(t, list, 3)
	require.Equal(t, live.ID, list[0].ID)
	list, err = s.ListMaintenanceWindows(ctx, t0.Add(2*time.Minute), t0.Add(6*time.Minute), 1)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, live.ID, list[0].ID)
}

func TestListMaintenanceWindowsListsActiveFirst(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	long := w0()
	long.EndsAt = t0.Add(24 * time.Hour)
	active := createWindow(t, s, long, nil)
	newer := createWindow(t, s, w0(), nil)
	_, ok, err := s.EndMaintenanceWindow(ctx, newer.ID, "jenkins", t0.Add(time.Minute), store.WindowEndHooks{}, nil)
	require.NoError(t, err)
	require.True(t, ok)
	expired := w0()
	expired.EndsAt = t0.Add(2 * time.Minute)
	createWindow(t, s, expired, nil)

	now := t0.Add(time.Hour)
	list, err := s.ListMaintenanceWindows(ctx, t0, now, 1)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, active.ID, list[0].ID, "an older active window is listed before newer ended ones")

	list, err = s.ListMaintenanceWindows(ctx, t0, now, 10)
	require.NoError(t, err)
	require.Len(t, list, 3)
	require.Equal(t, active.ID, list[0].ID)
	require.Greater(t, list[1].ID, list[2].ID, "then the rest, newest first")
}
