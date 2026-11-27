package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	neturl "net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// singleConnStore is newStore on a pool of one connection, so every
// statement (the sync and the stats reads) runs on the same backend and
// pg_stat_force_next_flush flushes the sync's own counters.
func singleConnStore(t *testing.T) *store.Store {
	t.Helper()
	u, err := neturl.Parse(testutil.NewDB(t))
	require.NoError(t, err)
	q := u.Query()
	q.Set("pool_max_conns", "1")
	u.RawQuery = q.Encode()
	s := openStore(t, u.String())
	require.NoError(t, s.Migrate(context.Background()))
	return s
}

// tupWrites is the checks table's n_tup_ins + n_tup_upd + n_tup_del and its
// n_tup_upd, after flushing this backend's pending statistics.
func tupWrites(t *testing.T, s *store.Store) (all, upd int64) {
	t.Helper()
	ctx := context.Background()
	// The flush runs when the backend goes idle after this statement,
	// before it answers the next one.
	_, err := s.Pool().Exec(ctx, `SELECT pg_stat_force_next_flush()`)
	require.NoError(t, err)
	var ins, del int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT n_tup_ins, n_tup_upd, n_tup_del FROM pg_stat_user_tables
		WHERE relname = 'checks'`).Scan(&ins, &upd, &del))
	return ins + upd + del, upd
}

// rowVersions is every checks row's xmin and whether its xmax is set (an
// update or a row lock sets it).
func rowVersions(t *testing.T, s *store.Store) (xmin map[string]string, locked int) {
	t.Helper()
	rs, err := s.Pool().Query(context.Background(), `SELECT name, xmin::text, xmax::text <> '0' FROM checks`)
	require.NoError(t, err)
	defer rs.Close()
	xmin = map[string]string{}
	for rs.Next() {
		var n, x string
		var l bool
		require.NoError(t, rs.Scan(&n, &x, &l))
		xmin[n] = x
		if l {
			locked++
		}
	}
	require.NoError(t, rs.Err())
	return xmin, locked
}

func manyRows(n int) []store.AgentCheckRow {
	rows := make([]store.AgentCheckRow, n)
	for i := range rows {
		name := fmt.Sprintf("app-01:container:svc-%04d", i)
		rows[i] = store.AgentCheckRow{Name: name, Type: "container", Env: "prod", Severity: "critical",
			Spec: json.RawMessage(fmt.Sprintf(`{"source":"discovered","kind":"container","identity":"shop/svc-%04d",`+
				`"spec":{"name":%q,"type":"container","tags":{"host":"app-01","team":"shop"},"interval":"60s"}}`, i, name))}
	}
	return rows
}

func TestSyncAgentChecksUnchangedWritesNothing(t *testing.T) {
	ctx := context.Background()
	s := singleConnStore(t)
	enroll(t, s, "aaaaaa1", "app-01", "ka")
	rows := manyRows(1500)

	r1, err := s.SyncAgentChecks(ctx, "aaaaaa1", rows, t0)
	require.NoError(t, err)
	require.Len(t, r1.IDs, 1500)
	require.Empty(t, r1.Retired)
	base, _ := tupWrites(t, s)
	xmin0, locked := rowVersions(t, s)
	require.Zero(t, locked)

	// The same 1500 checks again: no row written, none even locked.
	r2, err := s.SyncAgentChecks(ctx, "aaaaaa1", rows, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, r1.IDs, r2.IDs)
	require.Empty(t, r2.Retired)
	w, _ := tupWrites(t, s)
	require.Equal(t, base, w, "an unchanged sync wrote rows")
	xmin1, locked := rowVersions(t, s)
	require.Equal(t, xmin0, xmin1)
	require.Zero(t, locked, "an unchanged sync locked rows")
	var updated time.Time
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT max(updated_at) FROM checks`).Scan(&updated))
	require.True(t, updated.Equal(t0), updated)

	// The same spec with its keys in another order is the same jsonb.
	reordered := append([]store.AgentCheckRow(nil), rows...)
	reordered[7].Spec = json.RawMessage(`{"spec":{"interval":"60s","tags":{"team":"shop","host":"app-01"},` +
		`"type":"container","name":"app-01:container:svc-0007"},"identity":"shop/svc-0007","kind":"container","source":"discovered"}`)
	_, err = s.SyncAgentChecks(ctx, "aaaaaa1", reordered, t0.Add(2*time.Minute))
	require.NoError(t, err)
	w, _ = tupWrites(t, s)
	require.Equal(t, base, w)

	// One changed check: one write.
	changed := append([]store.AgentCheckRow(nil), rows...)
	changed[42].Severity = "warning"
	_, beforeUpd := tupWrites(t, s)
	r3, err := s.SyncAgentChecks(ctx, "aaaaaa1", changed, t0.Add(3*time.Minute))
	require.NoError(t, err)
	require.Equal(t, r1.IDs, r3.IDs)
	w, upd := tupWrites(t, s)
	require.Equal(t, base+1, w)
	require.Equal(t, beforeUpd+1, upd)
	xmin2, _ := rowVersions(t, s)
	var diff []string
	for n, x := range xmin2 {
		if xmin0[n] != x {
			diff = append(diff, n)
		}
	}
	require.Equal(t, []string{"app-01:container:svc-0042"}, diff)
	var sev string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT severity, updated_at FROM checks WHERE name = 'app-01:container:svc-0042'`).
		Scan(&sev, &updated))
	require.Equal(t, "warning", sev)
	require.True(t, updated.Equal(t0.Add(3*time.Minute)), updated)

	// One check gone: one write (its retirement); back again: one write.
	base = w
	r4, err := s.SyncAgentChecks(ctx, "aaaaaa1", changed[1:], t0.Add(4*time.Minute))
	require.NoError(t, err)
	require.Equal(t, []string{"app-01:container:svc-0000"}, r4.Retired)
	w, _ = tupWrites(t, s)
	require.Equal(t, base+1, w)
	r5, err := s.SyncAgentChecks(ctx, "aaaaaa1", changed, t0.Add(5*time.Minute))
	require.NoError(t, err)
	require.Equal(t, r1.IDs, r5.IDs)
	require.Empty(t, r5.Retired)
	w, _ = tupWrites(t, s)
	require.Equal(t, base+2, w)
	var retired *time.Time
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT retired_at FROM checks WHERE name = 'app-01:container:svc-0000'`).Scan(&retired))
	require.Nil(t, retired)
}

func TestSyncAgentChecksMixedAndDuplicates(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "a", "ka")
	enroll(t, s, "bbbbbb1", "b", "kb")
	r1, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("a:1"), arow("a:2"), arow("a:3")}, t0)
	require.NoError(t, err)
	_, err = s.SyncAgentChecks(ctx, "bbbbbb1", []store.AgentCheckRow{arow("b:1")}, t0)
	require.NoError(t, err)

	// Unchanged, changed, new and a name listed twice (the last row wins)
	// in one sync; a:3 is retired.
	a2 := arow("a:2")
	a2.Env = "staging"
	first, last := arow("a:4"), arow("a:4")
	first.Severity, last.Severity = "warning", "info"
	r2, err := s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("a:1"), a2, first, last}, t0.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, r1.IDs["a:1"], r2.IDs["a:1"])
	require.Equal(t, r1.IDs["a:2"], r2.IDs["a:2"])
	require.NotZero(t, r2.IDs["a:4"])
	require.Len(t, r2.IDs, 3)
	require.Equal(t, []string{"a:3"}, r2.Retired)
	var env, sev string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT env FROM checks WHERE name = 'a:2'`).Scan(&env))
	require.Equal(t, "staging", env)
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT severity FROM checks WHERE name = 'a:4'`).Scan(&sev))
	require.Equal(t, "info", sev)

	// Another agent's live check, even unchanged, is a conflict and
	// nothing is written.
	_, err = s.SyncAgentChecks(ctx, "aaaaaa1", []store.AgentCheckRow{arow("a:1"), arow("b:1")}, t0.Add(2*time.Minute))
	require.ErrorContains(t, err, "belongs to agent bbbbbb1")
	ids, err := s.AgentCheckIDs(ctx)
	require.NoError(t, err)
	require.Contains(t, ids, "a:2")
	require.Equal(t, "bbbbbb1", ids["b:1"].AgentID)

	// No rows retires everything the agent has.
	r3, err := s.SyncAgentChecks(ctx, "aaaaaa1", nil, t0.Add(3*time.Minute))
	require.NoError(t, err)
	require.Equal(t, []string{"a:1", "a:2", "a:4"}, r3.Retired)
	require.Empty(t, r3.IDs)
}
