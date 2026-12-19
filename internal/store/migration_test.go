package store_test

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// partitionsOf lists the partitions of parent, sorted by name.
func partitionsOf(t *testing.T, s *store.Store, parent string) []string {
	t.Helper()
	rows, err := s.Pool().Query(context.Background(),
		`SELECT c.relname FROM pg_inherits i
		   JOIN pg_class c ON c.oid = i.inhrelid
		   JOIN pg_class p ON p.oid = i.inhparent
		  WHERE p.relname = $1 ORDER BY c.relname`, parent)
	require.NoError(t, err)
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	return names
}

// columnsOf returns, for parent and each of its partitions, the subset of
// cols that exist there as nullable smallints, in the order of cols.
func columnsOf(t *testing.T, s *store.Store, parent string, cols ...string) map[string][]string {
	t.Helper()
	ctx := context.Background()
	tables := append([]string{parent}, partitionsOf(t, s, parent)...)
	out := make(map[string][]string, len(tables))
	for _, tbl := range tables {
		rows, err := s.Pool().Query(ctx,
			`SELECT column_name FROM information_schema.columns
			  WHERE table_schema = current_schema() AND table_name = $1
			    AND column_name = ANY($2) AND data_type = 'smallint' AND is_nullable = 'YES'`,
			tbl, cols)
		require.NoError(t, err)
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		order := make(map[string]int, len(cols))
		for i, c := range cols {
			order[c] = i
		}
		sort.Slice(found, func(i, j int) bool { return order[found[i]] < order[found[j]] })
		if found == nil {
			found = []string{}
		}
		out[tbl] = found
	}
	return out
}

func requireAllHave(t *testing.T, got map[string][]string, want []string) {
	t.Helper()
	require.NotEmpty(t, got)
	for tbl, cols := range got {
		require.Equal(t, want, cols, "table %s", tbl)
	}
}

// latestMigration is the version of the newest migration.
const latestMigration = 23

func appliedVersion(t *testing.T, s *store.Store) int64 {
	t.Helper()
	var v int64
	require.NoError(t, s.Pool().QueryRow(context.Background(),
		`SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&v))
	return v
}

func TestMigration00009AddsColumnsToEveryPartition(t *testing.T) {
	for _, img := range []string{"postgres:16-alpine", "postgres:17-alpine"} {
		t.Run(img, func(t *testing.T) {
			ctx := context.Background()
			s := openStore(t, testutil.NewDBImage(t, img))
			require.NoError(t, store.MigrateTo(ctx, s, 8))

			now := time.Date(2026, 11, 10, 12, 30, 0, 0, time.UTC)
			require.NoError(t, store.EnsurePartitions(ctx, s, now))
			ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
			before := partitionsOf(t, s, "results")
			require.Subset(t, before, []string{"results_p20261109", "results_p20261110", "results_p20261111", "results_p20261112"})
			hourlyBefore := partitionsOf(t, s, "results_hourly")
			require.Subset(t, hourlyBefore, []string{"results_hourly_p202611", "results_hourly_p202612"})

			// The pre-upgrade insert shape.
			_, err := s.Pool().Exec(ctx, `INSERT INTO results (time, check_id, status, latency_ms) VALUES ($1, 1, 1, 5)`, now)
			require.NoError(t, err)

			require.NoError(t, store.MigrateTo(ctx, s, 9))
			require.EqualValues(t, 9, appliedVersion(t, s))

			got := columnsOf(t, s, "results", "value", "value2")
			requireAllHave(t, got, []string{"value", "value2"})
			for _, p := range before {
				require.Contains(t, got, p)
			}
			gotHourly := columnsOf(t, s, "results_hourly", "max_value", "max_value2")
			requireAllHave(t, gotHourly, []string{"max_value", "max_value2"})
			for _, p := range hourlyBefore {
				require.Contains(t, gotHourly, p)
			}

			// Partitions created after the upgrade get the columns too.
			require.NoError(t, s.Maintain(ctx, now.AddDate(0, 0, 5), ret))
			got = columnsOf(t, s, "results", "value", "value2")
			requireAllHave(t, got, []string{"value", "value2"})
			require.Contains(t, got, "results_p20261117")
			requireAllHave(t, columnsOf(t, s, "results_hourly", "max_value", "max_value2"), []string{"max_value", "max_value2"})

			// The pre-upgrade row has no values.
			var v, v2 *int16
			require.NoError(t, s.Pool().QueryRow(ctx, `SELECT value, value2 FROM results WHERE time = $1`, now).Scan(&v, &v2))
			require.Nil(t, v)
			require.Nil(t, v2)

			// Down removes the columns everywhere.
			require.NoError(t, store.MigrateDownTo(ctx, s, 8))
			require.EqualValues(t, 8, appliedVersion(t, s))
			requireAllHave(t, columnsOf(t, s, "results", "value", "value2"), []string{})
			requireAllHave(t, columnsOf(t, s, "results_hourly", "max_value", "max_value2"), []string{})

			// And Up again restores them (round trip).
			require.NoError(t, store.MigrateTo(ctx, s, 9))
			require.EqualValues(t, 9, appliedVersion(t, s))
			requireAllHave(t, columnsOf(t, s, "results", "value", "value2"), []string{"value", "value2"})
			requireAllHave(t, columnsOf(t, s, "results_hourly", "max_value", "max_value2"), []string{"max_value", "max_value2"})
		})
	}
}

func TestMigration00009LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 8))
	require.NoError(t, store.EnsurePartitions(ctx, s, time.Now()))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE results IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.ErrorContains(t, err, "another session holds it")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 8, appliedVersion(t, s))

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, store.MigrateTo(ctx, s, 9))
	require.EqualValues(t, 9, appliedVersion(t, s))
}

func TestMigration00009OldInsertStillWorks(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	now := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	require.NoError(t, s.Maintain(ctx, now, store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}))

	// The insert of a binary from before this migration.
	_, err := s.Pool().Exec(ctx,
		`INSERT INTO results (time, check_id, status, latency_ms, message, detail) VALUES ($1, 1, 3, 5, 'boom', NULL)`, now)
	require.NoError(t, err)
	var v, v2 *int16
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT value, value2 FROM results WHERE time = $1`, now).Scan(&v, &v2))
	require.Nil(t, v)
	require.Nil(t, v2)
}

// requireConstraint asserts that err is a check violation of constraint name.
func requireConstraint(t *testing.T, err error, name string) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "23514", pgErr.Code, pgErr.Message)
	require.Equal(t, name, pgErr.ConstraintName)
}

func TestMigration00010(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "a"))
	var gid int64
	require.NoError(t, s.Pool().QueryRow(ctx, `INSERT INTO alert_groups (kind, check_type, level, channels, opened_at,
		last_member_at) VALUES ('storm', 'http', 3, '{}', $1, $1) RETURNING id`, t0).Scan(&gid))

	insertChain := func(incident, group *int64, pausedAt *time.Time, reason *string) error {
		_, err := s.Pool().Exec(ctx, `INSERT INTO escalation_chains (incident_id, group_id, escalation, started_at,
			next_due_at, paused_at, pause_reason) VALUES ($1, $2, 'e', $3, $3, $4, $5)`, incident, group, t0, pausedAt, reason)
		return err
	}
	requireConstraint(t, insertChain(&inc.ID, &gid, nil, nil), "escalation_chains_one_owner")
	requireConstraint(t, insertChain(nil, nil, nil, nil), "escalation_chains_one_owner")
	requireConstraint(t, insertChain(&inc.ID, nil, new(t0), nil), "escalation_chains_paused")
	require.NoError(t, insertChain(&inc.ID, nil, new(t0), new("level")))
	require.NoError(t, insertChain(nil, &gid, nil, nil))

	_, err := s.Pool().Exec(ctx, `INSERT INTO incident_events (incident_id, at, kind, level, message, actor)
		VALUES ($1, $2, 'escalation', 3, 'step 1 of e: pager', '')`, inc.ID, t0)
	require.NoError(t, err)
	for _, kind := range []string{"escalation", "oncall"} {
		_, err := s.CreateUIObject(ctx, store.UIObject{Kind: kind, Name: "x", Spec: "name: x", CreatedBy: "alice", CreatedAt: t0}, nil)
		require.NoError(t, err, kind)
	}
	_, err = s.Pool().Exec(ctx, `INSERT INTO oncall_overrides (rotation, channel, starts_at, ends_at, created_by, created_at)
		VALUES ('sre', 'pager', $1, $1, 'alice', $1)`, t0)
	requireConstraint(t, err, "oncall_overrides_check")
	var esc []string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT escalations FROM incidents WHERE id = $1`, inc.ID).Scan(&esc))
	require.Empty(t, esc)
}

func TestMigration00010DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "a")) // a pending "opened" row
	cancelled := insertOutboxRow(t, s, inc.ID, 0, "pager-a", "escalation", "cancelled")
	pendingEsc := insertOutboxRow(t, s, inc.ID, 0, "pager-b", "escalation", "pending")
	var opened int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE event = 'opened'`).Scan(&opened))

	require.NoError(t, store.MigrateDownTo(ctx, s, 9))
	require.EqualValues(t, 9, appliedVersion(t, s))
	st, _ := outboxRowState(t, s, cancelled)
	require.Equal(t, "failed", st)
	st, lastErr := outboxRowState(t, s, pendingEsc)
	require.Equal(t, "failed", st)
	require.Equal(t, "downgraded", lastErr)
	st, _ = outboxRowState(t, s, opened)
	require.Equal(t, "pending", st)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}

func TestMigration00010LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 9))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE incidents IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 9, appliedVersion(t, s))

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}

// requireFK asserts that err is a foreign key violation of constraint name.
func requireFK(t *testing.T, err error, name string) {
	t.Helper()
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "23503", pgErr.Code, pgErr.Message)
	require.Equal(t, name, pgErr.ConstraintName)
}

func TestMigration00011(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "a"))
	w := createWindow(t, s, w0(), nil)

	insert := func(incident, window *int64) error {
		_, err := s.Pool().Exec(ctx, `INSERT INTO outbox (incident_id, maintenance_window_id, channel, event, payload,
			next_attempt_at, created_at) VALUES ($1, $2, 'c', 'maintenance', '{}', $3, $3)`, incident, window, t0)
		return err
	}
	requireConstraint(t, insert(&inc.ID, &w.ID), "outbox_one_owner")
	requireConstraint(t, insert(nil, nil), "outbox_one_owner")
	require.NoError(t, insert(nil, &w.ID))
	requireFK(t, insert(nil, new(int64(w.ID+1000))), "outbox_maintenance_window_fk")

	insertWindow := func(ends time.Time, source string, expired bool) error {
		_, err := s.Pool().Exec(ctx, `INSERT INTO maintenance_windows (targets, starts_at, ends_at, created_by, source,
			created_at, expired) VALUES ('[]', $1, $2, 'x', $3, $1, $4)`, t0, ends, source, expired)
		return err
	}
	requireConstraint(t, insertWindow(t0, "api", false), "maintenance_windows_check")
	requireConstraint(t, insertWindow(t0.Add(time.Minute), "x", false), "maintenance_windows_source_check")
	requireConstraint(t, insertWindow(t0.Add(time.Minute), "ui", true), "maintenance_windows_expired")
	require.NoError(t, insertWindow(t0.Add(time.Minute), "ui", false))
}

func TestMigration00011DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "a"))
	createWindow(t, s, w0(), ann("deploys"))
	var incRow int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE incident_id = $1`, inc.ID).Scan(&incRow))
	require.Len(t, windowOutbox(t, s), 1)

	require.NoError(t, store.MigrateDownTo(ctx, s, 10))
	require.EqualValues(t, 10, appliedVersion(t, s))
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM outbox`).Scan(&n))
	require.Equal(t, 1, n)
	st, _ := outboxRowState(t, s, incRow)
	require.Equal(t, "pending", st)
	var reg *string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT to_regclass('maintenance_windows')::text`).Scan(&reg))
	require.Nil(t, reg)
	// The restored owner constraint holds for new rows.
	_, err := s.Pool().Exec(ctx, `INSERT INTO outbox (channel, event, payload, next_attempt_at, created_at)
		VALUES ('c', 'opened', '{}', $1, $1)`, t0)
	requireConstraint(t, err, "outbox_one_owner")

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}

func TestMigration00011LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 10))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE outbox IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 10, appliedVersion(t, s))

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}

func TestMigration00012(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, testutil.NewDB(t))
	require.NoError(t, store.MigrateTo(ctx, s, 11))
	_, err := s.Pool().Exec(ctx, `INSERT INTO agents (id, hostname, display_host, token_name, enrolled_at)
		VALUES ('aaaaaa1', 'a', 'a', 'tok', $1)`, t0)
	require.NoError(t, err)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	var since, now time.Time
	var upgrade, requested []byte
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT version_since, upgrade, upgrade_requested, now() FROM agents WHERE id = 'aaaaaa1'`).
		Scan(&since, &upgrade, &requested, &now))
	require.WithinDuration(t, now, since, time.Minute)
	require.Nil(t, upgrade)
	require.Nil(t, requested)
	a, err := s.AgentByID(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Nil(t, a.Upgrade)
	require.Nil(t, a.UpgradeRequested)
}

func TestMigration00012DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "a", "ka")
	require.NoError(t, s.SetUpgradeRequest(ctx, "aaaaaa1", store.UpgradeRequest{Version: "0.8.1", At: t0, Attempt: 1}))
	cols := func() []string {
		t.Helper()
		rows, err := s.Pool().Query(ctx, `SELECT column_name FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = 'agents'
			  AND column_name IN ('version_since', 'upgrade', 'upgrade_requested') ORDER BY column_name`)
		require.NoError(t, err)
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		return out
	}
	require.Equal(t, []string{"upgrade", "upgrade_requested", "version_since"}, cols())

	require.NoError(t, store.MigrateDownTo(ctx, s, 11))
	require.EqualValues(t, 11, appliedVersion(t, s))
	require.Empty(t, cols())
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM agents WHERE id = 'aaaaaa1'`).Scan(&n))
	require.Equal(t, 1, n)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.Equal(t, []string{"upgrade", "upgrade_requested", "version_since"}, cols())
	a, err := s.AgentByID(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Nil(t, a.UpgradeRequested)
}

// vulnTables are the tables migration 00013 creates.
var vulnTables = []string{"agent_packages", "vuln_feeds", "vuln_osv_entries", "vuln_ubuntu", "vuln_cves",
	"vuln_nvd_cpes", "vuln_kev", "vuln_epss", "vuln_matches", "vuln_agent_scope", "vuln_accepts",
	"vuln_match_accepts", "vuln_alerts"}

// existingTables returns which of names exist.
func existingTables(t *testing.T, s *store.Store, names []string) []string {
	t.Helper()
	var out []string
	for _, n := range names {
		var reg *string
		require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT to_regclass($1)::text`, n).Scan(&reg))
		if reg != nil {
			out = append(out, n)
		}
	}
	return out
}

func packagesHashColumn(t *testing.T, s *store.Store) bool {
	t.Helper()
	var n int
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'agents' AND column_name = 'packages_hash'`).Scan(&n))
	return n == 1
}

func TestMigration00013(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, testutil.NewDB(t))
	require.NoError(t, store.MigrateTo(ctx, s, 12))
	_, err := s.Pool().Exec(ctx, `INSERT INTO agents (id, hostname, display_host, token_name, enrolled_at)
		VALUES ('aaaaaa1', 'a', 'a', 'tok', $1)`, t0)
	require.NoError(t, err)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	var hash string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT packages_hash FROM agents WHERE id = 'aaaaaa1'`).Scan(&hash))
	require.Empty(t, hash)
	a, err := s.AgentByID(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Empty(t, a.PackagesHash)
	require.Equal(t, vulnTables, existingTables(t, s, vulnTables))
}

func TestMigration00013DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "a", "ka")
	require.Equal(t, vulnTables, existingTables(t, s, vulnTables))
	require.True(t, packagesHashColumn(t, s))

	require.NoError(t, store.MigrateDownTo(ctx, s, 12))
	require.EqualValues(t, 12, appliedVersion(t, s))
	require.Empty(t, existingTables(t, s, vulnTables))
	require.False(t, packagesHashColumn(t, s))
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM agents WHERE id = 'aaaaaa1'`).Scan(&n))
	require.Equal(t, 1, n)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.Equal(t, vulnTables, existingTables(t, s, vulnTables))
	require.True(t, packagesHashColumn(t, s))
}

// authTables are the tables migration 00017 creates.
var authTables = []string{"users", "user_identities", "user_passwords", "user_totp", "user_recovery_codes",
	"sessions", "auth_pending", "auth_links", "api_tokens"}

// columnExists reports whether table has column.
func columnExists(t *testing.T, s *store.Store, table, column string) bool {
	t.Helper()
	var n int
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`, table, column).Scan(&n))
	return n == 1
}

// auditIndex returns whether audit_log_actor_user exists, is valid, and
// its definition.
func auditIndex(t *testing.T, s *store.Store) (exists, valid bool, def string) {
	t.Helper()
	err := s.Pool().QueryRow(context.Background(), `SELECT i.indisvalid, pg_get_indexdef(i.indexrelid) FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'audit_log_actor_user'`).Scan(&valid, &def)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, ""
	}
	require.NoError(t, err)
	return true, valid, def
}

// Upgrading a 0.10 database: header-era audit rows and node rows keep
// their data and gain the new columns' defaults; the user filter then
// finds the old rows by name.
func TestMigration00017(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, testutil.NewDB(t))
	require.NoError(t, store.MigrateTo(ctx, s, 16))
	exec(t, s, `INSERT INTO audit_log (at, actor, action, target_kind, target, detail)
		VALUES ($1, 'alice', 'incident.ack', 'incident', '1', '{}'), ($1, 'web', 'mute.create', 'check', 'a', '{}')`, t0)
	exec(t, s, `INSERT INTO cluster_nodes (node, holder, addr, version, role, config_ok, last_seen_at)
		VALUES ('a', 'a/1', 'http://a', '0.10.0', 'leader', true, now())`)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.Equal(t, authTables, existingTables(t, s, authTables))
	exists, valid, _ := auditIndex(t, s)
	require.True(t, exists)
	require.True(t, valid)
	rows, err := s.ListAudit(ctx, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, rows, 2)
	for _, r := range rows {
		require.Zero(t, r.ActorUserID)
		require.Empty(t, r.Auth)
	}
	nodes, err := s.ClusterNodes(ctx, time.Hour)
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.Empty(t, nodes[0].AuthHash)

	alice, _, err := s.EnsureHeaderUser(ctx, "alice", authz.RoleAdmin, nil)
	require.NoError(t, err)
	require.NoError(t, s.RecordAudit(ctx, store.AuditEntry{At: t0.Add(time.Hour), Actor: "alice", ActorUserID: alice.ID,
		Auth: "header", Action: "mute.create", TargetKind: "check", Target: "b"}))
	mine, err := s.ListAudit(ctx, store.AuditFilter{UserID: alice.ID, Limit: 10})
	require.NoError(t, err)
	require.Len(t, mine, 2, "the old row by name and the new row by id")

	// The constraints hold.
	_, err = s.Pool().Exec(ctx, `INSERT INTO users (username, origin, role, status, created_at, created_by, created_via,
		updated_at, updated_by) VALUES ('x', 'native', 'root', 'active', now(), 'x', 'x', now(), 'x')`)
	requireConstraint(t, err, "users_role_check")
	_, err = s.Pool().Exec(ctx, `INSERT INTO users (username, origin, role, status, created_at, created_by, created_via,
		updated_at, updated_by) VALUES ('', 'native', 'viewer', 'active', now(), 'x', 'x', now(), 'x')`)
	requireConstraint(t, err, "users_username_check")
	_, err = s.Pool().Exec(ctx, `INSERT INTO api_tokens (name, kind, token_hash, prefix, owner_id, role, created_at,
		created_by, expires_at) VALUES ('x', 'api', '\x00', 'p', $1, 'none', now(), 'x', now())`, alice.ID)
	requireConstraint(t, err, "api_tokens_role_check")
	_, err = s.Pool().Exec(ctx, `INSERT INTO auth_pending (token_hash, kind, expires_at) VALUES ('\x00', 'saml', now())`)
	requireConstraint(t, err, "auth_pending_kind_check")
}

func TestMigration00017DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleAdmin)
	mkSession(t, s, u.ID, "tok")
	require.NoError(t, s.RecordAudit(ctx, store.AuditEntry{At: t0, Actor: "alice", ActorUserID: u.ID, Auth: "session",
		Action: "x"}))
	require.NoError(t, s.TouchClusterNode(ctx, store.ClusterNode{Node: "a", Holder: "a/1", Addr: "http://a",
		Version: "0.11.0", Role: "leader", ConfigOK: true, AuthHash: "h"}))

	require.NoError(t, store.MigrateDownTo(ctx, s, 17))
	require.EqualValues(t, 17, appliedVersion(t, s))
	exists, _, _ := auditIndex(t, s)
	require.False(t, exists)
	require.Equal(t, authTables, existingTables(t, s, authTables))

	require.NoError(t, store.MigrateDownTo(ctx, s, 16))
	require.EqualValues(t, 16, appliedVersion(t, s))
	require.Empty(t, existingTables(t, s, authTables))
	require.False(t, columnExists(t, s, "audit_log", "actor_user_id"))
	require.False(t, columnExists(t, s, "audit_log", "auth"))
	require.False(t, columnExists(t, s, "cluster_nodes", "auth_hash"))
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE actor = 'alice'`).Scan(&n))
	require.Equal(t, 1, n, "audit rows survive the downgrade")
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM cluster_nodes`).Scan(&n))
	require.Equal(t, 1, n)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.Equal(t, authTables, existingTables(t, s, authTables))
	_, valid, _ := auditIndex(t, s)
	require.True(t, valid)
}

func TestMigration00017LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 16))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE audit_log IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 16, appliedVersion(t, s))
	require.Empty(t, existingTables(t, s, authTables), "00017 rolled back as a whole")

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}

// 00018 builds its index outside a transaction (CREATE INDEX CONCURRENTLY
// refuses to run in one), and a rerun after a failed build replaces the
// INVALID index the failure left behind instead of keeping it.
func TestMigration00018ReplacesInvalidIndex(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, testutil.NewDB(t))
	require.NoError(t, store.MigrateTo(ctx, s, 17))
	exists, _, _ := auditIndex(t, s)
	require.False(t, exists)

	// A concurrent build that fails leaves an INVALID index of that name.
	exec(t, s, `INSERT INTO audit_log (at, actor, action) VALUES (now(), 'a', 'x'), (now(), 'a', 'x')`)
	_, err := s.Pool().Exec(ctx, `CREATE UNIQUE INDEX CONCURRENTLY audit_log_actor_user ON audit_log (actor)`)
	require.Error(t, err)
	exists, valid, _ := auditIndex(t, s)
	require.True(t, exists)
	require.False(t, valid)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	exists, valid, def := auditIndex(t, s)
	require.True(t, exists)
	require.True(t, valid)
	require.NotContains(t, def, "UNIQUE")
	require.Contains(t, def, "(actor_user_id, id DESC) WHERE (actor_user_id IS NOT NULL)")

	// Down and up again, outside a transaction both ways.
	require.NoError(t, store.MigrateDownTo(ctx, s, 17))
	exists, _, _ = auditIndex(t, s)
	require.False(t, exists)
	require.NoError(t, s.Migrate(ctx))
	_, valid, _ = auditIndex(t, s)
	require.True(t, valid)
}

// passkeyColumns are the columns migration 00019 adds to existing tables.
var passkeyColumns = [][2]string{{"users", "webauthn_handle"}, {"sessions", "passkey_id"}, {"auth_pending", "data"}}

// requirePasskeySchema asserts that 00019's table and columns exist, or not.
func requirePasskeySchema(t *testing.T, s *store.Store, present bool) {
	t.Helper()
	if present {
		require.Equal(t, []string{"user_passkeys"}, existingTables(t, s, []string{"user_passkeys"}))
	} else {
		require.Empty(t, existingTables(t, s, []string{"user_passkeys"}))
	}
	for _, c := range passkeyColumns {
		require.Equal(t, present, columnExists(t, s, c[0], c[1]), "%s.%s", c[0], c[1])
	}
}

// 00019 on a database with users, sessions and pending rows: they keep
// working, and the new pending kinds and constraints hold.
func TestMigration00019(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, testutil.NewDB(t))
	require.NoError(t, store.MigrateTo(ctx, s, 18))
	requirePasskeySchema(t, s, false)
	u := mkUser(t, s, "alice", authz.RoleAdmin)
	exec(t, s, `INSERT INTO sessions (token_hash, user_id, method, idle_seconds, auth_at, last_seen_at, expires_at)
		VALUES ($1, $2, 'password', 3600, now(), now(), now() + interval '1 hour')`, tokenHash("tok"), u.ID)
	exec(t, s, `INSERT INTO auth_pending (token_hash, kind, expires_at) VALUES ('\x01', 'mfa', now() + interval '1 minute')`)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	requirePasskeySchema(t, s, true)
	sess, _, err := s.SessionByToken(ctx, tokenHash("tok"), false)
	require.NoError(t, err)
	require.Equal(t, u.ID, sess.UserID)
	p, err := s.TakePending(ctx, []byte{1}, store.PendingMFA)
	require.NoError(t, err)
	require.Nil(t, p.Data)
	require.Zero(t, sessionPasskey(t, s, sess.ID))

	_, err = s.Pool().Exec(ctx, `INSERT INTO auth_pending (token_hash, kind, expires_at) VALUES ('\x02', 'passkey_login', now())`)
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `INSERT INTO auth_pending (token_hash, kind, expires_at) VALUES ('\x03', 'webauthn', now())`)
	requireConstraint(t, err, "auth_pending_kind_check")
	_, err = s.Pool().Exec(ctx, `UPDATE users SET webauthn_handle = '\x0102' WHERE id = $1`, u.ID)
	requireConstraint(t, err, "users_webauthn_handle_check")
	_, err = s.Pool().Exec(ctx, `INSERT INTO user_passkeys (user_id, credential_id, public_key, aaguid, backup_eligible,
		backup_state, user_verified, rp_id, name) VALUES ($1, '\x01', '\x01', '\x01', false, false, true, 'h', 'x')`, u.ID)
	requireConstraint(t, err, "user_passkeys_aaguid_check")
	_, err = s.Pool().Exec(ctx, `INSERT INTO user_passkeys (user_id, credential_id, public_key, aaguid, backup_eligible,
		backup_state, user_verified, rp_id, name, sign_count) VALUES ($1, '\x01', '\x01', $2, false, false, true, 'h', 'x',
		4294967296)`, u.ID, make([]byte, 16))
	requireConstraint(t, err, "user_passkeys_sign_count_check")
	_, err = s.Pool().Exec(ctx, `INSERT INTO user_passkeys (user_id, credential_id, public_key, aaguid, backup_eligible,
		backup_state, user_verified, rp_id, name) VALUES ($1, '\x01', '\x01', $2, false, false, true, 'h', '')`,
		u.ID, make([]byte, 16))
	requireConstraint(t, err, "user_passkeys_name_check")
}

// Down drops the passkeys, ends the sessions made with them and removes
// the passkey ceremonies; other sessions and pending rows stay. Up again
// restores the schema.
func TestMigration00019DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	u := mkUser(t, s, "alice", authz.RoleAdmin)
	pk := mkPasskey(t, s, u.ID, "laptop")
	mkSession(t, s, u.ID, "password")
	_, err := s.CreateSession(ctx, store.NewSession{TokenHash: tokenHash("passkey"), UserID: u.ID, Method: "passkey",
		Idle: time.Hour, Absolute: time.Hour, PasskeyID: pk.ID})
	require.NoError(t, err)
	for kind, tok := range map[string]string{store.PendingMFA: "mfa", store.PendingPasskeyLogin: "pl",
		store.PendingPasskeyRegister: "pr", store.PendingPasskeyReauth: "pa"} {
		_, err := s.CreatePending(ctx, store.Pending{TokenHash: tokenHash(tok), Kind: kind, UserID: u.ID,
			Data: []byte(`{"a":1}`)}, time.Minute)
		require.NoError(t, err)
	}

	require.NoError(t, store.MigrateDownTo(ctx, s, 18))
	require.EqualValues(t, 18, appliedVersion(t, s))
	requirePasskeySchema(t, s, false)
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM sessions`).Scan(&n))
	require.Equal(t, 1, n, "only the passkey session ends")
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM auth_pending`).Scan(&n))
	require.Equal(t, 1, n, "only the passkey ceremonies go")
	var kind string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT kind FROM auth_pending`).Scan(&kind))
	require.Equal(t, store.PendingMFA, kind)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	requirePasskeySchema(t, s, true)
	mkPasskey(t, s, u.ID, "laptop")
}

func TestMigration00019LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 18))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE sessions IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 18, appliedVersion(t, s))
	requirePasskeySchema(t, s, false)

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}

func httpColsOf(t *testing.T, s *store.Store, parent string, cols ...string) map[string][]string {
	t.Helper()
	ctx := context.Background()
	tables := append([]string{parent}, partitionsOf(t, s, parent)...)
	out := make(map[string][]string, len(tables))
	for _, tbl := range tables {
		rows, err := s.Pool().Query(ctx,
			`SELECT column_name FROM information_schema.columns
			  WHERE table_schema = current_schema() AND table_name = $1
			    AND column_name = ANY($2) AND data_type IN ('integer', 'bigint') AND is_nullable = 'YES'`,
			tbl, cols)
		require.NoError(t, err)
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		require.NoError(t, err)
		order := make(map[string]int, len(cols))
		for i, c := range cols {
			order[c] = i
		}
		sort.Slice(found, func(i, j int) bool { return order[found[i]] < order[found[j]] })
		if found == nil {
			found = []string{}
		}
		out[tbl] = found
	}
	return out
}

func TestMigration00020AddsHTTPColumnsToEveryPartition(t *testing.T) {
	rawCols := []string{"dns_ms", "connect_ms", "tls_ms", "wait_ms", "download_ms", "body_bytes"}
	hourlyCols := []string{"avg_dns_ms", "avg_connect_ms", "avg_tls_ms", "avg_wait_ms", "avg_download_ms", "avg_body_bytes"}
	for _, img := range []string{"postgres:16-alpine", "postgres:17-alpine"} {
		t.Run(img, func(t *testing.T) {
			ctx := context.Background()
			s := openStore(t, testutil.NewDBImage(t, img))
			require.NoError(t, store.MigrateTo(ctx, s, 19))

			now := time.Date(2026, 11, 10, 12, 30, 0, 0, time.UTC)
			require.NoError(t, store.EnsurePartitions(ctx, s, now))
			ret := store.Retention{Raw: 720 * time.Hour, Hourly: 9600 * time.Hour}
			before := partitionsOf(t, s, "results")
			hourlyBefore := partitionsOf(t, s, "results_hourly")

			// Pre-upgrade insert shape (migration 19 binary).
			_, err := s.Pool().Exec(ctx,
				`INSERT INTO results (time, check_id, status, latency_ms, message, detail, value, value2) VALUES ($1, 1, 1, 42, NULL, NULL, NULL, NULL)`, now)
			require.NoError(t, err)

			require.NoError(t, store.MigrateTo(ctx, s, 20))
			require.EqualValues(t, 20, appliedVersion(t, s))

			got := httpColsOf(t, s, "results", rawCols...)
			requireAllHave(t, got, rawCols)
			for _, p := range before {
				require.Contains(t, got, p)
			}
			gotHourly := httpColsOf(t, s, "results_hourly", hourlyCols...)
			requireAllHave(t, gotHourly, hourlyCols)
			for _, p := range hourlyBefore {
				require.Contains(t, gotHourly, p)
			}

			// Future partitions inherit the columns too.
			require.NoError(t, s.Maintain(ctx, now.AddDate(0, 0, 5), ret))
			got = httpColsOf(t, s, "results", rawCols...)
			requireAllHave(t, got, rawCols)
			require.Contains(t, got, "results_p20261117")
			requireAllHave(t, httpColsOf(t, s, "results_hourly", hourlyCols...), hourlyCols)

			// Old insert shape still succeeds after migration 20 (mixed-version HA).
			_, err = s.Pool().Exec(ctx,
				`INSERT INTO results (time, check_id, status, latency_ms, message, detail, value, value2) VALUES ($1, 1, 3, 5, 'boom', NULL, NULL, NULL)`,
				now.Add(time.Minute))
			require.NoError(t, err)

			var dns *int
			var bytes *int64
			require.NoError(t, s.Pool().QueryRow(ctx, `SELECT dns_ms, body_bytes FROM results WHERE time = $1`, now).Scan(&dns, &bytes))
			require.Nil(t, dns)
			require.Nil(t, bytes)

			// Round trip down and back up.
			require.NoError(t, store.MigrateDownTo(ctx, s, 19))
			require.EqualValues(t, 19, appliedVersion(t, s))
			requireAllHave(t, httpColsOf(t, s, "results", rawCols...), []string{})
			requireAllHave(t, httpColsOf(t, s, "results_hourly", hourlyCols...), []string{})

			require.NoError(t, store.MigrateTo(ctx, s, 20))
			require.EqualValues(t, 20, appliedVersion(t, s))
			requireAllHave(t, httpColsOf(t, s, "results", rawCols...), rawCols)
			requireAllHave(t, httpColsOf(t, s, "results_hourly", hourlyCols...), hourlyCols)
		})
	}
}

func TestMigration00021(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "a"))

	var did int64
	require.NoError(t, s.Pool().QueryRow(ctx, `INSERT INTO daily_digests (digest_date, timezone, scheduled_at, created_at, incidents, source_errors, channels)
		VALUES ('2026-12-19', 'UTC', $1, $1, 1, 0, '{slack}') RETURNING id`, t0).Scan(&did))

	insert := func(incident, digest *int64) error {
		_, err := s.Pool().Exec(ctx, `INSERT INTO outbox (incident_id, digest_id, channel, event, payload,
			next_attempt_at, created_at) VALUES ($1, $2, 'c', 'digest', '{}', $3, $3)`, incident, digest, t0)
		return err
	}
	requireConstraint(t, insert(&inc.ID, &did), "outbox_one_owner")
	requireConstraint(t, insert(nil, nil), "outbox_one_owner")
	require.NoError(t, insert(nil, &did))
	requireFK(t, insert(nil, new(int64(did+1000))), "outbox_digest_fk")
}

func TestMigration00021DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "a"))
	var incRow int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE incident_id = $1`, inc.ID).Scan(&incRow))

	_, did, err := s.RecordAndEnqueueDigest(ctx, store.DailyDigestRecord{
		Date: "2026-12-19", Timezone: "UTC", ScheduledAt: t0, CreatedAt: t0, Incidents: 1,
	}, alert.Notification{Event: alert.EventDigest, At: t0}, []string{"slack"}, nil)
	require.NoError(t, err)
	require.Positive(t, did)

	require.NoError(t, store.MigrateDownTo(ctx, s, 20))
	require.EqualValues(t, 20, appliedVersion(t, s))
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM outbox`).Scan(&n))
	require.Equal(t, 1, n)
	st, _ := outboxRowState(t, s, incRow)
	require.Equal(t, "pending", st)
	require.Empty(t, existingTables(t, s, []string{"daily_digests"}))
	_, err = s.Pool().Exec(ctx, `INSERT INTO outbox (channel, event, payload, next_attempt_at, created_at)
		VALUES ('c', 'opened', '{}', $1, $1)`, t0)
	requireConstraint(t, err, "outbox_one_owner")

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.Equal(t, []string{"daily_digests"}, existingTables(t, s, []string{"daily_digests"}))
}

func TestMigration00021LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 20))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE outbox IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 20, appliedVersion(t, s))

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}

func TestMigration00022(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.EqualValues(t, latestMigration, appliedVersion(t, s))

	var gid int64
	require.NoError(t, s.Pool().QueryRow(ctx, `INSERT INTO alert_groups
		(kind, service_name, service_display, service_status, service_total, level, channels, opened_at, last_member_at, announced)
		VALUES ('service', 'dsa', 'DSA', 'down', 3, 2, '{slack}', $1, $1, true) RETURNING id`, t0).Scan(&gid))
	require.Positive(t, gid)

	// One unresolved service group per service_name.
	_, err := s.Pool().Exec(ctx, `INSERT INTO alert_groups
		(kind, service_name, service_display, service_status, service_total, level, channels, opened_at, last_member_at, announced)
		VALUES ('service', 'dsa', 'DSA', 'down', 3, 2, '{slack}', $1, $1, true)`, t0)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "23505", pgErr.Code, pgErr.Message)
	require.Equal(t, "alert_groups_service_open", pgErr.ConstraintName)

	// Rejects unknown kinds and negative totals.
	_, err = s.Pool().Exec(ctx, `INSERT INTO alert_groups
		(kind, level, channels, opened_at, last_member_at) VALUES ('other', 2, '{}', $1, $1)`, t0)
	requireConstraint(t, err, "alert_groups_kind_check")
	_, err = s.Pool().Exec(ctx, `INSERT INTO alert_groups
		(kind, service_name, service_total, level, channels, opened_at, last_member_at)
		VALUES ('service', 'b', -1, 2, '{}', $1, $1)`, t0)
	requireConstraint(t, err, "alert_groups_service_total_check")
}

func TestMigration00022DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "a", t0)
	syncOne(t, s, "b", t0)

	svc := &store.ServiceGroupSpec{Name: "dsa", Display: "DSA", Total: 2}
	ev := openEv("a", t0, check.StatusDown, "slack")
	ev.ServiceGroup = svc
	inc := apply(t, s, ev)
	require.Positive(t, inc.GroupID)

	// Also verify unrelated incidents and storm groups survive cleanly.
	apply(t, s, openEv("b", t0, check.StatusDown, "slack"))
	var bRow int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE incident_id IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&bRow))

	require.NoError(t, store.MigrateDownTo(ctx, s, 21))
	require.EqualValues(t, 21, appliedVersion(t, s))
	require.False(t, columnExists(t, s, "alert_groups", "service_name"))
	require.False(t, columnExists(t, s, "alert_groups", "service_total"))
	var n int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM alert_groups WHERE kind = 'service'`).Scan(&n))
	require.Zero(t, n)
	st, _ := outboxRowState(t, s, bRow)
	require.Equal(t, "pending", st)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.True(t, columnExists(t, s, "alert_groups", "service_name"))
	require.True(t, columnExists(t, s, "alert_groups", "service_total"))
}

func TestMigration00022LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 21))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE alert_groups IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 21, appliedVersion(t, s))

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}


func TestMigration00023(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	syncOne(t, s, "api", t0)
	inc := apply(t, s, openEv("api", t0, check.StatusDown, "a"))

	var qrid int64
	require.NoError(t, s.Pool().QueryRow(ctx, `INSERT INTO quiet_resolves (cause, target, created_at, count, channels)
		VALUES ('config', '', $1, 2, '{slack}') RETURNING id`, t0).Scan(&qrid))
	require.Positive(t, qrid)

	// Negative count rejected.
	_, err := s.Pool().Exec(ctx, `INSERT INTO quiet_resolves (cause, created_at, count) VALUES ('config', $1, -1)`, t0)
	requireConstraint(t, err, "quiet_resolves_count_check")

	// outbox_one_owner allows quiet_resolve_id alone and rejects multi-owner or zero-owner rows.
	insert := func(incident, quiet *int64) error {
		_, err := s.Pool().Exec(ctx, `INSERT INTO outbox (incident_id, quiet_resolve_id, channel, event, payload,
			next_attempt_at, created_at) VALUES ($1, $2, 'slack', 'resolved', '{}', $3, $3)`, incident, quiet, t0)
		return err
	}
	requireConstraint(t, insert(&inc.ID, &qrid), "outbox_one_owner")
	requireConstraint(t, insert(nil, nil), "outbox_one_owner")
	require.NoError(t, insert(nil, &qrid))
	requireFK(t, insert(nil, new(int64(qrid+1000))), "outbox_quiet_resolve_fk")
	_, err = s.Pool().Exec(ctx, `UPDATE incidents SET quiet_resolve_id = $1 WHERE id = $2`, qrid+1000, inc.ID)
	requireFK(t, err, "incidents_quiet_resolve_fk")
}

func TestMigration00023DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	syncOne(t, s, "a", t0)
	syncOne(t, s, "b", t0)
	syncOne(t, s, "c", t0)

	incA := apply(t, s, openEv("a", t0, check.StatusDown, "slack"))
	apply(t, s, openEv("b", t0, check.StatusDown, "slack"))
	apply(t, s, openEv("c", t0, check.StatusDown, "slack"))
	var cRow int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT id FROM outbox WHERE incident_id IS NOT NULL ORDER BY id DESC LIMIT 1`).Scan(&cRow))

	batch := store.NewQuietResolveBatch(alert.QuietCauseConfig, "", t0.Add(time.Minute), "https://u/incidents")
	for _, n := range []string{"a", "b"} {
		_, err := s.ApplyEvaluation(ctx, store.Evaluation{
			Subject:       subject(n),
			State:         eval.State{},
			Action:        eval.Action{Kind: eval.ActResolve},
			At:            t0.Add(time.Minute),
			ResolveReason: "check removed from config",
			Quiet:         batch,
		})
		require.NoError(t, err)
	}
	require.NoError(t, s.FlushQuietResolves(ctx, batch, nil))

	var qr *int64
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT quiet_resolve_id FROM incidents WHERE id = $1`, incA.ID).Scan(&qr))
	require.NotNil(t, qr)

	require.NoError(t, store.MigrateDownTo(ctx, s, 22))
	require.EqualValues(t, 22, appliedVersion(t, s))
	require.False(t, columnExists(t, s, "incidents", "quiet_resolve_id"))
	require.False(t, columnExists(t, s, "outbox", "quiet_resolve_id"))
	require.Empty(t, existingTables(t, s, []string{"quiet_resolves"}))
	st, _ := outboxRowState(t, s, cRow)
	require.Equal(t, "pending", st)
	_, err := s.Pool().Exec(ctx, `INSERT INTO outbox (channel, event, payload, next_attempt_at, created_at)
		VALUES ('slack', 'opened', '{}', $1, $1)`, t0)
	requireConstraint(t, err, "outbox_one_owner")

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.True(t, columnExists(t, s, "incidents", "quiet_resolve_id"))
	require.True(t, columnExists(t, s, "outbox", "quiet_resolve_id"))
	require.Equal(t, []string{"quiet_resolves"}, existingTables(t, s, []string{"quiet_resolves"}))
}

func TestMigration00023LockTimeout(t *testing.T) {
	ctx := context.Background()
	url := testutil.NewDB(t)
	s := openStore(t, url)
	require.NoError(t, store.MigrateTo(ctx, s, 22))

	holder, err := pgx.Connect(ctx, url)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close(ctx) })
	tx, err := holder.Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `LOCK TABLE outbox IN ACCESS SHARE MODE`)
	require.NoError(t, err)

	start := time.Now()
	err = s.Migrate(ctx)
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(start), 20*time.Second)
	require.EqualValues(t, 22, appliedVersion(t, s))

	require.NoError(t, tx.Rollback(ctx))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
}
