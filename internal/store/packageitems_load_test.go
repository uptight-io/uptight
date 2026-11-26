package store_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/store"
)

// TestPackageSearchLoad times the package inventory's reads on a large
// fleet: 2,000 agents with 2,000 packages each (4M agent_package_items
// rows; 20 agents retired). It is skipped unless UPTIGHT_LOAD_TEST=1;
// UPTIGHT_LOAD_BUDGET (a duration, default 2s) bounds each read. Every
// read runs more than five times: a plan Postgres cached as generic after
// five calls would show here.
//
//	UPTIGHT_LOAD_TEST=1 go test ./internal/store -run TestPackageSearchLoad -v -timeout 20m
func TestPackageSearchLoad(t *testing.T) {
	if os.Getenv("UPTIGHT_LOAD_TEST") != "1" {
		t.Skip("set UPTIGHT_LOAD_TEST=1 to run the package inventory load test")
	}
	budget := 2 * time.Second
	if v := os.Getenv("UPTIGHT_LOAD_BUDGET"); v != "" {
		d, err := time.ParseDuration(v)
		require.NoError(t, err)
		budget = d
	}
	const agents, packages = 2000, 2000
	ctx := context.Background()
	s := newStore(t)
	start := time.Now()
	_, err := s.Pool().Exec(ctx, `INSERT INTO agents (id, hostname, display_host, token_name, enrolled_at, packages_hash,
			retired_at)
		SELECT 'agent' || lpad(a::text, 5, '0'), 'host' || a, 'host' || a, 'tok', now(), 'h',
			CASE WHEN a % 100 = 0 THEN now() END
		FROM generate_series(1, $1) a`, agents)
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `INSERT INTO agent_packages (agent_id, hash, items_hash, report, updated_at, format, count)
		SELECT id, 'h', 'h', '{}', now(), 'dpkg', $1 FROM agents`, packages)
	require.NoError(t, err)
	// Every 7th name starts upper case; each name has up to five versions
	// across the fleet, every 11th agent a second arch.
	_, err = s.Pool().Exec(ctx, `INSERT INTO agent_package_items (agent_id, name, version, arch)
		SELECT 'agent' || lpad(a::text, 5, '0'),
			CASE WHEN p % 7 = 0 THEN 'Lib' ELSE 'lib' END || 'pkg' || lpad(p::text, 5, '0'),
			'1.' || ((a + p) % 5) || '-' || (p % 3), arch
		FROM generate_series(1, $1) a, generate_series(1, $2) p,
			LATERAL (SELECT 'amd64' AS arch UNION ALL SELECT 'i386' WHERE a % 11 = 0 AND p % 50 = 0) x`,
		agents, packages)
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `ANALYZE agent_package_items; ANALYZE agent_packages; ANALYZE agents`)
	require.NoError(t, err)
	var rows int
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT count(*) FROM agent_package_items`).Scan(&rows))
	t.Logf("loaded %d rows in %s", rows, time.Since(start).Round(time.Millisecond))

	var live []string
	for a := 1; a <= agents; a++ {
		if a%100 != 0 {
			live = append(live, fmt.Sprintf("agent%05d", a))
		}
	}
	timed := func(what string, f func()) {
		t.Helper()
		var worst time.Duration
		for range 7 {
			t0 := time.Now()
			f()
			worst = max(worst, time.Since(t0))
		}
		t.Logf("%-48s worst of 7: %s", what, worst.Round(time.Millisecond))
		require.Less(t, worst, budget, what)
	}

	timed("default page (no q, every live agent)", func() {
		names, total, err := s.SearchPackageNames(ctx, live, "", "", 50, 0)
		require.NoError(t, err)
		require.Equal(t, packages, total)
		require.Len(t, names, 50)
		require.Equal(t, store.PackageNameCount{Name: "libpkg00001", Servers: len(live), Versions: 5}, names[0])
	})
	timed("last page", func() {
		names, _, err := s.SearchPackageNames(ctx, live, "", "", 50, packages-50)
		require.NoError(t, err)
		require.Len(t, names, 50)
	})
	timed("q matching half the names", func() {
		_, total, err := s.SearchPackageNames(ctx, live, "pkg01", "", 50, 0)
		require.NoError(t, err)
		require.Equal(t, 1000, total)
	})
	timed("q matching nothing", func() {
		_, total, err := s.SearchPackageNames(ctx, live, "zzz", "", 50, 0)
		require.NoError(t, err)
		require.Zero(t, total)
	})
	timed("exact name first", func() {
		names, _, err := s.SearchPackageNames(ctx, live, "libpkg01500", "libpkg01500", 50, 0)
		require.NoError(t, err)
		require.Equal(t, "libpkg01500", names[0].Name)
	})
	timed("one host", func() {
		_, total, err := s.SearchPackageNames(ctx, live[:1], "", "", 50, 0)
		require.NoError(t, err)
		require.Equal(t, packages, total)
	})
	timed("a tenth of the fleet", func() {
		_, total, err := s.SearchPackageNames(ctx, live[:200], "", "", 50, 0)
		require.NoError(t, err)
		require.Equal(t, packages, total)
	})
	page := make([]string, 200)
	for i := range page {
		page[i] = "libpkg" + fmt.Sprintf("%05d", i+1)
		if (i+1)%7 == 0 {
			page[i] = "L" + page[i][1:]
		}
	}
	timed("version spread of 200 names", func() {
		counts, err := s.PackageVersionCounts(ctx, live, page)
		require.NoError(t, err)
		require.NotEmpty(t, counts)
	})
	timed("servers of one name (500 rows)", func() {
		items, n, servers, err := s.PackageInstalls(ctx, live, "libpkg00050", "", 500)
		require.NoError(t, err)
		require.Len(t, items, 500)
		require.Greater(t, n, len(live))
		require.Equal(t, len(live), servers)
		require.Equal(t, live[0], items[0].AgentID)
	})
	timed("rebuild of one agent's rows", func() {
		_, err := s.Pool().Exec(ctx, `UPDATE agent_packages SET items_hash = '' WHERE agent_id = 'agent00001'`)
		require.NoError(t, err)
		synced, err := s.SyncAgentPackageItems(ctx, "agent00001")
		require.NoError(t, err)
		require.True(t, synced)
	})
}
