package store_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

func pkg(name, version string) agentproto.Package {
	return agentproto.Package{Name: name, Version: version, Arch: "amd64"}
}

func dpkgReport(pkgs ...agentproto.Package) agentproto.PackageReport {
	return agentproto.PackageReport{Format: "dpkg", OS: "ubuntu", Release: "24.04", Codename: "noble",
		Kernel: "6.8.0-45-generic", Packages: pkgs}
}

func setPackages(t *testing.T, s *store.Store, id, hash string, r agentproto.PackageReport) {
	t.Helper()
	require.NoError(t, s.SetAgentPackages(context.Background(), id, r, hash, t0))
}

func agentItems(t *testing.T, s *store.Store, id string) []store.PackageItem {
	t.Helper()
	items, total, err := s.AgentPackageItems(context.Background(), id, "", 1000, 0)
	require.NoError(t, err)
	require.Len(t, items, total)
	return items
}

func nameList(names []store.PackageNameCount) []string {
	out := []string{}
	for _, n := range names {
		out = append(out, n.Name)
	}
	return out
}

func itemCount(t *testing.T, s *store.Store) int {
	t.Helper()
	var n int
	require.NoError(t, s.Pool().QueryRow(context.Background(), `SELECT count(*) FROM agent_package_items`).Scan(&n))
	return n
}

// TestSetAgentPackagesItems: storing a report writes one row per package,
// a new report changes only what moved, and deleting the report deletes
// its rows.
func TestSetAgentPackagesItems(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web1", "k1")
	ssl := agentproto.Package{Name: "libssl3t64", Version: "3.0.13-0ubuntu3.4", Arch: "amd64", Source: "openssl"}
	setPackages(t, s, "aaaaaa1", "h1", dpkgReport(pkg("bash", "5.2.21-2ubuntu4"), ssl, pkg("bash", "5.2.21-2ubuntu4")))
	require.Equal(t, []store.PackageItem{
		{AgentID: "aaaaaa1", Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64"},
		{AgentID: "aaaaaa1", Name: "libssl3t64", Version: "3.0.13-0ubuntu3.4", Arch: "amd64", Source: "openssl"},
	}, agentItems(t, s, "aaaaaa1"), "the duplicate keeps one row")

	// The row of an unchanged package is not rewritten.
	var ctid string
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT ctid::text FROM agent_package_items WHERE name = 'bash'`).Scan(&ctid))
	ssl.Version, ssl.SourceVersion = "3.0.13-0ubuntu3.5", ""
	i386 := agentproto.Package{Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "i386"}
	setPackages(t, s, "aaaaaa1", "h2", dpkgReport(pkg("bash", "5.2.21-2ubuntu4"), ssl, i386))
	var after string
	require.NoError(t, s.Pool().QueryRow(ctx,
		`SELECT ctid::text FROM agent_package_items WHERE name = 'bash' AND arch = 'amd64'`).Scan(&after))
	require.Equal(t, ctid, after)
	require.Equal(t, []store.PackageItem{
		{AgentID: "aaaaaa1", Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64"},
		{AgentID: "aaaaaa1", Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "i386"},
		{AgentID: "aaaaaa1", Name: "libssl3t64", Version: "3.0.13-0ubuntu3.5", Arch: "amd64", Source: "openssl"},
	}, agentItems(t, s, "aaaaaa1"))

	// A report without packages (report_packages: false) has no rows.
	setPackages(t, s, "aaaaaa1", "h3", agentproto.PackageReport{Unsupported: "report_packages is false in agent.yaml"})
	require.Empty(t, agentItems(t, s, "aaaaaa1"))
	infos, err := s.PackageReportInfos(ctx, []string{"aaaaaa1", "nope"})
	require.NoError(t, err)
	require.Len(t, infos, 1)
	require.Equal(t, "report_packages is false in agent.yaml", infos[0].Unsupported)
	require.Empty(t, infos[0].Format)
	require.Equal(t, t0, infos[0].UpdatedAt.UTC())

	setPackages(t, s, "aaaaaa1", "h4", dpkgReport(pkg("bash", "5.2.21-2ubuntu4")))
	require.Equal(t, 1, itemCount(t, s))
	require.NoError(t, s.DeleteAgentPackages(ctx, "aaaaaa1"))
	require.Equal(t, 0, itemCount(t, s))
}

// TestSyncPackageItems: a report whose rows were not built from it (one
// stored before migration 00016, or by an older central) is rebuilt by
// SyncPackageItems, once.
func TestSyncPackageItems(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web1", "k1")
	enroll(t, s, "aaaaaa2", "web2", "k2")
	setPackages(t, s, "aaaaaa1", "h1", dpkgReport(pkg("bash", "5.2"), pkg("curl", "8.5.0")))
	setPackages(t, s, "aaaaaa2", "h2", dpkgReport(pkg("bash", "5.1")))
	n, err := s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Zero(t, n)

	// What an older central does: a new report, no rows.
	_, err = s.Pool().Exec(ctx, `UPDATE agent_packages SET hash = 'old', report = '{"packages":[{"n":"zsh","v":"5.9"},
		{"n":"","v":"1"},{"n":"x"},"junk",{"n":"vim","v":"9.1","a":"arm64","s":"vim-src","sv":"2:9.1"}]}'
		WHERE agent_id = 'aaaaaa1'`)
	require.NoError(t, err)
	// And a report that is not an object with a list.
	_, err = s.Pool().Exec(ctx, `UPDATE agent_packages SET hash = 'odd', report = '{}' WHERE agent_id = 'aaaaaa2'`)
	require.NoError(t, err)
	n, err = s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.Equal(t, []store.PackageItem{
		{AgentID: "aaaaaa1", Name: "vim", Version: "9.1", Arch: "arm64", Source: "vim-src", SourceVersion: "2:9.1"},
		{AgentID: "aaaaaa1", Name: "zsh", Version: "5.9"},
	}, agentItems(t, s, "aaaaaa1"))
	require.Empty(t, agentItems(t, s, "aaaaaa2"))
	n, err = s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Zero(t, n)
}

// TestSyncPackageItemsLiveOnly: the background rebuild skips retired and
// revoked agents and an agent a push (or another central) holds;
// SyncAgentPackageItems rebuilds one agent; Indexed says which reports'
// rows are current.
func TestSyncPackageItemsLiveOnly(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	ids := []string{"aaaaaa1", "aaaaaa2", "aaaaaa3", "aaaaaa4"}
	for i, id := range ids {
		enroll(t, s, id, "h-"+id, "k-"+id)
		setPackages(t, s, id, fmt.Sprint("h", i), dpkgReport(pkg("bash", "5.2")))
	}
	_, err := s.Pool().Exec(ctx, `DELETE FROM agent_package_items; UPDATE agent_packages SET items_hash = ''`)
	require.NoError(t, err)
	require.NoError(t, s.RevokeAgent(ctx, "aaaaaa2", t0))
	_, err = s.RetireAgent(ctx, "aaaaaa3", t0)
	require.NoError(t, err)
	indexed := func() map[string]bool {
		infos, err := s.PackageReportInfos(ctx, ids)
		require.NoError(t, err)
		out := map[string]bool{}
		for _, in := range infos {
			out[in.AgentID] = in.Indexed
		}
		return out
	}
	require.Equal(t, map[string]bool{"aaaaaa1": false, "aaaaaa2": false, "aaaaaa3": false, "aaaaaa4": false}, indexed())

	// A push storing aaaaaa4's report holds its row: the rebuild skips it.
	tx, err := s.Pool().Begin(ctx)
	require.NoError(t, err)
	_, err = tx.Exec(ctx, `SELECT 1 FROM agent_packages WHERE agent_id = 'aaaaaa4' FOR UPDATE`)
	require.NoError(t, err)
	n, err := s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.NoError(t, tx.Rollback(ctx))
	require.Equal(t, map[string]bool{"aaaaaa1": true, "aaaaaa2": false, "aaaaaa3": false, "aaaaaa4": false}, indexed())
	n, err = s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the held agent on the next run")
	require.Len(t, agentItems(t, s, "aaaaaa4"), 1)
	n, err = s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Zero(t, n, "retired and revoked agents are never rebuilt")
	require.Empty(t, agentItems(t, s, "aaaaaa2"))
	require.Empty(t, agentItems(t, s, "aaaaaa3"))

	synced, err := s.SyncAgentPackageItems(ctx, "aaaaaa2")
	require.NoError(t, err)
	require.True(t, synced)
	require.Len(t, agentItems(t, s, "aaaaaa2"), 1)
	synced, err = s.SyncAgentPackageItems(ctx, "aaaaaa2")
	require.NoError(t, err)
	require.False(t, synced, "already current")
	synced, err = s.SyncAgentPackageItems(ctx, "nope")
	require.NoError(t, err)
	require.False(t, synced)
}

// TestPackageSearch: names by substring, exact name first, paging and
// totals, version counts and the servers of one name, all within the
// agent ids asked for; both for a small scope (its rows aggregated) and a
// large one (the names walked through the index).
func TestPackageSearch(t *testing.T) {
	for _, small := range []int{64, 0} {
		t.Run(fmt.Sprintf("small=%d", small), func(t *testing.T) {
			defer store.SetSmallPackageScope(small)()
			testPackageSearch(t, newStore(t))
		})
	}
}

func testPackageSearch(t *testing.T, s *store.Store) {
	ctx := context.Background()
	for _, id := range []string{"aaaaaa1", "aaaaaa2", "aaaaaa3"} {
		enroll(t, s, id, "h-"+id, "k-"+id)
	}
	setPackages(t, s, "aaaaaa1", "h1", dpkgReport(pkg("openssl", "3.0.13-0ubuntu3.4"), pkg("libssl3t64", "3.0.13-0ubuntu3.4"),
		pkg("bash", "5.2")))
	setPackages(t, s, "aaaaaa2", "h2", dpkgReport(pkg("openssl", "3.0.13-0ubuntu3.5"), pkg("OpenSSL-Extra", "1"),
		agentproto.Package{Name: "openssl", Version: "3.0.13-0ubuntu3.5", Arch: "i386"}))
	setPackages(t, s, "aaaaaa3", "h3", dpkgReport(pkg("openssl", "3.0.13-0ubuntu3.4")))
	all := []string{"aaaaaa1", "aaaaaa2", "aaaaaa3"}

	names, total, err := s.SearchPackageNames(ctx, all, "SSL", "", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 3, total)
	require.Equal(t, []store.PackageNameCount{
		{Name: "libssl3t64", Servers: 1, Versions: 1},
		{Name: "openssl", Servers: 3, Versions: 2},
		{Name: "OpenSSL-Extra", Servers: 1, Versions: 1},
	}, names)

	names, total, err = s.SearchPackageNames(ctx, all, "openssl", "openssl", 1, 0)
	require.NoError(t, err)
	require.Equal(t, 2, total)
	require.Equal(t, []store.PackageNameCount{{Name: "openssl", Servers: 3, Versions: 2}}, names, "the exact name first")
	names, total, err = s.SearchPackageNames(ctx, all, "openssl", "openssl", 1, 1)
	require.NoError(t, err)
	require.Equal(t, 2, total)
	require.Equal(t, "OpenSSL-Extra", names[0].Name)
	names, total, err = s.SearchPackageNames(ctx, all, "openssl", "openssl", 1, 5)
	require.NoError(t, err)
	require.Equal(t, 2, total, "past the last page the total stays")
	require.Empty(t, names)

	names, total, err = s.SearchPackageNames(ctx, all, "", "", 100, 0)
	require.NoError(t, err)
	require.Equal(t, 4, total)
	require.Len(t, names, 4)
	names, total, err = s.SearchPackageNames(ctx, []string{"aaaaaa3"}, "", "", 100, 0)
	require.NoError(t, err)
	require.Equal(t, 1, total)
	require.Equal(t, []store.PackageNameCount{{Name: "openssl", Servers: 1, Versions: 1}}, names)
	names, total, err = s.SearchPackageNames(ctx, []string{}, "", "", 100, 0)
	require.NoError(t, err)
	require.Zero(t, total)
	require.Empty(t, names)
	// LIKE wildcards are plain text.
	_, total, err = s.SearchPackageNames(ctx, all, "%", "", 100, 0)
	require.NoError(t, err)
	require.Zero(t, total)
	// The exact name leads every name; the pages after the first shift by one.
	names, total, err = s.SearchPackageNames(ctx, all, "", "openssl", 2, 0)
	require.NoError(t, err)
	require.Equal(t, 4, total)
	require.Equal(t, []string{"openssl", "bash"}, nameList(names))
	names, _, err = s.SearchPackageNames(ctx, all, "", "openssl", 2, 2)
	require.NoError(t, err)
	require.Equal(t, []string{"libssl3t64", "OpenSSL-Extra"}, nameList(names))
	names, _, err = s.SearchPackageNames(ctx, all, "bash", "openssl", 10, 0)
	require.NoError(t, err)
	require.Equal(t, []string{"bash"}, nameList(names), "an exact name q does not match is not listed")
	names, _, err = s.SearchPackageNames(ctx, []string{"aaaaaa3"}, "", "bash", 10, 0)
	require.NoError(t, err)
	require.Equal(t, []string{"openssl"}, nameList(names), "an exact name off the scope is not listed")
	names, _, err = s.SearchPackageNames(ctx, all, "", "OPENSSL", 10, 0)
	require.NoError(t, err)
	require.Equal(t, []string{"bash", "libssl3t64", "openssl", "OpenSSL-Extra"}, nameList(names), "exact is case-sensitive")

	counts, err := s.PackageVersionCounts(ctx, all, []string{"openssl", "bash", "nope"})
	require.NoError(t, err)
	require.ElementsMatch(t, []store.PackageVersionCount{
		{Name: "openssl", Version: "3.0.13-0ubuntu3.4", Servers: 2},
		{Name: "openssl", Version: "3.0.13-0ubuntu3.5", Servers: 1},
		{Name: "bash", Version: "5.2", Servers: 1},
	}, counts)

	items, rows, servers, err := s.PackageInstalls(ctx, all, "openssl", "", 10)
	require.NoError(t, err)
	require.Equal(t, 4, rows)
	require.Equal(t, 3, servers)
	require.Equal(t, []store.PackageItem{
		{AgentID: "aaaaaa1", Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64"},
		{AgentID: "aaaaaa2", Name: "openssl", Version: "3.0.13-0ubuntu3.5", Arch: "amd64"},
		{AgentID: "aaaaaa2", Name: "openssl", Version: "3.0.13-0ubuntu3.5", Arch: "i386"},
		{AgentID: "aaaaaa3", Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64"},
	}, items)
	items, rows, servers, err = s.PackageInstalls(ctx, all, "openssl", "3.0.13-0ubuntu3.4", 1)
	require.NoError(t, err)
	require.Equal(t, 2, rows)
	require.Equal(t, 3, servers, "servers counts every version")
	require.Len(t, items, 1)
	require.Equal(t, "aaaaaa1", items[0].AgentID)

	// The rows follow the order of ids (the caller's host order).
	items, rows, _, err = s.PackageInstalls(ctx, []string{"aaaaaa3", "aaaaaa2", "aaaaaa1"}, "openssl", "", 2)
	require.NoError(t, err)
	require.Equal(t, 4, rows)
	require.Equal(t, []store.PackageItem{
		{AgentID: "aaaaaa3", Name: "openssl", Version: "3.0.13-0ubuntu3.4", Arch: "amd64"},
		{AgentID: "aaaaaa2", Name: "openssl", Version: "3.0.13-0ubuntu3.5", Arch: "amd64"},
	}, items)
	items, rows, servers, err = s.PackageInstalls(ctx, all, "OpenSSL", "", 10)
	require.NoError(t, err)
	require.Zero(t, rows+servers, "the name is case-sensitive")
	require.Empty(t, items)
	items, rows, _, err = s.PackageInstalls(ctx, []string{}, "openssl", "", 10)
	require.NoError(t, err)
	require.Zero(t, rows)
	require.NotNil(t, items)

	items, matched, err := s.AgentPackageItems(ctx, "aaaaaa1", "SSL", 1, 0)
	require.NoError(t, err)
	require.Equal(t, 2, matched)
	require.Equal(t, "libssl3t64", items[0].Name)
	items, matched, err = s.AgentPackageItems(ctx, "aaaaaa1", "SSL", 1, 1)
	require.NoError(t, err)
	require.Equal(t, 2, matched)
	require.Equal(t, "openssl", items[0].Name)
	_, matched, err = s.AgentPackageItems(ctx, "aaaaaa1", "ubuntu3.4", 10, 0)
	require.NoError(t, err)
	require.Equal(t, 2, matched, "q matches the version")
}

// TestMigration00016: a report stored before the migration gets its rows
// on the first sync; down drops the table and the column, up brings them
// back.
func TestMigration00016(t *testing.T) {
	ctx := context.Background()
	s := openStore(t, testutil.NewDB(t))
	require.NoError(t, store.MigrateTo(ctx, s, 14))
	_, err := s.Pool().Exec(ctx, `INSERT INTO agents (id, hostname, display_host, token_name, enrolled_at, packages_hash)
		VALUES ('aaaaaa1', 'a', 'a', 'tok', $1, 'h1')`, t0)
	require.NoError(t, err)
	_, err = s.Pool().Exec(ctx, `INSERT INTO agent_packages (agent_id, hash, report, updated_at, format, count)
		VALUES ('aaaaaa1', 'h1', '{"format":"dpkg","packages":[{"n":"bash","v":"5.2"}]}', $1, 'dpkg', 1)`, t0)
	require.NoError(t, err)

	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	require.Equal(t, 0, itemCount(t, s))
	n, err := s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, []store.PackageItem{{AgentID: "aaaaaa1", Name: "bash", Version: "5.2"}}, agentItems(t, s, "aaaaaa1"))

	require.NoError(t, store.MigrateDownTo(ctx, s, 14))
	require.Empty(t, existingTables(t, s, []string{"agent_package_items"}))
	require.Equal(t, []string{"agent_packages"}, existingTables(t, s, []string{"agent_packages"}))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, latestMigration, appliedVersion(t, s))
	n, err = s.SyncPackageItems(ctx)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the rows are rebuilt after down and up")
}
