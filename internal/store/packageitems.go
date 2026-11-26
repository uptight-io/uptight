package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The package inventory reads agent_package_items, one row per package of
// each stored report (migration 00016), never the reports' jsonb.
// syncPackageItems keeps the rows in step with the report in the
// transaction that stores it; SyncPackageItems (in the background) and
// SyncAgentPackageItems (one server's page) catch up the reports whose rows
// were built from an older report (items_hash <> hash).

// PackageItem is one installed package of one agent's report.
type PackageItem struct {
	AgentID, Name, Version, Arch, Source, SourceVersion string
}

// PackageNameCount is one package name of a search: on how many agents it
// is installed and in how many distinct versions.
type PackageNameCount struct {
	Name              string
	Servers, Versions int
}

// PackageVersionCount is one version of a package name and on how many
// agents it is installed.
type PackageVersionCount struct {
	Name, Version string
	Servers       int
}

// PackageReportInfo is the scalar part of one agent's stored package
// report, for the inventory.
type PackageReportInfo struct {
	AgentID, Format, OS, Release, Codename, Kernel, Unsupported string
	Count                                                       int
	Truncated                                                   bool
	UpdatedAt                                                   time.Time
	// Indexed is true when the report's agent_package_items rows were
	// built from it; until SyncPackageItems rebuilds them (after the
	// upgrade to migration 00016, or a report an older central stored)
	// the search misses the report's packages.
	Indexed bool
}

// syncPackageItems makes agent id's agent_package_items rows the packages
// of its stored report (a package without a name or version is skipped,
// duplicates keep one row) and sets its items_hash. It changes only the
// rows that differ, so a report where a few packages moved rewrites a few
// rows. The caller holds the agent_packages row (its transaction stored
// it, or locked it).
func syncPackageItems(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `WITH r AS (
			SELECT DISTINCT ON (e->>'n', coalesce(e->>'a', ''), e->>'v')
				e->>'n' AS name, e->>'v' AS version, coalesce(e->>'a', '') AS arch,
				coalesce(e->>'s', '') AS source, coalesce(e->>'sv', '') AS source_version
			FROM agent_packages p CROSS JOIN LATERAL jsonb_array_elements(
				CASE WHEN jsonb_typeof(p.report->'packages') = 'array' THEN p.report->'packages' ELSE '[]' END) e
			WHERE p.agent_id = $1 AND jsonb_typeof(e) = 'object'
				AND coalesce(e->>'n', '') <> '' AND coalesce(e->>'v', '') <> ''
			ORDER BY e->>'n', coalesce(e->>'a', ''), e->>'v'),
		gone AS (
			DELETE FROM agent_package_items i WHERE i.agent_id = $1 AND NOT EXISTS (
				SELECT 1 FROM r WHERE r.name = i.name AND r.arch = i.arch AND r.version = i.version))
		INSERT INTO agent_package_items AS i (agent_id, name, version, arch, source, source_version)
		SELECT $1, name, version, arch, source, source_version FROM r
		ON CONFLICT (agent_id, name, arch, version) DO UPDATE
			SET source = EXCLUDED.source, source_version = EXCLUDED.source_version
			WHERE (i.source, i.source_version) IS DISTINCT FROM (EXCLUDED.source, EXCLUDED.source_version)`, id)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE agent_packages SET items_hash = hash WHERE agent_id = $1`, id)
	return err
}

// SyncPackageItems rebuilds the agent_package_items rows of every live
// (not retired, not revoked) agent's stored report they were not built
// from (items_hash <> hash): every report after migration 00016, and a
// report an older central stored. Central runs it in the background (a
// read never waits for it); each agent is rebuilt in its own transaction,
// and one another call or a push holds is skipped, so several centrals
// share the work. It returns how many agents it rebuilt.
func (s *Store) SyncPackageItems(ctx context.Context) (int, error) {
	rs, err := s.pool.Query(ctx, `SELECT p.agent_id FROM agent_packages p JOIN agents a ON a.id = p.agent_id
		WHERE p.items_hash <> p.hash AND a.retired_at IS NULL AND a.revoked_at IS NULL ORDER BY p.agent_id`)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rs, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		synced, err := s.syncAgentPackageItems(ctx, id, true)
		if err != nil {
			return n, err
		}
		if synced {
			n++
		}
	}
	return n, nil
}

// SyncAgentPackageItems rebuilds agent id's agent_package_items rows when
// they were not built from its stored report, waiting for a push or a
// SyncPackageItems that holds it; it reports whether it rebuilt them.
func (s *Store) SyncAgentPackageItems(ctx context.Context, id string) (bool, error) {
	return s.syncAgentPackageItems(ctx, id, false)
}

func (s *Store) syncAgentPackageItems(ctx context.Context, id string, skipLocked bool) (bool, error) {
	lock := `FOR UPDATE`
	if skipLocked {
		lock = `FOR UPDATE SKIP LOCKED`
	}
	synced := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var stale bool
		err := tx.QueryRow(ctx, `SELECT items_hash <> hash FROM agent_packages WHERE agent_id = $1 `+lock, id).
			Scan(&stale)
		// No row: the report is gone, or (SKIP LOCKED) a push or another
		// sync holds it and brings the rows up to date itself.
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !stale {
			return nil
		}
		if err != nil {
			return err
		}
		synced = true
		return syncPackageItems(ctx, tx, id)
	})
	return synced && err == nil, err
}

// PackageReportInfos returns the scalar part of the stored package report
// of each of ids that has one, by agent id.
func (s *Store) PackageReportInfos(ctx context.Context, ids []string) ([]PackageReportInfo, error) {
	rs, err := s.pool.Query(ctx, `SELECT agent_id, format, os, release, codename, kernel, unsupported, count,
			truncated, updated_at, items_hash = hash
		FROM agent_packages WHERE agent_id = ANY($1) ORDER BY agent_id`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rs, func(row pgx.CollectableRow) (PackageReportInfo, error) {
		var p PackageReportInfo
		err := row.Scan(&p.AgentID, &p.Format, &p.OS, &p.Release, &p.Codename, &p.Kernel, &p.Unsupported,
			&p.Count, &p.Truncated, &p.UpdatedAt, &p.Indexed)
		return p, err
	})
}

// The fleet-wide reads below never aggregate every row of the table for
// one page. agent_package_items_name orders the rows by lower(name)
// COLLATE "C", name COLLATE "C" (the order names are listed in), then
// version and agent id, so:
//
//   - a scope of more than smallPackageScope agents walks the distinct
//     names through the index (one probe per name, packageNamesCTE), keeps
//     those that match q and are installed on an agent of the scope (the
//     first row of the name usually is), and aggregates the rows of the
//     page's names only;
//   - a smaller scope aggregates its agents' rows (the primary key reads
//     them), which are few.
//
// They run with QueryExecModeExec (customPlan): Postgres plans each call
// with its arguments, never with a generic plan cached after five calls,
// which knows neither q nor how many agents the scope has, and which
// loses the hashed lookup of "agent_id = ANY(ids)". The scope test is
// "(agent_id = ANY(ids)) IS TRUE" where a name's rows are read through the
// name index, so it stays a hashed filter instead of becoming an index
// condition probed once per id.

// customPlan runs a query planned for its arguments (see above).
const customPlan = pgx.QueryExecModeExec

// smallPackageScope is the largest scope whose rows a search aggregates
// directly; a variable for the tests.
var smallPackageScope = 64

// packageNamesCTE walks the distinct names of agent_package_items in
// list order, as n(k, name): k is lower(name). It reads one index entry
// per name.
const packageNamesCTE = `WITH RECURSIVE n(k, name) AS (
	(SELECT lower(name) COLLATE "C", name COLLATE "C" FROM agent_package_items ORDER BY 1, 2 LIMIT 1)
	UNION ALL
	SELECT x.k, x.name FROM n CROSS JOIN LATERAL (
		SELECT lower(i.name) COLLATE "C" AS k, i.name COLLATE "C" AS name FROM agent_package_items i
		WHERE (lower(i.name) COLLATE "C", i.name COLLATE "C") > (n.k, n.name) ORDER BY 1, 2 LIMIT 1) x)`

// inScope is true when name n.name is installed on an agent of $1.
const inScope = `EXISTS (SELECT 1 FROM agent_package_items i
	WHERE lower(i.name) COLLATE "C" = n.k AND i.name COLLATE "C" = n.name AND (i.agent_id = ANY($1)) IS TRUE)`

// SearchPackageNames returns the package names installed on any of ids
// whose lower case contains q in lower case ("" matches every name), with
// the number of those agents each is on and its distinct versions: the
// name equal to exact first (when there is one and it matches q), then by
// name ignoring case (byte order), limit names from offset. total is the
// number of names that match.
func (s *Store) SearchPackageNames(ctx context.Context, ids []string, q, exact string, limit, offset int) (
	names []PackageNameCount, total int, err error) {
	names = []PackageNameCount{}
	if len(ids) == 0 {
		return names, 0, nil
	}
	lq := strings.ToLower(q)
	if total, err = s.countPackageNames(ctx, ids, lq); err != nil || total == 0 {
		return names, total, err
	}
	if exact != "" {
		e := PackageNameCount{Name: exact}
		if err := s.pool.QueryRow(ctx, `SELECT count(DISTINCT agent_id), count(DISTINCT version)
			FROM agent_package_items WHERE lower(name) COLLATE "C" = lower($1) AND name COLLATE "C" = $1
				AND (agent_id = ANY($2)) IS TRUE AND ($3 = '' OR strpos(lower(name), $3) > 0)`,
			customPlan, exact, ids, lq).Scan(&e.Servers, &e.Versions); err != nil {
			return nil, 0, err
		}
		if e.Servers > 0 {
			// The exact name is the first of all: the others shift by one.
			if offset == 0 {
				names, limit = append(names, e), limit-1
			} else {
				offset--
			}
		}
	}
	if limit <= 0 {
		return names, total, nil
	}
	sql := `SELECT name COLLATE "C", count(DISTINCT agent_id), count(DISTINCT version) FROM agent_package_items
		WHERE agent_id = ANY($1) AND ($2 = '' OR strpos(lower(name), $2) > 0) AND name <> $3
		GROUP BY lower(name) COLLATE "C", name COLLATE "C" ORDER BY lower(name) COLLATE "C", name COLLATE "C"
		LIMIT $4 OFFSET $5`
	if len(ids) > smallPackageScope {
		sql = packageNamesCTE + `,
		m AS (SELECT k, name FROM n WHERE ($2 = '' OR strpos(k, $2) > 0) AND name <> $3 AND ` + inScope + `
			ORDER BY k, name LIMIT $4 OFFSET $5)
		SELECT m.name, c.servers, c.versions FROM m CROSS JOIN LATERAL (
			SELECT count(DISTINCT i.agent_id) AS servers, count(DISTINCT i.version) AS versions FROM agent_package_items i
			WHERE lower(i.name) COLLATE "C" = m.k AND i.name COLLATE "C" = m.name AND (i.agent_id = ANY($1)) IS TRUE) c
		ORDER BY m.k, m.name`
	}
	rs, err := s.pool.Query(ctx, sql, customPlan, ids, lq, exact, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	page, err := pgx.CollectRows(rs, func(row pgx.CollectableRow) (PackageNameCount, error) {
		var c PackageNameCount
		err := row.Scan(&c.Name, &c.Servers, &c.Versions)
		return c, err
	})
	if err != nil {
		return nil, 0, err
	}
	return append(names, page...), total, nil
}

// countPackageNames is how many package names installed on any of ids
// contain lq (lower case; "" counts every name).
func (s *Store) countPackageNames(ctx context.Context, ids []string, lq string) (int, error) {
	sql := `SELECT count(DISTINCT name) FROM agent_package_items
		WHERE agent_id = ANY($1) AND ($2 = '' OR strpos(lower(name), $2) > 0)`
	if len(ids) > smallPackageScope {
		sql = packageNamesCTE + `
		SELECT count(*) FROM n WHERE ($2 = '' OR strpos(k, $2) > 0) AND ` + inScope
	}
	var total int
	err := s.pool.QueryRow(ctx, sql, customPlan, ids, lq).Scan(&total)
	return total, err
}

// PackageVersionCounts returns, for each of names, its versions installed
// on any of ids and on how many of those agents each is, in no order.
func (s *Store) PackageVersionCounts(ctx context.Context, ids, names []string) ([]PackageVersionCount, error) {
	if len(ids) == 0 || len(names) == 0 {
		return []PackageVersionCount{}, nil
	}
	rs, err := s.pool.Query(ctx, `SELECT name COLLATE "C", version, count(DISTINCT agent_id)
		FROM agent_package_items
		WHERE lower(name) COLLATE "C" = ANY(ARRAY(SELECT lower(x) FROM unnest($1::text[]) x))
			AND name = ANY($1) AND (agent_id = ANY($2)) IS TRUE
		GROUP BY lower(name) COLLATE "C", name COLLATE "C", version`,
		customPlan, names, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rs, func(row pgx.CollectableRow) (PackageVersionCount, error) {
		var c PackageVersionCount
		err := row.Scan(&c.Name, &c.Version, &c.Servers)
		return c, err
	})
}

// PackageInstalls returns the rows of package name on any of ids (only
// version when it is not ""), at most limit of them in the order of ids
// (the caller's display order), then by version and arch (byte order);
// rows counts them all and servers the agents of ids that have name in any
// version.
func (s *Store) PackageInstalls(ctx context.Context, ids []string, name, version string, limit int) (
	items []PackageItem, rows, servers int, err error) {
	if len(ids) == 0 {
		return []PackageItem{}, 0, 0, nil
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE $2 = '' OR version = $2),
			count(DISTINCT agent_id)
		FROM agent_package_items WHERE lower(name) COLLATE "C" = lower($1) AND name COLLATE "C" = $1
			AND (agent_id = ANY($3)) IS TRUE`,
		customPlan, name, version, ids).Scan(&rows, &servers); err != nil {
		return nil, 0, 0, err
	}
	rs, err := s.pool.Query(ctx, `SELECT i.agent_id, i.name, i.version, i.arch, i.source, i.source_version
		FROM unnest($3::text[]) WITH ORDINALITY AS s(id, ord) JOIN agent_package_items i ON i.agent_id = s.id
		WHERE lower(i.name) COLLATE "C" = lower($1) AND i.name COLLATE "C" = $1 AND ($2 = '' OR i.version = $2)
		ORDER BY s.ord, i.version COLLATE "C", i.arch COLLATE "C" LIMIT $4`,
		customPlan, name, version, ids, limit)
	if err != nil {
		return nil, 0, 0, err
	}
	items, err = pgx.CollectRows(rs, scanPackageItem)
	return items, rows, servers, err
}

// AgentPackageItems returns agent id's packages whose name, version or
// source contains q case-insensitively ("" keeps all), by name (ignoring
// case), arch and version, limit from offset, and how many match.
func (s *Store) AgentPackageItems(ctx context.Context, id, q string, limit, offset int) ([]PackageItem, int, error) {
	const where = `agent_id = $1 AND ($2 = '' OR strpos(lower(name), $2) > 0 OR strpos(lower(version), $2) > 0
		OR strpos(lower(source), $2) > 0)`
	lq := strings.ToLower(q)
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM agent_package_items WHERE `+where, id, lq).Scan(&total); err != nil {
		return nil, 0, err
	}
	rs, err := s.pool.Query(ctx, `SELECT agent_id, name, version, arch, source, source_version FROM agent_package_items
		WHERE `+where+` ORDER BY lower(name) COLLATE "C", name COLLATE "C", arch COLLATE "C", version COLLATE "C"
		LIMIT $3 OFFSET $4`, id, lq, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	items, err := pgx.CollectRows(rs, scanPackageItem)
	return items, total, err
}

func scanPackageItem(row pgx.CollectableRow) (PackageItem, error) {
	var p PackageItem
	err := row.Scan(&p.AgentID, &p.Name, &p.Version, &p.Arch, &p.Source, &p.SourceVersion)
	return p, err
}
