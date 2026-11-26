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
// transaction that stores it; SyncPackageItems catches up the reports
// whose rows were built from an older report (items_hash <> hash).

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

// SyncPackageItems rebuilds the agent_package_items rows of every stored
// report they were not built from (items_hash <> hash): every report after
// migration 00016, and a report an older central stored. Each agent is
// rebuilt in its own transaction; it returns how many were. Concurrent
// calls are safe: an agent another call or a push rebuilt meanwhile is
// skipped.
func (s *Store) SyncPackageItems(ctx context.Context) (int, error) {
	rs, err := s.pool.Query(ctx, `SELECT agent_id FROM agent_packages WHERE items_hash <> hash ORDER BY agent_id`)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rs, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			var stale bool
			err := tx.QueryRow(ctx, `SELECT items_hash <> hash FROM agent_packages WHERE agent_id = $1 FOR UPDATE`, id).
				Scan(&stale)
			if errors.Is(err, pgx.ErrNoRows) || err == nil && !stale {
				return nil
			}
			if err != nil {
				return err
			}
			n++
			return syncPackageItems(ctx, tx, id)
		})
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// PackageReportInfos returns the scalar part of the stored package report
// of each of ids that has one, by agent id.
func (s *Store) PackageReportInfos(ctx context.Context, ids []string) ([]PackageReportInfo, error) {
	rs, err := s.pool.Query(ctx, `SELECT agent_id, format, os, release, codename, kernel, unsupported, count,
			truncated, updated_at
		FROM agent_packages WHERE agent_id = ANY($1) ORDER BY agent_id`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rs, func(row pgx.CollectableRow) (PackageReportInfo, error) {
		var p PackageReportInfo
		err := row.Scan(&p.AgentID, &p.Format, &p.OS, &p.Release, &p.Codename, &p.Kernel, &p.Unsupported,
			&p.Count, &p.Truncated, &p.UpdatedAt)
		return p, err
	})
}

// SearchPackageNames returns the package names installed on any of ids
// whose lower case contains q in lower case ("" matches every name), with
// the number of those agents each is on and its distinct versions: the
// name equal to exact first (when there is one), then by name ignoring
// case (byte order), limit names from offset. total is the number of names that match.
func (s *Store) SearchPackageNames(ctx context.Context, ids []string, q, exact string, limit, offset int) (
	names []PackageNameCount, total int, err error) {
	rs, err := s.pool.Query(ctx, `SELECT name, count(DISTINCT agent_id), count(DISTINCT version), count(*) OVER ()
		FROM agent_package_items
		WHERE agent_id = ANY($1) AND ($2 = '' OR strpos(lower(name), $2) > 0)
		GROUP BY name ORDER BY name = $3 DESC, lower(name) COLLATE "C", name COLLATE "C" LIMIT $4 OFFSET $5`,
		ids, strings.ToLower(q), exact, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	names, err = pgx.CollectRows(rs, func(row pgx.CollectableRow) (PackageNameCount, error) {
		var c PackageNameCount
		err := row.Scan(&c.Name, &c.Servers, &c.Versions, &total)
		return c, err
	})
	if err != nil {
		return nil, 0, err
	}
	if len(names) == 0 && offset > 0 {
		// Past the last page: the window count came with no row.
		err = s.pool.QueryRow(ctx, `SELECT count(DISTINCT name) FROM agent_package_items
			WHERE agent_id = ANY($1) AND ($2 = '' OR strpos(lower(name), $2) > 0)`, ids, strings.ToLower(q)).Scan(&total)
	}
	return names, total, err
}

// PackageVersionCounts returns, for each of names, its versions installed
// on any of ids and on how many of those agents each is, in no order.
func (s *Store) PackageVersionCounts(ctx context.Context, ids, names []string) ([]PackageVersionCount, error) {
	rs, err := s.pool.Query(ctx, `SELECT name, version, count(DISTINCT agent_id) FROM agent_package_items
		WHERE name = ANY($1) AND agent_id = ANY($2) GROUP BY name, version`, names, ids)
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
// version when it is not ""), at most limit of them by agent id, version
// and arch; rows counts them all and servers the agents of ids that have
// name in any version.
func (s *Store) PackageInstalls(ctx context.Context, ids []string, name, version string, limit int) (
	items []PackageItem, rows, servers int, err error) {
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE $2 = '' OR version = $2), count(DISTINCT agent_id)
		FROM agent_package_items WHERE name = $1 AND agent_id = ANY($3)`, name, version, ids).Scan(&rows, &servers); err != nil {
		return nil, 0, 0, err
	}
	rs, err := s.pool.Query(ctx, `SELECT agent_id, name, version, arch, source, source_version FROM agent_package_items
		WHERE name = $1 AND ($2 = '' OR version = $2) AND agent_id = ANY($3)
		ORDER BY agent_id COLLATE "C", version COLLATE "C", arch COLLATE "C" LIMIT $4`, name, version, ids, limit)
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
