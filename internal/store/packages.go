package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/agentproto"
)

// AgentPackages is an agent's stored package report.
type AgentPackages struct {
	AgentID, Hash string
	Report        agentproto.PackageReport
	UpdatedAt     time.Time
}

// PackageSummary is the scalar part of an agent's package report, with its
// last recompute (MatchedAt), the hash of the report that recompute matched
// (MatchedHash) and the open match count.
type PackageSummary struct {
	AgentID, Format, OS, Release, Codename, Kernel, Unsupported string
	Hash, MatchedHash                                           string
	Count, OpenMatches                                          int
	Truncated                                                   bool
	UpdatedAt                                                   time.Time
	MatchedAt                                                   *time.Time
}

// Stale reports whether the stored report is not the one last matched. It
// compares report hashes, never timestamps: the report and the recompute
// are written by different nodes, whose clocks may disagree.
func (p PackageSummary) Stale() bool {
	return p.MatchedAt == nil || p.MatchedHash != p.Hash
}

// SetAgentPackages stores the agent's package report and its hash, in one
// transaction with agents.packages_hash and the report's
// agent_package_items rows. An unknown id is ErrAgentNotFound.
func (s *Store) SetAgentPackages(ctx context.Context, id string, r agentproto.PackageReport, hash string, at time.Time) error {
	if r.Packages == nil {
		r.Packages = []agentproto.Package{}
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE agents SET packages_hash = $2 WHERE id = $1`, id, hash)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return ErrAgentNotFound
		}
		_, err = tx.Exec(ctx, `INSERT INTO agent_packages (agent_id, hash, report, updated_at, format, os, release,
				codename, kernel, unsupported, truncated, count)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
			ON CONFLICT (agent_id) DO UPDATE SET hash = EXCLUDED.hash, report = EXCLUDED.report,
				updated_at = EXCLUDED.updated_at, format = EXCLUDED.format, os = EXCLUDED.os,
				release = EXCLUDED.release, codename = EXCLUDED.codename, kernel = EXCLUDED.kernel,
				unsupported = EXCLUDED.unsupported, truncated = EXCLUDED.truncated, count = EXCLUDED.count`,
			id, hash, b, at, r.Format, r.OS, r.Release, r.Codename, r.Kernel, r.Unsupported, r.Truncated, len(r.Packages))
		if err != nil {
			return err
		}
		return syncPackageItems(ctx, tx, id)
	})
}

// DeleteAgentPackages deletes the agent's package report (its
// agent_package_items rows go with it) and clears its packages_hash (a
// downgrade below 0.9.0, a retire or a revoke).
func (s *Store) DeleteAgentPackages(ctx context.Context, id string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM agent_packages WHERE agent_id = $1`, id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE agents SET packages_hash = '' WHERE id = $1 AND packages_hash <> ''`, id)
		return err
	})
}

// AgentPackages returns the agent's stored package report; ok is false when
// it has none.
func (s *Store) AgentPackages(ctx context.Context, id string) (AgentPackages, bool, error) {
	p := AgentPackages{AgentID: id}
	var b []byte
	err := s.pool.QueryRow(ctx, `SELECT hash, report, updated_at FROM agent_packages WHERE agent_id = $1`, id).
		Scan(&p.Hash, &b, &p.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentPackages{}, false, nil
	}
	if err != nil {
		return AgentPackages{}, false, err
	}
	if err := json.Unmarshal(b, &p.Report); err != nil {
		return AgentPackages{}, false, fmt.Errorf("agent %s packages: %w", id, err)
	}
	return p, true, nil
}

// PackageSummaries returns the package summary of every live (not retired,
// not revoked) agent that has a report, by agent id. It reads only the
// scalar columns, never the report.
func (s *Store) PackageSummaries(ctx context.Context) ([]PackageSummary, error) {
	rs, err := s.pool.Query(ctx, `SELECT p.agent_id, p.format, p.os, p.release, p.codename, p.kernel, p.unsupported,
			p.hash, p.matched_hash, p.count, p.open_matches, p.truncated, p.updated_at, p.matched_at
		FROM agent_packages p JOIN agents a ON a.id = p.agent_id
		WHERE a.retired_at IS NULL AND a.revoked_at IS NULL ORDER BY p.agent_id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rs, func(row pgx.CollectableRow) (PackageSummary, error) {
		var p PackageSummary
		err := row.Scan(&p.AgentID, &p.Format, &p.OS, &p.Release, &p.Codename, &p.Kernel, &p.Unsupported,
			&p.Hash, &p.MatchedHash, &p.Count, &p.OpenMatches, &p.Truncated, &p.UpdatedAt, &p.MatchedAt)
		return p, err
	})
}

// DeleteAllVulnAlerts deletes every vuln_alerts row.
func (s *Store) DeleteAllVulnAlerts(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM vuln_alerts`)
	return err
}
