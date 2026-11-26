package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/hostname"
)

var (
	ErrAgentNotFound = errors.New("agent not found")
	ErrAgentRevoked  = errors.New("agent revoked")
	ErrAgentRetired  = errors.New("agent retired")
	ErrAgentEnrolled = errors.New("agent already enrolled")
	// ErrDecisionNotFound is a delete of a decision id that does not exist.
	ErrDecisionNotFound = errors.New("decision not found")
	// ErrDecisionChanged is a guarded delete whose decision has another action.
	ErrDecisionChanged = errors.New("decision changed since you opened it")
)

// Agent is an enrolled agent. KeyHash is "" while the agent has no key.
type Agent struct {
	ID, Hostname, DisplayHost, KeyHash, Version, TokenName, InventoryHash, AssignmentVersion string
	ReportedTags                                                                             map[string]string
	Inventory                                                                                []agentproto.InventoryItem
	EnrolledAt                                                                               time.Time
	LastSeenAt, RevokedAt, RetiredAt                                                         *time.Time
	// VersionSince is when the reported version last changed (central's
	// clock).
	VersionSince time.Time
	// Upgrade is the agent's last upgrade report (nil: none yet).
	Upgrade *UpgradeState
	// UpgradeRequested is the last upgrade order central recorded (nil:
	// none).
	UpgradeRequested *UpgradeRequest
	// PackagesHash is the hash of the agent's stored package report
	// (agentproto.PackagesHash over what the agent sent); "" when none.
	PackagesHash string
}

// UpgradeState is agents.upgrade: the agent's last report, and the central
// time its Last outcome was first seen (nil while Last is nil).
type UpgradeState struct {
	agentproto.UpgradeReport
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
}

// UpgradeRequest is agents.upgrade_requested: the order central recorded.
type UpgradeRequest struct {
	Version string    `json:"version"`
	At      time.Time `json:"at"`
	Attempt int       `json:"attempt"`
	Manual  bool      `json:"manual"`
	Canary  bool      `json:"canary"`
	// Done is set once the agent reported a version >= Version after At,
	// so a later downgrade by hand never revives the request.
	Done bool `json:"done"`
}

const agentCols = `id, hostname, display_host, key_hash, version, reported_tags, token_name, enrolled_at,
	last_seen_at, revoked_at, retired_at, inventory, inventory_hash, assignment_version,
	version_since, upgrade, upgrade_requested, packages_hash`

func scanAgent(row pgx.Row) (Agent, error) {
	var a Agent
	var key *string
	var tags, inv, upgrade, requested []byte
	err := row.Scan(&a.ID, &a.Hostname, &a.DisplayHost, &key, &a.Version, &tags, &a.TokenName, &a.EnrolledAt,
		&a.LastSeenAt, &a.RevokedAt, &a.RetiredAt, &inv, &a.InventoryHash, &a.AssignmentVersion,
		&a.VersionSince, &upgrade, &requested, &a.PackagesHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrAgentNotFound
	}
	if err != nil {
		return a, err
	}
	if key != nil {
		a.KeyHash = *key
	}
	if err := json.Unmarshal(tags, &a.ReportedTags); err != nil {
		return a, fmt.Errorf("agent %s tags: %w", a.ID, err)
	}
	if err := json.Unmarshal(inv, &a.Inventory); err != nil {
		return a, fmt.Errorf("agent %s inventory: %w", a.ID, err)
	}
	if err := a.decodeUpgrade(upgrade, requested); err != nil {
		return a, err
	}
	return a, nil
}

// decodeUpgrade decodes the upgrade and upgrade_requested columns (nil:
// NULL).
func (a *Agent) decodeUpgrade(upgrade, requested []byte) error {
	if upgrade != nil {
		a.Upgrade = &UpgradeState{}
		if err := json.Unmarshal(upgrade, a.Upgrade); err != nil {
			return fmt.Errorf("agent %s upgrade: %w", a.ID, err)
		}
	}
	if requested != nil {
		a.UpgradeRequested = &UpgradeRequest{}
		if err := json.Unmarshal(requested, a.UpgradeRequested); err != nil {
			return fmt.Errorf("agent %s upgrade_requested: %w", a.ID, err)
		}
	}
	return nil
}

// CleanTags returns tags with every key and value passed through
// check.CleanText. It is the single definition of how reported tags are
// cleaned, shared by the store and the agents manager.
func CleanTags(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[check.CleanText(k)] = check.CleanText(v)
	}
	return out
}

// CleanInventory returns items with every text field passed through
// check.CleanText. It is the single definition of how inventory is cleaned,
// shared by the store and the agents manager.
func CleanInventory(items []agentproto.InventoryItem) []agentproto.InventoryItem {
	out := make([]agentproto.InventoryItem, 0, len(items))
	for _, it := range items {
		out = append(out, agentproto.InventoryItem{
			Kind: check.CleanText(it.Kind), Identity: check.CleanText(it.Identity), Display: check.CleanText(it.Display),
			User: check.CleanText(it.User), State: check.CleanText(it.State), Description: check.CleanText(it.Description),
			Vendor: check.CleanText(it.Vendor), Version: check.CleanText(it.Version), VendorSource: check.CleanText(it.VendorSource),
			Container: cleanContainerItem(it.Container),
		})
	}
	return out
}

func idPrefix(id string) string {
	if len(id) > 6 {
		return id[:6]
	}
	return id
}

// displayHost picks the sanitised hostname, or hostname-<id6> when another
// active agent already holds it.
func displayHost(ctx context.Context, tx pgx.Tx, id, host string) (string, error) {
	base := hostname.Display(host)
	var taken bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM agents WHERE display_host = $1 AND retired_at IS NULL AND id <> $2)`,
		base, id).Scan(&taken)
	if err != nil {
		return "", err
	}
	if taken {
		return base + "-" + idPrefix(id), nil
	}
	return base, nil
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// EnrollAgent creates or reactivates an agent. See the Agent lifecycle rules:
// revoked, retired and active agents are refused.
func (s *Store) EnrollAgent(ctx context.Context, a Agent) (Agent, error) {
	a.Hostname = check.CleanText(a.Hostname)
	a.Version = check.CleanText(a.Version)
	a.TokenName = check.CleanText(a.TokenName)
	tags := CleanTags(a.ReportedTags)
	tagJSON, _ := json.Marshal(tags)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Agent{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	var revoked, retired *time.Time
	var key *string
	err = tx.QueryRow(ctx, `SELECT revoked_at, retired_at, key_hash FROM agents WHERE id = $1 FOR UPDATE`, a.ID).Scan(&revoked, &retired, &key)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// A concurrent insert of the same id surfaces as a unique violation.
		host, err := displayHost(ctx, tx, a.ID, a.Hostname)
		if err != nil {
			return Agent{}, err
		}
		_, err = tx.Exec(ctx, `INSERT INTO agents (id, hostname, display_host, key_hash, version, reported_tags, token_name, enrolled_at, version_since)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`,
			a.ID, a.Hostname, host, nullIfEmpty(a.KeyHash), a.Version, tagJSON, a.TokenName, a.EnrolledAt)
		if err != nil {
			return Agent{}, fmt.Errorf("enroll agent: %w", err)
		}
	case err != nil:
		return Agent{}, err
	case revoked != nil:
		return Agent{}, ErrAgentRevoked
	case retired != nil:
		return Agent{}, ErrAgentRetired
	case key != nil:
		return Agent{}, ErrAgentEnrolled
	default:
		host, err := displayHost(ctx, tx, a.ID, a.Hostname)
		if err != nil {
			return Agent{}, err
		}
		// A re-enrolled agent on a new version never inherits the soak time
		// of its old one.
		_, err = tx.Exec(ctx, `UPDATE agents SET key_hash = $2, token_name = $3, hostname = $4,
			version_since = CASE WHEN version IS DISTINCT FROM $5 THEN $8 ELSE version_since END, version = $5,
			reported_tags = $6, display_host = $7 WHERE id = $1`,
			a.ID, nullIfEmpty(a.KeyHash), a.TokenName, a.Hostname, a.Version, tagJSON, host, a.EnrolledAt)
		if err != nil {
			return Agent{}, fmt.Errorf("reactivate agent: %w", err)
		}
	}
	out, err := scanAgent(tx.QueryRow(ctx, `SELECT `+agentCols+` FROM agents WHERE id = $1`, a.ID))
	if err != nil {
		return Agent{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Agent{}, err
	}
	return out, nil
}

// AgentByKeyHash finds the agent holding the key hash. An empty hash never matches.
func (s *Store) AgentByKeyHash(ctx context.Context, hash string) (Agent, error) {
	if hash == "" {
		return Agent{}, ErrAgentNotFound
	}
	return scanAgent(s.pool.QueryRow(ctx, `SELECT `+agentCols+` FROM agents WHERE key_hash = $1`, hash))
}

// AgentByID returns any agent row, retired included.
func (s *Store) AgentByID(ctx context.Context, id string) (Agent, error) {
	return scanAgent(s.pool.QueryRow(ctx, `SELECT `+agentCols+` FROM agents WHERE id = $1`, id))
}

// ListAgents returns non-retired agents sorted by display host.
func (s *Store) ListAgents(ctx context.Context) ([]Agent, error) {
	rs, err := s.pool.Query(ctx, `SELECT `+agentCols+` FROM agents WHERE retired_at IS NULL ORDER BY display_host`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []Agent{}
	for rs.Next() {
		a, err := scanAgent(rs)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rs.Err()
}

// ListAgentSummaries is ListAgents without the inventory: KeyHash, Inventory
// and InventoryHash are left empty. Periodic and list views use it so they
// never decode every agent's inventory.
func (s *Store) ListAgentSummaries(ctx context.Context) ([]Agent, error) {
	rs, err := s.pool.Query(ctx, `SELECT id, hostname, display_host, version, reported_tags, token_name, enrolled_at,
		last_seen_at, revoked_at, retired_at, assignment_version, version_since, upgrade, upgrade_requested
		FROM agents WHERE retired_at IS NULL ORDER BY display_host`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []Agent{}
	for rs.Next() {
		var a Agent
		var tags, upgrade, requested []byte
		if err := rs.Scan(&a.ID, &a.Hostname, &a.DisplayHost, &a.Version, &tags, &a.TokenName, &a.EnrolledAt,
			&a.LastSeenAt, &a.RevokedAt, &a.RetiredAt, &a.AssignmentVersion, &a.VersionSince, &upgrade, &requested); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(tags, &a.ReportedTags); err != nil {
			return nil, fmt.Errorf("agent %s tags: %w", a.ID, err)
		}
		if err := a.decodeUpgrade(upgrade, requested); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rs.Err()
}

// TouchAgent records a sighting and the agent's reported facts. When the
// reported version changes, version_since becomes at.
func (s *Store) TouchAgent(ctx context.Context, id string, at time.Time, version, hostname string, tags map[string]string) error {
	tagJSON, _ := json.Marshal(CleanTags(tags))
	ct, err := s.pool.Exec(ctx, `UPDATE agents SET last_seen_at = $2,
		version_since = CASE WHEN version IS DISTINCT FROM $3 THEN $2 ELSE version_since END,
		version = $3, hostname = $4, reported_tags = $5 WHERE id = $1`,
		id, at, check.CleanText(version), check.CleanText(hostname), tagJSON)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrAgentNotFound
	}
	return nil
}

// SetUpgradeReport stores the agent's last upgrade report. Its text fields
// pass through check.CleanText.
func (s *Store) SetUpgradeReport(ctx context.Context, id string, u UpgradeState) error {
	u.Reason = check.CleanText(u.Reason)
	u.Method = check.CleanText(u.Method)
	if u.Last != nil {
		last := *u.Last
		last.Version = check.CleanText(last.Version)
		last.State = check.CleanText(last.State)
		last.Error = check.CleanText(last.Error)
		u.Last = &last
	}
	b, err := json.Marshal(u)
	if err != nil {
		return err
	}
	return s.setAgentJSON(ctx, `UPDATE agents SET upgrade = $2 WHERE id = $1`, id, b)
}

// SetUpgradeRequest records the upgrade order central sent the agent.
func (s *Store) SetUpgradeRequest(ctx context.Context, id string, r UpgradeRequest) error {
	r.Version = check.CleanText(r.Version)
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.setAgentJSON(ctx, `UPDATE agents SET upgrade_requested = $2 WHERE id = $1`, id, b)
}

// setAgentJSON runs an UPDATE of one agent's jsonb column ($1 id, $2 value).
func (s *Store) setAgentJSON(ctx context.Context, sql, id string, b []byte) error {
	ct, err := s.pool.Exec(ctx, sql, id, b)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrAgentNotFound
	}
	return nil
}

// SetInventory stores the agent's inventory and its hash.
func (s *Store) SetInventory(ctx context.Context, id string, items []agentproto.InventoryItem, hash string) error {
	inv, _ := json.Marshal(CleanInventory(items))
	ct, err := s.pool.Exec(ctx, `UPDATE agents SET inventory = $2, inventory_hash = $3 WHERE id = $1`, id, inv, check.CleanText(hash))
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrAgentNotFound
	}
	return nil
}

// SetAssignmentVersion records the last assignment version sent to the agent.
func (s *Store) SetAssignmentVersion(ctx context.Context, id, version string) error {
	ct, err := s.pool.Exec(ctx, `UPDATE agents SET assignment_version = $2 WHERE id = $1`, id, version)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrAgentNotFound
	}
	return nil
}

// RevokeAgent marks the agent revoked and keeps its key hash.
func (s *Store) RevokeAgent(ctx context.Context, id string, at time.Time) error {
	ct, err := s.pool.Exec(ctx, `UPDATE agents SET revoked_at = $2 WHERE id = $1`, id, at)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return ErrAgentNotFound
	}
	return nil
}

// RetireAgent retires the agent and its checks and returns the retired check names.
func (s *Store) RetireAgent(ctx context.Context, id string, at time.Time) ([]string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	ct, err := tx.Exec(ctx, `UPDATE agents SET retired_at = $2, key_hash = NULL WHERE id = $1 AND retired_at IS NULL`, id, at)
	if err != nil {
		return nil, err
	}
	if ct.RowsAffected() == 0 {
		return nil, ErrAgentNotFound
	}
	rs, err := tx.Query(ctx, `UPDATE checks SET retired_at = $2
		WHERE owner = 'agent' AND agent_id = $1 AND retired_at IS NULL RETURNING name`, id, at)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rs, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return names, nil
}

// ResetAgentKey clears the key, revoked and retired marks so the next enroll
// succeeds. A previously retired agent gets its display host recomputed.
func (s *Store) ResetAgentKey(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	var hostname string
	var retired *time.Time
	err = tx.QueryRow(ctx, `SELECT hostname, retired_at FROM agents WHERE id = $1 FOR UPDATE`, id).Scan(&hostname, &retired)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrAgentNotFound
	}
	if err != nil {
		return err
	}
	host := ""
	if retired != nil {
		if host, err = displayHost(ctx, tx, id, hostname); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE agents SET key_hash = NULL, revoked_at = NULL, retired_at = NULL,
		display_host = CASE WHEN $2 <> '' THEN $2 ELSE display_host END WHERE id = $1`, id, host)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Decision is a one-off discovery decision. AgentID "" applies to all agents.
type Decision struct {
	ID                                int64
	AgentID                           string
	Kind, Identity, Action, CreatedBy string
	CreatedAt                         time.Time
	// Previous is the action an upsert replaced, "" for a new row. PutDecision
	// and IgnoreEverywhere set it; it is never read from the table.
	Previous string
}

// putDecisionSQL upserts a decision on its scope and returns its id and the
// action it replaced ("" for a new row).
const putDecisionSQL = `
	WITH old AS (SELECT action FROM discovery_decisions
	             WHERE COALESCE(agent_id, '') = COALESCE($1::text, '') AND kind = $2 AND identity = $3)
	INSERT INTO discovery_decisions (agent_id, kind, identity, action, created_by, created_at)
	VALUES ($1, $2, $3, $4, $5, $6)
	ON CONFLICT (COALESCE(agent_id, ''), kind, identity)
	DO UPDATE SET action = EXCLUDED.action, created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at
	RETURNING id, COALESCE((SELECT action FROM old), '')`

// decisionCols are the columns scanned by scanDecision.
const decisionCols = `id, COALESCE(agent_id, ''), kind, identity, action, created_by, created_at`

func scanDecision(row pgx.Row) (Decision, error) {
	var d Decision
	err := row.Scan(&d.ID, &d.AgentID, &d.Kind, &d.Identity, &d.Action, &d.CreatedBy, &d.CreatedAt)
	return d, err
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func putDecision(ctx context.Context, q rowQuerier, d Decision) (Decision, error) {
	d.Kind, d.Identity = check.CleanText(d.Kind), check.CleanText(d.Identity)
	d.CreatedBy = check.CleanText(d.CreatedBy)
	err := q.QueryRow(ctx, putDecisionSQL, nullIfEmpty(d.AgentID), d.Kind, d.Identity, d.Action, d.CreatedBy,
		d.CreatedAt).Scan(&d.ID, &d.Previous)
	return d, err
}

// PutDecision upserts a decision on its (agent, kind, identity) scope, keeping
// the row id, and reports the action it replaced in Previous.
func (s *Store) PutDecision(ctx context.Context, d Decision) (Decision, error) {
	return putDecision(ctx, s.pool, d)
}

// DeleteDecision removes a decision by id and returns it. A non-empty action
// guards the delete: a decision with another action is left alone and the
// call answers ErrDecisionChanged. A missing id answers ErrDecisionNotFound.
func (s *Store) DeleteDecision(ctx context.Context, id int64, action string) (Decision, error) {
	d, err := scanDecision(s.pool.QueryRow(ctx, `DELETE FROM discovery_decisions
		WHERE id = $1 AND ($2 = '' OR action = $2) RETURNING `+decisionCols, id, action))
	if !errors.Is(err, pgx.ErrNoRows) {
		return d, err
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM discovery_decisions WHERE id = $1)`,
		id).Scan(&exists); err != nil {
		return Decision{}, err
	}
	if exists {
		return Decision{}, ErrDecisionChanged
	}
	return Decision{}, ErrDecisionNotFound
}

// IgnoreEverywhere upserts the global ignore d and, in the same transaction,
// deletes every per-server watch decision of the same item, since a
// per-server decision beats a global one. It returns the global decision
// (with Previous) and the deleted decisions sorted by agent id. Per-server
// ignores are kept.
func (s *Store) IgnoreEverywhere(ctx context.Context, d Decision) (Decision, []Decision, error) {
	if d.AgentID != "" || d.Action != "ignore" {
		return Decision{}, nil, errors.New("IgnoreEverywhere needs a global ignore")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Decision{}, nil, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	d, err = putDecision(ctx, tx, d)
	if err != nil {
		return Decision{}, nil, err
	}
	rs, err := tx.Query(ctx, `DELETE FROM discovery_decisions
		WHERE agent_id IS NOT NULL AND kind = $1 AND identity = $2 AND action = 'watch' RETURNING `+decisionCols,
		d.Kind, d.Identity)
	if err != nil {
		return Decision{}, nil, err
	}
	cleared, err := pgx.CollectRows(rs, func(row pgx.CollectableRow) (Decision, error) { return scanDecision(row) })
	if err != nil {
		return Decision{}, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Decision{}, nil, err
	}
	slices.SortFunc(cleared, func(a, b Decision) int { return strings.Compare(a.AgentID, b.AgentID) })
	return d, cleared, nil
}

// AgentHost is the display host of one agent and whether it is retired.
type AgentHost struct {
	DisplayHost string
	Retired     bool
}

// AgentHosts returns the display host of every agent, retired included, by
// id. It loads no inventory.
func (s *Store) AgentHosts(ctx context.Context) (map[string]AgentHost, error) {
	rs, err := s.pool.Query(ctx, `SELECT id, display_host, retired_at IS NOT NULL FROM agents`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]AgentHost{}
	for rs.Next() {
		var id string
		var h AgentHost
		if err := rs.Scan(&id, &h.DisplayHost, &h.Retired); err != nil {
			return nil, err
		}
		out[id] = h
	}
	return out, rs.Err()
}

// ListDecisions returns all decisions, global first, then by agent, kind, identity.
func (s *Store) ListDecisions(ctx context.Context) ([]Decision, error) {
	rs, err := s.pool.Query(ctx, `SELECT `+decisionCols+`
		FROM discovery_decisions ORDER BY COALESCE(agent_id, ''), kind, identity`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []Decision{}
	for rs.Next() {
		d, err := scanDecision(rs)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rs.Err()
}
