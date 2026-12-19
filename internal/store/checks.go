package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"uptight.io/uptight/internal/check"
)

// CheckRow is a check definition as stored in the checks table.
type CheckRow struct {
	Name, Type, Env, Severity string
	// Owner is "git" or "ui"; "" means "git".
	Owner string
	Spec  json.RawMessage
}

// SyncResult reports the ids of synced checks and which names were retired.
type SyncResult struct {
	IDs     map[string]int64
	Retired []string
	// Conflicts are the names SyncCentralChecks left alone because another
	// owner holds them; nil for the other syncs.
	Conflicts []string
}

// SyncChecks upserts git- and ui-owned checks and retires git- and ui-owned
// checks that are no longer listed. A git row takes over a ui row of the same
// name, keeping its id.
func (s *Store) SyncChecks(ctx context.Context, rows []CheckRow, at time.Time) (SyncResult, error) {
	res := SyncResult{IDs: make(map[string]int64, len(rows)), Retired: []string{}}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	names := make([]string, 0, len(rows))
	for _, r := range rows {
		var id int64
		owner := r.Owner
		if owner == "" {
			owner = "git"
		}
		err := tx.QueryRow(ctx, `
			INSERT INTO checks (name, type, env, severity, owner, spec, created_at, updated_at, retired_at)
			VALUES ($1, $2, $3, $4, $7, $5, $6, $6, NULL)
			ON CONFLICT (name) DO UPDATE SET type = EXCLUDED.type, env = EXCLUDED.env,
				severity = EXCLUDED.severity, owner = EXCLUDED.owner, spec = EXCLUDED.spec,
				retired_at = NULL, updated_at = EXCLUDED.updated_at
			WHERE checks.owner IN ('git', 'ui')
			RETURNING id`, r.Name, r.Type, r.Env, r.Severity, []byte(r.Spec), at, owner).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			var cur string
			if qerr := tx.QueryRow(ctx, `SELECT owner FROM checks WHERE name = $1`, r.Name).Scan(&cur); qerr != nil {
				return res, fmt.Errorf("sync check %q: %w", r.Name, qerr)
			}
			return res, fmt.Errorf("check name %q is owned by %s", r.Name, cur)
		}
		if err != nil {
			return res, fmt.Errorf("sync check %q: %w", r.Name, err)
		}
		res.IDs[r.Name] = id
		names = append(names, r.Name)
	}

	rs, err := tx.Query(ctx, `
		UPDATE checks SET retired_at = $1
		WHERE owner IN ('git', 'ui') AND retired_at IS NULL AND name <> ALL($2)
		RETURNING name`, at, names)
	if err != nil {
		return res, fmt.Errorf("retire checks: %w", err)
	}
	res.Retired, err = pgx.CollectRows(rs, pgx.RowTo[string])
	if err != nil {
		return res, fmt.Errorf("retire checks: %w", err)
	}
	sort.Strings(res.Retired)
	if err := tx.Commit(ctx); err != nil {
		return res, err
	}
	return res, nil
}

// SyncCentralChecks upserts central-owned checks (the vulnerability
// alerts) and retires central-owned checks that are no longer listed. A
// row whose name another owner holds is left alone and reported in
// Conflicts. It runs every evaluation, so it writes only what changed: a
// listed row whose type, env, severity and spec are unchanged and that is
// not retired keeps its row version and updated_at. A name listed twice
// takes the last row.
func (s *Store) SyncCentralChecks(ctx context.Context, rows []CheckRow, at time.Time) (SyncResult, error) {
	return s.SyncOwnedChecks(ctx, "central", rows, at)
}

// SyncOwnedChecks is SyncCentralChecks for the checks of any owner that
// central derives itself rather than from the config ("central" for the
// vulnerability alerts, "source" for the host data source checks): it
// upserts rows as owner's, retires owner's checks that are no longer listed
// and leaves a name another owner holds alone, reporting it in Conflicts. A
// retired row of another owner is taken over (keeping its id and history):
// a host moved from the agent to a data source keeps its checks' names.
func (s *Store) SyncOwnedChecks(ctx context.Context, owner string, rows []CheckRow, at time.Time) (SyncResult, error) {
	res := SyncResult{IDs: make(map[string]int64, len(rows)), Retired: []string{}}
	byName := make(map[string]int, len(rows))
	var names, types, envs, sevs, specs []string
	for _, r := range rows {
		if i, dup := byName[r.Name]; dup {
			types[i], envs[i], sevs[i], specs[i] = r.Type, r.Env, r.Severity, string(r.Spec)
			continue
		}
		byName[r.Name] = len(names)
		names, types, envs = append(names, r.Name), append(types, r.Type), append(envs, r.Env)
		sevs, specs = append(sevs, r.Severity), append(specs, string(r.Spec))
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if len(names) > 0 {
		rs, err := tx.Query(ctx, `
			INSERT INTO checks (name, type, env, severity, owner, spec, created_at, updated_at, retired_at)
			SELECT u.name, u.type, u.env, u.severity, $7::text, u.spec::jsonb, $6, $6, NULL
			FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) AS u(name, type, env, severity, spec)
			ON CONFLICT (name) DO UPDATE SET type = EXCLUDED.type, env = EXCLUDED.env,
				severity = EXCLUDED.severity, spec = EXCLUDED.spec, retired_at = NULL,
				updated_at = EXCLUDED.updated_at, owner = EXCLUDED.owner
			WHERE (checks.owner = $7::text OR checks.retired_at IS NOT NULL) AND (checks.owner, checks.type, checks.env, checks.severity, checks.spec, checks.retired_at)
				IS DISTINCT FROM (EXCLUDED.owner, EXCLUDED.type, EXCLUDED.env, EXCLUDED.severity, EXCLUDED.spec, NULL::timestamptz)
			RETURNING name, id`, names, types, envs, sevs, specs, at, owner)
		if err != nil {
			return res, fmt.Errorf("sync %s checks: %w", owner, err)
		}
		if err := collectNameIDs(rs, res.IDs); err != nil {
			return res, fmt.Errorf("sync %s checks: %w", owner, err)
		}
		// A name not returned is unchanged (central) or another owner's.
		var rest []string
		for _, n := range names {
			if _, ok := res.IDs[n]; !ok {
				rest = append(rest, n)
			}
		}
		if len(rest) > 0 {
			rs, err := tx.Query(ctx, `SELECT name, id FROM checks WHERE name = ANY($1) AND owner = $2::text`, rest, owner)
			if err != nil {
				return res, fmt.Errorf("sync %s checks: %w", owner, err)
			}
			if err := collectNameIDs(rs, res.IDs); err != nil {
				return res, fmt.Errorf("sync %s checks: %w", owner, err)
			}
			for _, n := range rest {
				if _, ok := res.IDs[n]; !ok {
					res.Conflicts = append(res.Conflicts, n)
				}
			}
		}
	}
	synced := make([]string, 0, len(res.IDs)) // never nil: <> ALL(NULL) would retire nothing
	for n := range res.IDs {
		synced = append(synced, n)
	}

	rs, err := tx.Query(ctx, `
		UPDATE checks SET retired_at = $1
		WHERE owner = $3::text AND retired_at IS NULL AND name <> ALL($2)
		RETURNING name`, at, synced, owner)
	if err != nil {
		return res, fmt.Errorf("retire %s checks: %w", owner, err)
	}
	res.Retired, err = pgx.CollectRows(rs, pgx.RowTo[string])
	if err != nil {
		return res, fmt.Errorf("retire %s checks: %w", owner, err)
	}
	sort.Strings(res.Retired)
	sort.Strings(res.Conflicts)
	if err := tx.Commit(ctx); err != nil {
		return res, err
	}
	return res, nil
}

// collectNameIDs reads (name, id) rows into ids.
func collectNameIDs(rs pgx.Rows, ids map[string]int64) error {
	defer rs.Close()
	for rs.Next() {
		var n string
		var id int64
		if err := rs.Scan(&n, &id); err != nil {
			return err
		}
		ids[n] = id
	}
	return rs.Err()
}

// CentralCheck is a live (non-retired) central-owned check row.
type CentralCheck struct {
	ID                        int64
	Name, Type, Env, Severity string
	Spec                      json.RawMessage
}

// CentralChecks returns the live central-owned checks, by name.
func (s *Store) CentralChecks(ctx context.Context) ([]CentralCheck, error) {
	return s.OwnedChecks(ctx, "central")
}

// OwnedChecks returns the live checks of owner, by name.
func (s *Store) OwnedChecks(ctx context.Context, owner string) ([]CentralCheck, error) {
	rs, err := s.pool.Query(ctx, `SELECT id, name, type, env, severity, spec FROM checks
		WHERE owner = $1 AND retired_at IS NULL ORDER BY name`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rs, func(row pgx.CollectableRow) (CentralCheck, error) {
		var c CentralCheck
		var spec []byte
		err := row.Scan(&c.ID, &c.Name, &c.Type, &c.Env, &c.Severity, &spec)
		c.Spec = spec
		return c, err
	})
}

// StoredCheck describes a check row from the checks table (retired included).
type StoredCheck struct {
	Name, Type, Env, Severity, Owner, AgentID string
	Spec                                      json.RawMessage
}

// CheckSpec returns check name's stored check row (retired checks included),
// or false when no row exists.
func (s *Store) CheckSpec(ctx context.Context, name string) (StoredCheck, bool, error) {
	var c StoredCheck
	var aid *string
	var spec []byte
	err := s.pool.QueryRow(ctx, `SELECT name, type, env, severity, owner, agent_id, spec FROM checks WHERE name = $1`, name).
		Scan(&c.Name, &c.Type, &c.Env, &c.Severity, &c.Owner, &aid, &spec)
	if errors.Is(err, pgx.ErrNoRows) {
		return StoredCheck{}, false, nil
	}
	if err != nil {
		return StoredCheck{}, false, fmt.Errorf("read check spec %q: %w", name, err)
	}
	if aid != nil {
		c.AgentID = *aid
	}
	c.Spec = json.RawMessage(spec)
	return c, true, nil
}

// ResultRow is one check execution result.
type ResultRow struct {
	Time      time.Time
	CheckID   int64
	Status    check.Status
	LatencyMS int
	Message   string
	Detail    json.RawMessage
	// Value and Value2 are a disk check's used % and inode used %;
	// nil when not measured. Stored for every status.
	Value, Value2 *int
	// Timing is an HTTP check's phase durations (ms) and body bytes; nil
	// when not measured. Stored for every status.
	Timing *check.HTTPTiming
	// KeepDetail stores Detail on an up row too (a run_from location's
	// {"location":...}); otherwise an up row has no detail.
	KeepDetail bool
	// KeepMessage stores Message on an up row too (e.g., zip download file
	// count and size); otherwise an up row has a NULL message.
	KeepMessage bool
}

// pctValue is a percentage for a smallint column: nil when p is nil or
// outside 0..100, so a bad value never fails the insert.
func pctValue(p *int) *int16 {
	if p == nil || *p < 0 || *p > 100 {
		return nil
	}
	v := int16(*p)
	return &v
}

func timingCols(t *check.HTTPTiming) (dns, conn, tls, wait, dl *int32, bodyBytes *int64) {
	if t == nil {
		return nil, nil, nil, nil, nil, nil
	}
	clamp32 := func(v int) *int32 {
		c := int32(min(max(0, v), math.MaxInt32))
		return &c
	}
	b := max(0, t.Bytes)
	return clamp32(t.DNSMS), clamp32(t.ConnectMS), clamp32(t.TLSMS), clamp32(t.WaitMS), clamp32(t.DownloadMS), &b
}

// InsertResult stores a result. Message and detail are kept only when the
// status is not up; Value, Value2 and Timing are kept for every status (NULL
// when nil or out of range). A missing partition is created and the insert
// retried once.
func (s *Store) InsertResult(ctx context.Context, r ResultRow) error {
	var msg *string
	var detail []byte
	if r.Status != check.StatusUp || r.KeepMessage {
		m := check.CleanText(r.Message)
		msg = &m
	}
	if (r.Status != check.StatusUp || r.KeepDetail) && len(r.Detail) > 0 {
		detail = r.Detail
	}
	value, value2 := pctValue(r.Value), pctValue(r.Value2)
	dns, conn, tls, wait, dl, bodyBytes := timingCols(r.Timing)
	const q = `INSERT INTO results (time, check_id, status, latency_ms, message, detail, value, value2, dns_ms, connect_ms, tls_ms, wait_ms, download_ms, body_bytes)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`
	insert := func() error {
		_, err := s.pool.Exec(ctx, q, r.Time, r.CheckID, int16(r.Status), r.LatencyMS, msg, detail, value, value2,
			dns, conn, tls, wait, dl, bodyBytes)
		return err
	}
	err := insert()
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23514" {
		if err := s.ensureDay(ctx, s.pool, r.Time); err != nil {
			return err
		}
		err = insert()
	}
	return err
}

// RecordRevision records a config revision attempt.
func (s *Store) RecordRevision(ctx context.Context, revision string, applied bool, problems []string, at time.Time) error {
	if problems == nil {
		problems = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO config_revisions (revision, applied, problems, created_at) VALUES ($1, $2, $3, $4)`,
		revision, applied, problems, at)
	return err
}

// LastAppliedRevision returns the most recent successfully applied revision.
func (s *Store) LastAppliedRevision(ctx context.Context) (string, bool, error) {
	var rev string
	err := s.pool.QueryRow(ctx, `SELECT revision FROM config_revisions WHERE applied ORDER BY id DESC LIMIT 1`).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return rev, true, nil
}

// AgentCheckRow is an agent-owned check definition. Spec is opaque to the store.
type AgentCheckRow struct {
	Name, Type, Env, Severity string
	Spec                      json.RawMessage
}

// SyncAgentChecks upserts the checks of one agent and retires that agent's
// checks that are no longer listed. A retired check of another agent is taken
// over (its check_state is dropped); any other conflict is an error.
//
// It runs on every inventory change under the agent's lock, so it writes only
// what changed: a listed row that is the agent's, live, and has the same type,
// env, severity and spec (compared as jsonb) is only read, keeping its row
// version and updated_at, and is not even locked. A name listed twice takes
// the last row.
func (s *Store) SyncAgentChecks(ctx context.Context, agentID string, rows []AgentCheckRow, at time.Time) (SyncResult, error) {
	res := SyncResult{IDs: make(map[string]int64, len(rows)), Retired: []string{}}
	byName := make(map[string]int, len(rows))
	names := make([]string, 0, len(rows)) // never nil: <> ALL(NULL) would retire nothing
	var types, envs, sevs, specs []string
	for _, r := range rows {
		if i, dup := byName[r.Name]; dup {
			types[i], envs[i], sevs[i], specs[i] = r.Type, r.Env, r.Severity, string(r.Spec)
			continue
		}
		byName[r.Name] = len(names)
		names, types, envs = append(names, r.Name), append(types, r.Type), append(envs, r.Env)
		sevs, specs = append(sevs, r.Severity), append(specs, string(r.Spec))
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if len(names) > 0 {
		// Diff first, read only: an unchanged row gets no write and no row
		// lock (ON CONFLICT DO UPDATE ... WHERE false would still lock it).
		rs, err := tx.Query(ctx, `
			SELECT u.ord, c.id
			FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[])
				WITH ORDINALITY AS u(name, type, env, severity, spec, ord)
			JOIN checks c ON c.name = u.name
			WHERE c.owner = 'agent' AND c.agent_id = $6 AND c.retired_at IS NULL
				AND c.type = u.type AND c.env = u.env AND c.severity = u.severity AND c.spec = u.spec::jsonb`,
			names, types, envs, sevs, specs, agentID)
		if err != nil {
			return res, fmt.Errorf("diff agent checks: %w", err)
		}
		same := make([]bool, len(names))
		for rs.Next() {
			var ord, id int64
			if err := rs.Scan(&ord, &id); err != nil {
				rs.Close()
				return res, fmt.Errorf("diff agent checks: %w", err)
			}
			same[ord-1] = true
			res.IDs[names[ord-1]] = id
		}
		rs.Close()
		if err := rs.Err(); err != nil {
			return res, fmt.Errorf("diff agent checks: %w", err)
		}

		var cn, ct, ce, cs, cp []string
		for i, n := range names {
			if !same[i] {
				cn, ct, ce = append(cn, n), append(ct, types[i]), append(ce, envs[i])
				cs, cp = append(cs, sevs[i]), append(cp, specs[i])
			}
		}
		if len(cn) > 0 {
			rs, err := tx.Query(ctx, `
				INSERT INTO checks (name, type, env, severity, owner, agent_id, spec, created_at, updated_at, retired_at)
				SELECT u.name, u.type, u.env, u.severity, 'agent', $6, u.spec::jsonb, $7, $7, NULL
				FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::text[]) AS u(name, type, env, severity, spec)
				ON CONFLICT (name) DO UPDATE SET type = EXCLUDED.type, env = EXCLUDED.env,
					severity = EXCLUDED.severity, spec = EXCLUDED.spec,
					retired_at = NULL, updated_at = EXCLUDED.updated_at
				WHERE checks.owner = 'agent' AND checks.agent_id = EXCLUDED.agent_id
				RETURNING name, id`, cn, ct, ce, cs, cp, agentID, at)
			if err != nil {
				return res, fmt.Errorf("sync agent checks: %w", err)
			}
			if err := collectNameIDs(rs, res.IDs); err != nil {
				return res, fmt.Errorf("sync agent checks: %w", err)
			}
			// A name not returned is held by another owner or agent.
			for i, n := range cn {
				if _, ok := res.IDs[n]; ok {
					continue
				}
				id, err := takeOverAgentCheck(ctx, tx, agentID,
					AgentCheckRow{Name: n, Type: ct[i], Env: ce[i], Severity: cs[i], Spec: json.RawMessage(cp[i])}, at)
				if err != nil {
					return res, err
				}
				res.IDs[n] = id
			}
		}
	}

	rs, err := tx.Query(ctx, `
		UPDATE checks SET retired_at = $1
		WHERE owner = 'agent' AND agent_id = $2 AND retired_at IS NULL AND name <> ALL($3)
		RETURNING name`, at, agentID, names)
	if err != nil {
		return res, fmt.Errorf("retire agent checks: %w", err)
	}
	res.Retired, err = pgx.CollectRows(rs, pgx.RowTo[string])
	if err != nil {
		return res, fmt.Errorf("retire agent checks: %w", err)
	}
	sort.Strings(res.Retired)
	if err := tx.Commit(ctx); err != nil {
		return res, err
	}
	return res, nil
}

// takeOverAgentCheck handles a name conflict: it takes over a retired row of
// another agent, and otherwise reports who owns the name.
func takeOverAgentCheck(ctx context.Context, tx pgx.Tx, agentID string, r AgentCheckRow, at time.Time) (int64, error) {
	var id int64
	err := tx.QueryRow(ctx, `
		UPDATE checks SET agent_id = $2, retired_at = NULL, type = $3, env = $4, severity = $5,
			spec = $6, updated_at = $7
		WHERE name = $1 AND owner = 'agent' AND retired_at IS NOT NULL AND agent_id IS DISTINCT FROM $2
		RETURNING id`, r.Name, agentID, r.Type, r.Env, r.Severity, []byte(r.Spec), at).Scan(&id)
	if err == nil {
		if _, err := tx.Exec(ctx, `DELETE FROM check_state WHERE check_name = $1`, r.Name); err != nil {
			return 0, fmt.Errorf("sync agent check %q: %w", r.Name, err)
		}
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("sync agent check %q: %w", r.Name, err)
	}
	var owner string
	var other *string
	if err := tx.QueryRow(ctx, `SELECT owner, agent_id FROM checks WHERE name = $1`, r.Name).Scan(&owner, &other); err != nil {
		return 0, fmt.Errorf("sync agent check %q: %w", r.Name, err)
	}
	if owner == "agent" && other != nil {
		return 0, fmt.Errorf("check name %q belongs to agent %s", r.Name, *other)
	}
	return 0, fmt.Errorf("check name %q is owned by %s", r.Name, owner)
}

// AgentCheckRef describes a live (non-retired) agent check.
type AgentCheckRef struct {
	ID                  int64
	AgentID             string
	Type, Env, Severity string
	Spec                json.RawMessage
}

// AgentCheckIDs returns the non-retired agent checks by name.
func (s *Store) AgentCheckIDs(ctx context.Context) (map[string]AgentCheckRef, error) {
	rs, err := s.pool.Query(ctx, `SELECT name, id, agent_id, type, env, severity, spec FROM checks
		WHERE owner = 'agent' AND retired_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]AgentCheckRef{}
	for rs.Next() {
		var name string
		var ref AgentCheckRef
		var aid *string
		var spec []byte
		if err := rs.Scan(&name, &ref.ID, &aid, &ref.Type, &ref.Env, &ref.Severity, &spec); err != nil {
			return nil, err
		}
		if aid != nil {
			ref.AgentID = *aid
		}
		ref.Spec = json.RawMessage(spec)
		out[name] = ref
	}
	return out, rs.Err()
}

// AgentCheckNames returns every agent-owned check name, retired or not, sorted.
func (s *Store) AgentCheckNames(ctx context.Context) ([]string, error) {
	rs, err := s.pool.Query(ctx, `SELECT name FROM checks WHERE owner = 'agent' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rs, pgx.RowTo[string])
}

// Revision is one recorded config revision attempt.
type Revision struct {
	ID        int64
	Revision  string
	Applied   bool
	Problems  []string
	CreatedAt time.Time
}

// RecentRevisions returns the newest limit revision attempts, newest first.
func (s *Store) RecentRevisions(ctx context.Context, limit int) ([]Revision, error) {
	rs, err := s.pool.Query(ctx, `SELECT id, revision, applied, problems, created_at FROM config_revisions ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []Revision{}
	for rs.Next() {
		var r Revision
		if err := rs.Scan(&r.ID, &r.Revision, &r.Applied, &r.Problems, &r.CreatedAt); err != nil {
			return nil, err
		}
		if r.Problems == nil {
			r.Problems = []string{}
		}
		out = append(out, r)
	}
	return out, rs.Err()
}
