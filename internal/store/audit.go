package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/check"
)

// AuditEntry is one audit_log row. Detail is a JSON object and never holds a
// config spec.
//
// ActorUserID is the users row of the actor (0 when the actor is no user:
// a config token, the api_token, the system, a row written before users
// existed). Auth says how the request was authenticated: session, header,
// token:<id>, mcp:<name|id>, maintenance:<name>, api_token, relay, cli or
// system; empty on rows written before migration 00017.
type AuditEntry struct {
	ID                                int64
	At                                time.Time
	Actor, Action, TargetKind, Target string
	Detail                            json.RawMessage
	ActorUserID                       int64
	Auth                              string
}

// AuditFilter selects audit rows, newest first. BeforeID is a cursor.
//
// UserID keeps the rows that user acted in: rows recording their id, and,
// for rows written before users were recorded (no actor id), rows whose
// actor is the user's username. Action keeps rows of that action.
type AuditFilter struct {
	TargetKind, Target string
	UserID             int64
	Action             string
	BeforeID           int64
	Limit              int
}

// auditIdentity is who a request acts as, for the audit rows the store
// writes during it.
type auditIdentity struct {
	actor  string
	userID int64
	auth   string
}

type auditIdentityKey struct{}

// WithAuditIdentity returns ctx carrying the identity of the principal a
// request acts as: its actor, its users.id (0 for none) and its auth
// ("header", "token:<id>" and so on). An audit row written with ctx that
// has this actor and no Auth or ActorUserID of its own gets them, so the
// rows the store writes itself (config writes, mutes, windows, acks)
// record how the actor signed in.
func WithAuditIdentity(ctx context.Context, actor string, userID int64, auth string) context.Context {
	return context.WithValue(ctx, auditIdentityKey{}, auditIdentity{actor, userID, auth})
}

// withIdentity returns e with the identity of ctx filled in, when e has
// none and its actor is that identity's.
func withIdentity(ctx context.Context, e AuditEntry) AuditEntry {
	id, ok := ctx.Value(auditIdentityKey{}).(auditIdentity)
	if !ok || e.Auth != "" || e.ActorUserID != 0 || e.Actor != id.actor {
		return e
	}
	e.ActorUserID, e.Auth = id.userID, id.auth
	return e
}

// RecordAudit writes one audit row.
func (s *Store) RecordAudit(ctx context.Context, e AuditEntry) error {
	_, err := s.pool.Exec(ctx, auditInsert, auditArgs(withIdentity(ctx, e))...)
	return err
}

const auditInsert = `INSERT INTO audit_log (at, actor, action, target_kind, target, detail, actor_user_id, auth)
	VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`

// insertAudit writes one audit row inside tx.
func insertAudit(ctx context.Context, tx pgx.Tx, e AuditEntry) error {
	_, err := tx.Exec(ctx, auditInsert, auditArgs(withIdentity(ctx, e))...)
	return err
}

func auditArgs(e AuditEntry) []any {
	actor := check.CleanText(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, e.Actor))
	if actor == "" {
		actor = "unknown"
	}
	detail := []byte(e.Detail)
	if len(detail) == 0 {
		detail = []byte("{}")
	}
	at := e.At
	if at.IsZero() {
		at = time.Now()
	}
	var userID *int64
	if e.ActorUserID != 0 {
		userID = &e.ActorUserID
	}
	return []any{at, actor, e.Action, e.TargetKind, check.CleanText(e.Target), detail, userID, check.CleanText(e.Auth)}
}

const auditCols = `id, at, actor, action, target_kind, target, detail, COALESCE(actor_user_id, 0), auth`

func scanAudit(row pgx.Row, e *AuditEntry) error {
	var detail []byte
	if err := row.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.TargetKind, &e.Target, &detail, &e.ActorUserID, &e.Auth); err != nil {
		return err
	}
	e.Detail = json.RawMessage(detail)
	return nil
}

// ListAudit returns audit rows newest first (by id).
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	if f.UserID != 0 {
		return s.listUserAudit(ctx, f)
	}
	rs, err := s.pool.Query(ctx, `
		SELECT `+auditCols+` FROM audit_log
		WHERE ($1 = '' OR target_kind = $1) AND ($2 = '' OR target = $2) AND ($3 = 0 OR id < $3)
			AND ($5 = '' OR action = $5)
		ORDER BY id DESC LIMIT $4`, f.TargetKind, f.Target, f.BeforeID, f.Limit, f.Action)
	if err != nil {
		return nil, err
	}
	return collectAudit(rs)
}

// RecentAudit lists the rows of action written within the last within,
// newest first, at most limit. The time bound keeps it on the audit_log at
// index, so it stays cheap however long the log grows.
func (s *Store) RecentAudit(ctx context.Context, action string, within time.Duration, limit int) ([]AuditEntry, error) {
	rs, err := s.pool.Query(ctx, `
		SELECT `+auditCols+` FROM audit_log
		WHERE at > now() - $2 * interval '1 millisecond' AND action = $1
		ORDER BY at DESC, id DESC LIMIT $3`, action, within.Milliseconds(), limit)
	if err != nil {
		return nil, err
	}
	return collectAudit(rs)
}

// listUserAudit is ListAudit with a user filter. The two arms are separate
// so the first reads audit_log_actor_user (00018) and the second only the
// rows from before users were recorded; a user that does not exist matches
// nothing.
func (s *Store) listUserAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	const rest = `AND ($1 = '' OR a.target_kind = $1) AND ($2 = '' OR a.target = $2)
				AND ($4 = 0 OR a.id < $4) AND ($6 = '' OR a.action = $6) ORDER BY a.id DESC LIMIT $5`
	rs, err := s.pool.Query(ctx, `
		WITH u AS (SELECT id, username FROM users WHERE id = $3)
		SELECT `+auditCols+` FROM (
			(SELECT a.* FROM audit_log a, u WHERE a.actor_user_id = u.id `+rest+`)
			UNION ALL
			(SELECT a.* FROM audit_log a, u WHERE a.actor_user_id IS NULL AND a.actor = u.username `+rest+`)
		) audit_log
		ORDER BY id DESC LIMIT $5`, f.TargetKind, f.Target, f.UserID, f.BeforeID, f.Limit, f.Action)
	if err != nil {
		return nil, err
	}
	return collectAudit(rs)
}

func collectAudit(rs pgx.Rows) ([]AuditEntry, error) {
	defer rs.Close()
	out := []AuditEntry{}
	for rs.Next() {
		var e AuditEntry
		if err := scanAudit(rs, &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rs.Err()
}

// AuditLatestPerItem returns, for each string of the detail array named key
// in the audit rows of action on targetKind/target, the newest such row (by
// time, then id). Rows whose key is not an array are ignored.
func (s *Store) AuditLatestPerItem(ctx context.Context, action, targetKind, target, key string) (map[string]AuditEntry, error) {
	rs, err := s.pool.Query(ctx, `
		SELECT DISTINCT ON (item) item, id, at, actor, action, target_kind, target, detail
		FROM audit_log, jsonb_array_elements_text(
			CASE WHEN jsonb_typeof(detail -> $4) = 'array' THEN detail -> $4 ELSE '[]'::jsonb END) AS item
		WHERE target_kind = $2 AND target = $3 AND action = $1
		ORDER BY item, at DESC, id DESC`, action, targetKind, target, key)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]AuditEntry{}
	for rs.Next() {
		var item string
		var e AuditEntry
		var detail []byte
		if err := rs.Scan(&item, &e.ID, &e.At, &e.Actor, &e.Action, &e.TargetKind, &e.Target, &detail); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
		out[item] = e
	}
	return out, rs.Err()
}
