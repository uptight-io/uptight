package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/brandonmc21/uptight/internal/check"
)

// AuditEntry is one audit_log row. Detail is a JSON object and never holds a
// config spec.
type AuditEntry struct {
	ID                                int64
	At                                time.Time
	Actor, Action, TargetKind, Target string
	Detail                            json.RawMessage
}

// AuditFilter selects audit rows, newest first. BeforeID is a cursor.
type AuditFilter struct {
	TargetKind, Target string
	BeforeID           int64
	Limit              int
}

// RecordAudit writes one audit row.
func (s *Store) RecordAudit(ctx context.Context, e AuditEntry) error {
	_, err := s.pool.Exec(ctx, auditInsert, auditArgs(e)...)
	return err
}

const auditInsert = `INSERT INTO audit_log (at, actor, action, target_kind, target, detail) VALUES ($1, $2, $3, $4, $5, $6)`

// insertAudit writes one audit row inside tx.
func insertAudit(ctx context.Context, tx pgx.Tx, e AuditEntry) error {
	_, err := tx.Exec(ctx, auditInsert, auditArgs(e)...)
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
	return []any{e.At, actor, e.Action, e.TargetKind, check.CleanText(e.Target), detail}
}

// ListAudit returns audit rows newest first (by id).
func (s *Store) ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	rs, err := s.pool.Query(ctx, `
		SELECT id, at, actor, action, target_kind, target, detail FROM audit_log
		WHERE ($1 = '' OR target_kind = $1) AND ($2 = '' OR target = $2) AND ($3 = 0 OR id < $3)
		ORDER BY id DESC LIMIT $4`, f.TargetKind, f.Target, f.BeforeID, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := []AuditEntry{}
	for rs.Next() {
		var e AuditEntry
		var detail []byte
		if err := rs.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.TargetKind, &e.Target, &detail); err != nil {
			return nil, err
		}
		e.Detail = json.RawMessage(detail)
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
