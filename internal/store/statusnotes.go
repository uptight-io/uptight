package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// StatusNote is an incident note of a status page. A page has at most one
// active note (ClearedAt nil); posting a new one clears it.
type StatusNote struct {
	ID                   int64
	Page, Level, Message string
	CreatedBy            string
	CreatedAt            time.Time
	ClearedAt            *time.Time
	ClearedBy            string
}

// ErrNoteNotFound means no active note of the page has the requested id.
var ErrNoteNotFound = errors.New("note not found")

const noteCols = `id, page, level, message, created_by, created_at, cleared_at, COALESCE(cleared_by, '')`

func scanNote(row pgx.Row) (StatusNote, error) {
	var n StatusNote
	err := row.Scan(&n.ID, &n.Page, &n.Level, &n.Message, &n.CreatedBy, &n.CreatedAt, &n.ClearedAt, &n.ClearedBy)
	return n, err
}

// noteDetail is the audit detail of a note action.
func noteDetail(id int64, level string) json.RawMessage {
	d := map[string]any{"id": id}
	if level != "" {
		d["level"] = level
	}
	b, _ := json.Marshal(d)
	return b
}

// PostStatusNote, in one transaction, clears the page's active note (at
// n.CreatedAt, by n.CreatedBy), stores n and writes its status_note.post
// audit row.
func (s *Store) PostStatusNote(ctx context.Context, n StatusNote) (StatusNote, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return StatusNote{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	if _, err := tx.Exec(ctx, `UPDATE status_notes SET cleared_at = $2, cleared_by = $3
		WHERE page = $1 AND cleared_at IS NULL`, n.Page, n.CreatedAt, n.CreatedBy); err != nil {
		return StatusNote{}, fmt.Errorf("clear active note: %w", err)
	}
	out, err := scanNote(tx.QueryRow(ctx, `
		INSERT INTO status_notes (page, level, message, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5) RETURNING `+noteCols,
		n.Page, n.Level, n.Message, n.CreatedBy, n.CreatedAt))
	if err != nil {
		return StatusNote{}, fmt.Errorf("post note: %w", err)
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: n.CreatedAt, Actor: n.CreatedBy, Action: "status_note.post",
		TargetKind: "status_page", Target: n.Page, Detail: noteDetail(out.ID, out.Level)}); err != nil {
		return StatusNote{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return StatusNote{}, err
	}
	return out, nil
}

// ClearStatusNote clears the active note id of page and writes its
// status_note.clear audit row in the same transaction. A note that is not
// the page's active one is ErrNoteNotFound.
func (s *Store) ClearStatusNote(ctx context.Context, page string, id int64, by string, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	tag, err := tx.Exec(ctx, `UPDATE status_notes SET cleared_at = $3, cleared_by = $4
		WHERE id = $1 AND page = $2 AND cleared_at IS NULL`, id, page, at, by)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNoteNotFound
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: by, Action: "status_note.clear",
		TargetKind: "status_page", Target: page, Detail: noteDetail(id, "")}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// StatusNotes returns up to limit notes of page, newest (highest id) first.
func (s *Store) StatusNotes(ctx context.Context, page string, limit int) ([]StatusNote, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+noteCols+` FROM status_notes WHERE page = $1 ORDER BY id DESC LIMIT $2`,
		page, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StatusNote{}
	for rows.Next() {
		n, err := scanNote(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// ActiveStatusNotes returns the active note of every page that has one,
// keyed by page.
func (s *Store) ActiveStatusNotes(ctx context.Context) (map[string]StatusNote, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+noteCols+` FROM status_notes WHERE cleared_at IS NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]StatusNote{}
	for rows.Next() {
		n, err := scanNote(rows)
		if err != nil {
			return nil, err
		}
		out[n.Page] = n
	}
	return out, rows.Err()
}
