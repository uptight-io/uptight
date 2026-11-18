package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Mute silences notifications for a check, a server (agent id), a service or
// a tag selector (AND across keys, OR within a key) between StartsAt and
// EndsAt, or until ended early.
type Mute struct {
	ID               int64
	Kind, Target     string
	Tags             map[string][]string
	Reason           string
	StartsAt, EndsAt time.Time
	CreatedBy        string
	CreatedAt        time.Time
	EndedAt          *time.Time
	EndedBy          string
}

// ErrMuteNotFound means no live mute has the requested id.
var ErrMuteNotFound = errors.New("mute not found")

const muteCols = `id, kind, target, tags, reason, starts_at, ends_at, created_by, created_at, ended_at, COALESCE(ended_by, '')`

func scanMute(row pgx.Row) (Mute, error) {
	var m Mute
	var tags []byte
	if err := row.Scan(&m.ID, &m.Kind, &m.Target, &tags, &m.Reason, &m.StartsAt, &m.EndsAt,
		&m.CreatedBy, &m.CreatedAt, &m.EndedAt, &m.EndedBy); err != nil {
		return m, err
	}
	if err := json.Unmarshal(tags, &m.Tags); err != nil {
		return m, fmt.Errorf("decode tags of mute %d: %w", m.ID, err)
	}
	return m, nil
}

// CreateMute stores a new mute and its mute.create audit row (actor
// CreatedBy, at CreatedAt) in one transaction.
func (s *Store) CreateMute(ctx context.Context, m Mute) (Mute, error) {
	tags := m.Tags
	if tags == nil {
		tags = map[string][]string{}
	}
	tagsJSON, err := json.Marshal(tags)
	if err != nil {
		return Mute{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Mute{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	out, err := scanMute(tx.QueryRow(ctx, `
		INSERT INTO mutes (kind, target, tags, reason, starts_at, ends_at, created_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING `+muteCols,
		m.Kind, m.Target, tagsJSON, m.Reason, m.StartsAt, m.EndsAt, m.CreatedBy, m.CreatedAt))
	if err != nil {
		return Mute{}, fmt.Errorf("create mute: %w", err)
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: m.CreatedAt, Actor: m.CreatedBy, Action: "mute.create",
		TargetKind: "mute", Target: strconv.FormatInt(out.ID, 10)}); err != nil {
		return Mute{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Mute{}, err
	}
	return out, nil
}

// EndMute ends a mute that has neither ended nor expired at at, and writes
// its mute.end audit row in the same transaction. Otherwise it returns
// ErrMuteNotFound.
func (s *Store) EndMute(ctx context.Context, id int64, by string, at time.Time) (Mute, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Mute{}, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	m, err := scanMute(tx.QueryRow(ctx, `
		UPDATE mutes SET ended_at = $2, ended_by = $3
		WHERE id = $1 AND ended_at IS NULL AND ends_at > $2 RETURNING `+muteCols, id, at, by))
	if errors.Is(err, pgx.ErrNoRows) {
		return Mute{}, ErrMuteNotFound
	}
	if err != nil {
		return Mute{}, err
	}
	if err := insertAudit(ctx, tx, AuditEntry{At: at, Actor: by, Action: "mute.end",
		TargetKind: "mute", Target: strconv.FormatInt(id, 10)}); err != nil {
		return Mute{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Mute{}, err
	}
	return m, nil
}

// ActiveMutes returns the mutes in force at now, in id order.
func (s *Store) ActiveMutes(ctx context.Context, now time.Time) ([]Mute, error) {
	return s.queryMutes(ctx, `SELECT `+muteCols+` FROM mutes
		WHERE ended_at IS NULL AND starts_at <= $1 AND ends_at > $1 ORDER BY id`, now)
}

// ListMutes returns, newest first, every mute that has not ended or expired
// before since: active and scheduled mutes plus those that ended or expired
// at or after since.
func (s *Store) ListMutes(ctx context.Context, since time.Time) ([]Mute, error) {
	return s.queryMutes(ctx, `SELECT `+muteCols+` FROM mutes
		WHERE COALESCE(ended_at, ends_at) >= $1 ORDER BY id DESC`, since)
}

func (s *Store) queryMutes(ctx context.Context, q string, args ...any) ([]Mute, error) {
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Mute{}
	for rows.Next() {
		m, err := scanMute(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
