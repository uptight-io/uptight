package store

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
)

type quietResolveKey struct{}

// WithQuietResolve returns ctx carrying b so ApplyEvaluation defers resolved
// notifications into b until the caller flushes with FlushQuietResolves.
func WithQuietResolve(ctx context.Context, b *QuietResolveBatch) context.Context {
	if b == nil {
		return ctx
	}
	return context.WithValue(ctx, quietResolveKey{}, b)
}

// QuietResolveFrom returns the QuietResolveBatch carried by ctx, or nil.
func QuietResolveFrom(ctx context.Context) *QuietResolveBatch {
	if ctx == nil {
		return nil
	}
	b, _ := ctx.Value(quietResolveKey{}).(*QuietResolveBatch)
	return b
}

// quietEntry is one deferred resolved notification (incident or group)
// collected during a QuietResolveBatch.
type quietEntry struct {
	incidentID        int64
	groupID           int64
	memberIncidentIDs []int64
	items             []alert.QuietResolveItem
	channels          []string
	single            alert.Notification
}

// QuietResolveBatch collects resolved notifications across multiple Resolve
// evaluations so channels receiving two or more resolves get one summary.
type QuietResolveBatch struct {
	cause  string
	target string
	at     time.Time
	link   string

	mu      sync.Mutex
	entries []quietEntry
}

// NewQuietResolveBatch returns an empty batch tagged with cause, target,
// timestamp at, and incidents link.
func NewQuietResolveBatch(cause, target string, at time.Time, link string) *QuietResolveBatch {
	return &QuietResolveBatch{cause: cause, target: target, at: at, link: link}
}

func (b *QuietResolveBatch) add(es ...quietEntry) {
	b.mu.Lock()
	b.entries = append(b.entries, es...)
	b.mu.Unlock()
}

// Empty reports whether b has no queued resolve entries.
func (b *QuietResolveBatch) Empty() bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	n := len(b.entries)
	b.mu.Unlock()
	return n == 0
}

func (b *QuietResolveBatch) drain() []quietEntry {
	b.mu.Lock()
	out := b.entries
	b.entries = nil
	b.mu.Unlock()
	return out
}

// groupQuietItems loads all member incidents of alert group gid for batch
// quiet-resolve attribution and summary items.
func groupQuietItems(ctx context.Context, tx pgx.Tx, gid int64) ([]int64, []alert.QuietResolveItem, error) {
	rows, err := tx.Query(ctx, `SELECT i.id, i.check_name, COALESCE(NULLIF(i.type, ''), c.type), c.env, c.severity, i.message
		FROM incidents i JOIN checks c ON c.name = i.check_name
		WHERE i.group_id = $1 ORDER BY i.id`, gid)
	if err != nil {
		return nil, nil, fmt.Errorf("read members of group %d: %w", gid, err)
	}
	defer rows.Close()
	var ids []int64
	var items []alert.QuietResolveItem
	for rows.Next() {
		var it alert.QuietResolveItem
		if err := rows.Scan(&it.IncidentID, &it.Check, &it.Type, &it.Env, &it.Severity, &it.Reason); err != nil {
			return nil, nil, err
		}
		ids = append(ids, it.IncidentID)
		items = append(items, it)
	}
	return ids, items, rows.Err()
}

func dedupQuietItems(entries []quietEntry) []alert.QuietResolveItem {
	seenID := map[int64]bool{}
	var out []alert.QuietResolveItem
	for _, e := range entries {
		for _, it := range e.items {
			if it.IncidentID != 0 {
				if seenID[it.IncidentID] {
					continue
				}
				seenID[it.IncidentID] = true
			}
			out = append(out, it)
		}
	}
	slices.SortFunc(out, func(a, b alert.QuietResolveItem) int {
		return cmp.Or(cmp.Compare(a.Check, b.Check), cmp.Compare(a.IncidentID, b.IncidentID))
	})
	return out
}

func sharedQuietReason(items []alert.QuietResolveItem) string {
	if len(items) == 0 {
		return ""
	}
	first := items[0].Reason
	if first == "" {
		return ""
	}
	for _, it := range items[1:] {
		if it.Reason != first {
			return ""
		}
	}
	return first
}

// FlushQuietResolves writes b's collected resolve notifications to outbox under
// fence f. Channels with one resolved entry receive the normal individual or
// group notification; channels with two or more entries receive one summary
// notification linked through quiet_resolves.
func (s *Store) FlushQuietResolves(ctx context.Context, b *QuietResolveBatch, f *Fence) error {
	if b == nil {
		return nil
	}
	entries := b.drain()
	if len(entries) == 0 {
		return nil
	}

	byChan := map[string][]quietEntry{}
	batchAt := b.at
	for _, e := range entries {
		if e.single.At.After(batchAt) {
			batchAt = e.single.At
		}
		for _, ch := range e.channels {
			byChan[ch] = append(byChan[ch], e)
		}
	}
	if len(byChan) == 0 {
		return nil
	}

	var singleChans, quietChans []string
	for ch, list := range byChan {
		if len(list) == 1 {
			singleChans = append(singleChans, ch)
		} else {
			quietChans = append(quietChans, ch)
		}
	}
	slices.Sort(singleChans)
	slices.Sort(quietChans)

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := checkFence(ctx, tx, f); err != nil {
		return err
	}

	for _, ch := range singleChans {
		e := byChan[ch][0]
		payload, err := json.Marshal(e.single)
		if err != nil {
			return err
		}
		at := e.single.At
		if at.IsZero() {
			at = batchAt
		}
		switch {
		case e.incidentID != 0:
			if _, err := tx.Exec(ctx, `
				INSERT INTO outbox (incident_id, channel, event, payload, next_attempt_at, created_at)
				VALUES ($1, $2, $3, $4, $5, $5)`, e.incidentID, ch, string(e.single.Event), payload, at); err != nil {
				return fmt.Errorf("enqueue %s for %q: %w", e.single.Event, ch, err)
			}
		case e.groupID != 0:
			if _, err := tx.Exec(ctx, `
				INSERT INTO outbox (group_id, channel, event, payload, next_attempt_at, created_at)
				VALUES ($1, $2, $3, $4, $5, $5)`, e.groupID, ch, string(e.single.Event), payload, at); err != nil {
				return fmt.Errorf("enqueue group %s for %q: %w", e.single.Event, ch, err)
			}
		}
	}

	if len(quietChans) > 0 {
		var quietEntries []quietEntry
		seenInc := map[int64]bool{}
		for _, ch := range quietChans {
			for _, e := range byChan[ch] {
				quietEntries = append(quietEntries, e)
				for _, id := range e.memberIncidentIDs {
					if id > 0 {
						seenInc[id] = true
					}
				}
			}
		}
		allItems := dedupQuietItems(quietEntries)
		totalCount := max(len(allItems), len(seenInc))

		var qrid int64
		if err := tx.QueryRow(ctx, `
			INSERT INTO quiet_resolves (cause, target, created_at, count, channels)
			VALUES ($1, $2, $3, $4, $5) RETURNING id`,
			b.cause, b.target, batchAt, totalCount, nonNilStrings(quietChans)).Scan(&qrid); err != nil {
			return fmt.Errorf("insert quiet resolve: %w", err)
		}

		incIDs := make([]int64, 0, len(seenInc))
		for id := range seenInc {
			incIDs = append(incIDs, id)
		}
		slices.Sort(incIDs)
		if len(incIDs) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE incidents SET quiet_resolve_id = $1 WHERE id = ANY($2)`,
				qrid, incIDs); err != nil {
				return fmt.Errorf("link quiet resolve %d to incidents: %w", qrid, err)
			}
		}

		for _, ch := range quietChans {
			items := dedupQuietItems(byChan[ch])
			count := len(items)
			reason := sharedQuietReason(items)
			shown := items
			if len(shown) > alert.MaxQuietResolveItems {
				shown = shown[:alert.MaxQuietResolveItems]
			}
			n := alert.Notification{
				Event: alert.EventResolved,
				Level: check.StatusUp,
				At:    batchAt,
				Link:  b.link,
				QuietResolve: &alert.QuietResolveInfo{
					Cause:  b.cause,
					Target: b.target,
					Count:  count,
					Reason: reason,
					Items:  shown,
				},
			}
			payload, err := json.Marshal(n)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO outbox (quiet_resolve_id, channel, event, payload, next_attempt_at, created_at)
				VALUES ($1, $2, $3, $4, $5, $5)`,
				qrid, ch, string(alert.EventResolved), payload, batchAt); err != nil {
				return fmt.Errorf("enqueue quiet resolve for %q: %w", ch, err)
			}
		}
	}

	return tx.Commit(ctx)
}
