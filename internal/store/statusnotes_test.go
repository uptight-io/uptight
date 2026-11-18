package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
)

// noteAudit returns the actions of the status_page audit rows of page,
// newest first.
func noteAudit(t *testing.T, s *store.Store, page string) []store.AuditEntry {
	t.Helper()
	rows, err := s.ListAudit(context.Background(), store.AuditFilter{TargetKind: "status_page", Target: page, Limit: 50})
	require.NoError(t, err)
	return rows
}

func TestPostStatusNoteReplacesActive(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)

	n1, err := s.PostStatusNote(ctx, store.StatusNote{Page: "acme", Level: "degraded", Message: "slow logins",
		CreatedBy: "alice", CreatedAt: t0})
	require.NoError(t, err)
	require.Greater(t, n1.ID, int64(0))
	require.Equal(t, "acme", n1.Page)
	require.Equal(t, "degraded", n1.Level)
	require.Equal(t, "slow logins", n1.Message)
	require.Equal(t, "alice", n1.CreatedBy)
	require.True(t, t0.Equal(n1.CreatedAt))
	require.Nil(t, n1.ClearedAt)
	require.Empty(t, n1.ClearedBy)

	at2 := t0.Add(time.Minute)
	n2, err := s.PostStatusNote(ctx, store.StatusNote{Page: "acme", Level: "outage", Message: "down",
		CreatedBy: "bob", CreatedAt: at2})
	require.NoError(t, err)
	require.Greater(t, n2.ID, n1.ID)

	active, err := s.ActiveStatusNotes(ctx)
	require.NoError(t, err)
	require.Len(t, active, 1)
	require.Equal(t, n2.ID, active["acme"].ID)
	require.Equal(t, "outage", active["acme"].Level)

	notes, err := s.StatusNotes(ctx, "acme", 10)
	require.NoError(t, err)
	require.Len(t, notes, 2)
	require.Equal(t, n2.ID, notes[0].ID, "id DESC")
	require.Equal(t, n1.ID, notes[1].ID)
	require.NotNil(t, notes[1].ClearedAt)
	require.True(t, at2.Equal(*notes[1].ClearedAt))
	require.Equal(t, "bob", notes[1].ClearedBy)
	require.Nil(t, notes[0].ClearedAt)

	limited, err := s.StatusNotes(ctx, "acme", 1)
	require.NoError(t, err)
	require.Len(t, limited, 1)
	require.Equal(t, n2.ID, limited[0].ID)
	other, err := s.StatusNotes(ctx, "other", 10)
	require.NoError(t, err)
	require.Empty(t, other)

	audit := noteAudit(t, s, "acme")
	require.Len(t, audit, 2)
	for i, a := range audit {
		require.Equal(t, "status_note.post", a.Action)
		require.Equal(t, "status_page", a.TargetKind)
		require.Equal(t, "acme", a.Target)
		var d map[string]any
		require.NoError(t, json.Unmarshal(a.Detail, &d))
		id := []int64{n2.ID, n1.ID}[i]
		require.Equal(t, float64(id), d["id"])
		require.Equal(t, []string{"outage", "degraded"}[i], d["level"])
	}
	require.Equal(t, "bob", audit[0].Actor)
	require.Equal(t, "alice", audit[1].Actor)
}

func TestClearStatusNote(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	_, err := s.PostStatusNote(ctx, store.StatusNote{Page: "acme", Level: "info", Message: "one", CreatedBy: "alice", CreatedAt: t0})
	require.NoError(t, err)
	n2, err := s.PostStatusNote(ctx, store.StatusNote{Page: "acme", Level: "degraded", Message: "two", CreatedBy: "alice",
		CreatedAt: t0.Add(time.Minute)})
	require.NoError(t, err)

	require.ErrorIs(t, s.ClearStatusNote(ctx, "other", n2.ID, "bob", t0.Add(2*time.Minute)), store.ErrNoteNotFound,
		"another page's note")
	require.NoError(t, s.ClearStatusNote(ctx, "acme", n2.ID, "bob", t0.Add(2*time.Minute)))

	active, err := s.ActiveStatusNotes(ctx)
	require.NoError(t, err)
	require.Empty(t, active)
	notes, err := s.StatusNotes(ctx, "acme", 10)
	require.NoError(t, err)
	require.Equal(t, n2.ID, notes[0].ID)
	require.NotNil(t, notes[0].ClearedAt)
	require.True(t, t0.Add(2*time.Minute).Equal(*notes[0].ClearedAt))
	require.Equal(t, "bob", notes[0].ClearedBy)

	audit := noteAudit(t, s, "acme")
	require.Equal(t, "status_note.clear", audit[0].Action)
	require.Equal(t, "bob", audit[0].Actor)
	var d map[string]any
	require.NoError(t, json.Unmarshal(audit[0].Detail, &d))
	require.Equal(t, float64(n2.ID), d["id"])

	require.ErrorIs(t, s.ClearStatusNote(ctx, "acme", n2.ID, "bob", t0.Add(3*time.Minute)), store.ErrNoteNotFound,
		"already cleared")
	require.ErrorIs(t, s.ClearStatusNote(ctx, "acme", notes[1].ID, "bob", t0.Add(3*time.Minute)), store.ErrNoteNotFound,
		"replaced notes are cleared")
	require.ErrorIs(t, s.ClearStatusNote(ctx, "acme", 999999, "bob", t0.Add(3*time.Minute)), store.ErrNoteNotFound)
	require.Len(t, noteAudit(t, s, "acme"), 3, "a failed clear writes no audit row")
}

func TestActiveStatusNotesKeyedByPage(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	a, err := s.PostStatusNote(ctx, store.StatusNote{Page: "acme", Level: "info", Message: "a", CreatedBy: "x", CreatedAt: t0})
	require.NoError(t, err)
	b, err := s.PostStatusNote(ctx, store.StatusNote{Page: "beta", Level: "outage", Message: "b", CreatedBy: "x", CreatedAt: t0})
	require.NoError(t, err)
	active, err := s.ActiveStatusNotes(ctx)
	require.NoError(t, err)
	require.Len(t, active, 2)
	require.Equal(t, a.ID, active["acme"].ID)
	require.Equal(t, b.ID, active["beta"].ID)
}
