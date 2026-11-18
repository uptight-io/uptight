package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
)

func auditActions(t *testing.T, s *store.Store) []string {
	t.Helper()
	es, err := s.ListAudit(context.Background(), store.AuditFilter{Limit: 100})
	require.NoError(t, err)
	out := []string{}
	for i := len(es) - 1; i >= 0; i-- {
		out = append(out, es[i].Action)
	}
	return out
}

func TestUIObjectCRUDAndVersion(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)

	c, err := s.CreateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "type: http", CreatedBy: "alice", CreatedAt: t0, Secrets: []string{"tok"}}, nil)
	require.NoError(t, err)
	require.Equal(t, 1, c.Version)
	require.Equal(t, "alice", c.UpdatedBy)
	_, err = s.CreateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "x", CreatedBy: "alice", CreatedAt: t0}, nil)
	require.ErrorIs(t, err, store.ErrUIObjectExists)

	u, err := s.UpdateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "type: tcp", Version: 1, UpdatedBy: "bob", UpdatedAt: t0.Add(time.Minute)}, nil)
	require.NoError(t, err)
	require.Equal(t, 2, u.Version)
	require.Equal(t, "bob", u.UpdatedBy)
	require.Equal(t, "type: tcp", u.Spec)
	_, err = s.UpdateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "y", Version: 1, UpdatedBy: "bob", UpdatedAt: t0}, nil)
	require.ErrorIs(t, err, store.ErrVersionConflict)

	require.NoError(t, s.DeleteUIObject(ctx, "check", "portal", "bob", t0.Add(2*time.Minute), nil))
	_, err = s.UIObject(ctx, "check", "portal")
	require.ErrorIs(t, err, store.ErrUIObjectNotFound)
	_, err = s.UpdateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "y", Version: 2, UpdatedBy: "bob", UpdatedAt: t0}, nil)
	require.ErrorIs(t, err, store.ErrUIObjectNotFound)

	c2, err := s.CreateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "z", CreatedBy: "alice", CreatedAt: t0.Add(3 * time.Minute)}, nil)
	require.NoError(t, err)
	require.NotEqual(t, c.ID, c2.ID)
	require.Equal(t, []string{"config.create", "config.update", "config.delete", "config.create"}, auditActions(t, s))

	es, err := s.ListAudit(ctx, store.AuditFilter{Limit: 100})
	require.NoError(t, err)
	var d map[string]any
	require.NoError(t, json.Unmarshal(es[3].Detail, &d))
	require.Equal(t, []any{"tok"}, d["secrets"])
	require.EqualValues(t, 1, d["version"])
	require.Equal(t, "check", es[3].TargetKind)
}

func TestRevertUIObject(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	cause := "apply failed: boom"

	a, err := s.CreateUIObject(ctx, store.UIObject{Kind: "check", Name: "a", Spec: "v1", CreatedBy: "alice", CreatedAt: t0}, nil)
	require.NoError(t, err)
	require.NoError(t, s.RevertUIObject(ctx, store.UIRevert{Action: "config.create", Cur: a, By: "alice", At: t0, Cause: cause}))
	_, err = s.UIObject(ctx, "check", "a")
	require.ErrorIs(t, err, store.ErrUIObjectNotFound)
	require.ErrorIs(t, s.RevertUIObject(ctx, store.UIRevert{Action: "config.create", Cur: a, By: "alice", At: t0, Cause: cause}), store.ErrUIObjectNotFound)
	a, err = s.CreateUIObject(ctx, store.UIObject{Kind: "check", Name: "a", Spec: "v1", CreatedBy: "alice", CreatedAt: t0}, nil)
	require.NoError(t, err)

	v2, err := s.UpdateUIObject(ctx, store.UIObject{Kind: "check", Name: "a", Spec: "v2", Version: 1, UpdatedBy: "bob", UpdatedAt: t0.Add(time.Minute)}, nil)
	require.NoError(t, err)
	require.NoError(t, s.RevertUIObject(ctx, store.UIRevert{Action: "config.update", Cur: v2, Prev: a, By: "bob", At: t0, Cause: cause}))
	got, err := s.UIObject(ctx, "check", "a")
	require.NoError(t, err)
	require.Equal(t, 1, got.Version)
	require.Equal(t, "v1", got.Spec)
	require.Equal(t, "alice", got.UpdatedBy)
	_, err = s.UpdateUIObject(ctx, store.UIObject{Kind: "check", Name: "a", Spec: "v3", Version: 1, UpdatedBy: "bob", UpdatedAt: t0}, nil)
	require.NoError(t, err)

	live, err := s.UIObject(ctx, "check", "a")
	require.NoError(t, err)
	require.NoError(t, s.DeleteUIObject(ctx, "check", "a", "bob", t0, nil))
	require.NoError(t, s.RevertUIObject(ctx, store.UIRevert{Action: "config.delete", Prev: live, By: "bob", At: t0, Cause: cause}))
	back, err := s.UIObject(ctx, "check", "a")
	require.NoError(t, err)
	require.Equal(t, live.ID, back.ID)
	require.Nil(t, back.RetiredAt)

	es, err := s.ListAudit(ctx, store.AuditFilter{Limit: 100})
	require.NoError(t, err)
	reverted := 0
	for _, e := range es {
		var d map[string]any
		require.NoError(t, json.Unmarshal(e.Detail, &d))
		if d["reverted"] == true {
			reverted++
			require.Equal(t, cause, d["error"])
			require.Equal(t, "check", e.TargetKind)
			require.Equal(t, "a", e.Target)
		}
	}
	require.Equal(t, 3, reverted)
}

func TestListUIObjectsCreationOrder(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	for _, n := range []string{"b", "a", "c"} {
		_, err := s.CreateUIObject(ctx, store.UIObject{Kind: "tag_rule", Name: n, Spec: "x", CreatedBy: "u", CreatedAt: t0}, nil)
		require.NoError(t, err)
	}
	l, err := s.ListUIObjects(ctx, "tag_rule")
	require.NoError(t, err)
	names := []string{}
	for _, o := range l {
		names = append(names, o.Name)
	}
	require.Equal(t, []string{"b", "a", "c"}, names)
	all, err := s.ListUIObjects(ctx, "")
	require.NoError(t, err)
	require.Len(t, all, 3)
	counts, err := s.UIObjectCounts(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]int{"tag_rule": 3}, counts)
}

func TestRetireUIObjectsForGitSetsNotice(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	_, err := s.CreateUIObject(ctx, store.UIObject{Kind: "check", Name: "portal", Spec: "x", CreatedBy: "u", CreatedAt: t0}, nil)
	require.NoError(t, err)
	sup := []store.Supersede{{Kind: "check", Name: "portal", File: "checks/portal.yaml"}}

	got, err := s.RetireUIObjectsForGit(ctx, sup, "abc", t0.Add(time.Minute), nil)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "git", got[0].RetiredReason)
	require.Equal(t, "checks/portal.yaml", got[0].SupersededFile)
	require.Equal(t, "abc", got[0].SupersededRev)
	again, err := s.RetireUIObjectsForGit(ctx, sup, "abc", t0.Add(2*time.Minute), nil)
	require.NoError(t, err)
	require.Empty(t, again)

	p, err := s.PendingNotices(ctx)
	require.NoError(t, err)
	require.Len(t, p, 1)
	require.NoError(t, s.DismissNotice(ctx, p[0].ID, "bob", t0.Add(3*time.Minute)))
	p, err = s.PendingNotices(ctx)
	require.NoError(t, err)
	require.Empty(t, p)
	require.ErrorIs(t, s.DismissNotice(ctx, got[0].ID, "bob", t0), store.ErrUIObjectNotFound)

	es, err := s.ListAudit(ctx, store.AuditFilter{Limit: 100})
	require.NoError(t, err)
	found := false
	for _, e := range es {
		if e.Action == "config.retired_by_git" {
			found = true
			require.Equal(t, "git", e.Actor)
			require.JSONEq(t, `{"file":"checks/portal.yaml","revision":"abc"}`, string(e.Detail))
		}
	}
	require.True(t, found)
	require.Contains(t, auditActions(t, s), "notice.dismiss")
}

func TestUIKindsWidened(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	t0 := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	for _, kind := range []string{"maintenance", "status_page", "escalation", "oncall"} {
		_, err := s.CreateUIObject(ctx, store.UIObject{Kind: kind, Name: "x", Spec: "name: x", CreatedBy: "alice", CreatedAt: t0}, nil)
		require.NoError(t, err, kind)
	}
	_, err := s.CreateUIObject(ctx, store.UIObject{Kind: "bogus", Name: "x", Spec: "name: x", CreatedBy: "alice", CreatedAt: t0}, nil)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "23514", pgErr.Code)
}
