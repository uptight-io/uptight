package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func TestAuditListFilterAndCursor(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	for _, e := range []store.AuditEntry{
		{At: histNow, Actor: "alice", Action: "mute.create", TargetKind: "check", Target: "a"},
		{At: histNow, Actor: "", Action: "mute.end", TargetKind: "check", Target: "b"},
		{At: histNow, Actor: "b\x00ob", Action: "agent.revoke", TargetKind: "agent", Target: "h1"},
	} {
		require.NoError(t, s.RecordAudit(ctx, e))
	}
	all, err := s.ListAudit(ctx, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, all, 3)
	require.Equal(t, "bob", all[0].Actor)
	require.Equal(t, "unknown", all[1].Actor)
	require.Equal(t, "alice", all[2].Actor)
	require.JSONEq(t, `{}`, string(all[0].Detail))
	require.Greater(t, all[0].ID, all[1].ID)

	checks, err := s.ListAudit(ctx, store.AuditFilter{TargetKind: "check", Limit: 10})
	require.NoError(t, err)
	require.Len(t, checks, 2)

	page, err := s.ListAudit(ctx, store.AuditFilter{BeforeID: all[0].ID, Limit: 1})
	require.NoError(t, err)
	require.Len(t, page, 1)
	require.Equal(t, all[1].ID, page[0].ID)
}

func TestAuditLatestPerItem(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	at := func(m int) time.Time { return histNow.Add(time.Duration(m) * time.Minute) }
	for _, e := range []store.AuditEntry{
		{At: at(1), Actor: "alice", Action: "x.refresh", TargetKind: "k", Target: "t", Detail: json.RawMessage(`{"feeds":["a","b"]}`)},
		{At: at(2), Actor: "bob", Action: "x.refresh", TargetKind: "k", Target: "t", Detail: json.RawMessage(`{"feeds":["b"]}`)},
		{At: at(3), Actor: "carol", Action: "x.refresh", TargetKind: "k", Target: "t", Detail: json.RawMessage(`{"feeds":[]}`)},
		{At: at(4), Actor: "dave", Action: "x.other", TargetKind: "k", Target: "t", Detail: json.RawMessage(`{"feeds":["a"]}`)},
		{At: at(5), Actor: "erin", Action: "x.refresh", TargetKind: "k", Target: "u", Detail: json.RawMessage(`{"feeds":["a"]}`)},
		{At: at(6), Actor: "fred", Action: "x.refresh", TargetKind: "k", Target: "t", Detail: json.RawMessage(`{"feeds":"a"}`)},
	} {
		require.NoError(t, s.RecordAudit(ctx, e))
	}
	got, err := s.AuditLatestPerItem(ctx, "x.refresh", "k", "t", "feeds")
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, "alice", got["a"].Actor)
	require.True(t, got["a"].At.Equal(at(1)))
	require.JSONEq(t, `{"feeds":["a","b"]}`, string(got["a"].Detail))
	require.Equal(t, "bob", got["b"].Actor)

	none, err := s.AuditLatestPerItem(ctx, "x.none", "k", "t", "feeds")
	require.NoError(t, err)
	require.Empty(t, none)
}

func TestAuditActorUserAndAuth(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	alice := mkUser(t, s, "alice", authz.RoleAdmin)
	bob := mkUser(t, s, "bob", authz.RoleAdmin)
	at := func(m int) time.Time { return histNow.Add(time.Duration(m) * time.Minute) }
	for _, e := range []store.AuditEntry{
		// before users were recorded: no actor id, matched by name
		{At: at(1), Actor: "alice", Action: "mute.create", TargetKind: "check", Target: "a"},
		{At: at(2), Actor: "Alice", Action: "mute.create", TargetKind: "check", Target: "b"},
		{At: at(3), Actor: "bob", Action: "mute.create", TargetKind: "check", Target: "c"},
		// after: by id, whatever the actor text
		{At: at(4), Actor: "alice", ActorUserID: alice.ID, Auth: "session", Action: "incident.ack", TargetKind: "incident", Target: "1"},
		{At: at(5), Actor: "renamed", ActorUserID: alice.ID, Auth: "token:7", Action: "mute.create", TargetKind: "check", Target: "d"},
		{At: at(6), Actor: "alice", ActorUserID: bob.ID, Auth: "header", Action: "mute.create", TargetKind: "check", Target: "e"},
		{At: at(7), Actor: "api", Auth: "api_token", Action: "mute.end", TargetKind: "check", Target: "a"},
	} {
		require.NoError(t, s.RecordAudit(ctx, e))
	}
	all, err := s.ListAudit(ctx, store.AuditFilter{Limit: 10})
	require.NoError(t, err)
	require.Len(t, all, 7)
	require.Equal(t, "api_token", all[0].Auth)
	require.Zero(t, all[0].ActorUserID)
	require.Equal(t, alice.ID, all[2].ActorUserID)
	require.Equal(t, "token:7", all[2].Auth)
	require.Empty(t, all[6].Auth)

	targets := func(rows []store.AuditEntry) []string {
		var out []string
		for _, r := range rows {
			out = append(out, r.Target)
		}
		return out
	}
	mine, err := s.ListAudit(ctx, store.AuditFilter{UserID: alice.ID, Limit: 10})
	require.NoError(t, err)
	require.Equal(t, []string{"d", "1", "a"}, targets(mine),
		"alice's rows by id, and her name's rows from before users; not bob's row with actor alice")
	mutes, err := s.ListAudit(ctx, store.AuditFilter{UserID: alice.ID, Action: "mute.create", Limit: 10})
	require.NoError(t, err)
	require.Equal(t, []string{"d", "a"}, targets(mutes))
	checks, err := s.ListAudit(ctx, store.AuditFilter{UserID: alice.ID, TargetKind: "check", Limit: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"d"}, targets(checks))
	page, err := s.ListAudit(ctx, store.AuditFilter{UserID: alice.ID, BeforeID: mine[0].ID, Limit: 1})
	require.NoError(t, err)
	require.Equal(t, []string{"1"}, targets(page))
	none, err := s.ListAudit(ctx, store.AuditFilter{UserID: 999999, Limit: 10})
	require.NoError(t, err)
	require.Empty(t, none)
	ends, err := s.ListAudit(ctx, store.AuditFilter{Action: "mute.end", Limit: 10})
	require.NoError(t, err)
	require.Len(t, ends, 1)
}

func TestAuditUserFilterUsesIndex(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	var def string
	var valid bool
	require.NoError(t, s.Pool().QueryRow(ctx, `SELECT pg_get_indexdef(i.indexrelid), i.indisvalid FROM pg_index i
		JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = 'audit_log_actor_user'`).Scan(&def, &valid))
	require.True(t, valid)
	require.Contains(t, def, "(actor_user_id, id DESC) WHERE (actor_user_id IS NOT NULL)")
}
