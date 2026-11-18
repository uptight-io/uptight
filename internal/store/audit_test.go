package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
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
