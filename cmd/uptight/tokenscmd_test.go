package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

func TestTokensCreateListRevoke(t *testing.T) {
	path, st := cliDB(t, "")
	ctx := context.Background()

	r := runCLI(runTokens, path, "create", "--service", "ci", "--role", "responder", "--expires", "90d", "--name", "deploy")
	require.Equal(t, 0, r.code, r.stderr)
	tok := strings.TrimSpace(r.stdout)
	kind, _, ok := auth.ParseDBToken(tok)
	require.True(t, ok, tok)
	require.Equal(t, auth.KindAPI, kind)
	require.Contains(t, r.stderr, "Created service account ci")
	require.Contains(t, r.stderr, "shown only now")
	a, err := st.APITokenByHash(ctx, auth.HashToken(tok), auth.KindAPI, "127.0.0.1")
	require.NoError(t, err)
	require.Equal(t, authz.RoleResponder, a.Role)
	require.Equal(t, "ci", a.Owner.Username)
	require.Equal(t, store.KindService, a.Owner.Kind)
	require.Equal(t, 90*24*time.Hour, a.Token.ExpiresAt.Sub(a.Token.CreatedAt))
	rows := cliAudit(t, st, "token.create")
	require.Len(t, rows, 1)

	// The service account exists now; its role bounds the next token.
	r = runCLI(runTokens, path, "create", "--service", "ci", "--role", "admin")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "at most its owner's")
	r = runCLI(runTokens, path, "create", "--service", "ci", "--kind", "mcp")
	require.Equal(t, 0, r.code, r.stderr)
	mcp := strings.TrimSpace(r.stdout)
	require.True(t, strings.HasPrefix(mcp, auth.PrefixMCP))
	a, err = st.APITokenByHash(ctx, auth.HashToken(mcp), auth.KindMCP, "")
	require.NoError(t, err)
	require.Equal(t, authz.RoleResponder, a.Role, "the owner's role by default")
	require.Equal(t, 90*24*time.Hour, a.Token.ExpiresAt.Sub(a.Token.CreatedAt), "auth.tokens.default_lifetime")

	r = runCLI(runTokens, path, "create", "--service", "newsvc")
	require.Equal(t, 2, r.code, "a new service account needs --role")
	r = runCLI(runTokens, path, "create", "--service", "ci", "--expires", "400d")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "max_lifetime")
	require.Equal(t, 2, runCLI(runTokens, path, "create", "--service", "ci", "--expires", "soon").code)
	require.Equal(t, 2, runCLI(runTokens, path, "create", "--service", "ci", "--user", "x").code)
	require.Equal(t, 2, runCLI(runTokens, path, "create").code)
	require.Equal(t, 2, runCLI(runTokens, path, "create", "--service", "ci", "--role", "none").code)
	r = runCLI(runTokens, path, "create", "--service", "ci", "--name", "Deploy")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "live token named")

	require.Equal(t, 0, runCLI(runUsers, path, "create", "alice", "--role", "viewer", "--origin", "native").code)
	r = runCLI(runTokens, path, "create", "--user", "alice", "--role", "editor")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "alice is viewer")
	r = runCLI(runTokens, path, "create", "--user", "alice", "--kind", "mcp", "--expires", "720h")
	require.Equal(t, 0, r.code, r.stderr)
	require.Equal(t, 1, runCLI(runTokens, path, "create", "--service", "alice").code, "alice is a person")
	require.Equal(t, 1, runCLI(runTokens, path, "create", "--user", "ci").code, "ci is a service account")

	// A header user owns no token while auth.header.tokens is off.
	_, _, err = st.EnsureHeaderUser(ctx, "hdr", authz.RoleAdmin, nil)
	require.NoError(t, err)
	r = runCLI(runTokens, path, "create", "--user", "hdr")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "auth.header.tokens")

	r = runCLI(runTokens, path, "list")
	require.Equal(t, 0, r.code, r.stderr)
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	require.Len(t, lines, 4)
	require.Contains(t, r.stdout, "upt_api_"+tok[len(auth.PrefixAPI):len(auth.PrefixAPI)+auth.DisplayPrefixLen]+"…")
	require.NotContains(t, r.stdout, tok, "never the token itself")
	r = runCLI(runTokens, path, "list", "--user", "alice")
	require.Len(t, strings.Split(strings.TrimSpace(r.stdout), "\n"), 2)

	r = runCLI(runTokens, path, "revoke", idOf(t, st, tok))
	require.Equal(t, 0, r.code, r.stderr)
	_, err = st.APITokenByHash(ctx, auth.HashToken(tok), auth.KindAPI, "")
	require.ErrorIs(t, err, store.ErrTokenNotFound)
	require.Len(t, cliAudit(t, st, "token.revoke"), 1)
	require.Equal(t, 1, runCLI(runTokens, path, "revoke", idOf(t, st, tok)).code, "revoked already")
	require.Equal(t, 2, runCLI(runTokens, path, "revoke", "abc").code)
	r = runCLI(runTokens, path, "list", "--all")
	require.Contains(t, r.stdout, "revoked")
}

func idOf(t *testing.T, st *store.Store, tok string) string {
	t.Helper()
	var id string
	require.NoError(t, st.Pool().QueryRow(context.Background(), `SELECT id::text FROM api_tokens WHERE token_hash = $1`,
		auth.HashToken(tok)).Scan(&id))
	return id
}

func TestParseLifetime(t *testing.T) {
	for in, want := range map[string]time.Duration{"90d": 90 * 24 * time.Hour, "2160h": 2160 * time.Hour, "30m": 30 * time.Minute} {
		got, err := parseLifetime(in)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, bad := range []string{"", "0d", "-1d", "1.5d", "never", "-5h"} {
		_, err := parseLifetime(bad)
		require.Error(t, err, bad)
	}
}
