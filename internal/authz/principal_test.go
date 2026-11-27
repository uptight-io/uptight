package authz

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPrincipalCan(t *testing.T) {
	var zero Principal
	for _, p := range allPerms {
		assert.False(t, zero.Can(p), "the zero Principal holds %s", p)
	}
	viewer := Principal{Kind: KindHeader, Name: "alice", Role: RoleViewer, Perms: RoleViewer.Perms()}
	assert.True(t, viewer.Can(Read))
	assert.False(t, viewer.Can(IncidentAck))
	assert.False(t, viewer.Can(Perm("read ")), "an unknown permission is never held")
	// Can reads Perms, not Role: a principal is what authentication made it.
	odd := Principal{Role: RoleAdmin}
	assert.False(t, odd.Can(Read))
}

func TestPrincipalAllowsIgnoresTheObjectInV1(t *testing.T) {
	p := Principal{Perms: RoleResponder.Perms()}
	obj := Object{Kind: "check", Name: "web", Tags: map[string]string{"team": "payments"}}
	assert.True(t, p.Allows(IncidentAck, obj))
	assert.True(t, p.Allows(IncidentAck, Object{}))
	assert.False(t, p.Allows(ConfigWrite, obj))
}

func TestContextRoundTrip(t *testing.T) {
	_, ok := From(context.Background())
	assert.False(t, ok)
	p := Principal{Kind: KindSession, UserID: 7, Name: "bob", Role: RoleEditor, Perms: RoleEditor.Perms(), SessionID: 3}
	got, ok := From(With(context.Background(), p))
	require.True(t, ok)
	assert.Equal(t, p, got)
	// Another package's value under a look-alike key is not a Principal.
	type principalKey struct{}
	_, ok = From(context.WithValue(context.Background(), principalKey{}, p))
	assert.False(t, ok)
}

func TestPrincipalAuth(t *testing.T) {
	for want, p := range map[string]Principal{
		"session":           {Kind: KindSession, SessionID: 4},
		"header":            {Kind: KindHeader, Name: "alice"},
		"api_token":         {Kind: KindAPIToken, Name: "api"},
		"relay":             {Kind: KindRelay, Name: "web"},
		"token:12":          {Kind: KindToken, TokenID: 12},
		"mcp:13":            {Kind: KindMCP, TokenID: 13, Name: "laptop"},
		"mcp:claude":        {Kind: KindMCP, Name: "claude"},
		"maintenance:patch": {Kind: KindMaintenance, Name: "patch"},
		"cli":               {Kind: KindCLI},
		"system":            {Kind: KindSystem},
	} {
		assert.Equal(t, want, p.Auth())
	}
}

func TestPermSet(t *testing.T) {
	s := NewPermSet(Read, Perm("bogus"), AuditRead, Read)
	assert.Equal(t, []Perm{Read, AuditRead}, s.List())
	assert.Equal(t, "read,audit.read", s.String())
	assert.True(t, s.Contains(NewPermSet(AuditRead)))
	assert.False(t, s.Contains(NewPermSet(AuditRead, Self)))
	assert.Equal(t, NewPermSet(Read, AuditRead, Self), s.Union(NewPermSet(Self)))
	assert.Equal(t, NewPermSet(Read), s.Intersect(NewPermSet(Read, Self)))
	assert.Equal(t, []Perm{}, PermSet(0).List())
	assert.Len(t, allPerms, len(permBit), "permissions are unique")
	assert.LessOrEqual(t, len(allPerms), 64, "PermSet is 64 bits")

	b, err := json.Marshal(struct {
		Perms PermSet `json:"permissions"`
	}{s})
	require.NoError(t, err)
	assert.JSONEq(t, `{"permissions":["read","audit.read"]}`, string(b))
	var back PermSet
	require.NoError(t, json.Unmarshal([]byte(`["audit.read","from.the.future","read"]`), &back))
	assert.Equal(t, s, back)
	assert.Error(t, json.Unmarshal([]byte(`"read"`), &back))
	assert.Equal(t, `[]`, mustJSON(t, PermSet(0)))
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return string(b)
}

func TestRoles(t *testing.T) {
	for _, r := range Roles() {
		got, err := ParseRole(string(r))
		require.NoError(t, err)
		assert.Equal(t, r, got)
	}
	for _, bad := range []string{"", "Admin", "owner", " viewer"} {
		_, err := ParseRole(bad)
		assert.Error(t, err, bad)
	}
	assert.True(t, RoleAdmin.AtLeast(RoleEditor))
	assert.True(t, RoleEditor.AtLeast(RoleEditor))
	assert.False(t, RoleViewer.AtLeast(RoleResponder))
	assert.True(t, RoleNone.AtLeast(RoleNone))
	assert.False(t, Role("root").AtLeast(RoleNone))
	assert.False(t, RoleAdmin.AtLeast(Role("root")))
	assert.Equal(t, PermSet(0), Role("root").Perms())

	assert.Equal(t, RoleViewer, MinRole(RoleAdmin, RoleViewer))
	assert.Equal(t, RoleViewer, MinRole(RoleViewer, RoleAdmin))
	assert.Equal(t, RoleNone, MinRole(RoleNone, RoleAdmin))
	assert.Equal(t, Role(""), MinRole(RoleAdmin, Role("root")))
	assert.Equal(t, PermSet(0), MinRole(Role(""), RoleAdmin).Perms())
}
