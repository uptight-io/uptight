package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"strings"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
)

// apiAuth is how a request under /api/ authenticated, as the maintenance
// window handlers need it; read with authFrom.
type apiAuth struct {
	Scoped bool   // a maintenance token
	Name   string // its name
}

// authFrom is the apiAuth of ctx: the zero value unless a maintenance token
// authenticated the request. It reads the Principal the authn middleware
// put in ctx.
func authFrom(ctx context.Context) apiAuth {
	p, ok := authz.From(ctx)
	if !ok || p.Kind != authz.KindMaintenance {
		return apiAuth{}
	}
	return apiAuth{Scoped: true, Name: p.Name}
}

// namedTokens holds the names and SHA-256 digests of a list of tokens from
// server.yaml (maintenance, MCP or relay tokens).
type namedTokens struct {
	names []string
	sums  [][32]byte
}

// add appends the token named name.
func (t *namedTokens) add(name, token string) {
	t.names = append(t.names, name)
	t.sums = append(t.sums, sha256.Sum256([]byte(token)))
}

func newNamedTokens(ts []config.MaintenanceToken) namedTokens {
	var n namedTokens
	for _, t := range ts {
		n.add(t.Name, t.Token)
	}
	return n
}

// newMCPTokens is the MCP tokens of server.yaml (mcp.tokens).
func newMCPTokens(ts []config.MCPToken) namedTokens {
	var n namedTokens
	for _, t := range ts {
		n.add(t.Name, t.Token)
	}
	return n
}

// newWebTokens is the relay tokens of server.yaml (auth.web_tokens, with
// UPTIGHT_WEB_TOKEN's entry).
func newWebTokens(ts []config.WebToken) namedTokens {
	var n namedTokens
	for _, t := range ts {
		n.add(t.Name, t.Token)
	}
	return n
}

// bearerToken is the token of an "Authorization: Bearer <token>" header;
// false for another scheme or an empty token.
func bearerToken(authorization string) (string, bool) {
	scheme, tok, found := strings.Cut(authorization, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

// match returns the name of the token of an "Authorization: Bearer <token>"
// header. It compares digests in constant time against every token, so
// neither the token length nor which token matched shows in its timing.
func (t namedTokens) match(authorization string) (name string, ok bool) {
	tok, ok := bearerToken(authorization)
	if !ok {
		return "", false
	}
	sum := sha256.Sum256([]byte(tok))
	idx := -1
	for i := range t.sums {
		if subtle.ConstantTimeCompare(sum[:], t.sums[i][:]) == 1 {
			idx = i
		}
	}
	if idx < 0 {
		return "", false
	}
	return t.names[idx], true
}

// windowSource is "ui" for a window opened by a person through uptight-web
// (a session or a header user), else "api". Without a Principal (an
// in-process call) it is "ui" when identityHeader is set.
func windowSource(r *http.Request) string {
	if p, ok := authz.From(r.Context()); ok {
		if p.Kind == authz.KindSession || p.Kind == authz.KindHeader {
			return "ui"
		}
		return "api"
	}
	if strings.TrimSpace(r.Header.Get(identityHeader)) != "" {
		return "ui"
	}
	return "api"
}
