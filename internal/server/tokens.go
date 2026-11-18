package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/config"
)

// apiAuth is how a request under /api/ authenticated; read with authFrom.
type apiAuth struct {
	Scoped bool   // a maintenance token
	Name   string // its name
}

// authFrom is the apiAuth of ctx: the zero value (the api_token, or an
// in-process MCP call) unless a maintenance token authenticated it.
func authFrom(ctx context.Context) apiAuth {
	a, _ := ctx.Value(authKey).(apiAuth)
	return a
}

// maintenanceTokenRoutes are the mux patterns a maintenance token may call.
var maintenanceTokenRoutes = []string{
	"GET /api/v1/maintenance",
	"POST /api/v1/maintenance/windows",
	"GET /api/v1/maintenance/windows/{id}",
	"PATCH /api/v1/maintenance/windows/{id}",
	"DELETE /api/v1/maintenance/windows/{id}",
}

// namedTokens holds the names and SHA-256 digests of the maintenance tokens.
type namedTokens struct {
	names []string
	sums  [][32]byte
}

func newNamedTokens(ts []config.MaintenanceToken) namedTokens {
	var n namedTokens
	for _, t := range ts {
		n.names = append(n.names, t.Name)
		n.sums = append(n.sums, sha256.Sum256([]byte(t.Token)))
	}
	return n
}

// match returns the name of the token of an "Authorization: Bearer <token>"
// header. It compares digests in constant time against every token, so
// neither the token length nor which token matched shows in its timing.
func (t namedTokens) match(authorization string) (name string, ok bool) {
	scheme, tok, found := strings.Cut(authorization, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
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

// requireToken serves api for the api_token (unscoped) or for a maintenance
// token on maintenanceTokenRoutes (matched via api.Handler); for the latter
// it sets identityHeader to the token name, so the token cannot choose its
// actor. Otherwise it answers 401 unauthorized, or 403 forbidden for a
// maintenance token out of scope.
func (s *Server) requireToken(api *http.ServeMux) http.Handler {
	want := []byte("Bearer " + s.sc.APIToken)
	tokens := newNamedTokens(s.sc.Maintenance.Tokens)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if s.sc.APIToken != "" && subtle.ConstantTimeCompare([]byte(got), want) == 1 {
			api.ServeHTTP(w, r)
			return
		}
		name, ok := tokens.match(got)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, errorBody("unauthorized"))
			return
		}
		if _, pat := api.Handler(r); !slices.Contains(maintenanceTokenRoutes, pat) {
			if s.scopeWarn.allow(name, time.Now()) {
				slog.Warn("maintenance token used outside its scope", "token_name", name,
					"method", r.Method, "path", r.URL.Path)
			}
			writeJSON(w, http.StatusForbidden, errorBody("forbidden"))
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), authKey, apiAuth{Scoped: true, Name: name}))
		r.Header = r.Header.Clone()
		r.Header.Set(identityHeader, name)
		api.ServeHTTP(w, r)
	})
}

// windowSource is "ui" for the api_token with a non-empty identityHeader,
// else "api".
func windowSource(r *http.Request) string {
	if !authFrom(r.Context()).Scoped && strings.TrimSpace(r.Header.Get(identityHeader)) != "" {
		return "ui"
	}
	return "api"
}
