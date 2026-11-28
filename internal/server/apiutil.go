package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/mcpserver"
	"uptight.io/uptight/internal/secrets"
)

// identityHeader carries the user identity set by uptight-web.
const identityHeader = "X-Forwarded-User"

// maxActorLen caps an actor name, in bytes.
const maxActorLen = 256

// actor is the actor of r recorded in audit rows and on the objects r
// changes. With a Principal (every request through the authn middleware,
// and in-process MCP calls) it is principalActor. Without one it is
// identityHeader cleaned by cleanActor, or "api" when that is empty.
func actor(r *http.Request) string {
	if p, ok := authz.From(r.Context()); ok {
		return principalActor(p)
	}
	if a := cleanActor(r.Header.Get(identityHeader)); a != "" {
		return a
	}
	return "api"
}

// principalActor is p's actor: "mcp:<name>" for an MCP token from
// server.yaml, else p.Name (a username, a header name, a token name, "api"
// or "web"), or "api" when that is empty.
func principalActor(p authz.Principal) string {
	if p.Kind == authz.KindMCP && p.TokenID == 0 {
		return mcpserver.ActorPrefix + p.Name
	}
	if p.Name == "" {
		return "api"
	}
	return p.Name
}

// cleanActor is a header user name as central records it: every ASCII
// control character removed, trimmed, capped at maxActorLen bytes and
// cleaned. It is "" when nothing is left.
func cleanActor(s string) string {
	a := strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, s)
	a = strings.TrimSpace(a)
	if len(a) > maxActorLen {
		a = a[:maxActorLen]
	}
	return check.CleanText(a)
}

type ctxKey int

const (
	actorKey ctxKey = iota
	triggerKey
	authUserKey // the store.User the authn middleware resolved
)

// withActor returns ctx carrying the actor recorded in audit rows.
func withActor(ctx context.Context, a string) context.Context {
	return context.WithValue(ctx, actorKey, a)
}

// actorFrom is the actor carried by ctx, "poll" by default.
func actorFrom(ctx context.Context) string {
	if a, ok := ctx.Value(actorKey).(string); ok {
		return a
	}
	return "poll"
}

// withTrigger returns ctx carrying what started a reload: startup, poll or
// api. It is kept apart from the actor, so a user named "startup" or "poll"
// is never mistaken for one.
func withTrigger(ctx context.Context, t string) context.Context {
	return context.WithValue(ctx, triggerKey, t)
}

// triggerFrom is the reload trigger carried by ctx, "poll" by default.
func triggerFrom(ctx context.Context) string {
	if t, ok := ctx.Value(triggerKey).(string); ok {
		return t
	}
	return "poll"
}

// listResponse is the envelope of the paged list endpoints.
type listResponse[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// errInvalidLimit is returned by parseLimit.
var errInvalidLimit = errors.New("invalid limit")

// parseLimit reads the limit query parameter: def when absent, otherwise an
// integer in 1..max.
func parseLimit(q url.Values, def, max int) (int, error) {
	v := q.Get("limit")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, errInvalidLimit
	}
	return n, nil
}

// decodeJSON decodes the request body, at most maxAdminBody bytes, into v.
// On error it answers 400 "malformed request" and returns false.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminBody)).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("malformed request"))
		return false
	}
	return true
}

// decodeStrict is decodeJSON rejecting unknown fields; its 400 answer is
// "malformed request: <decoder error>".
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("malformed request: "+err.Error()))
		return false
	}
	return true
}

// isSecretRef reports whether s is exactly one ${secret:name} reference.
func isSecretRef(s string) bool { return secrets.IsRef(s) }
