package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

// The token lifetimes used when server.yaml's auth.tokens is not loaded
// (LoadServerConfig always fills it): 90 days by default, at most 365.
const (
	fallbackTokenLifetime    = 90 * 24 * time.Hour
	fallbackMaxTokenLifetime = 365 * 24 * time.Hour
)

// maxTokenNameLen caps a token's name, in bytes.
const maxTokenNameLen = 64

// tokenRoutes registers the API and MCP tokens of every user
// (token.manage).
func (s *Server) tokenRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/tokens", s.handleListTokens)
	api.HandleFunc("POST /api/v1/tokens", s.handleCreateToken)
	api.HandleFunc("DELETE /api/v1/tokens/{id}", s.handleRevokeToken)
}

// TokenView is a DB API or MCP token. The token itself is shown once, when
// it is created; Display is its first characters, to tell tokens apart.
// EffectiveRole is what the token acts as now: the lower of its role and
// its owner's role, or "" while the owner is not active.
type TokenView struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Kind          string     `json:"kind"`
	Display       string     `json:"display"`
	OwnerID       int64      `json:"owner_id"`
	Owner         string     `json:"owner"`
	OwnerKind     string     `json:"owner_kind"`
	OwnerStatus   string     `json:"owner_status"`
	Role          authz.Role `json:"role"`
	EffectiveRole authz.Role `json:"effective_role"`
	CreatedAt     time.Time  `json:"created_at"`
	CreatedBy     string     `json:"created_by"`
	ExpiresAt     time.Time  `json:"expires_at"`
	Expired       bool       `json:"expired"`
	LastUsedAt    *time.Time `json:"last_used_at"`
	LastUsedIP    string     `json:"last_used_ip"`
	RevokedAt     *time.Time `json:"revoked_at"`
	RevokedBy     string     `json:"revoked_by"`
}

// tokenDisplay is how a token is shown in lists: its kind's prefix, the
// display prefix and an ellipsis.
func tokenDisplay(t store.APIToken) string {
	p := auth.PrefixAPI
	if t.Kind == auth.KindMCP {
		p = auth.PrefixMCP
	}
	return p + t.Prefix + "…"
}

// tokenView is t with its owner (zero when unknown).
func tokenView(t store.APIToken, owner store.User) TokenView {
	v := TokenView{ID: t.ID, Name: t.Name, Kind: t.Kind, Display: tokenDisplay(t), OwnerID: t.OwnerID,
		Owner: t.Owner, OwnerKind: owner.Kind, OwnerStatus: owner.Status, Role: t.Role,
		CreatedAt: t.CreatedAt.UTC(), CreatedBy: t.CreatedBy, ExpiresAt: t.ExpiresAt.UTC(), Expired: t.Expired,
		LastUsedAt: utcPtr(t.LastUsedAt), LastUsedIP: t.LastUsedIP, RevokedAt: utcPtr(t.RevokedAt),
		RevokedBy: t.RevokedBy}
	if owner.ID == t.OwnerID && owner.Active() && t.Live() {
		v.EffectiveRole = authz.MinRole(t.Role, owner.Role)
	}
	return v
}

// ConfigTokenView is a credential from server.yaml, listed read-only: its
// name and kind (mcp, maintenance, relay or api_token), never its value.
// Access says what it opens.
type ConfigTokenView struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Access string `json:"access"`
}

// tokensResponse is GET /api/v1/tokens and GET /api/v1/me/tokens. Config
// is the server.yaml credentials (only on /api/v1/tokens); MCPEnabled says
// whether /mcp serves MCP tokens at all.
type tokensResponse struct {
	Items      []TokenView       `json:"items"`
	NextCursor *string           `json:"next_cursor"`
	Config     []ConfigTokenView `json:"config,omitempty"`
	MCPEnabled bool              `json:"mcp_enabled"`
}

// configTokens lists the credentials server.yaml defines.
func (s *Server) configTokens() []ConfigTokenView {
	out := []ConfigTokenView{}
	if s.sc.APIToken != "" {
		access := "admin"
		if s.sc.Auth.Native() && s.sc.Auth.APITokenAccess != "admin" {
			access = "cluster only"
		}
		out = append(out, ConfigTokenView{Name: "api_token", Kind: "api_token", Access: access})
	}
	for _, t := range s.sc.Auth.WebTokens {
		out = append(out, ConfigTokenView{Name: t.Name, Kind: "relay", Access: "sign-in and public status pages"})
	}
	for _, t := range s.sc.MCP.Tokens {
		out = append(out, ConfigTokenView{Name: t.Name, Kind: "mcp", Access: "read, audit.read and maintenance.read"})
	}
	for _, t := range s.sc.Maintenance.Tokens {
		out = append(out, ConfigTokenView{Name: t.Name, Kind: "maintenance", Access: "maintenance windows"})
	}
	return out
}

// handleListTokens lists every user's live tokens, newest first. owner_id
// and kind (api or mcp) filter; all=1 adds revoked and expired tokens.
func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	if _, ok := principalOf(w, r); !ok {
		return
	}
	q := r.URL.Query()
	f := store.APITokenFilter{Kind: q.Get("kind"), All: q.Get("all") == "1" || q.Get("all") == "true"}
	if f.Kind != "" && f.Kind != auth.KindAPI && f.Kind != auth.KindMCP {
		writeJSON(w, http.StatusBadRequest, errorBody("unknown kind "+strconv.Quote(f.Kind)+": use api or mcp"))
		return
	}
	if v := q.Get("owner_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, http.StatusBadRequest, errorBody("invalid owner_id"))
			return
		}
		f.OwnerID = id
	}
	ctx := r.Context()
	toks, err := s.st.ListAPITokens(ctx, f)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	users, err := s.st.ListUsers(ctx, store.UserFilter{})
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	owners := make(map[int64]store.User, len(users))
	for _, u := range users {
		owners[u.ID] = u.User
	}
	resp := tokensResponse{Items: make([]TokenView, 0, len(toks)), Config: s.configTokens(),
		MCPEnabled: s.sc.MCP.Enabled()}
	for _, t := range toks {
		resp.Items = append(resp.Items, tokenView(t, owners[t.OwnerID]))
	}
	writeJSON(w, http.StatusOK, resp)
}

// createTokenRequest is POST /api/v1/tokens and POST /api/v1/me/tokens.
// OwnerID (only on /api/v1/tokens) is a service account, or you; it
// defaults to you. Kind is api (the default; it opens /api/) or mcp (it
// opens /mcp). Role defaults to the lower of the owner's role and yours.
// ExpiresInDays defaults to auth.tokens.default_lifetime and may not pass
// auth.tokens.max_lifetime; no token lives forever.
type createTokenRequest struct {
	OwnerID       int64  `json:"owner_id,omitempty"`
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	Role          string `json:"role"`
	ExpiresInDays int    `json:"expires_in_days"`
}

// createdTokenResponse carries the new token. Token is shown this once:
// central keeps only its hash.
type createdTokenResponse struct {
	Token string    `json:"token"`
	Item  TokenView `json:"item"`
}

// handleCreateToken creates a token for a service account, or for the
// caller. An admin cannot create a token owned by another person: it would
// act, and be audited, as them. Personal tokens are created on
// POST /api/v1/me/tokens.
func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	var req createTokenRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.OwnerID == 0 {
		req.OwnerID = p.UserID
	}
	if req.OwnerID == 0 {
		writeJSON(w, http.StatusBadRequest, refusal("owner_id is required: this credential has no user", reasonNoUser))
		return
	}
	owner, err := s.st.UserByID(r.Context(), req.OwnerID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if owner.Kind != store.KindService && owner.ID != p.UserID {
		writeJSON(w, http.StatusForbidden, refusal("a token can be created only for a service account or for "+
			"yourself; "+owner.Username+" can create their own on their Account page", reasonOthersPersonal))
		return
	}
	s.createToken(w, r, p, owner, req)
}

// createToken checks req and creates the token for owner on behalf of p.
// The token's role may be no higher than p's own role and the owner's
// role; a token cannot create tokens, so a leaked token cannot outlive its
// revocation by minting another.
func (s *Server) createToken(w http.ResponseWriter, r *http.Request, p authz.Principal, owner store.User, req createTokenRequest) {
	if p.Kind == authz.KindToken || p.Kind == authz.KindMCP {
		writeJSON(w, http.StatusForbidden, refusal("a token cannot create tokens; sign in to create one", reasonTokenByToken))
		return
	}
	if !owner.Active() {
		writeUserError(w, r, store.ErrUserDisabled)
		return
	}
	if s.headerTokensOff(owner) {
		writeJSON(w, http.StatusForbidden, headerTokensRefusal(owner))
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > maxTokenNameLen || hasControl(name) {
		writeJSON(w, http.StatusBadRequest, errorBody("name is required: at most 64 bytes, no control characters"))
		return
	}
	kind := req.Kind
	if kind == "" {
		kind = auth.KindAPI
	}
	if kind != auth.KindAPI && kind != auth.KindMCP {
		writeJSON(w, http.StatusBadRequest, errorBody("unknown kind "+strconv.Quote(kind)+": use api or mcp"))
		return
	}
	ceiling := roleCeiling(p)
	var role authz.Role
	if req.Role == "" {
		role = authz.MinRole(owner.Role, ceiling)
	} else {
		var err error
		if role, err = authz.ParseRole(req.Role); err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
			return
		}
	}
	switch {
	case role == "" || role == authz.RoleNone:
		writeJSON(w, http.StatusBadRequest, errorBody("a token needs a role of viewer or above; "+
			owner.Username+"'s role is "+string(owner.Role)))
		return
	case !ceiling.AtLeast(role):
		writeJSON(w, http.StatusForbidden, roleAboveOwn(ceiling))
		return
	case !owner.Role.AtLeast(role):
		writeJSON(w, http.StatusBadRequest, errorBody("role "+string(role)+" is above "+owner.Username+
			"'s role ("+string(owner.Role)+")"))
		return
	}
	lifetime, msg := s.tokenLifetime(req.ExpiresInDays)
	if msg != "" {
		writeJSON(w, http.StatusBadRequest, errorBody(msg))
		return
	}
	token, display := auth.NewDBToken(kind)
	t, err := s.st.CreateAPIToken(context.WithoutCancel(r.Context()), store.NewAPIToken{Name: name, Kind: kind,
		TokenHash: auth.HashToken(token), Prefix: display, OwnerID: owner.ID, Role: role,
		CreatedBy: actorName(p, r), Lifetime: lifetime}, auditOf(p, r, "token.create", nil))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, createdTokenResponse{Token: token, Item: tokenView(t, owner)})
}

// tokenLifetime is the lifetime of a new token asked for days (0: the
// default), or a message saying why it is refused.
func (s *Server) tokenLifetime(days int) (time.Duration, string) {
	def, max := s.sc.Auth.Tokens.DefaultLifetime.Duration, s.sc.Auth.Tokens.MaxLifetime.Duration
	if max <= 0 {
		max = fallbackMaxTokenLifetime
	}
	if def <= 0 || def > max {
		def = min(fallbackTokenLifetime, max)
	}
	if days == 0 {
		return def, ""
	}
	maxDays := int(max / (24 * time.Hour))
	if days < 0 || days > maxDays {
		return 0, "expires_in_days must be between 1 and " + strconv.Itoa(maxDays) +
			" (auth.tokens.max_lifetime); no token lives forever"
	}
	return time.Duration(days) * 24 * time.Hour, ""
}

// handleRevokeToken revokes any user's token. It stops working at once.
func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.st.RevokeAPIToken(context.WithoutCancel(r.Context()), id, 0, actorName(p, r),
		auditOf(p, r, "token.revoke", nil)); err != nil {
		writeUserError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
