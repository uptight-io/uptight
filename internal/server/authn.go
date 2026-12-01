package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// Central authenticates and authorizes every /api/ request here (section
// 4.4 of the sign-in design): authenticate gives the request a Principal,
// the route table (internal/authz) names the permission its mux pattern
// needs, and a pattern with no entry is refused (default deny).

// The relay-only headers. uptight-web sends them with the relay token
// (UPTIGHT_WEB_TOKEN); any other request that carries one gets 400.
const (
	headerSession     = "X-Uptight-Session"
	headerClientIP    = "X-Uptight-Client-IP"
	headerClientUA    = "X-Uptight-Client-UA"
	headerCSRF        = "X-Uptight-CSRF"
	headerActivity    = "X-Uptight-Activity"
	headerProxyGroups = "X-Uptight-Proxy-Groups"
)

// relayOnlyHeaders are exactly the six headers only the relay token may
// carry. X-Uptight-Forwarded and X-Uptight-Cluster, which a follower adds
// to every request it forwards, are deliberately not among them.
var relayOnlyHeaders = []string{headerSession, headerClientIP, headerClientUA, headerCSRF, headerActivity,
	headerProxyGroups}

// The limits on the proxy groups a request may name.
const (
	maxProxyGroups   = 256
	maxProxyGroupLen = 256
)

// The reasons of the 401 and 400 answers (docs/drafts/auth-api.md).
const (
	reasonNoCredentials   = "no_credentials"
	reasonLoginRequired   = "login_required"
	reasonSessionExpired  = "session_expired"
	reasonUserDisabled    = "user_disabled"
	reasonRelayHeader     = "relay_header_without_relay"
	reasonAPITokenNoUser  = "api_token_cannot_name_user"
	reasonHeaderOff       = "header_not_accepted"
	reasonHeaderConflict  = "header_conflict"
	reasonCSRF            = "csrf_failed"
	reasonInternal        = "internal_error"
	auditActionDenied     = "authz.denied"
	auditActionConflict   = "auth.header_conflict"
	auditActionUserCreate = "user.create"
)

// authFail is a refused authentication: the status and JSON body to answer.
type authFail struct {
	code int
	body map[string]any
}

func (f *authFail) write(w http.ResponseWriter) { writeJSON(w, f.code, f.body) }

func unauthorized(reason string) *authFail {
	return &authFail{http.StatusUnauthorized, map[string]any{"error": "unauthorized", "reason": reason}}
}

func badRequest(reason string) *authFail {
	return &authFail{http.StatusBadRequest, map[string]any{"error": "bad_request", "reason": reason}}
}

func forbiddenReason(reason string) *authFail {
	return &authFail{http.StatusForbidden, map[string]any{"error": "forbidden", "reason": reason}}
}

// needsPermission is the 403 answer for a principal without perm. It is
// distinct from the edition answer {"error":…,"needs":…}.
func needsPermission(perm authz.Perm) *authFail {
	return &authFail{http.StatusForbidden, map[string]any{"error": "forbidden", "needs_permission": perm}}
}

// reauthenticate is the 403 answer when a step-up is needed.
func reauthenticate() *authFail {
	return &authFail{http.StatusForbidden, map[string]any{"error": "reauthenticate", "reauth": true}}
}

func internalFail() *authFail {
	return &authFail{http.StatusInternalServerError, map[string]any{"error": "internal error", "reason": reasonInternal}}
}

// authn holds the credentials of server.yaml, compiled once per Handler.
type authn struct {
	s           *Server
	apiToken    []byte // "Bearer <api_token>"; nil without an api_token
	web         namedTokens
	maintenance namedTokens
	mcp         namedTokens
	// denied allows one authz.denied row per principal and route a minute;
	// conflicts one auth.header_conflict row per header name a minute.
	denied, conflicts *auth.Limiter
}

func (s *Server) newAuthn() *authn {
	a := &authn{s: s, web: newWebTokens(s.sc.Auth.WebTokens), maintenance: newNamedTokens(s.sc.Maintenance.Tokens),
		mcp: newMCPTokens(s.sc.MCP.Tokens), denied: auth.NewLimiter(1, time.Minute),
		conflicts: auth.NewLimiter(1, time.Minute)}
	if s.sc.APIToken != "" {
		a.apiToken = []byte("Bearer " + s.sc.APIToken)
	}
	return a
}

// native reports whether central runs its own sign-in (auth.mode: native).
func (a *authn) native() bool { return a.s.sc.Auth.Native() }

// headerDefaultRole is the role of a new header user: auth.header.default_role,
// admin when unset in header mode (today's behaviour), none in native mode.
func (a *authn) headerDefaultRole() authz.Role {
	if r := a.s.sc.Auth.Header.DefaultRole; r != "" {
		return r
	}
	if a.native() {
		return authz.RoleNone
	}
	return authz.RoleAdmin
}

// apiTokenAllowed reports whether the api_token opens /api/: always in
// header mode, and in native mode only with api_token_access: admin.
func (a *authn) apiTokenAllowed() bool {
	return !a.native() || a.s.sc.Auth.APITokenAccess == "admin"
}

// remoteIP is r's peer address without the port. On a request a cluster
// node forwarded, the forwarding code has already replaced RemoteAddr with
// the original client's address.
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// relayClientIP is the browser's address that uptight-web forwards in
// X-Uptight-Client-IP; "" when absent or not an IP address. It never falls
// back to RemoteAddr, which is the web host's address.
func relayClientIP(r *http.Request) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(headerClientIP)))
	if err != nil {
		return ""
	}
	return ip.Unmap().String()
}

// proxyGroups is the comma-separated X-Uptight-Proxy-Groups, trimmed, empty
// entries dropped, capped at maxProxyGroups entries of maxProxyGroupLen
// bytes.
func proxyGroups(r *http.Request) []string {
	var out []string
	for _, v := range r.Header.Values(headerProxyGroups) {
		for _, g := range strings.Split(v, ",") {
			g = cleanActor(g)
			if g == "" || len(g) > maxProxyGroupLen {
				continue
			}
			if len(out) == maxProxyGroups {
				return out
			}
			out = append(out, g)
		}
	}
	return out
}

// isUnsafe reports whether method may change state.
func isUnsafe(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// authenticated is a request's Principal and, when the principal is a user,
// that users row.
type authenticated struct {
	p    authz.Principal
	user *store.User
	// session is the session token, for the CSRF check.
	session string
}

// authenticate resolves r's credentials into a Principal, in the order of
// section 4.4: the relay token (with a session or a header user), a DB API
// token, the api_token, a maintenance token.
func (a *authn) authenticate(r *http.Request) (authenticated, *authFail) {
	authorization := r.Header.Get("Authorization")
	_, relay := a.web.match(authorization)
	if !relay {
		for _, h := range relayOnlyHeaders {
			if _, sent := r.Header[http.CanonicalHeaderKey(h)]; sent {
				return authenticated{}, badRequest(reasonRelayHeader)
			}
		}
	}
	name := cleanActor(r.Header.Get(identityHeader))
	if relay {
		return a.relay(r, name)
	}
	// Only the relay token may name a user in native mode, so any other
	// credential that sends a name gets 400 there.
	named := name != "" && a.native()
	if tok, ok := bearerToken(authorization); ok {
		if kind, _, ok := auth.ParseDBToken(tok); ok && kind == auth.KindAPI {
			got, fail := a.dbToken(r, tok, auth.KindAPI)
			if fail == nil && named {
				return authenticated{}, badRequest(reasonHeaderOff)
			}
			if fail == nil || fail.body["reason"] != reasonNoCredentials {
				return got, fail
			}
			// Not a token in the DB: it may still be a token from
			// server.yaml that happens to look like one.
		}
	}
	if a.apiToken != nil && subtle.ConstantTimeCompare([]byte(authorization), a.apiToken) == 1 {
		if named {
			// An uptight-web older than native mode sends this.
			return authenticated{}, badRequest(reasonAPITokenNoUser)
		}
		if !a.apiTokenAllowed() {
			return authenticated{}, unauthorized(reasonNoCredentials)
		}
		if name != "" && !isServiceActor(name) {
			return a.headerUser(r, name, false)
		}
		if name == "" {
			name = "api"
		}
		return authenticated{p: authz.Principal{Kind: authz.KindAPIToken, Name: name, Role: authz.RoleAdmin,
			Perms: authz.RoleAdmin.Perms(), ClientIP: remoteIP(r)}}, nil
	}
	if tname, ok := a.maintenance.match(authorization); ok {
		if named {
			return authenticated{}, badRequest(reasonHeaderOff)
		}
		return authenticated{p: authz.Principal{Kind: authz.KindMaintenance, Name: tname,
			Perms: authz.MaintenanceTokenPerms(), ClientIP: remoteIP(r)}}, nil
	}
	return authenticated{}, unauthorized(reasonNoCredentials)
}

// relay authenticates a request with the relay token: a session wins
// (native mode), then a header user (header and combined mode), else the
// relay token alone. A user principal also holds RelayPerms, so a signed-in
// browser reaches the login endpoints and the public page as well.
func (a *authn) relay(r *http.Request, name string) (authenticated, *authFail) {
	if tok := strings.TrimSpace(r.Header.Get(headerSession)); tok != "" && a.native() {
		background := strings.EqualFold(strings.TrimSpace(r.Header.Get(headerActivity)), "background")
		sess, u, err := a.s.st.SessionByToken(r.Context(), auth.HashToken(tok), background)
		switch {
		case errors.Is(err, store.ErrSessionNotFound), errors.Is(err, store.ErrSessionExpired):
			return authenticated{}, unauthorized(reasonSessionExpired)
		case errors.Is(err, store.ErrUserDisabled):
			return authenticated{}, unauthorized(reasonUserDisabled)
		case err != nil:
			slog.Error("authenticate session", "error", err)
			return authenticated{}, internalFail()
		}
		return authenticated{p: authz.Principal{Kind: authz.KindSession, UserID: u.ID, Name: u.Username, Role: u.Role,
			Perms: u.Role.Perms().Union(authz.RelayPerms()), SessionID: sess.ID, AuthAt: sess.AuthAt,
			ClientIP: relayClientIP(r)}, user: &u, session: tok}, nil
	}
	if name != "" {
		if !a.s.sc.Auth.HeaderAllowed() {
			return authenticated{}, badRequest(reasonHeaderOff)
		}
		return a.headerUser(r, name, true)
	}
	return authenticated{p: authz.Principal{Kind: authz.KindRelay, Name: "web", Perms: authz.RelayPerms(),
		ClientIP: relayClientIP(r)}}, nil
}

// headerUser resolves the header user name, creating it with the header
// default role on its first request. A name that belongs to a native user
// is refused (403, audited at most once a minute per name); a disabled user
// gets 401. Through the relay token the principal also holds RelayPerms and
// the proxy's groups.
func (a *authn) headerUser(r *http.Request, name string, relay bool) (authenticated, *authFail) {
	ip := remoteIP(r)
	if relay {
		ip = relayClientIP(r)
	}
	ctx := r.Context()
	u, _, err := a.s.st.EnsureHeaderUser(ctx, name, a.headerDefaultRole(), &store.AuditEntry{At: time.Now(),
		Actor: name, Action: auditActionUserCreate, Auth: authz.KindHeader})
	if errors.Is(err, store.ErrHeaderConflict) {
		if ok, _ := a.conflicts.Allow(strings.ToLower(name)); ok {
			slog.Warn("header user name belongs to a native user; refused", "name", name, "ip", ip)
			a.record(ctx, store.AuditEntry{Actor: name, Action: auditActionConflict, TargetKind: "user",
				Target: u.Username, Detail: jsonDetail(map[string]any{"ip": ip}), Auth: authz.KindHeader})
		}
		return authenticated{}, forbiddenReason(reasonHeaderConflict)
	}
	if err != nil {
		slog.Error("authenticate header user", "error", err)
		return authenticated{}, internalFail()
	}
	if u.Status == store.StatusDisabled {
		return authenticated{}, unauthorized(reasonUserDisabled)
	}
	p := authz.Principal{Kind: authz.KindHeader, UserID: u.ID, Name: name, Role: u.Role, Perms: u.Role.Perms(),
		ClientIP: ip}
	if relay {
		p.Perms = p.Perms.Union(authz.RelayPerms())
		p.Groups = proxyGroups(r)
	}
	return authenticated{p: p, user: &u}, nil
}

// dbToken authenticates a DB token of kind (upt_api_… on /api/, upt_mcp_…
// on /mcp). Its role is min(token role, owner role); a disabled owner
// stops it at once.
func (a *authn) dbToken(r *http.Request, tok, kind string) (authenticated, *authFail) {
	ip := remoteIP(r)
	got, err := a.s.st.APITokenByHash(r.Context(), auth.HashToken(tok), kind, ip)
	switch {
	case errors.Is(err, store.ErrTokenNotFound):
		return authenticated{}, unauthorized(reasonNoCredentials)
	case errors.Is(err, store.ErrUserDisabled):
		return authenticated{}, unauthorized(reasonUserDisabled)
	case err != nil:
		slog.Error("authenticate token", "error", err)
		return authenticated{}, internalFail()
	}
	if a.s.headerTokensOff(got.Owner) {
		slog.Warn("token of a header user refused: auth.header.tokens is off", "owner", got.Owner.Username,
			"token_id", got.Token.ID)
		return authenticated{}, unauthorized(reasonNoCredentials)
	}
	pk := authz.KindToken
	if kind == auth.KindMCP {
		pk = authz.KindMCP
	}
	return authenticated{p: authz.Principal{Kind: pk, UserID: got.Owner.ID, Name: got.Owner.Username, Role: got.Role,
		Perms: got.Role.Perms(), TokenID: got.Token.ID, ClientIP: ip}, user: &got.Owner}, nil
}

// middleware serves api behind authentication and authorization.
func (a *authn) middleware(api *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, fail := a.authenticate(r)
		if fail != nil {
			fail.write(w)
			return
		}
		r = withPrincipal(r, got)
		_, pat := api.Handler(r)
		if pat == "" {
			// No route: the mux's own 404 or 405, after authentication.
			api.ServeHTTP(w, r)
			return
		}
		if fail := a.authorize(r, got, pat); fail != nil {
			fail.write(w)
			return
		}
		api.ServeHTTP(w, r)
	})
}

// withPrincipal returns r with got in its context. identityHeader is set to
// a header user's cleaned name and removed for every other principal, so
// nothing downstream can read a name the principal did not prove.
func withPrincipal(r *http.Request, got authenticated) *http.Request {
	ctx := authz.With(r.Context(), got.p)
	ctx = store.WithAuditIdentity(ctx, principalActor(got.p), got.p.UserID, got.p.Auth())
	if got.user != nil {
		ctx = context.WithValue(ctx, authUserKey, *got.user)
	}
	r = r.WithContext(ctx)
	r.Header = r.Header.Clone()
	if got.p.Kind == authz.KindHeader {
		r.Header.Set(identityHeader, got.p.Name)
	} else {
		r.Header.Del(identityHeader)
	}
	return r
}

// authorize checks got against the route table entry of pattern, then the
// step-up hook, then the CSRF token of a session.
func (a *authn) authorize(r *http.Request, got authenticated, pattern string) *authFail {
	p := got.p
	perm, ok := authz.Required(pattern)
	if !ok {
		slog.Error("API route has no entry in the authz route table; refused", "pattern", pattern)
		return &authFail{http.StatusForbidden, map[string]any{"error": "forbidden"}}
	}
	if !p.Can(perm) {
		if p.Kind == authz.KindRelay {
			// The relay token alone: a user must sign in first.
			return unauthorized(reasonLoginRequired)
		}
		a.deny(r.Context(), p, r.Method, pattern, perm)
		return needsPermission(perm)
	}
	if a.s.needsStepUp(r, p, pattern, perm) {
		return reauthenticate()
	}
	if p.Kind == authz.KindSession && isUnsafe(r.Method) && !auth.CheckCSRF(got.session, r.Header.Get(headerCSRF)) {
		return forbiddenReason(reasonCSRF)
	}
	return nil
}

// deny records an authz.denied row (and a log line) for p on pattern, at
// most once a minute per principal and route.
func (a *authn) deny(ctx context.Context, p authz.Principal, method, pattern string, perm authz.Perm) {
	key := p.Auth() + "\x00" + p.Name + "\x00" + pattern
	if ok, _ := a.denied.Allow(key); !ok {
		return
	}
	slog.Info("authz denied", "actor", principalActor(p), "auth", p.Auth(), "pattern", pattern,
		"permission", perm)
	a.record(ctx, store.AuditEntry{Actor: principalActor(p), Action: auditActionDenied, TargetKind: "route",
		Target: pattern, Detail: jsonDetail(map[string]any{"permission": perm, "method": method, "ip": p.ClientIP}),
		ActorUserID: p.UserID, Auth: p.Auth()})
}

// record writes an audit row; a failure is only logged.
func (a *authn) record(ctx context.Context, e store.AuditEntry) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	if err := a.s.st.RecordAudit(context.WithoutCancel(ctx), e); err != nil {
		slog.Error("record audit", "action", e.Action, "error", err)
	}
}

// jsonDetail is m as an audit detail.
func jsonDetail(m map[string]any) json.RawMessage {
	b, err := json.Marshal(m)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return b
}

// mcpAuthenticate authenticates a request to /mcp: an MCP token from
// server.yaml (authz.ConfigMCPPerms, as before) or a DB MCP token (its
// effective role). The relay token, the api_token and DB API tokens are not
// MCP credentials.
func (a *authn) mcpAuthenticate(r *http.Request) (authz.Principal, bool) {
	authorization := r.Header.Get("Authorization")
	if name, ok := a.mcp.match(authorization); ok {
		return authz.Principal{Kind: authz.KindMCP, Name: name, Perms: authz.ConfigMCPPerms(), ClientIP: remoteIP(r)}, true
	}
	tok, ok := bearerToken(authorization)
	if !ok {
		return authz.Principal{}, false
	}
	if kind, _, ok := auth.ParseDBToken(tok); !ok || kind != auth.KindMCP {
		return authz.Principal{}, false
	}
	got, fail := a.dbToken(r, tok, auth.KindMCP)
	if fail != nil {
		return authz.Principal{}, false
	}
	return got.p, true
}

// mcpAuthorize is the route table check of an in-process MCP tool call on
// the API route pattern, for the Principal in ctx.
func (a *authn) mcpAuthorize(ctx context.Context, pattern string) error {
	p, ok := authz.From(ctx)
	if !ok {
		return errors.New("not authenticated")
	}
	perm, ok := authz.Required(pattern)
	if !ok {
		slog.Error("MCP tool route has no entry in the authz route table; refused", "pattern", pattern)
		return fmt.Errorf("the route %s is not allowed", pattern)
	}
	if !p.Can(perm) {
		method, _, _ := strings.Cut(pattern, " ")
		a.deny(ctx, p, method, pattern, perm)
		return fmt.Errorf("this token lacks the %s permission", perm)
	}
	return nil
}

// meView is the answer of GET /api/v1/me.
type meView struct {
	// User is the signed-in user; null for a principal with no user (the
	// api_token alone, the relay token alone, a token from server.yaml).
	User        *meUserView     `json:"user"`
	Principal   mePrincipalView `json:"principal"`
	Permissions authz.PermSet   `json:"permissions"`
	// Mode is central's auth.mode: header or native.
	Mode string `json:"mode"`
	// BreakGlass lists the break-glass sign-ins of the last 7 days, for
	// principals who manage users (they see a notice); omitted otherwise.
	BreakGlass []breakGlassView `json:"break_glass,omitempty"`
}

// breakGlassView is one recent break-glass sign-in.
type breakGlassView struct {
	Username string    `json:"username"`
	At       time.Time `json:"at"`
}

// breakGlassNoticeFor is how long admins see a break-glass sign-in.
const breakGlassNoticeFor = 7 * 24 * time.Hour

// meUserView is the user part of GET /api/v1/me.
type meUserView struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Email       string     `json:"email"`
	Kind        string     `json:"kind"`
	Origin      string     `json:"origin"`
	Role        authz.Role `json:"role"`
	RoleSource  string     `json:"role_source"`
	Status      string     `json:"status"`
}

// mePrincipalView is how the request authenticated.
type mePrincipalView struct {
	Kind string `json:"kind"`
	Auth string `json:"auth"` // the audit log's auth value
	Name string `json:"name"` // the actor recorded for this principal
	// Role is the effective role (a DB token's is min(token, owner));
	// "" for a credential with a permission set of its own.
	Role authz.Role `json:"role"`
	// AuthAt is when a session's user last proved who they are; null
	// for other principals.
	AuthAt *time.Time `json:"auth_at"`
}

// authRoutes registers the sign-in, account, users and tokens routes.
// Each chunk that adds routes calls its own route method here, so the
// authz completeness test can follow the mux.
func (s *Server) authRoutes(mux *http.ServeMux) {
	s.meRoutes(mux)
	s.userRoutes(mux)
	s.tokenRoutes(mux)
	s.signinRoutes(mux)
	s.passkeyRoutes(mux)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p, ok := authz.From(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "reason": reasonNoCredentials})
		return
	}
	mode := s.sc.Auth.Mode
	if mode == "" {
		mode = "header"
	}
	v := meView{Principal: mePrincipalView{Kind: p.Kind, Auth: p.Auth(), Name: principalActor(p), Role: p.Role},
		Permissions: p.Perms, Mode: mode}
	if p.Kind == authz.KindSession {
		at := p.AuthAt.UTC()
		v.Principal.AuthAt = &at
	}
	if p.Can(authz.UserManage) && s.sc.Auth.Native() {
		rows, err := s.st.RecentAudit(r.Context(), auditBreakGlassUsed, breakGlassNoticeFor, 10)
		if err != nil {
			slog.Error("read break-glass sign-ins", "error", err)
		}
		for _, row := range rows {
			v.BreakGlass = append(v.BreakGlass, breakGlassView{Username: row.Actor, At: row.At.UTC()})
		}
	}
	if p.UserID != 0 {
		u, ok := r.Context().Value(authUserKey).(store.User)
		if !ok {
			var err error
			if u, err = s.st.UserByID(r.Context(), p.UserID); err != nil {
				writeAdminError(w, r, err)
				return
			}
		}
		v.User = &meUserView{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email,
			Kind: u.Kind, Origin: u.Origin, Role: u.Role, RoleSource: u.RoleSource, Status: u.Status}
	}
	writeJSON(w, http.StatusOK, v)
}

// logAuthWarnings logs the auth block's warnings at start and, in native
// mode, a WARN for every cluster node reached over plain http on an
// address that is not loopback or private: forwarded requests carry
// session tokens between nodes. It also records auth.config_loaded when
// the auth block differs from the one last recorded.
func (s *Server) logAuthWarnings(ctx context.Context) {
	for _, w := range s.sc.Auth.Warnings() {
		slog.Warn(w)
	}
	s.recordAuthConfig(ctx)
	if !s.sc.Auth.Native() {
		return
	}
	s.logPasskeyWarnings(ctx)
	addrs := []string{s.sc.HA.AdvertiseURL}
	if nodes, err := s.st.ClusterNodes(ctx, clusterNodesWithin); err == nil {
		for _, n := range nodes {
			addrs = append(addrs, n.Addr)
		}
	}
	seen := map[string]bool{}
	for _, addr := range addrs {
		if addr == "" || seen[addr] || privatePeer(addr) {
			continue
		}
		seen[addr] = true
		slog.Warn("a cluster node is reached over plain http on an address that is not private; "+
			"forwarded requests carry session tokens, so use https or a private network between nodes", "addr", addr)
	}
}

// logPasskeyWarnings warns, in native mode with passkeys on, when
// public_url does not allow passkeys, and when passkeys were registered
// for another address (public_url's host changed): they no longer work.
func (s *Server) logPasskeyWarnings(ctx context.Context) {
	if !s.sc.Auth.Local.PasskeysOn() {
		return
	}
	rpID, _, err := config.PasskeyRP(s.sc.Auth, s.sc.PublicURL)
	if err != nil {
		slog.Warn("passkeys are off: "+err.Error(), "public_url", s.sc.PublicURL)
		return
	}
	n, err := s.st.CountPasskeysOutsideRP(ctx, rpID)
	if err != nil {
		slog.Error("count passkeys of another address", "error", err)
		return
	}
	if n > 0 {
		slog.Warn(fmt.Sprintf("%d passkeys were registered for another address; they do not work at %s; "+
			"their owners remove and add them again", n, rpID))
	}
}

// privatePeer reports whether a node's advertise URL keeps traffic safe
// enough for session tokens: https, or http to localhost or a loopback,
// private or link-local IP address. A host name over http is not private:
// it cannot be checked.
func privatePeer(advertise string) bool {
	u, err := url.Parse(advertise)
	if err != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// auditActionAuthConfig records the auth block a node started with.
const auditActionAuthConfig = "auth.config_loaded"

// recordAuthConfig writes an auth.config_loaded row (section 4.8) when the
// auth block differs from the one in the last such row: its secret-free
// hash, its hash keyed by the api_token (which also changes when a secret
// such as a relay token changes, and reveals nothing without the
// api_token), the previous hash, and the settings that decide who gets
// which role. Restarts and HA nodes with the same block add no row.
func (s *Server) recordAuthConfig(ctx context.Context) {
	a := s.sc.Auth
	hash, keyed := a.CanonicalHash(), s.authHash()
	prev := ""
	last, err := s.st.ListAudit(ctx, store.AuditFilter{Action: auditActionAuthConfig, Limit: 1})
	if err != nil {
		slog.Error("read the last auth.config_loaded", "error", err)
		return
	}
	if len(last) == 1 {
		var d struct {
			Hash     string `json:"hash"`
			AuthHash string `json:"auth_hash"`
		}
		_ = json.Unmarshal(last[0].Detail, &d)
		if d.Hash == hash && d.AuthHash == keyed {
			return
		}
		prev = d.Hash
	}
	mode := a.Mode
	if mode == "" {
		mode = "header"
	}
	providers := []string{}
	for _, p := range a.OIDC {
		providers = append(providers, p.Name)
	}
	relays := []string{}
	for _, t := range a.WebTokens {
		relays = append(relays, t.Name)
	}
	access := a.APITokenAccess
	if !a.Native() {
		access = "admin"
	}
	detail := map[string]any{"hash": hash, "auth_hash": keyed, "mode": mode, "providers": providers,
		"web_tokens": relays, "header_default_role": s.newAuthn().headerDefaultRole(),
		"header_enabled": a.HeaderAllowed(), "api_token_access": access}
	if prev != "" {
		detail["previous_hash"] = prev
	}
	slog.Info("auth configuration loaded", "hash", hash, "previous", prev)
	if err := s.st.RecordAudit(ctx, store.AuditEntry{At: time.Now(), Actor: "system", Action: auditActionAuthConfig,
		TargetKind: "auth", Detail: jsonDetail(detail), Auth: "system"}); err != nil {
		slog.Error("record auth.config_loaded", "error", err)
	}
}
