package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// testRelayToken is the relay token (auth.web_tokens "web") of authEnv.
const testRelayToken = "relay-token-0123456789abcdefghijklmnopqrstuvwxyz"

// authEnv is a server with a relay token, its HTTP API, and helpers to
// make users, sessions and DB tokens.
type authEnv struct {
	s   *Server
	st  *store.Store
	url string
}

// newAuthEnv starts a server whose config is serverConfig plus the relay
// token, changed by mod before the handler is built.
func newAuthEnv(t *testing.T, mod func(sc *config.ServerConfig)) *authEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	s.sc.Auth.WebTokens = []config.WebToken{{Name: "web", Token: testRelayToken}}
	if mod != nil {
		mod(s.sc)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return &authEnv{s: s, st: st, url: hs.URL}
}

// nativeMode is a mod for newAuthEnv: auth.mode native.
func nativeMode(sc *config.ServerConfig) { sc.Auth.Mode = config.AuthModeNative }

// call sends method path with body and the name/value header pairs, and
// returns the status and body.
func (e *authEnv) call(t *testing.T, method, path, body string, headers ...string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.url+path, rd)
	require.NoError(t, err)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b)
}

func bearerH(tok string) []string { return []string{"Authorization", "Bearer " + tok} }

// user creates an active native user.
func (e *authEnv) user(t *testing.T, name string, role authz.Role) store.User {
	t.Helper()
	u, err := e.st.CreateUser(context.Background(), store.NewUser{Username: name, Origin: store.OriginNative,
		Role: role, CreatedBy: "test", CreatedVia: "test"}, nil)
	require.NoError(t, err)
	return u
}

// session creates a session of u and returns its token.
func (e *authEnv) session(t *testing.T, u store.User) string {
	t.Helper()
	tok := auth.NewToken()
	_, err := e.st.CreateSession(context.Background(), store.NewSession{TokenHash: auth.HashToken(tok), UserID: u.ID,
		Method: "password", Idle: time.Hour, Absolute: 24 * time.Hour})
	require.NoError(t, err)
	return tok
}

// dbToken creates a DB token of kind owned by u with role and returns it.
func (e *authEnv) dbToken(t *testing.T, u store.User, kind string, role authz.Role) string {
	t.Helper()
	tok, prefix := auth.NewDBToken(kind)
	_, err := e.st.CreateAPIToken(context.Background(), store.NewAPIToken{Name: fmt.Sprintf("%s-%s-%s", u.Username, kind, role),
		Kind: kind, TokenHash: auth.HashToken(tok), Prefix: prefix, OwnerID: u.ID, Role: role, CreatedBy: "test",
		Lifetime: time.Hour}, nil)
	require.NoError(t, err)
	return tok
}

// sessionH is the headers uptight-web sends for a session.
func sessionH(tok string, more ...string) []string {
	return append([]string{"Authorization", "Bearer " + testRelayToken, headerSession, tok}, more...)
}

// requireReason checks a 401 or 400 answer and its reason.
func requireReason(t *testing.T, code int, body string, wantCode int, reason string) {
	t.Helper()
	require.Equal(t, wantCode, code, body)
	errName := map[int]string{http.StatusUnauthorized: "unauthorized", http.StatusBadRequest: "bad_request",
		http.StatusForbidden: "forbidden"}[wantCode]
	require.JSONEq(t, fmt.Sprintf(`{"error":%q,"reason":%q}`, errName, reason), body)
}

// allowed reports whether an answer got past authentication and
// authorization (the handler answered, whatever it said).
func allowed(code int, body string) bool {
	switch {
	case code == http.StatusUnauthorized:
		return false
	case code == http.StatusForbidden && (strings.Contains(body, "needs_permission") || strings.Contains(body, `"reason"`) ||
		strings.Contains(body, "reauthenticate")):
		return false
	case code == http.StatusBadRequest && strings.Contains(body, "bad_request"):
		return false
	}
	return true
}

// permRoute is one route of each permission class the table test uses.
type permRoute struct {
	perm         authz.Perm
	method, path string
}

var permRoutes = []permRoute{
	{authz.Self, http.MethodGet, "/api/v1/me"},
	{authz.Read, http.MethodGet, "/api/v1/mutes"},
	{authz.MaintenanceRead, http.MethodGet, "/api/v1/maintenance"},
	{authz.Public, http.MethodGet, "/api/v1/status-pages/acme/public"},
	{authz.MuteWrite, http.MethodPost, "/api/v1/mutes"},
	{authz.ConfigReload, http.MethodPost, "/api/v1/config/reload"},
	{authz.AgentManage, http.MethodDelete, "/api/v1/agents/nope"},
}

// TestAuthnPrincipals is the table of section 10: every principal kind of
// section 3.9 against every permission class, in header and native mode.
func TestAuthnPrincipals(t *testing.T) {
	header := newAuthEnv(t, func(sc *config.ServerConfig) { sc.Auth.Header.DefaultRole = authz.RoleViewer })
	mux := header.s.apiMux()
	for _, r := range permRoutes {
		_, pat := mux.Handler(httptest.NewRequest(r.method, r.path, nil))
		got, ok := authz.Required(pat)
		require.True(t, ok, pat)
		require.Equal(t, r.perm, got, pat)
	}
	adminU := header.user(t, "root", authz.RoleAdmin)
	viewerU := header.user(t, "vic", authz.RoleViewer)
	native := newAuthEnv(t, nativeMode)
	editor := native.user(t, "eddie", authz.RoleEditor)
	nativeAdmin := native.user(t, "ada", authz.RoleAdmin)

	for _, tc := range []struct {
		name    string
		e       *authEnv
		headers []string
		perms   authz.PermSet
	}{
		{"api_token alone (header mode)", header, bearerH(testToken), authz.RoleAdmin.Perms()},
		{"header user via api_token", header, append(bearerH(testToken), identityHeader, "hugo"),
			authz.RoleViewer.Perms()},
		{"header user via relay", header, append(bearerH(testRelayToken), identityHeader, "hanna"),
			authz.RoleViewer.Perms().Union(authz.RelayPerms())},
		{"relay alone", header, bearerH(testRelayToken), authz.RelayPerms()},
		{"DB API token responder", header, bearerH(header.dbToken(t, adminU, auth.KindAPI, authz.RoleResponder)),
			authz.RoleResponder.Perms()},
		{"DB API token bounded by its viewer owner", header,
			bearerH(header.dbToken(t, viewerU, auth.KindAPI, authz.RoleAdmin)), authz.RoleViewer.Perms()},
		{"maintenance token", header, bearerH(testMaintenanceToken), authz.MaintenanceTokenPerms()},
		{"session (native)", native, sessionH(native.session(t, editor), headerCSRF, ""),
			authz.RoleEditor.Perms().Union(authz.RelayPerms())},
		{"relay alone (native)", native, bearerH(testRelayToken), authz.RelayPerms()},
		{"DB API token admin (native)", native, bearerH(native.dbToken(t, nativeAdmin, auth.KindAPI, authz.RoleAdmin)),
			authz.RoleAdmin.Perms()},
		{"maintenance token (native)", native, bearerH(testMaintenanceToken), authz.MaintenanceTokenPerms()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, r := range permRoutes {
				h := tc.headers
				if tc.name == "session (native)" && isUnsafe(r.method) {
					// The CSRF token of the session, as uptight-web sends it.
					h = append(append([]string(nil), h[:4]...), headerCSRF, auth.CSRFToken(h[3]))
				}
				code, body := tc.e.call(t, r.method, r.path, "", h...)
				want := tc.perms.Has(r.perm)
				require.Equal(t, want, allowed(code, body), "%s %s: %d %s", r.method, r.path, code, body)
				if want {
					continue
				}
				if tc.perms == authz.RelayPerms() {
					requireReason(t, code, body, http.StatusUnauthorized, reasonLoginRequired)
					continue
				}
				require.Equal(t, http.StatusForbidden, code, body)
				require.JSONEq(t, fmt.Sprintf(`{"error":"forbidden","needs_permission":%q}`, r.perm), body)
			}
		})
	}

	// MCP tokens and unknown credentials are not API credentials.
	mcpTok := header.dbToken(t, adminU, auth.KindMCP, authz.RoleAdmin)
	for _, h := range [][]string{bearerH(testMCPToken), bearerH(mcpTok), bearerH("nope"), nil,
		bearerH(header.session(t, adminU)), {"Authorization", "Basic " + testToken}} {
		code, body := header.call(t, http.MethodGet, "/api/v1/mutes", "", h...)
		requireReason(t, code, body, http.StatusUnauthorized, reasonNoCredentials)
	}
}

// TestAuthnHeaderUsers: header mode records users with the default role
// (admin when unset, today's behaviour), an admin can lower one, and the
// lower role is enforced at once.
func TestAuthnHeaderUsers(t *testing.T) {
	e := newAuthEnv(t, nil)
	ctx := context.Background()
	e.user(t, "root", authz.RoleAdmin)
	alice := append(bearerH(testToken), identityHeader, "  alice ")
	code, body := e.call(t, http.MethodPost, "/api/v1/config/reload", "", alice...)
	require.True(t, allowed(code, body), body)
	u, err := e.st.UserByUsername(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, authz.RoleAdmin, u.Role)
	require.Equal(t, store.OriginHeader, u.Origin)
	require.Equal(t, store.RoleSourceDefault, u.RoleSource)
	created := auditRows(t, e.st, "user.create")
	require.Len(t, created, 1)
	require.Equal(t, "alice", created[0].Actor)
	require.Equal(t, "header", created[0].Auth)

	// The reload's audit row names the user and how they authenticated.
	reloads := auditRows(t, e.st, "config.reload")
	require.NotEmpty(t, reloads)
	last := reloads[len(reloads)-1]
	require.Equal(t, "alice", last.Actor)
	require.Equal(t, u.ID, last.ActorUserID)
	require.Equal(t, "header", last.Auth)

	_, _, err = e.st.SetUserRole(ctx, u.ID, authz.RoleViewer, store.RoleSourceManual, "root", nil)
	require.NoError(t, err)
	for range 3 {
		code, body = e.call(t, http.MethodPost, "/api/v1/config/reload", "", alice...)
		require.Equal(t, http.StatusForbidden, code, body)
		require.JSONEq(t, `{"error":"forbidden","needs_permission":"config.reload"}`, body)
	}
	denied := auditRows(t, e.st, "authz.denied")
	require.Len(t, denied, 1, "one row a minute per principal and route")
	require.Equal(t, "alice", denied[0].Actor)
	require.Equal(t, u.ID, denied[0].ActorUserID)
	require.Equal(t, "header", denied[0].Auth)
	require.Equal(t, "POST /api/v1/config/reload", denied[0].Target)
	var detail map[string]any
	require.NoError(t, json.Unmarshal(denied[0].Detail, &detail))
	require.Equal(t, "config.reload", detail["permission"])
	require.Equal(t, "127.0.0.1", detail["ip"], "not the relay: the peer address")

	code, body = e.call(t, http.MethodGet, "/api/v1/mutes", "", alice...)
	require.Equal(t, http.StatusOK, code, body)

	_, err = e.st.DisableUser(ctx, u.ID, "root", nil)
	require.NoError(t, err)
	code, body = e.call(t, http.MethodGet, "/api/v1/mutes", "", alice...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonUserDisabled)
}

// TestAuthnHeaderConflict: a header name never resolves to a native user.
func TestAuthnHeaderConflict(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user(t, "carol", authz.RoleViewer)
	for _, h := range [][]string{append(bearerH(testToken), identityHeader, "Carol"),
		append(bearerH(testRelayToken), identityHeader, "carol")} {
		code, body := e.call(t, http.MethodGet, "/api/v1/mutes", "", h...)
		requireReason(t, code, body, http.StatusForbidden, reasonHeaderConflict)
	}
	rows := auditRows(t, e.st, "auth.header_conflict")
	require.Len(t, rows, 1, "at most once a minute per name")
	require.Equal(t, "carol", rows[0].Target)
}

// TestAuthnRelayOnlyHeaders: each of the six relay-only headers without the
// relay token is 400; the cluster headers are not among them.
func TestAuthnRelayOnlyHeaders(t *testing.T) {
	e := newAuthEnv(t, nil)
	require.Len(t, relayOnlyHeaders, 6)
	for _, h := range relayOnlyHeaders {
		for _, cred := range []string{testToken, testMaintenanceToken, "nope", ""} {
			code, body := e.call(t, http.MethodGet, "/api/v1/maintenance", "", "Authorization", "Bearer "+cred, h, "x")
			requireReason(t, code, body, http.StatusBadRequest, reasonRelayHeader)
		}
		code, body := e.call(t, http.MethodGet, "/api/v1/maintenance", "", append(bearerH(testRelayToken), h, "")...)
		require.NotEqual(t, http.StatusBadRequest, code, "%s with the relay token: %s", h, body)
	}

	// Forwarded requests keep working for every credential.
	u := e.user(t, "ci", authz.RoleViewer)
	cluster := []string{"X-Uptight-Forwarded", "node-b", "X-Uptight-Cluster", "0123abcd"}
	for _, tok := range []string{testToken, testMaintenanceToken, e.dbToken(t, u, auth.KindAPI, authz.RoleViewer)} {
		code, body := e.call(t, http.MethodGet, "/api/v1/maintenance", "", append(bearerH(tok), cluster...)...)
		require.Equal(t, http.StatusOK, code, body)
	}
	mcpTok := e.dbToken(t, u, auth.KindMCP, authz.RoleViewer)
	for _, tok := range []string{testMCPToken, mcpTok} {
		code, _, body := mcpPost(t, mcpURL(e.url), "Bearer "+tok, initBody, cluster...)
		require.Equal(t, http.StatusOK, code, body)
	}
}

// TestAuthnRelayScope: the relay token opens only /api/.
func TestAuthnRelayScope(t *testing.T) {
	c := newConfigEnv(t)
	c.s.sc.Auth.WebTokens = []config.WebToken{{Name: "web", Token: testRelayToken}}
	hs := httptest.NewServer(c.s.Handler())
	t.Cleanup(hs.Close)
	e := &authEnv{s: c.s, st: c.st, url: hs.URL}
	code, _, body := mcpPost(t, mcpURL(e.url), "Bearer "+testRelayToken, initBody)
	require.Equal(t, http.StatusUnauthorized, code, body)
	for _, path := range []string{"/agent/v1/push", "/agent/v1/enroll", "/ingest/v1/sources/x"} {
		code, body := e.call(t, http.MethodPost, path, "{}", bearerH(testRelayToken)...)
		require.Contains(t, []int{http.StatusUnauthorized, http.StatusNotFound}, code, "%s: %s", path, body)
	}
	code, body = e.call(t, http.MethodGet, "/api/v1/mutes", "", bearerH(testRelayToken)...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonLoginRequired)
}

// TestAuthnNative: native mode's rules for the api_token and header names.
func TestAuthnNative(t *testing.T) {
	e := newAuthEnv(t, nativeMode)
	code, body := e.call(t, http.MethodGet, "/api/v1/mutes", "", append(bearerH(testToken), identityHeader, "alice")...)
	requireReason(t, code, body, http.StatusBadRequest, reasonAPITokenNoUser)
	code, body = e.call(t, http.MethodGet, "/api/v1/mutes", "", bearerH(testToken)...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonNoCredentials)
	code, body = e.call(t, http.MethodGet, "/api/v1/mutes", "", append(bearerH(testRelayToken), identityHeader, "alice")...)
	requireReason(t, code, body, http.StatusBadRequest, reasonHeaderOff)
	code, body = e.call(t, http.MethodGet, "/api/v1/maintenance", "", append(bearerH(testMaintenanceToken), identityHeader, "x")...)
	requireReason(t, code, body, http.StatusBadRequest, reasonHeaderOff)
	_, err := e.st.UserByUsername(context.Background(), "alice")
	require.ErrorIs(t, err, store.ErrUserNotFound, "no header user is recorded in native mode")

	adminAccess := newAuthEnv(t, func(sc *config.ServerConfig) {
		nativeMode(sc)
		sc.Auth.APITokenAccess = "admin"
	})
	code, body = adminAccess.call(t, http.MethodPost, "/api/v1/config/reload", "", bearerH(testToken)...)
	require.True(t, allowed(code, body), body)

	// Combined mode: header users through the relay token only, with
	// role none by default; a session wins over the header.
	combined := newAuthEnv(t, func(sc *config.ServerConfig) {
		nativeMode(sc)
		sc.Auth.Header.Enabled = true
	})
	code, body = combined.call(t, http.MethodGet, "/api/v1/mutes", "", append(bearerH(testRelayToken), identityHeader, "hal")...)
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, `{"error":"forbidden","needs_permission":"read"}`, body)
	code, body = combined.call(t, http.MethodGet, "/api/v1/me", "", append(bearerH(testRelayToken), identityHeader, "hal")...)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"role":"none"`)
	code, body = combined.call(t, http.MethodGet, "/api/v1/mutes", "", append(bearerH(testToken), identityHeader, "hal")...)
	requireReason(t, code, body, http.StatusBadRequest, reasonAPITokenNoUser)
	vera := combined.user(t, "vera", authz.RoleViewer)
	code, body = combined.call(t, http.MethodGet, "/api/v1/me", "", sessionH(combined.session(t, vera), identityHeader, "hal")...)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"username":"vera"`)
}

// TestAuthnSessions: session lookup, expiry, disabled users, client IP and
// the central CSRF check.
func TestAuthnSessions(t *testing.T) {
	e := newAuthEnv(t, nativeMode)
	ctx := context.Background()
	ed := e.user(t, "eddie", authz.RoleEditor)
	tok := e.session(t, ed)

	// Without the relay token the session header is refused; as a bearer
	// token the session is no credential.
	code, body := e.call(t, http.MethodGet, "/api/v1/me", "", headerSession, tok)
	requireReason(t, code, body, http.StatusBadRequest, reasonRelayHeader)
	code, body = e.call(t, http.MethodGet, "/api/v1/me", "", bearerH(tok)...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonNoCredentials)
	code, body = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH("not-a-session")...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonSessionExpired)

	// CSRF: an unsafe request needs the session's token.
	code, body = e.call(t, http.MethodPost, "/api/v1/config/reload", "", sessionH(tok)...)
	requireReason(t, code, body, http.StatusForbidden, reasonCSRF)
	code, body = e.call(t, http.MethodPost, "/api/v1/config/reload", "", sessionH(tok, headerCSRF, auth.CSRFToken("other"))...)
	requireReason(t, code, body, http.StatusForbidden, reasonCSRF)
	code, body = e.call(t, http.MethodPost, "/api/v1/config/reload", "", sessionH(tok, headerCSRF, auth.CSRFToken(tok))...)
	require.True(t, allowed(code, body), body)

	// The client IP comes from X-Uptight-Client-IP, never from RemoteAddr.
	code, body = e.call(t, http.MethodDelete, "/api/v1/agents/nope", "", sessionH(tok, headerCSRF, auth.CSRFToken(tok),
		headerClientIP, "203.0.113.9")...)
	require.Equal(t, http.StatusForbidden, code, body)
	denied := auditRows(t, e.st, "authz.denied")
	require.Len(t, denied, 1)
	require.Equal(t, "session", denied[0].Auth)
	var detail map[string]any
	require.NoError(t, json.Unmarshal(denied[0].Detail, &detail))
	require.Equal(t, "203.0.113.9", detail["ip"])

	// An idle-expired session is gone.
	short, err := e.st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken("short-session"), UserID: ed.ID,
		Method: "password", Idle: time.Millisecond, Absolute: time.Hour})
	require.NoError(t, err)
	require.NotZero(t, short.ID)
	code, body = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH("short-session")...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonSessionExpired)

	// Disabling the user ends their sessions.
	_, err = e.st.DisableUser(ctx, ed.ID, "root", nil)
	require.NoError(t, err)
	code, body = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(tok)...)
	require.Equal(t, http.StatusUnauthorized, code, body)

	// In header mode a session header is ignored: the relay token alone.
	h := newAuthEnv(t, nil)
	u := h.user(t, "sam", authz.RoleAdmin)
	code, body = h.call(t, http.MethodGet, "/api/v1/me", "", sessionH(h.session(t, u))...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonLoginRequired)
}

// TestAuthnDBTokens: a DB token stops with its owner and never opens /mcp
// or /api/ for the other kind.
func TestAuthnDBTokens(t *testing.T) {
	e := newAuthEnv(t, nil)
	u := e.user(t, "ci", authz.RoleResponder)
	tok := e.dbToken(t, u, auth.KindAPI, authz.RoleEditor)
	code, body := e.call(t, http.MethodGet, "/api/v1/me", "", bearerH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	var me meView
	require.NoError(t, json.Unmarshal([]byte(body), &me))
	require.Equal(t, authz.RoleResponder, me.Principal.Role, "min(token, owner)")
	require.Equal(t, authz.KindToken, me.Principal.Kind)
	require.Equal(t, "ci", me.User.Username)
	require.True(t, strings.HasPrefix(me.Principal.Auth, "token:"))

	code, _, body = mcpPost(t, mcpURL(e.url), "Bearer "+tok, initBody)
	require.Equal(t, http.StatusUnauthorized, code, body)

	_, err := e.st.DisableUser(context.Background(), u.ID, "root", nil)
	require.NoError(t, err)
	code, body = e.call(t, http.MethodGet, "/api/v1/me", "", bearerH(tok)...)
	requireReason(t, code, body, http.StatusUnauthorized, reasonUserDisabled)
}

// TestAuthnUnlistedRouteIsDenied: a registered route with no route table
// entry is refused for every principal (default deny); a path with no
// route is the mux's 404 after authentication.
func TestAuthnUnlistedRouteIsDenied(t *testing.T) {
	e := newAuthEnv(t, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/unlisted", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	hs := httptest.NewServer(e.s.newAuthn().middleware(mux))
	t.Cleanup(hs.Close)
	code, body := get(t, hs.URL+"/api/v1/unlisted", testToken)
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, `{"error":"forbidden"}`, body)
	code, _ = get(t, hs.URL+"/api/v1/unlisted", "")
	require.Equal(t, http.StatusUnauthorized, code)
	code, _ = get(t, hs.URL+"/api/v1/nothing-here", testToken)
	require.Equal(t, http.StatusNotFound, code)
	code, _ = get(t, hs.URL+"/api/v1/nothing-here", "")
	require.Equal(t, http.StatusUnauthorized, code, "authentication comes first")
}

// TestAuthnStepUpHook: the step-up hook refuses with 403 reauthenticate.
func TestAuthnStepUpHook(t *testing.T) {
	e := newAuthEnv(t, nil)
	prev := stepUp
	t.Cleanup(func() { stepUp = prev })
	stepUp = func(_ *Server, _ *http.Request, p authz.Principal, perm authz.Perm) bool {
		return p.Kind == authz.KindHeader && perm == authz.ConfigReload
	}
	h := append(bearerH(testToken), identityHeader, "alice")
	code, body := e.call(t, http.MethodPost, "/api/v1/config/reload", "", h...)
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, `{"error":"reauthenticate","reauth":true}`, body)
	code, body = e.call(t, http.MethodGet, "/api/v1/mutes", "", h...)
	require.Equal(t, http.StatusOK, code, body)
}

// TestAuthnMe: GET /api/v1/me in header mode.
func TestAuthnMe(t *testing.T) {
	e := newAuthEnv(t, nil)
	code, body := e.call(t, http.MethodGet, "/api/v1/me", "", append(bearerH(testRelayToken), identityHeader, "alice",
		headerProxyGroups, "sre, ops,,")...)
	require.Equal(t, http.StatusOK, code, body)
	var me map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &me))
	require.Equal(t, "header", me["mode"])
	user := me["user"].(map[string]any)
	require.Equal(t, "alice", user["username"])
	require.Equal(t, "admin", user["role"])
	require.Equal(t, "header", user["origin"])
	require.Equal(t, map[string]any{"kind": "header", "auth": "header", "name": "alice", "role": "admin",
		"auth_at": nil}, me["principal"])
	perms := authz.RoleAdmin.Perms().Union(authz.RelayPerms())
	want, err := json.Marshal(perms)
	require.NoError(t, err)
	got, err := json.Marshal(me["permissions"])
	require.NoError(t, err)
	require.JSONEq(t, string(want), string(got))

	code, body = e.call(t, http.MethodGet, "/api/v1/me", "", bearerH(testToken)...)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"user":null`)
	require.Contains(t, body, `"kind":"api_token"`)

	code, body = e.call(t, http.MethodGet, "/api/v1/me", "", bearerH(testMaintenanceToken)...)
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, `{"error":"forbidden","needs_permission":"self"}`, body)
}

func TestProxyGroups(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Add(headerProxyGroups, " sre, ops ,,")
	r.Header.Add(headerProxyGroups, "dev\x01")
	require.Equal(t, []string{"sre", "ops", "dev"}, proxyGroups(r))
	r.Header.Set(headerProxyGroups, strings.Repeat("g,", maxProxyGroups+10))
	require.Len(t, proxyGroups(r), maxProxyGroups)
}

func TestPrivatePeer(t *testing.T) {
	for addr, want := range map[string]bool{
		"https://node-a.example.com:8080": true,
		"http://10.0.0.5:8080":            true,
		"http://192.168.1.2":              true,
		"http://127.0.0.1:8080":           true,
		"http://[::1]:8080":               true,
		"http://localhost:8080":           true,
		"http://203.0.113.5:8080":         false,
		"http://node-a.example.com":       false,
		"::bad":                           false,
	} {
		require.Equal(t, want, privatePeer(addr), addr)
	}
}

// TestAuthnStartupWarnings: the auth block's warnings, and in native mode a
// node on a public plain-http address, are logged at start.
func TestAuthnStartupWarnings(t *testing.T) {
	e := newAuthEnv(t, func(sc *config.ServerConfig) {
		nativeMode(sc)
		sc.Auth.Header.Enabled = true
		sc.HA.AdvertiseURL = "http://203.0.113.5:8080"
	})
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	e.s.logAuthWarnings(context.Background())
	require.Contains(t, buf.String(), "auth.header.enabled is on")
	require.Contains(t, buf.String(), "203.0.113.5")

	buf.Reset()
	e.s.sc.HA.AdvertiseURL = "http://10.0.0.5:8080"
	e.s.logAuthWarnings(context.Background())
	require.NotContains(t, buf.String(), "plain http")
}

// TestMCPRoles: a DB MCP token runs as its role (a viewer cannot read the
// audit log, an admin can), and mcp.enabled serves DB tokens with no
// tokens in server.yaml.
func TestMCPRoles(t *testing.T) {
	editiontest.With(t, edition.AuditLog)
	enabled := true
	e := newAuthEnv(t, func(sc *config.ServerConfig) { sc.MCP = config.MCPConfig{Enable: &enabled} })
	viewer := e.user(t, "vic", authz.RoleViewer)
	admin := e.user(t, "ada", authz.RoleAdmin)
	e.user(t, "root", authz.RoleAdmin)

	code, _, body := mcpPost(t, mcpURL(e.url), "Bearer "+testMCPToken, initBody)
	require.Equal(t, http.StatusUnauthorized, code, "no config tokens: %s", body)

	vs := testutil.MCPSession(t, mcpURL(e.url), e.dbToken(t, viewer, auth.KindMCP, authz.RoleAdmin))
	res := testutil.MCPCall(t, vs, "audit_log", nil)
	require.True(t, res.IsError)
	require.Contains(t, testutil.MCPText(t, res, 0), "audit.read")
	res = testutil.MCPCall(t, vs, "summary", nil)
	require.False(t, res.IsError, testutil.MCPText(t, res, 0))
	denied := auditRows(t, e.st, "authz.denied")
	require.Len(t, denied, 1)
	require.Equal(t, "vic", denied[0].Actor)
	require.True(t, strings.HasPrefix(denied[0].Auth, "mcp:"), denied[0].Auth)

	adminTok := e.dbToken(t, admin, auth.KindMCP, authz.RoleAdmin)
	as := testutil.MCPSession(t, mcpURL(e.url), adminTok)
	res = testutil.MCPCall(t, as, "audit_log", nil)
	require.False(t, res.IsError, testutil.MCPText(t, res, 0))

	// A disabled owner's token stops at once.
	_, err := e.st.DisableUser(context.Background(), admin.ID, "root", nil)
	require.NoError(t, err)
	code, _, _ = mcpPost(t, mcpURL(e.url), "Bearer "+adminTok, initBody)
	require.Equal(t, http.StatusUnauthorized, code)

	// mcp.enabled: false turns /mcp off even with tokens.
	off := false
	o := newAuthEnv(t, func(sc *config.ServerConfig) { sc.MCP.Enable = &off })
	code, _, _ = mcpPost(t, mcpURL(o.url), "Bearer "+testMCPToken, initBody)
	require.Equal(t, http.StatusNotFound, code)
}

// TestClusterAuthHash: each node publishes its auth block's HMAC in
// cluster_nodes, and GET /api/v1/cluster lists it.
func TestClusterAuthHash(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := t.TempDir()
	writeConfig(t, dir, "checks: []\n")
	s := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	s.sc.Auth.WebTokens = []config.WebToken{{Name: "web", Token: testRelayToken}}
	want := s.sc.Auth.AuthHMAC(testToken)
	require.NotEmpty(t, want)
	stop := startRun(t, s)
	t.Cleanup(func() { _ = stop() })
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	require.Eventually(t, func() bool {
		code, body := get(t, hs.URL+"/api/v1/cluster", testToken)
		if code != http.StatusOK {
			return false
		}
		var v ClusterView
		require.NoError(t, json.Unmarshal([]byte(body), &v))
		return len(v.Nodes) == 1 && v.Nodes[0].AuthHash == want
	}, waitFor, tick)
}

// TestAuthConfigLoaded: start records auth.config_loaded with the auth
// block's secret-free hash when it differs from the last recorded one, so
// a change to the auth block shows in the audit log.
func TestAuthConfigLoaded(t *testing.T) {
	e := newAuthEnv(t, nil)
	ctx := context.Background()
	e.s.logAuthWarnings(ctx)
	rows := auditRows(t, e.st, "auth.config_loaded")
	require.Len(t, rows, 1)
	require.Equal(t, "system", rows[0].Actor)
	require.Equal(t, "system", rows[0].Auth)
	var d map[string]any
	require.NoError(t, json.Unmarshal(rows[0].Detail, &d))
	require.Equal(t, e.s.sc.Auth.CanonicalHash(), d["hash"])
	require.Equal(t, "admin", d["header_default_role"])
	require.NotContains(t, string(rows[0].Detail), testRelayToken)

	// The same block again (a restart, another HA node): no new row.
	e.s.logAuthWarnings(ctx)
	require.Len(t, auditRows(t, e.st, "auth.config_loaded"), 1)

	// A changed block: a new row naming the previous hash.
	prevHash := e.s.sc.Auth.CanonicalHash()
	e.s.sc.Auth.Header.DefaultRole = authz.RoleViewer
	e.s.logAuthWarnings(ctx)
	rows = auditRows(t, e.st, "auth.config_loaded")
	require.Len(t, rows, 2)
	require.NoError(t, json.Unmarshal(rows[1].Detail, &d))
	require.Equal(t, prevHash, d["previous_hash"])
	require.Equal(t, "viewer", d["header_default_role"])

	// A rotated relay token changes only the keyed hash: also recorded.
	e.s.sc.Auth.WebTokens[0].Token = testRelayToken + "-rotated"
	e.s.logAuthWarnings(ctx)
	require.Len(t, auditRows(t, e.st, "auth.config_loaded"), 3)
}

// TestAuthnLegacyServiceActors: the fixed actors an uptight-web sends with
// the api_token for no person (the status listener's "status-page", an
// older web's startup check "uptight-web") act as the api_token and create
// no header user.
func TestAuthnLegacyServiceActors(t *testing.T) {
	e := newAuthEnv(t, nil)
	ctx := context.Background()
	for _, name := range []string{"status-page", "uptight-web", "Status-Page"} {
		code, body := e.call(t, http.MethodGet, "/api/v1/me", "", append(bearerH(testToken), identityHeader, name)...)
		require.Equal(t, http.StatusOK, code, body)
		var me meView
		require.NoError(t, json.Unmarshal([]byte(body), &me))
		require.Equal(t, authz.KindAPIToken, me.Principal.Kind, name)
		require.Equal(t, name, me.Principal.Name, "the audit actor stays as before")
		require.Nil(t, me.User)
		_, err := e.st.UserByUsername(ctx, name)
		require.ErrorIs(t, err, store.ErrUserNotFound, name)
	}
	users, err := e.st.ListUsers(ctx, store.UserFilter{})
	require.NoError(t, err)
	require.Empty(t, users)
}
