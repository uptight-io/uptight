package server

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/auth/password"
	"uptight.io/uptight/internal/auth/totp"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

const signinPassword = "correct horse battery staple"

// newSigninEnv is an authEnv in native mode with a secret key and the
// config defaults, plus a cheap password hasher.
func newSigninEnv(t *testing.T, mod func(sc *config.ServerConfig)) *authEnv {
	t.Helper()
	e := newAuthEnv(t, func(sc *config.ServerConfig) {
		nativeMode(sc)
		sc.Auth.SecretKey = auth.GenerateKey()
		sc.PublicURL = "https://uptight.example.com"
		if mod != nil {
			mod(sc)
		}
		config.ApplyAuthDefaults(&sc.Auth)
	})
	si := e.s.signin()
	si.hasher = password.NewHasher(password.Params{Memory: 8, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}, 2, time.Second)
	return e
}

// relayH is the relay token alone, from a client address.
func relayH(more ...string) []string {
	return append([]string{"Authorization", "Bearer " + testRelayToken, headerClientIP, "192.0.2.10"}, more...)
}

// unsafeSessionH is a session's headers with its CSRF token.
func unsafeSessionH(tok string) []string {
	return sessionH(tok, headerCSRF, auth.CSRFToken(tok))
}

// withPassword creates a native user with role and a password.
func (e *authEnv) withPassword(t *testing.T, name string, role authz.Role) store.User {
	t.Helper()
	u := e.user(t, name, role)
	h, err := e.s.signin().hasher.Hash(context.Background(), signinPassword)
	require.NoError(t, err)
	_, err = e.st.SetPassword(context.Background(), u.ID, h, 0, nil)
	require.NoError(t, err)
	return u
}

func jsonOf(t *testing.T, body string) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &m), body)
	return m
}

func (e *authEnv) post(t *testing.T, path string, body any, headers ...string) (int, map[string]any, string) {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	code, out := e.call(t, http.MethodPost, path, string(b), headers...)
	var m map[string]any
	_ = json.Unmarshal([]byte(out), &m)
	return code, m, out
}

func (e *authEnv) login(t *testing.T, name, pw string, device bool) (int, map[string]any) {
	t.Helper()
	code, m, _ := e.post(t, "/api/v1/auth/password", map[string]any{"username": name, "password": pw, "device": device},
		relayH()...)
	return code, m
}

func sessionToken(t *testing.T, m map[string]any) string {
	t.Helper()
	require.Equal(t, "session", m["result"], m)
	return m["session"].(map[string]any)["token"].(string)
}

// codeAt is the TOTP code of a base32 secret at t.
func codeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	require.NoError(t, err)
	return totp.Code(raw, totp.Step(at))
}

func TestAuthConfig(t *testing.T) {
	e := newSigninEnv(t, nil)
	code, body := e.call(t, http.MethodGet, "/api/v1/auth/config", "", relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"mode":"native","public_url":"https://uptight.example.com",
		"public_origin":"https://uptight.example.com","transport":"https","header":null,"providers":[],"admins":false,
		"first_admin_link":true,"device_sessions":true,
		"local":{"enabled":true,"password_min_length":12,"require_totp":"admin","passkeys":true}}`, body)

	// An admin with no password cannot sign in, so it does not count.
	e.user(t, "admin", authz.RoleAdmin)
	_, body = e.call(t, http.MethodGet, "/api/v1/auth/config", "", relayH()...)
	require.Equal(t, false, jsonOf(t, body)["admins"])
	e.withPassword(t, "root", authz.RoleAdmin)
	_, body = e.call(t, http.MethodGet, "/api/v1/auth/config", "", relayH()...)
	require.Equal(t, true, jsonOf(t, body)["admins"])
	// The relay token is needed: nothing else reaches it.
	code, _ = e.call(t, http.MethodGet, "/api/v1/auth/config", "")
	require.Equal(t, http.StatusUnauthorized, code)
}

// TestAuthConfigModes: the header settings appear only while header users
// are accepted, and first_admin_link follows the bootstrap's conditions.
func TestAuthConfigModes(t *testing.T) {
	get := func(t *testing.T, e *authEnv) map[string]any {
		t.Helper()
		code, body := e.call(t, http.MethodGet, "/api/v1/auth/config", "", relayH()...)
		require.Equal(t, http.StatusOK, code, body)
		return jsonOf(t, body)
	}

	// Header mode: the header object with its defaults, no first admin link.
	e := newAuthEnv(t, func(sc *config.ServerConfig) {
		sc.PublicURL = "http://Uptight.LAN:8091/"
		config.ApplyAuthDefaults(&sc.Auth)
	})
	m := get(t, e)
	require.Equal(t, "header", m["mode"])
	require.Equal(t, "http://Uptight.LAN:8091/", m["public_url"])
	require.Equal(t, "http://uptight.lan:8091", m["public_origin"])
	require.Equal(t, "plain_http", m["transport"])
	require.Equal(t, map[string]any{"identity_header": "X-Forwarded-User", "groups_header": "", "default_user": "web",
		"proxy_addrs": []any{}}, m["header"])
	require.Equal(t, false, m["first_admin_link"])
	require.Equal(t, false, m["admins"])
	require.Equal(t, false, m["local"].(map[string]any)["passkeys"], "no passkeys in header mode")
	// A header admin counts in header mode.
	_, _, err := e.st.EnsureHeaderUser(context.Background(), "proxy-admin", authz.RoleAdmin, nil)
	require.NoError(t, err)
	require.Equal(t, true, get(t, e)["admins"])

	// No public_url: no origin and no transport.
	e = newAuthEnv(t, func(sc *config.ServerConfig) {
		sc.PublicURL = ""
		sc.Auth.Header.IdentityHeader = "Remote-User"
		sc.Auth.Header.GroupsHeader = "Remote-Groups"
		sc.Auth.Header.DefaultUser = "guest"
		sc.Auth.Header.ProxyAddrs = []string{"10.0.0.0/24"}
	})
	m = get(t, e)
	require.Equal(t, "", m["public_origin"])
	require.Equal(t, "", m["transport"])
	require.Equal(t, map[string]any{"identity_header": "Remote-User", "groups_header": "Remote-Groups", "default_user": "guest",
		"proxy_addrs": []any{"10.0.0.0/24"}}, m["header"])

	// Combined mode: native with the header object; a header admin counts.
	e = newSigninEnv(t, func(sc *config.ServerConfig) {
		sc.Auth.Header.Enabled = true
		sc.Auth.Header.ProxyAddrs = []string{"10.0.0.5"}
	})
	m = get(t, e)
	require.Equal(t, "native", m["mode"])
	require.Equal(t, "10.0.0.5", m["header"].(map[string]any)["proxy_addrs"].([]any)[0])
	require.Equal(t, true, m["first_admin_link"])
	require.Equal(t, true, m["local"].(map[string]any)["passkeys"], "local accounts keep passkeys in combined mode")
	_, _, err = e.st.EnsureHeaderUser(context.Background(), "proxy-admin", authz.RoleAdmin, nil)
	require.NoError(t, err)
	require.Equal(t, true, get(t, e)["admins"])

	// Native over plain http on a LAN name (auth.allow_http): the origin is
	// central's, but plain http is no secure context, so no passkeys.
	e = newSigninEnv(t, func(sc *config.ServerConfig) {
		sc.Auth.AllowHTTP = true
		sc.PublicURL = "http://uptight.lan:8091"
	})
	m = get(t, e)
	require.Equal(t, "plain_http", m["transport"])
	require.Equal(t, "http://uptight.lan:8091", m["public_origin"])
	require.Equal(t, false, m["local"].(map[string]any)["passkeys"])
	// localhost over http is one: the passkey origin is public_origin.
	e = newSigninEnv(t, func(sc *config.ServerConfig) { sc.PublicURL = "http://LOCALHOST:8091" })
	m = get(t, e)
	require.Equal(t, "localhost", m["transport"])
	require.Equal(t, "http://localhost:8091", m["public_origin"])
	require.Equal(t, true, m["local"].(map[string]any)["passkeys"])

	// first_admin_link is off with local accounts off, the bootstrap off,
	// or auth.oidc admins.
	off := false
	for name, mod := range map[string]func(sc *config.ServerConfig){
		"local off": func(sc *config.ServerConfig) {
			sc.Auth.Local.Enabled = &off
			sc.Auth.OIDC = []config.OIDCProvider{{Name: "okta"}}
		},
		"bootstrap off": func(sc *config.ServerConfig) { sc.Auth.Local.Bootstrap.Enabled = &off },
		"oidc admins": func(sc *config.ServerConfig) {
			sc.Auth.OIDC = []config.OIDCProvider{{Name: "okta", Admins: []string{"sub:1"}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, false, get(t, newSigninEnv(t, mod))["first_admin_link"])
		})
	}
}

func TestAuthPasswordLogin(t *testing.T) {
	e := newSigninEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleEditor)
	e.user(t, "nopass", authz.RoleViewer)

	code, m := e.login(t, "Alice", signinPassword, true)
	require.Equal(t, http.StatusOK, code, m)
	tok := sessionToken(t, m)
	sess := m["session"].(map[string]any)
	require.Equal(t, false, sess["device"], "a password alone never gets a device session")
	require.Equal(t, "password", sess["method"])
	require.InDelta(t, 86400, sess["max_age"], 5)
	require.Equal(t, map[string]any{"username": "alice", "display_name": "", "role": "editor"}, m["user"])

	code, body := e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "alice", jsonOf(t, body)["user"].(map[string]any)["username"])

	// Every failure gets one answer.
	for _, c := range []struct{ name, pw string }{
		{"alice", "wrong password here"}, {"nobody", signinPassword}, {"nopass", signinPassword},
		{"alice", strings.Repeat("x", 2000)},
	} {
		code, m := e.login(t, c.name, c.pw, false)
		require.Equal(t, http.StatusUnauthorized, code, c.name)
		require.Equal(t, map[string]any{"error": "invalid_credentials"}, m, c.name)
	}

	// A disabled user gets the same answer.
	_, err := e.st.DisableUser(context.Background(), alice.ID, "test", nil)
	require.NoError(t, err)
	code, m = e.login(t, "alice", signinPassword, false)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_credentials", m["error"])

	// The audit names the reason, never an unknown username.
	rows, err := e.st.ListAudit(context.Background(), store.AuditFilter{Action: auditLoginFailed, Limit: 20})
	require.NoError(t, err)
	var actors []string
	for _, r := range rows {
		actors = append(actors, r.Actor)
	}
	require.Contains(t, actors, "unknown_user")
	require.NotContains(t, actors, "nobody")
}

func TestAuthLocalDisabled(t *testing.T) {
	off := false
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.Enabled = &off })
	e.withPassword(t, "alice", authz.RoleViewer)
	code, m := e.login(t, "alice", signinPassword, false)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "local_disabled", m["reason"])
}

func TestAuthLockout(t *testing.T) {
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.Lockout.Attempts = 3 })
	e.withPassword(t, "alice", authz.RoleViewer)
	for i := 0; i < 3; i++ {
		code, _ := e.login(t, "alice", "not the password", false)
		require.Equal(t, http.StatusUnauthorized, code)
	}
	// Locked: the right password gets the same refusal.
	code, m := e.login(t, "alice", signinPassword, false)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_credentials", m["error"])
	rows, err := e.st.ListAudit(context.Background(), store.AuditFilter{Action: auditLockout, Limit: 5})
	require.NoError(t, err)
	require.Len(t, rows, 1)
}

func TestAuthIPRateLimit(t *testing.T) {
	e := newSigninEnv(t, nil)
	for i := 0; i < ipAttempts; i++ {
		code, _ := e.login(t, "nobody", "x", false)
		require.Equal(t, http.StatusUnauthorized, code)
	}
	code, m := e.login(t, "nobody", "x", false)
	require.Equal(t, http.StatusTooManyRequests, code)
	require.Equal(t, "rate_limited", m["error"])
	require.Greater(t, m["retry_after"], float64(0))
}

// TestAuthTOTP: an admin must enrol before getting a session, then signs in
// with codes and recovery codes.
func TestAuthTOTP(t *testing.T) {
	e := newSigninEnv(t, nil)
	e.withPassword(t, "root", authz.RoleAdmin)

	code, m := e.login(t, "root", signinPassword, true)
	require.Equal(t, http.StatusOK, code, m)
	require.Equal(t, "enroll", m["result"], "an admin without TOTP must enrol")
	pending := m["pending"].(string)
	require.Equal(t, float64(600), m["max_age"])

	// The enrol-only state is no session.
	code, _ = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(pending)...)
	require.Equal(t, http.StatusUnauthorized, code)

	code, m, body := e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending}, relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	secret := m["secret"].(string)
	require.True(t, strings.HasPrefix(m["uri"].(string), "otpauth://totp/Uptight%20%28uptight.example.com%29:root?"), m["uri"])
	require.True(t, strings.HasPrefix(m["qr"].(string), "data:image/png;base64,"))

	code, m, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": "000000"}, relayH()...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_code", m["error"])

	now := time.Now()
	code, m, body = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": codeAt(t, secret, now)},
		relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	sessionToken(t, m)
	require.Equal(t, true, m["session"].(map[string]any)["device"], "TOTP allows a device session")
	require.Equal(t, "password+totp", m["session"].(map[string]any)["method"])
	recovery := m["recovery_codes"].([]any)
	require.Len(t, recovery, 10)

	// The pending step is used up.
	code, m, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": codeAt(t, secret, now)},
		relayH()...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "expired", m["error"])

	// Next sign-in: password, then a code. The enrolment's code is spent,
	// so the next step's code is used.
	code, m = e.login(t, "root", signinPassword, false)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "totp", m["result"])
	pending = m["pending"].(string)
	next := codeAt(t, secret, now.Add(totp.Period))
	code, m, body = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": next}, relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, false, m["session"].(map[string]any)["device"])

	// The same code again is a replay.
	_, m = e.login(t, "root", signinPassword, false)
	pending = m["pending"].(string)
	code, m, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": next}, relayH()...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_code", m["error"])

	// A recovery code works once, typed loosely.
	rc := strings.ToUpper(strings.ReplaceAll(recovery[0].(string), "-", " "))
	code, m, body = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": rc}, relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, float64(9), m["recovery_codes_left"])
	_, m = e.login(t, "root", signinPassword, false)
	code, m, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": m["pending"], "code": rc}, relayH()...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_code", m["error"])
}

func TestAuthTOTPAttempts(t *testing.T) {
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.RequireTOTP = "all" })
	e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	require.Equal(t, "enroll", m["result"], "require_totp: all covers viewers")
	pending := m["pending"]
	_, _, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending}, relayH()...)
	for i := 1; i <= mfaAttempts; i++ {
		code, m, _ := e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": "000000"}, relayH()...)
		require.Equal(t, http.StatusUnauthorized, code)
		require.Equal(t, "invalid_code", m["error"])
		require.Equal(t, float64(mfaAttempts-i), m["attempts_left"])
	}
	code, m, _ := e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": "000000"}, relayH()...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "expired", m["error"])
}

func TestAuthSetupLink(t *testing.T) {
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.RequireTOTP = "none" })
	admin := e.withPassword(t, "root", authz.RoleAdmin)
	adminTok := e.session(t, admin)

	// An admin creates a setup link for a new user.
	code, body := e.call(t, http.MethodPost, "/api/v1/users",
		`{"username":"bob","role":"viewer","origin":"native"}`, unsafeSessionH(adminTok)...)
	require.Equal(t, http.StatusCreated, code, body)
	bob, err := e.st.UserByUsername(context.Background(), "bob")
	require.NoError(t, err)
	path := "/api/v1/users/" + itoaID(bob.ID) + "/setup-link"
	code, m, body := e.post(t, path, nil, unsafeSessionH(adminTok)...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "setup", m["purpose"])
	require.Equal(t, "/auth/setup", m["path"])
	link := m["code"].(string)

	code, m, body = e.post(t, "/api/v1/auth/setup", map[string]any{"code": link, "peek": true}, relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "bob", m["username"])
	require.Equal(t, float64(12), m["password_min_length"])

	code, m, _ = e.post(t, "/api/v1/auth/setup", map[string]any{"code": link, "password": "short"}, relayH()...)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "weak_password", m["error"])
	require.Equal(t, "too_short", m["reason"])

	code, m, body = e.post(t, "/api/v1/auth/setup", map[string]any{"code": link, "password": signinPassword},
		relayH()...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "link:setup", m["session"].(map[string]any)["method"])

	// The link worked once.
	code, m, _ = e.post(t, "/api/v1/auth/setup", map[string]any{"code": link, "peek": true}, relayH()...)
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, "link_invalid", m["error"])
	code, _ = e.login(t, "bob", signinPassword, false)
	require.Equal(t, http.StatusOK, code)

	// The next link is a reset.
	_, m, _ = e.post(t, path, nil, unsafeSessionH(adminTok)...)
	require.Equal(t, "reset", m["purpose"])
	// A break-glass link is not a setup link and the reverse.
	code, m, _ = e.post(t, "/api/v1/auth/link", map[string]any{"code": m["code"]}, relayH()...)
	require.Equal(t, http.StatusNotFound, code)
}

func itoaID(id int64) string { b, _ := json.Marshal(id); return string(b) }

func TestAuthBreakGlass(t *testing.T) {
	off := false
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.Enabled = &off })
	u := e.user(t, "root", authz.RoleAdmin)
	code := auth.NewToken()
	_, err := e.st.CreateAuthLink(context.Background(), store.AuthLink{TokenHash: auth.HashToken(code), UserID: u.ID,
		Purpose: store.LinkBreakGlass, CreatedBy: "cli:root"}, 15*time.Minute, nil)
	require.NoError(t, err)
	status, m, body := e.post(t, "/api/v1/auth/link", map[string]any{"code": code}, relayH()...)
	require.Equal(t, http.StatusOK, status, body)
	sess := m["session"].(map[string]any)
	require.Equal(t, "link:break_glass", sess["method"])
	require.LessOrEqual(t, sess["max_age"], float64(3600))
	status, _, _ = e.post(t, "/api/v1/auth/link", map[string]any{"code": code}, relayH()...)
	require.Equal(t, http.StatusNotFound, status)

	// Admins see it on /me for 7 days; others do not.
	status, body = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(sess["token"].(string))...)
	require.Equal(t, http.StatusOK, status, body)
	bg := jsonOf(t, body)["break_glass"].([]any)
	require.Len(t, bg, 1)
	require.Equal(t, "root", bg[0].(map[string]any)["username"])
	viewer := e.session(t, e.user(t, "vera", authz.RoleViewer))
	_, body = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(viewer)...)
	require.NotContains(t, jsonOf(t, body), "break_glass")
}

func TestAuthLogoutAndReauth(t *testing.T) {
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.RequireTOTP = "none" })
	admin := e.withPassword(t, "root", authz.RoleAdmin)
	_, m := e.login(t, "root", signinPassword, false)
	tok := sessionToken(t, m)

	// Fresh sign-in: user management works without step-up.
	code, body := e.call(t, http.MethodPost, "/api/v1/users", `{"username":"carol","role":"viewer","origin":"native"}`,
		unsafeSessionH(tok)...)
	require.Equal(t, http.StatusCreated, code, body)

	// An old auth_at needs a step-up.
	_, err := e.st.Pool().Exec(context.Background(), `UPDATE sessions SET auth_at = now() - interval '1 hour'
		WHERE user_id = $1`, admin.ID)
	require.NoError(t, err)
	code, body = e.call(t, http.MethodPost, "/api/v1/users", `{"username":"dave","role":"viewer","origin":"native"}`,
		unsafeSessionH(tok)...)
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"reauthenticate","reauth":true}`, body)
	// Reading users is no step-up.
	code, _ = e.call(t, http.MethodGet, "/api/v1/users", "", sessionH(tok)...)
	require.Equal(t, http.StatusOK, code)

	code, m, _ = e.post(t, "/api/v1/auth/reauth", map[string]any{"password": "wrong password!!"}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_credentials", m["error"])
	code, m, body = e.post(t, "/api/v1/auth/reauth", map[string]any{"password": signinPassword}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	fresh := sessionToken(t, m)
	require.NotEqual(t, tok, fresh, "step-up rotates the token")
	code, _ = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(tok)...)
	require.Equal(t, http.StatusUnauthorized, code, "the old token is gone")
	code, body = e.call(t, http.MethodPost, "/api/v1/users", `{"username":"dave","role":"viewer","origin":"native"}`,
		unsafeSessionH(fresh)...)
	require.Equal(t, http.StatusCreated, code, body)

	// Logout needs the CSRF token, then ends the session.
	code, _ = e.call(t, http.MethodPost, "/api/v1/auth/logout", "", sessionH(fresh)...)
	require.Equal(t, http.StatusForbidden, code)
	code, _ = e.call(t, http.MethodPost, "/api/v1/auth/logout", "", unsafeSessionH(fresh)...)
	require.Equal(t, http.StatusOK, code)
	code, _ = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(fresh)...)
	require.Equal(t, http.StatusUnauthorized, code)
}

func TestAuthMyPasswordAndTOTP(t *testing.T) {
	e := newSigninEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleEditor)
	other := e.session(t, alice)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)

	code, body := e.call(t, http.MethodGet, "/api/v1/me/credentials", "", sessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	cred := jsonOf(t, body)
	require.Equal(t, true, cred["password"])
	require.Equal(t, false, cred["totp"])
	require.Equal(t, false, cred["totp_required"])
	require.Equal(t, true, cred["local"])

	code, m, _ = e.post(t, "/api/v1/me/password", map[string]any{"current_password": "nope nope nope",
		"new_password": "another long passphrase"}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusUnauthorized, code)
	code, m, _ = e.post(t, "/api/v1/me/password", map[string]any{"current_password": signinPassword,
		"new_password": "alice"}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "weak_password", m["error"])
	code, m, body = e.post(t, "/api/v1/me/password", map[string]any{"current_password": signinPassword,
		"new_password": "another long passphrase"}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	tok = sessionToken(t, m)
	code, _ = e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(other)...)
	require.Equal(t, http.StatusUnauthorized, code, "a password change ends the other sessions")

	// Enrol TOTP from the account page.
	code, m, body = e.post(t, "/api/v1/me/totp", nil, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	secret := m["secret"].(string)
	code, m, _ = e.post(t, "/api/v1/me/totp/confirm", map[string]any{"code": "000000"}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusBadRequest, code)
	code, m, body = e.post(t, "/api/v1/me/totp/confirm", map[string]any{"code": codeAt(t, secret, time.Now())},
		unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, m["recovery_codes"], 10)
	tok = sessionToken(t, m)
	code, _, _ = e.post(t, "/api/v1/me/totp", nil, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusConflict, code, "a confirmed enrolment is removed first")

	// New recovery codes replace the old set, and need a recent sign-in.
	old := m["recovery_codes"].([]any)[0].(string)
	code, m, body = e.post(t, "/api/v1/me/totp/recovery-codes", nil, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, m["recovery_codes"], 10)
	ok, err := e.st.UseRecoveryCode(context.Background(), alice.ID, auth.HashRecoveryCode(old))
	require.NoError(t, err)
	require.False(t, ok, "the old codes stop working")
	_, err = e.st.Pool().Exec(context.Background(), `UPDATE sessions SET auth_at = now() - interval '1 hour'
		WHERE user_id = $1`, alice.ID)
	require.NoError(t, err)
	code, _, body = e.post(t, "/api/v1/me/totp/recovery-codes", nil, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"reauthenticate","reauth":true}`, body)
	_, m, _ = e.post(t, "/api/v1/auth/reauth", map[string]any{"password": "another long passphrase",
		"code": codeAt(t, secret, time.Now().Add(totp.Period))}, unsafeSessionH(tok)...)
	tok = sessionToken(t, m)

	code, _ = e.call(t, http.MethodDelete, "/api/v1/me/totp", "", unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code)
	_, body = e.call(t, http.MethodGet, "/api/v1/me/credentials", "", sessionH(tok)...)
	require.Equal(t, false, jsonOf(t, body)["totp"])
}

func TestAuthAdminMustKeepTOTP(t *testing.T) {
	e := newSigninEnv(t, nil)
	root := e.withPassword(t, "root", authz.RoleAdmin)
	tok := e.session(t, root)
	code, body := e.call(t, http.MethodDelete, "/api/v1/me/totp", "", unsafeSessionH(tok)...)
	require.Equal(t, http.StatusConflict, code, body)
	require.Equal(t, "totp_required", jsonOf(t, body)["reason"])
}

func TestAuthAdminUnlockAndTOTPReset(t *testing.T) {
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.Lockout.Attempts = 2 })
	root := e.withPassword(t, "root", authz.RoleAdmin)
	tok := e.session(t, root)
	alice := e.withPassword(t, "alice", authz.RoleViewer)
	for i := 0; i < 2; i++ {
		e.login(t, "alice", "wrong password!!", false)
	}
	code, _ := e.login(t, "alice", signinPassword, false)
	require.Equal(t, http.StatusUnauthorized, code)
	code, body := e.call(t, http.MethodPost, "/api/v1/users/"+itoaID(alice.ID)+"/unlock", "", unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	code, _ = e.login(t, "alice", signinPassword, false)
	require.Equal(t, http.StatusOK, code)

	code, body = e.call(t, http.MethodDelete, "/api/v1/users/"+itoaID(alice.ID)+"/totp", "", unsafeSessionH(tok)...)
	require.Equal(t, http.StatusNotFound, code, body)

	// A header user has no password to reset.
	hu, _, err := e.st.EnsureHeaderUser(context.Background(), "proxyuser", authz.RoleViewer, nil)
	require.NoError(t, err)
	code, _ = e.call(t, http.MethodPost, "/api/v1/users/"+itoaID(hu.ID)+"/setup-link", "", unsafeSessionH(tok)...)
	require.Equal(t, http.StatusBadRequest, code)
}

// TestAuthReviewFixes covers the review's findings: a password change is
// no step-up, wrong codes count toward the lockout, IPv6 clients share a
// /64 budget, passwords are refused when local sign-in is off, and the
// user detail names the credentials.
func TestAuthReviewFixes(t *testing.T) {
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.Lockout.Attempts = 3 })
	root := e.withPassword(t, "root", authz.RoleAdmin)
	ctx := context.Background()

	// Enrol root so they have TOTP.
	_, m := e.login(t, "root", signinPassword, false)
	pending := m["pending"]
	_, m, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending}, relayH()...)
	secret := m["secret"].(string)
	now := time.Now()
	_, m, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": pending, "code": codeAt(t, secret, now)}, relayH()...)
	tok := sessionToken(t, m)

	// A password change on a stale session does not open the step-up window.
	_, err := e.st.Pool().Exec(ctx, `UPDATE sessions SET auth_at = now() - interval '1 hour' WHERE user_id = $1`, root.ID)
	require.NoError(t, err)
	code, m, body := e.post(t, "/api/v1/me/password", map[string]any{"current_password": signinPassword,
		"new_password": "a different long passphrase"}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	tok = sessionToken(t, m)
	code, _, body = e.post(t, "/api/v1/me/totp/recovery-codes", nil, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, `{"error":"reauthenticate","reauth":true}`, body)

	// The user detail names the credentials.
	code, body = e.call(t, http.MethodGet, "/api/v1/users/"+itoaID(root.ID), "", sessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	detail := jsonOf(t, body)
	require.Equal(t, true, detail["has_password"])
	require.Equal(t, true, detail["totp"])

	// A sign-in waiting for its code when the account locks cannot finish,
	// even with the right code.
	_, m = e.login(t, "root", "a different long passphrase", false)
	hoarded := m["pending"]
	// Wrong codes count toward the lockout, across sign-ins.
	for i := 0; i < 3; i++ {
		_, m := e.login(t, "root", "a different long passphrase", false)
		require.Equal(t, "totp", m["result"], i)
		code, m, _ := e.post(t, "/api/v1/auth/totp", map[string]any{"pending": m["pending"], "code": "000000"},
			relayH()...)
		require.Equal(t, http.StatusUnauthorized, code)
		if i == 2 {
			require.Equal(t, "expired", m["error"], "the third wrong code locks the account")
		}
	}
	code, m = e.login(t, "root", "a different long passphrase", false)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "invalid_credentials", m["error"], "locked")
	code, m, _ = e.post(t, "/api/v1/auth/totp", map[string]any{"pending": hoarded,
		"code": codeAt(t, secret, time.Now().Add(totp.Period))}, relayH()...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "expired", m["error"])

	require.Equal(t, "2001:db8:1:2::/64", ipKey("2001:db8:1:2:aaaa::1"))
	require.Equal(t, "192.0.2.7", ipKey("192.0.2.7"))
	require.Equal(t, "", ipKey(""))
}

func TestAuthLocalDisabledRefusesPasswords(t *testing.T) {
	off := false
	e := newSigninEnv(t, func(sc *config.ServerConfig) { sc.Auth.Local.Enabled = &off })
	u := e.withPassword(t, "alice", authz.RoleViewer)
	tok := e.session(t, u)
	code, m, _ := e.post(t, "/api/v1/me/password", map[string]any{"current_password": signinPassword,
		"new_password": "another long passphrase"}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "local_disabled", m["reason"])
	code, m, _ = e.post(t, "/api/v1/auth/setup", map[string]any{"code": "x", "peek": true}, relayH()...)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "local_disabled", m["reason"])
}
