package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/auth/webauthntest"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// The passkey tests run whole WebAuthn ceremonies against central with a
// software authenticator (webauthntest): an ES256 key, "none" attestation,
// clientDataJSON and authenticator data with UP and UV, and a signature
// counter. newSigninEnv's public_url https://uptight.example.com makes the
// RP ID uptight.example.com and the origin https://uptight.example.com,
// which is what the authenticator reports by default.

const (
	passkeyBegin        = "/api/v1/auth/passkey/begin"
	passkeyFinish       = "/api/v1/auth/passkey/finish"
	passkeyReauthBegin  = "/api/v1/auth/reauth/passkey/begin"
	passkeyReauthFinish = "/api/v1/auth/reauth/passkey/finish"
	myPasskeyBegin      = "/api/v1/me/passkeys/begin"
	myPasskeyFinish     = "/api/v1/me/passkeys/finish"
)

var passkeyIPs atomic.Int64

// freshIP is a new client address, so a long test stays under the per-IP
// limit of sign-in attempts.
func freshIP() string {
	n := passkeyIPs.Add(1)
	return fmt.Sprintf("198.51.%d.%d", n/250%250, n%250+1)
}

// newPasskeyEnv is a newSigninEnv without the admins' two-factor rule.
func newPasskeyEnv(t *testing.T, mod func(sc *config.ServerConfig)) *authEnv {
	t.Helper()
	return newSigninEnv(t, func(sc *config.ServerConfig) {
		sc.Auth.Local.RequireTOTP = "none"
		if mod != nil {
			mod(sc)
		}
	})
}

// newKey is a software authenticator that verifies the user and counts
// signatures from counter.
func newKey(t *testing.T, counter uint32) *webauthntest.Authenticator {
	t.Helper()
	return webauthntest.New(t, webauthntest.Options{UV: true, Counter: counter})
}

// optionsOf is the options member of a begin answer, as JSON.
func optionsOf(t *testing.T, m map[string]any) []byte {
	t.Helper()
	require.Contains(t, m, "options", m)
	b, err := json.Marshal(m["options"])
	require.NoError(t, err)
	return b
}

// publicKeyOf is the options' publicKey object.
func publicKeyOf(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	return m["options"].(map[string]any)["publicKey"].(map[string]any)
}

// passkeyAdd starts adding a passkey with session tok and finishes it with
// a's credential and name, returning the finish answer.
func (e *authEnv) passkeyAdd(t *testing.T, tok string, a *webauthntest.Authenticator, name string) (int, map[string]any, string) {
	t.Helper()
	code, m, body := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	return e.post(t, myPasskeyFinish, map[string]any{"pending": m["pending"], "name": name,
		"credential": json.RawMessage(a.Register(t, optionsOf(t, m)))}, unsafeSessionH(tok)...)
}

// addPasskey adds a passkey and returns its view.
func (e *authEnv) addPasskey(t *testing.T, tok string, a *webauthntest.Authenticator, name string) map[string]any {
	t.Helper()
	code, m, body := e.passkeyAdd(t, tok, a, name)
	require.Equal(t, http.StatusOK, code, body)
	return m["passkey"].(map[string]any)
}

func (e *authEnv) passkeyStart(t *testing.T, device bool) map[string]any {
	t.Helper()
	code, m, body := e.post(t, passkeyBegin, map[string]any{"device": device}, relayH(headerClientIP, freshIP())...)
	require.Equal(t, http.StatusOK, code, body)
	return m
}

func (e *authEnv) passkeyEnd(t *testing.T, pending any, cred []byte) (int, map[string]any) {
	t.Helper()
	code, m, _ := e.post(t, passkeyFinish, map[string]any{"pending": pending, "credential": json.RawMessage(cred)},
		relayH(headerClientIP, freshIP())...)
	return code, m
}

// passkeyLogin signs in with a's passkey.
func (e *authEnv) passkeyLogin(t *testing.T, a *webauthntest.Authenticator, device bool) (int, map[string]any) {
	t.Helper()
	m := e.passkeyStart(t, device)
	return e.passkeyEnd(t, m["pending"], a.Assert(t, optionsOf(t, m)))
}

// requireRefused checks the one answer of a refused passkey:
// requireRefused(t)(e.passkeyLogin(…)).
func requireRefused(t *testing.T) func(int, map[string]any) {
	return func(code int, m map[string]any) {
		t.Helper()
		require.Equal(t, http.StatusUnauthorized, code, m)
		require.Equal(t, map[string]any{"error": "invalid_credentials"}, m)
	}
}

func (e *authEnv) credentials(t *testing.T, tok string) map[string]any {
	t.Helper()
	code, body := e.call(t, http.MethodGet, "/api/v1/me/credentials", "", sessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	return jsonOf(t, body)
}

func (e *authEnv) auditRows(t *testing.T, action string) []store.AuditEntry {
	t.Helper()
	rows, err := e.st.ListAudit(context.Background(), store.AuditFilter{Action: action, Limit: 100})
	require.NoError(t, err)
	return rows
}

func detailOf(t *testing.T, e store.AuditEntry) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(e.Detail, &m))
	return m
}

func (e *authEnv) ageSessions(t *testing.T, u store.User) {
	t.Helper()
	_, err := e.st.Pool().Exec(context.Background(), `UPDATE sessions SET auth_at = now() - interval '1 hour'
		WHERE user_id = $1`, u.ID)
	require.NoError(t, err)
}

func (e *authEnv) sessionPasskey(t *testing.T, tok string) *int64 {
	t.Helper()
	var id *int64
	require.NoError(t, e.st.Pool().QueryRow(context.Background(), `SELECT passkey_id FROM sessions WHERE token_hash = $1`,
		auth.HashToken(tok)).Scan(&id))
	return id
}

func (e *authEnv) alive(t *testing.T, tok string) bool {
	t.Helper()
	code, _ := e.call(t, http.MethodGet, "/api/v1/me", "", sessionH(tok)...)
	return code == http.StatusOK
}

// TestPasskeyRegisterAndSignIn: a signed-in person adds a passkey, then
// signs in with it alone (discoverable: no username).
func TestPasskeyRegisterAndSignIn(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleEditor)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)

	_, body := e.call(t, http.MethodGet, "/api/v1/auth/config", "", relayH()...)
	require.Equal(t, true, jsonOf(t, body)["local"].(map[string]any)["passkeys"])
	cred := e.credentials(t, tok)
	require.Equal(t, true, cred["passkeys_available"])
	require.Equal(t, []any{}, cred["passkeys"])

	// The creation options ask for a discoverable, user-verified passkey
	// without attestation.
	code, m, body := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	require.EqualValues(t, 300, m["max_age"])
	require.Len(t, m["pending"], 43)
	pk := publicKeyOf(t, m)
	require.Equal(t, map[string]any{"id": "uptight.example.com", "name": "Uptight"}, pk["rp"])
	require.Equal(t, "alice", pk["user"].(map[string]any)["name"])
	sel := pk["authenticatorSelection"].(map[string]any)
	require.Equal(t, "required", sel["residentKey"])
	require.Equal(t, true, sel["requireResidentKey"])
	require.Equal(t, "required", sel["userVerification"])
	require.Equal(t, "none", pk["attestation"])
	var algs []float64
	for _, p := range pk["pubKeyCredParams"].([]any) {
		algs = append(algs, p.(map[string]any)["alg"].(float64))
	}
	require.Equal(t, []float64{-7, -8, -257}, algs)

	a := newKey(t, 1)
	code, m, body = e.post(t, myPasskeyFinish, map[string]any{"pending": m["pending"], "name": "  Laptop  ",
		"credential": json.RawMessage(a.Register(t, optionsOf(t, m)))}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	view := m["passkey"].(map[string]any)
	require.Equal(t, "Laptop", view["name"])
	require.Equal(t, true, view["usable"])
	require.Equal(t, false, view["synced"])
	require.Equal(t, false, view["clone_warning"])
	require.Equal(t, "uptight.example.com", view["rp_id"])
	require.Nil(t, view["last_used_at"])
	require.Equal(t, []any{"internal", "hybrid"}, view["transports"])
	added := e.auditRows(t, auditPasskeyAdded)
	require.Len(t, added, 1)
	d := detailOf(t, added[0])
	require.Equal(t, "password", d["session_method"])
	require.Equal(t, view["id"], d["passkey_id"])
	require.Equal(t, "Laptop", d["name"])
	require.Equal(t, "alice", added[0].Target)
	require.Equal(t, "alice", added[0].Actor)

	// Sign-in: begin takes no username and allows any discoverable
	// credential.
	begin := e.passkeyStart(t, true)
	require.Equal(t, "passkey", begin["result"])
	opts := publicKeyOf(t, begin)
	require.Equal(t, "required", opts["userVerification"])
	require.Equal(t, "uptight.example.com", opts["rpId"])
	require.Empty(t, opts["allowCredentials"])
	code, m = e.passkeyEnd(t, begin["pending"], a.Assert(t, optionsOf(t, begin)))
	require.Equal(t, http.StatusOK, code, m)
	ptok := sessionToken(t, m)
	sess := m["session"].(map[string]any)
	require.Equal(t, "passkey", sess["method"])
	require.Equal(t, true, sess["device"], "a passkey is two factors: a device session is allowed")
	require.Equal(t, map[string]any{"username": "alice", "display_name": "", "role": "editor"}, m["user"])
	require.NotNil(t, e.sessionPasskey(t, ptok))
	require.EqualValues(t, view["id"], *e.sessionPasskey(t, ptok))
	require.Nil(t, e.sessionPasskey(t, tok))

	logins := e.auditRows(t, auditLogin)
	d = detailOf(t, logins[0])
	require.Equal(t, "passkey", d["method"])
	require.Equal(t, view["id"], d["passkey_id"])
	require.Equal(t, "Laptop", d["passkey"])
	require.Equal(t, "session", logins[0].Auth)

	// Without "keep me signed in" the session is a browser one.
	code, m = e.passkeyLogin(t, a, false)
	require.Equal(t, http.StatusOK, code, m)
	require.Equal(t, false, m["session"].(map[string]any)["device"])

	got := e.credentials(t, ptok)["passkeys"].([]any)
	require.Len(t, got, 1)
	require.NotNil(t, got[0].(map[string]any)["last_used_at"])
	rows, err := e.st.PasskeysOf(context.Background(), alice.ID)
	require.NoError(t, err)
	require.EqualValues(t, 3, rows[0].SignCount, "registered at 1, used at 2 and 3")
}

// TestPasskeyDeviceSessionsOff: the device flag is ignored when the config
// offers no device sessions.
func TestPasskeyDeviceSessionsOff(t *testing.T) {
	e := newPasskeyEnv(t, func(sc *config.ServerConfig) { sc.Auth.Session.DeviceIdleTimeout = &config.Duration{} })
	e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	a := newKey(t, 0)
	e.addPasskey(t, sessionToken(t, m), a, "Phone")
	code, m := e.passkeyLogin(t, a, true)
	require.Equal(t, http.StatusOK, code, m)
	require.Equal(t, false, m["session"].(map[string]any)["device"])
}

// TestPasskeySignInRefusals: every failure gets one answer and never
// counts toward the password lockout.
func TestPasskeySignInRefusals(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)
	a := newKey(t, 5)
	e.addPasskey(t, tok, a, "Key")

	// lastReason is the reason of the newest auth.login_failed row (each
	// try comes from its own address, so none is rate-limited away).
	lastReason := func(t *testing.T) any {
		t.Helper()
		rows := e.auditRows(t, auditLoginFailed)
		require.NotEmpty(t, rows)
		return detailOf(t, rows[0])["reason"]
	}
	t.Run("user verification missing", func(t *testing.T) {
		a.UV = false
		defer func() { a.UV = true }()
		requireRefused(t)(e.passkeyLogin(t, a, false))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})
	t.Run("wrong origin", func(t *testing.T) {
		a.Origin = "https://evil.example.com"
		defer func() { a.Origin = "" }()
		requireRefused(t)(e.passkeyLogin(t, a, false))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})
	t.Run("plain http origin", func(t *testing.T) {
		a.Origin = "http://uptight.example.com"
		defer func() { a.Origin = "" }()
		requireRefused(t)(e.passkeyLogin(t, a, false))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})
	t.Run("wrong RP ID", func(t *testing.T) {
		a.RPID = "example.com"
		defer func() { a.RPID = "" }()
		requireRefused(t)(e.passkeyLogin(t, a, false))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})
	t.Run("cross-origin", func(t *testing.T) {
		a.CrossOrigin = true
		defer func() { a.CrossOrigin = false }()
		requireRefused(t)(e.passkeyLogin(t, a, false))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})
	t.Run("user handle of someone else", func(t *testing.T) {
		h := a.UserHandle
		a.UserHandle = bytes.Repeat([]byte{7}, 32)
		defer func() { a.UserHandle = h }()
		requireRefused(t)(e.passkeyLogin(t, a, false))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})
	t.Run("no user handle", func(t *testing.T) {
		h := a.UserHandle
		a.UserHandle = nil
		defer func() { a.UserHandle = h }()
		requireRefused(t)(e.passkeyLogin(t, a, false))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})
	t.Run("unknown credential", func(t *testing.T) {
		stranger := newKey(t, 1)
		stranger.UserHandle = a.UserHandle
		requireRefused(t)(e.passkeyLogin(t, stranger, false))
		require.Equal(t, "passkey_unknown", lastReason(t))
		rows := e.auditRows(t, auditLoginFailed)
		var found bool
		for _, r := range rows {
			if d := detailOf(t, r); d["reason"] == "passkey_unknown" {
				found = true
				require.Equal(t, "unknown_user", r.Actor)
				require.Len(t, d["credential"], 16, "only a hash prefix of the credential id is written")
			}
		}
		require.True(t, found)
	})
	t.Run("garbage credential", func(t *testing.T) {
		m := e.passkeyStart(t, false)
		requireRefused(t)(e.passkeyEnd(t, m["pending"], []byte(`{"id":"x","type":"public-key"}`)))
		require.Equal(t, "passkey_invalid", lastReason(t))
	})

	// None of it counted toward the password lockout, and the passkey
	// still works.
	u, err := e.st.UserByID(context.Background(), alice.ID)
	require.NoError(t, err)
	require.Zero(t, u.FailedLogins)
	code, m := e.passkeyLogin(t, a, false)
	require.Equal(t, http.StatusOK, code, m)
}

// TestPasskeyChallengeOnce: a pending sign-in is used once, an assertion
// cannot be replayed against a new challenge, and the pending expires on
// the database clock.
func TestPasskeyChallengeOnce(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	a := newKey(t, 1)
	e.addPasskey(t, sessionToken(t, m), a, "Key")

	begin := e.passkeyStart(t, false)
	cred := a.Assert(t, optionsOf(t, begin))
	code, m := e.passkeyEnd(t, begin["pending"], cred)
	require.Equal(t, http.StatusOK, code, m)
	// The same pending again: gone.
	code, m = e.passkeyEnd(t, begin["pending"], cred)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, map[string]any{"error": "expired"}, m)
	// The same assertion with a new challenge: refused.
	again := e.passkeyStart(t, false)
	requireRefused(t)(e.passkeyEnd(t, again["pending"], cred))
	// That pending was taken by the failed try.
	code, m = e.passkeyEnd(t, again["pending"], a.Assert(t, optionsOf(t, again)))
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "expired", m["error"])

	// An expired pending, on the database clock.
	late := e.passkeyStart(t, false)
	_, err := e.st.Pool().Exec(context.Background(), `UPDATE auth_pending SET expires_at = now() - interval '1 second'
		WHERE kind = 'passkey_login'`)
	require.NoError(t, err)
	code, m = e.passkeyEnd(t, late["pending"], a.Assert(t, optionsOf(t, late)))
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "expired", m["error"])
	code, m = e.passkeyEnd(t, "no-such-pending", a.Assert(t, optionsOf(t, late)))
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "expired", m["error"])
}

// TestPasskeyCounterRegression: a signature counter that does not move
// forward flags the passkey, which is refused from then on.
func TestPasskeyCounterRegression(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)
	a := newKey(t, 5)
	e.addPasskey(t, tok, a, "Key")
	code, m := e.passkeyLogin(t, a, false) // 6
	require.Equal(t, http.StatusOK, code, m)

	a.Counter = 6 // a clone replays the same count
	requireRefused(t)(e.passkeyLogin(t, a, false))
	warn := e.auditRows(t, auditPasskeyCloneWarning)
	require.Len(t, warn, 1)
	require.Equal(t, "alice", warn[0].Target)
	d := detailOf(t, warn[0])
	require.EqualValues(t, 6, d["stored_count"])
	require.EqualValues(t, 6, d["sign_count"])
	view := e.credentials(t, tok)["passkeys"].([]any)[0].(map[string]any)
	require.Equal(t, true, view["clone_warning"])

	// A higher counter does not clear it: the passkey stays refused until
	// it is removed, and is flagged only once.
	a.Counter = 100
	requireRefused(t)(e.passkeyLogin(t, a, false))
	require.Len(t, e.auditRows(t, auditPasskeyCloneWarning), 1)
	var reasons []any
	for _, r := range e.auditRows(t, auditLoginFailed) {
		reasons = append(reasons, detailOf(t, r)["reason"])
	}
	require.Contains(t, reasons, "passkey_clone")

	// A synced passkey without a counter (0, then 0) is fine.
	b := webauthntest.New(t, webauthntest.Options{UV: true, BE: true, BS: true})
	e.addPasskey(t, tok, b, "Synced")
	for range 2 {
		code, m := e.passkeyLogin(t, b, false)
		require.Equal(t, http.StatusOK, code, m)
	}
	views := e.credentials(t, tok)["passkeys"].([]any)
	require.Equal(t, true, views[1].(map[string]any)["synced"])
	require.Equal(t, true, views[1].(map[string]any)["backup_eligible"])
	// The backup eligible flag may not change.
	b.BE, b.BS = false, false
	requireRefused(t)(e.passkeyLogin(t, b, false))
}

// TestPasskeyAccountStates: a disabled user is refused; a locked one (the
// password lockout) signs in.
func TestPasskeyAccountStates(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	a := newKey(t, 1)
	e.addPasskey(t, sessionToken(t, m), a, "Key")

	_, err := e.st.Pool().Exec(context.Background(), `UPDATE users SET locked_until = now() + interval '1 hour'
		WHERE id = $1`, alice.ID)
	require.NoError(t, err)
	code, _ := e.login(t, "alice", signinPassword, false)
	require.Equal(t, http.StatusUnauthorized, code, "the password is locked out")
	code, m = e.passkeyLogin(t, a, false)
	require.Equal(t, http.StatusOK, code, m)
	u, err := e.st.UserByID(context.Background(), alice.ID)
	require.NoError(t, err)
	require.True(t, u.Locked, "a passkey sign-in leaves the lockout alone")

	_, err = e.st.DisableUser(context.Background(), alice.ID, "test", nil)
	require.NoError(t, err)
	requireRefused(t)(e.passkeyLogin(t, a, false))
	var reasons []any
	for _, r := range e.auditRows(t, auditLoginFailed) {
		reasons = append(reasons, detailOf(t, r)["reason"])
	}
	require.Contains(t, reasons, store.StatusDisabled)
}

// TestPasskeyAvailability: passkeys need local accounts, auth.local.passkeys
// and a public_url with a host name.
func TestPasskeyAvailability(t *testing.T) {
	off := false
	for _, c := range []struct {
		name   string
		mod    func(sc *config.ServerConfig)
		reason string
	}{
		{"local off", func(sc *config.ServerConfig) { sc.Auth.Local.Enabled = &off }, "local_disabled"},
		{"passkeys off", func(sc *config.ServerConfig) { sc.Auth.Local.Passkeys = &off }, "passkeys_unavailable"},
		{"IP public_url", func(sc *config.ServerConfig) { sc.PublicURL = "https://10.0.0.5" }, "passkeys_unavailable"},
		{"plain http", func(sc *config.ServerConfig) { sc.PublicURL = "http://uptight.lan:8091" }, "passkeys_unavailable"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newPasskeyEnv(t, c.mod)
			_, body := e.call(t, http.MethodGet, "/api/v1/auth/config", "", relayH()...)
			require.Equal(t, false, jsonOf(t, body)["local"].(map[string]any)["passkeys"])
			code, m, body := e.post(t, passkeyBegin, map[string]any{}, relayH()...)
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, c.reason, m["reason"])
			code, m, _ = e.post(t, passkeyFinish, map[string]any{"pending": "x"}, relayH()...)
			require.Equal(t, http.StatusBadRequest, code)
			require.Equal(t, c.reason, m["reason"])
			if c.reason == "passkeys_unavailable" {
				u := e.withPassword(t, "alice", authz.RoleViewer)
				tok := e.session(t, u)
				require.Equal(t, false, e.credentials(t, tok)["passkeys_available"])
				code, m, _ = e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(tok)...)
				require.Equal(t, http.StatusBadRequest, code)
				require.Equal(t, c.reason, m["reason"])
			}
		})
	}

	// The default port in public_url is not part of the browser's origin.
	e := newPasskeyEnv(t, func(sc *config.ServerConfig) { sc.PublicURL = "https://uptight.example.com:443/" })
	e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	a := newKey(t, 1)
	e.addPasskey(t, sessionToken(t, m), a, "Key")
	code, m := e.passkeyLogin(t, a, false)
	require.Equal(t, http.StatusOK, code, m)
}

// TestPasskeyIPLimit: begin counts against the client address.
func TestPasskeyIPLimit(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	for range ipAttempts {
		code, _, body := e.post(t, passkeyBegin, map[string]any{}, relayH()...)
		require.Equal(t, http.StatusOK, code, body)
	}
	code, m, _ := e.post(t, passkeyBegin, map[string]any{}, relayH()...)
	require.Equal(t, http.StatusTooManyRequests, code)
	require.Equal(t, "rate_limited", m["error"])
}

// TestPasskeyRequireTOTP: a passkey sign-in satisfies require_totp, while
// the password path still needs the second factor.
func TestPasskeyRequireTOTP(t *testing.T) {
	e := newSigninEnv(t, nil) // require_totp: admin
	root := e.withPassword(t, "root", authz.RoleAdmin)
	code, m := e.login(t, "root", signinPassword, false)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "enroll", m["result"], "an admin without two-factor must enrol")

	a := newKey(t, 1)
	e.addPasskey(t, e.session(t, root), a, "Key")
	code, m = e.passkeyLogin(t, a, false)
	require.Equal(t, http.StatusOK, code, m)
	require.Equal(t, "session", m["result"], "a passkey never goes to enrolment")
	require.Equal(t, "passkey", m["session"].(map[string]any)["method"])

	code, m = e.login(t, "root", signinPassword, false)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "enroll", m["result"], "the password path is unchanged")
}

// TestPasskeyRegisterRefusals covers who may add a passkey and what is
// refused.
func TestPasskeyRegisterRefusals(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleEditor)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)

	t.Run("no password", func(t *testing.T) {
		nopass := e.user(t, "nopass", authz.RoleViewer)
		code, m, _ := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(e.session(t, nopass))...)
		require.Equal(t, http.StatusConflict, code)
		require.Equal(t, "no_password", m["reason"])
	})
	t.Run("header user", func(t *testing.T) {
		h, err := e.st.CreateUser(context.Background(), store.NewUser{Username: "hdr", Origin: store.OriginHeader,
			Role: authz.RoleViewer, CreatedBy: "test", CreatedVia: "test"}, nil)
		require.NoError(t, err)
		code, m, _ := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(e.session(t, h))...)
		require.Equal(t, http.StatusConflict, code)
		require.Equal(t, "not_local", m["reason"])
	})
	t.Run("not a session", func(t *testing.T) {
		code, m, _ := e.post(t, myPasskeyBegin, map[string]any{},
			bearerH(e.dbToken(t, alice, store.TokenKindAPI, authz.RoleEditor))...)
		require.Equal(t, http.StatusBadRequest, code)
		require.Equal(t, "no_session", m["reason"])
	})
	for _, c := range []struct {
		name string
		mod  func(a *webauthntest.Authenticator)
	}{
		{"user verification off", func(a *webauthntest.Authenticator) { a.UV = false }},
		{"wrong origin", func(a *webauthntest.Authenticator) { a.Origin = "https://evil.example.com" }},
		{"wrong rpIdHash", func(a *webauthntest.Authenticator) { a.RPID = "evil.example.com" }},
		{"cross-origin", func(a *webauthntest.Authenticator) { a.CrossOrigin = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newKey(t, 1)
			c.mod(a)
			code, m, body := e.passkeyAdd(t, tok, a, "Key")
			require.Equal(t, http.StatusBadRequest, code, body)
			require.Equal(t, "invalid_passkey", m["reason"])
		})
	}

	a := newKey(t, 1)
	e.addPasskey(t, tok, a, "Key")
	t.Run("name taken", func(t *testing.T) {
		code, m, _ := e.passkeyAdd(t, tok, newKey(t, 1), "KEY")
		require.Equal(t, http.StatusConflict, code)
		require.Equal(t, "name_taken", m["reason"])
	})
	t.Run("credential registered to someone else", func(t *testing.T) {
		e.withPassword(t, "bob", authz.RoleViewer)
		_, m := e.login(t, "bob", signinPassword, false)
		copycat := newKey(t, 1)
		copycat.CredentialID = a.CredentialID
		code, m, _ := e.passkeyAdd(t, sessionToken(t, m), copycat, "Mine")
		require.Equal(t, http.StatusConflict, code)
		require.Equal(t, "passkey_exists", m["reason"])
		require.NotContains(t, fmt.Sprint(m), "alice")
	})
	t.Run("bad name keeps the pending", func(t *testing.T) {
		code, m, body := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(tok)...)
		require.Equal(t, http.StatusOK, code, body)
		b := newKey(t, 1)
		cred := json.RawMessage(b.Register(t, optionsOf(t, m)))
		for _, name := range []string{"", "   ", "tab\there", string(bytes.Repeat([]byte("x"), 65))} {
			code, out, _ := e.post(t, myPasskeyFinish, map[string]any{"pending": m["pending"], "name": name,
				"credential": cred}, unsafeSessionH(tok)...)
			require.Equal(t, http.StatusBadRequest, code, name)
			require.Equal(t, "invalid_name", out["reason"])
		}
		code, out, body := e.post(t, myPasskeyFinish, map[string]any{"pending": m["pending"], "name": "Second",
			"credential": cred}, unsafeSessionH(tok)...)
		require.Equal(t, http.StatusOK, code, body)
		require.Equal(t, "Second", out["passkey"].(map[string]any)["name"])
		// Used once.
		code, out, _ = e.post(t, myPasskeyFinish, map[string]any{"pending": m["pending"], "name": "Third",
			"credential": cred}, unsafeSessionH(tok)...)
		require.Equal(t, http.StatusUnauthorized, code)
		require.Equal(t, "expired", out["error"])
	})
	t.Run("pending of another session", func(t *testing.T) {
		other := e.session(t, alice)
		code, m, body := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(other)...)
		require.Equal(t, http.StatusOK, code, body)
		cred := json.RawMessage(newKey(t, 1).Register(t, optionsOf(t, m)))
		code, out, _ := e.post(t, myPasskeyFinish, map[string]any{"pending": m["pending"], "name": "Other",
			"credential": cred}, unsafeSessionH(tok)...)
		require.Equal(t, http.StatusUnauthorized, code)
		require.Equal(t, "expired", out["error"])
	})
	t.Run("too many", func(t *testing.T) {
		rows, err := e.st.PasskeysOf(context.Background(), alice.ID)
		require.NoError(t, err)
		for i := len(rows); i < store.MaxPasskeys; i++ {
			_, err := e.st.AddPasskey(context.Background(), store.Passkey{UserID: alice.ID,
				CredentialID: []byte(fmt.Sprintf("cred-%d", i)), PublicKey: []byte{1}, AAGUID: make([]byte, 16),
				RPID: "uptight.example.com", Name: fmt.Sprintf("Filler %d", i)}, nil)
			require.NoError(t, err)
		}
		code, m, _ := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(tok)...)
		require.Equal(t, http.StatusConflict, code)
		require.Equal(t, "too_many_passkeys", m["reason"])
	})
}

// TestPasskeyStepUp: adding a passkey needs a recent sign-in at begin only;
// a passkey proves who you are for a step-up.
func TestPasskeyStepUp(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleAdmin)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)

	// No passkey yet: nothing to step up with.
	code, m, _ := e.post(t, passkeyReauthBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "no_passkey", m["reason"])

	// Begin needs the step-up, finish does not.
	code, begin, body := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	e.ageSessions(t, alice)
	a := newKey(t, 1)
	code, m, body = e.post(t, myPasskeyFinish, map[string]any{"pending": begin["pending"], "name": "Key",
		"credential": json.RawMessage(a.Register(t, optionsOf(t, begin)))}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	pkID := m["passkey"].(map[string]any)["id"]
	code, body = e.call(t, http.MethodPost, myPasskeyBegin, "{}", unsafeSessionH(tok)...)
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"reauthenticate","reauth":true}`, body)
	code, body = e.call(t, http.MethodDelete, fmt.Sprintf("/api/v1/me/passkeys/%v", pkID), "", unsafeSessionH(tok)...)
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"reauthenticate","reauth":true}`, body)
	code, body = e.call(t, http.MethodPost, "/api/v1/users", `{"username":"carol","role":"viewer","origin":"native"}`,
		unsafeSessionH(tok)...)
	require.Equal(t, http.StatusForbidden, code, body)

	// The step-up names the passkeys that work, and needs the session that
	// began it.
	code, rb, body := e.post(t, passkeyReauthBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	opts := publicKeyOf(t, rb)
	require.Len(t, opts["allowCredentials"], 1)
	require.Equal(t, "required", opts["userVerification"])
	other := e.session(t, alice)
	code, m, _ = e.post(t, passkeyReauthFinish, map[string]any{"pending": rb["pending"],
		"credential": json.RawMessage(a.Assert(t, optionsOf(t, rb)))}, unsafeSessionH(other)...)
	require.Equal(t, http.StatusUnauthorized, code)
	require.Equal(t, "expired", m["error"])

	// Someone else's passkey does not prove alice.
	e.withPassword(t, "bob", authz.RoleViewer)
	_, bm := e.login(t, "bob", signinPassword, false)
	bobKey := newKey(t, 1)
	e.addPasskey(t, sessionToken(t, bm), bobKey, "Bob's")
	code, rb, _ = e.post(t, passkeyReauthBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code)
	code, m, _ = e.post(t, passkeyReauthFinish, map[string]any{"pending": rb["pending"],
		"credential": json.RawMessage(bobKey.Assert(t, optionsOf(t, rb)))}, unsafeSessionH(tok)...)
	requireRefused(t)(code, m)

	// UV is required here too.
	code, rb, _ = e.post(t, passkeyReauthBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code)
	a.UV = false
	code, m, _ = e.post(t, passkeyReauthFinish, map[string]any{"pending": rb["pending"],
		"credential": json.RawMessage(a.Assert(t, optionsOf(t, rb)))}, unsafeSessionH(tok)...)
	requireRefused(t)(code, m)
	a.UV = true

	code, rb, _ = e.post(t, passkeyReauthBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code)
	code, m, body = e.post(t, passkeyReauthFinish, map[string]any{"pending": rb["pending"],
		"credential": json.RawMessage(a.Assert(t, optionsOf(t, rb)))}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	fresh := sessionToken(t, m)
	require.NotEqual(t, tok, fresh, "step-up rotates the token")
	require.False(t, e.alive(t, tok))
	reauths := e.auditRows(t, auditReauth)
	require.Len(t, reauths, 1)
	d := detailOf(t, reauths[0])
	require.Equal(t, "passkey", d["method"])
	require.Equal(t, pkID, d["passkey_id"])

	// Now user management and the passkey routes work again.
	code, body = e.call(t, http.MethodPost, "/api/v1/users", `{"username":"carol","role":"viewer","origin":"native"}`,
		unsafeSessionH(fresh)...)
	require.Equal(t, http.StatusCreated, code, body)
	code, body = e.call(t, http.MethodPost, myPasskeyBegin, "{}", unsafeSessionH(fresh)...)
	require.Equal(t, http.StatusOK, code, body)
}

// TestPasskeyRemoval: removing a passkey ends the sessions it signed in,
// except the caller's own; an admin can remove anyone's below their role.
func TestPasskeyRemoval(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleEditor)
	_, m := e.login(t, "alice", signinPassword, false)
	pwTok := sessionToken(t, m)
	a, b := newKey(t, 1), newKey(t, 1)
	aID := e.addPasskey(t, pwTok, a, "A")["id"]
	bID := e.addPasskey(t, pwTok, b, "B")["id"]

	signIn := func(k *webauthntest.Authenticator) string {
		code, m := e.passkeyLogin(t, k, false)
		require.Equal(t, http.StatusOK, code, m)
		return sessionToken(t, m)
	}
	s1, s2, s3 := signIn(a), signIn(a), signIn(b)

	// Self-removal from a session that signed in with that passkey keeps
	// that session.
	code, body := e.call(t, http.MethodDelete, fmt.Sprintf("/api/v1/me/passkeys/%v", aID), "", unsafeSessionH(s1)...)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"sessions_revoked":1}`, body)
	require.True(t, e.alive(t, s1))
	require.False(t, e.alive(t, s2))
	require.True(t, e.alive(t, s3))
	require.True(t, e.alive(t, pwTok))
	removed := e.auditRows(t, auditPasskeyRemoved)
	require.Len(t, removed, 1)
	d := detailOf(t, removed[0])
	require.Equal(t, "A", d["name"])
	require.EqualValues(t, 1, d["sessions_revoked"])

	// A removed passkey no longer signs in.
	requireRefused(t)(e.passkeyLogin(t, a, false))
	code, body = e.call(t, http.MethodDelete, fmt.Sprintf("/api/v1/me/passkeys/%v", aID), "", unsafeSessionH(s1)...)
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, "no_passkey", jsonOf(t, body)["reason"])

	// An admin removes alice's other passkey; its session ends.
	root := e.withPassword(t, "root", authz.RoleAdmin)
	rootTok := e.session(t, root)
	code, body = e.call(t, http.MethodGet, "/api/v1/users", "", sessionH(rootTok)...)
	require.Equal(t, http.StatusOK, code, body)
	var list usersResponse
	require.NoError(t, json.Unmarshal([]byte(body), &list))
	for _, it := range list.Items {
		if it.Username == "alice" {
			require.Equal(t, 1, it.Passkeys)
		}
	}
	code, body = e.call(t, http.MethodGet, fmt.Sprintf("/api/v1/users/%d", alice.ID), "", sessionH(rootTok)...)
	require.Equal(t, http.StatusOK, code, body)
	detail := jsonOf(t, body)["passkeys"].([]any)
	require.Len(t, detail, 1)
	require.Equal(t, "B", detail[0].(map[string]any)["name"])

	// Someone else's passkey id is not yours to remove.
	code, _ = e.call(t, http.MethodDelete, fmt.Sprintf("/api/v1/me/passkeys/%v", bID), "", unsafeSessionH(rootTok)...)
	require.Equal(t, http.StatusNotFound, code)

	e.ageSessions(t, root)
	adminRemove := fmt.Sprintf("/api/v1/users/%d/passkeys/%v", alice.ID, bID)
	code, body = e.call(t, http.MethodDelete, adminRemove, "", unsafeSessionH(rootTok)...)
	require.Equal(t, http.StatusForbidden, code)
	require.JSONEq(t, `{"error":"reauthenticate","reauth":true}`, body)
	rootTok = e.session(t, root)
	code, body = e.call(t, http.MethodDelete, adminRemove, "", unsafeSessionH(rootTok)...)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"sessions_revoked":1}`, body)
	require.False(t, e.alive(t, s3))
	removed = e.auditRows(t, auditPasskeyRemoved)
	require.Equal(t, "root", removed[0].Actor)
	require.Equal(t, "alice", removed[0].Target)

	// An admin removing their own passkey through the admin route keeps
	// their session.
	k := newKey(t, 1)
	kID := e.addPasskey(t, rootTok, k, "Root key")["id"]
	own := signIn(k)
	code, body = e.call(t, http.MethodDelete, fmt.Sprintf("/api/v1/users/%d/passkeys/%v", root.ID, kID), "",
		unsafeSessionH(own)...)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"sessions_revoked":0}`, body)
	require.True(t, e.alive(t, own))

	// A viewer cannot remove anyone's passkey.
	viewer := e.withPassword(t, "val", authz.RoleViewer)
	code, _ = e.call(t, http.MethodDelete, fmt.Sprintf("/api/v1/users/%d/passkeys/1", root.ID), "",
		unsafeSessionH(e.session(t, viewer))...)
	require.Equal(t, http.StatusForbidden, code)
}

// TestPasskeyRename covers PATCH /api/v1/me/passkeys/{id}.
func TestPasskeyRename(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)
	id := e.addPasskey(t, tok, newKey(t, 1), "One")["id"]
	e.addPasskey(t, tok, newKey(t, 1), "Two")
	path := fmt.Sprintf("/api/v1/me/passkeys/%v", id)

	code, body := e.call(t, http.MethodPatch, path, `{"name":"Work laptop"}`, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "Work laptop", jsonOf(t, body)["passkey"].(map[string]any)["name"])
	renamed := e.auditRows(t, auditPasskeyRenamed)
	require.Len(t, renamed, 1)
	require.Equal(t, "One", detailOf(t, renamed[0])["from"])

	code, body = e.call(t, http.MethodPatch, path, `{"name":"two"}`, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "name_taken", jsonOf(t, body)["reason"])
	code, body = e.call(t, http.MethodPatch, path, `{"name":""}`, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusBadRequest, code)
	require.Equal(t, "invalid_name", jsonOf(t, body)["reason"])
	code, body = e.call(t, http.MethodPatch, "/api/v1/me/passkeys/999999", `{"name":"x"}`, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusNotFound, code)
	require.Equal(t, "no_passkey", jsonOf(t, body)["reason"])
}

// TestPasskeyOtherAddress: a passkey registered for another public_url host
// is marked unusable, refused, and counted in a startup warning.
func TestPasskeyOtherAddress(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleViewer)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)
	a := newKey(t, 1)
	e.addPasskey(t, tok, a, "Key")
	_, err := e.st.Pool().Exec(context.Background(), `UPDATE user_passkeys SET rp_id = 'old.example.com'
		WHERE user_id = $1`, alice.ID)
	require.NoError(t, err)

	view := e.credentials(t, tok)["passkeys"].([]any)[0].(map[string]any)
	require.Equal(t, false, view["usable"])
	require.Equal(t, "old.example.com", view["rp_id"])
	requireRefused(t)(e.passkeyLogin(t, a, false))
	code, m, _ := e.post(t, passkeyReauthBegin, map[string]any{}, unsafeSessionH(tok)...)
	require.Equal(t, http.StatusConflict, code)
	require.Equal(t, "no_passkey", m["reason"])

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	e.s.logAuthWarnings(context.Background())
	require.Contains(t, buf.String(), "1 passkeys were registered for another address")
	require.Contains(t, buf.String(), "uptight.example.com")

	buf.Reset()
	e.s.sc.PublicURL = "https://10.0.0.5"
	e.s.logAuthWarnings(context.Background())
	require.Contains(t, buf.String(), "passkeys are off: public_url's host is an IP address")

	buf.Reset()
	e.s.sc.Auth.Mode = config.AuthModeHeader
	e.s.logAuthWarnings(context.Background())
	require.NotContains(t, buf.String(), "passkeys")
}

// TestPasskeyOneCeremonyPerUser: starting registration again replaces the
// user's earlier ceremony, so one signed-in user cannot fill auth_pending.
func TestPasskeyOneCeremonyPerUser(t *testing.T) {
	e := newPasskeyEnv(t, nil)
	alice := e.withPassword(t, "alice", authz.RoleEditor)
	_, m := e.login(t, "alice", signinPassword, false)
	tok := sessionToken(t, m)
	var first string
	for i := 0; i < 5; i++ {
		code, m, body := e.post(t, myPasskeyBegin, map[string]any{}, unsafeSessionH(tok)...)
		require.Equal(t, http.StatusOK, code, body)
		if i == 0 {
			first = m["pending"].(string)
		}
	}
	var n int
	require.NoError(t, e.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM auth_pending WHERE user_id = $1 AND kind = $2`, alice.ID, store.PendingPasskeyRegister).Scan(&n))
	require.Equal(t, 1, n)
	_, err := e.st.TakePending(context.Background(), auth.HashToken(first), store.PendingPasskeyRegister)
	require.ErrorIs(t, err, store.ErrPendingNotFound, "the first ceremony is gone")
}
