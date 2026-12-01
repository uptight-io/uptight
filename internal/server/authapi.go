package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/webauthn"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/auth/password"
	"uptight.io/uptight/internal/auth/totp"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// Local sign-in (section 3.4 of the sign-in design; the bodies are in
// docs/drafts/auth-api.md). uptight-web calls these routes with the relay
// token and keeps the tokens they return in cookies. Central never faces a
// browser.

const (
	// mfaTTL is how long a correct password waits for its second factor,
	// and mfaAttempts how many codes it may try.
	mfaTTL      = 5 * time.Minute
	mfaAttempts = 5
	// enrollTTL is how long the enrol-only state of an admin without TOTP
	// lasts.
	enrollTTL = 10 * time.Minute
	// ipAttempts password and code attempts per ipWindow and client IP,
	// counted in memory on the leader (a failover resets them).
	ipAttempts = 30
	ipWindow   = 10 * time.Minute
	// breakGlassMaxAge caps the session a break-glass link creates.
	breakGlassMaxAge = time.Hour
	// maxLoginBody caps the sign-in request bodies.
	maxLoginBody = 4 << 10
	// totpIssuer names Uptight in authenticator apps.
	totpIssuer = "Uptight"
)

// Session methods (sessions.method).
const (
	methodPassword   = "password"
	methodPasswordMF = "password+totp"
	methodSetup      = "link:setup"
	methodReset      = "link:reset"
	methodBreakGlass = "link:break_glass"
	methodPasskey    = "passkey"
)

// The audit actions of sign-in.
const (
	auditLogin            = "auth.login"
	auditLoginFailed      = "auth.login_failed"
	auditLockout          = "auth.lockout"
	auditLogout           = "auth.logout"
	auditReauth           = "auth.reauth"
	auditBreakGlassUsed   = "auth.break_glass_used"
	auditSetupCompleted   = "auth.setup_completed"
	auditPasswordChanged  = "auth.password_changed"
	auditPasswordReset    = "auth.password_reset_link"
	auditSetupLinkCreated = "auth.setup_link_created"
	auditTOTPEnrolled     = "auth.totp_enrolled"
	auditTOTPRemoved      = "auth.totp_removed"
	auditRecoveryUsed     = "auth.recovery_code_used"
	auditRecoveryRenewed  = "auth.recovery_codes_renewed"
	auditUnlock           = "user.unlock"

	auditPasskeyAdded        = "auth.passkey_added"
	auditPasskeyRenamed      = "auth.passkey_renamed"
	auditPasskeyRemoved      = "auth.passkey_removed"
	auditPasskeyCloneWarning = "auth.passkey_clone_warning"
)

// signin holds what local sign-in needs across requests: the password
// hasher (at most 2 hashes at once), the sealer of TOTP seeds (nil without
// auth.secret_key), the per-IP attempt limit and the WebAuthn relying
// party of passkeys.
type signin struct {
	hasher  *password.Hasher
	sealer  *auth.Sealer
	ip      *auth.Limiter
	failLog *auth.Limiter // one auth.login_failed row per username and IP a minute
	// rp is nil when passkeys are not available, and rpOff then says
	// why. rpID is public_url's host whenever it can be one, so the views
	// can tell which passkeys still work.
	rp          *webauthn.WebAuthn
	rpID, rpOff string
	passkeyLog  *auth.Limiter // one log line of a refused passkey per IP a minute
}

// signin returns the server's sign-in state, built on first use.
func (s *Server) signin() *signin {
	s.signinOnce.Do(func() {
		si := &signin{hasher: password.Default(), ip: auth.NewLimiter(ipAttempts, ipWindow),
			failLog: auth.NewLimiter(1, time.Minute), passkeyLog: auth.NewLimiter(1, time.Minute)}
		si.rp, si.rpID, si.rpOff = newRelyingParty(s.sc)
		cur, prev, err := s.sc.Auth.Keys()
		if err == nil && cur != nil {
			si.sealer, err = auth.NewSealer(cur, prev...)
		}
		if err != nil {
			slog.Error("auth.secret_key cannot be used; two-factor sign-in is off", "error", err)
		}
		s.signinState = si
	})
	return s.signinState
}

// signinRoutes registers the local sign-in routes and the admin actions on
// users' credentials.
func (s *Server) signinRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/auth/config", s.handleAuthConfig)
	api.HandleFunc("POST /api/v1/auth/password", s.handleAuthPassword)
	api.HandleFunc("POST /api/v1/auth/totp", s.handleAuthTOTP)
	api.HandleFunc("POST /api/v1/auth/setup", s.handleAuthSetup)
	api.HandleFunc("POST /api/v1/auth/link", s.handleAuthLink)
	api.HandleFunc("POST /api/v1/auth/logout", s.handleAuthLogout)
	api.HandleFunc("POST /api/v1/auth/reauth", s.handleAuthReauth)
	api.HandleFunc("GET /api/v1/me/credentials", s.handleMyCredentials)
	api.HandleFunc("POST /api/v1/me/password", s.handleMyPassword)
	api.HandleFunc("POST /api/v1/me/totp", s.handleMyTOTPBegin)
	api.HandleFunc("POST /api/v1/me/totp/confirm", s.handleMyTOTPConfirm)
	api.HandleFunc("DELETE /api/v1/me/totp", s.handleMyTOTPRemove)
	api.HandleFunc("POST /api/v1/me/totp/recovery-codes", s.handleMyRecoveryCodes)
	api.HandleFunc("POST /api/v1/users/{id}/setup-link", s.handleUserSetupLink)
	api.HandleFunc("DELETE /api/v1/users/{id}/totp", s.handleUserTOTPRemove)
	api.HandleFunc("POST /api/v1/users/{id}/unlock", s.handleUserUnlock)
}

// ---- answers ----

// sessionOut is the session part of a sign-in answer.
type sessionOut struct {
	Token  string `json:"token"`
	MaxAge int64  `json:"max_age"`
	Device bool   `json:"device"`
	Method string `json:"method"`
}

// signedIn is the answer that signs someone in.
type signedIn struct {
	Result            string     `json:"result"`
	Session           sessionOut `json:"session"`
	User              signinUser `json:"user"`
	RecoveryCodes     []string   `json:"recovery_codes,omitempty"`
	RecoveryCodesLeft *int       `json:"recovery_codes_left,omitempty"`
}

type signinUser struct {
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name"`
	Role        authz.Role `json:"role"`
}

// pendingOut is the answer of a correct first factor that needs more.
type pendingOut struct {
	Result  string `json:"result"` // totp or enroll
	Pending string `json:"pending"`
	MaxAge  int64  `json:"max_age"`
}

// enrollOut is a started TOTP enrolment: the seed for manual entry, the
// otpauth URI and its QR code as a data: PNG.
type enrollOut struct {
	Result string `json:"result,omitempty"`
	Secret string `json:"secret"`
	URI    string `json:"uri"`
	QR     string `json:"qr"`
}

func invalidCredentials(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_credentials"})
}

func rateLimited(w http.ResponseWriter, retry time.Duration) {
	secs := int64(math.Ceil(retry.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
	writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate_limited", "retry_after": secs})
}

// decodeLogin decodes a sign-in body of at most maxLoginBody bytes.
func decodeLogin(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxLoginBody)).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("malformed request"))
		return false
	}
	return true
}

// clientUA is the browser's User-Agent that uptight-web forwards.
func clientUA(r *http.Request) string {
	ua := strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, r.Header.Get(headerClientUA))
	for len(ua) > 512 {
		_, size := utf8.DecodeLastRuneInString(ua)
		ua = ua[:len(ua)-size]
	}
	return ua
}

// ---- policy ----

// totpRequired reports whether auth.local.require_totp covers u.
func (s *Server) totpRequired(u store.User) bool {
	switch s.sc.Auth.Local.RequireTOTP {
	case "all":
		return true
	case "none":
		return false
	}
	return u.Role == authz.RoleAdmin
}

// passwordPolicy is the configured password policy.
func (s *Server) passwordPolicy() password.Policy {
	return password.Policy{MinLength: s.sc.Auth.Local.PasswordMinLength}
}

// lockout is the per-account password lockout.
func (s *Server) lockout() store.Lockout {
	l := s.sc.Auth.Local.Lockout
	return store.Lockout{Max: l.Attempts, Window: l.Window.Duration, Lock: l.Duration.Duration}
}

// localUser reports whether u may sign in with a password at all: an
// active native person.
func localUser(u store.User) bool {
	return u.Status == store.StatusActive && u.Origin == store.OriginNative && u.Kind == store.KindPerson
}

// allowIP counts one attempt from the client and reports whether it may go
// on; on false the request has been answered 429.
func (s *Server) allowIP(w http.ResponseWriter, r *http.Request) bool {
	p, _ := authz.From(r.Context())
	ok, retry := s.signin().ip.Allow("ip\x00" + ipKey(p.ClientIP))
	if !ok {
		rateLimited(w, retry)
	}
	return ok
}

// ipKey is the rate-limit key of a client address: the address itself for
// IPv4, its /64 for IPv6, since one host commonly holds a whole /64.
func ipKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	pfx, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return pfx.String()
}

// ---- sessions ----

// newSession creates a session for u and returns its answer. A device
// session is created only when deviceOK (the user proved a second factor)
// and the config offers them. A break-glass session lasts at most
// breakGlassMaxAge.
func (s *Server) newSession(ctx context.Context, r *http.Request, u store.User, method string, device bool) (sessionOut, error) {
	return s.newSessionWith(ctx, r, u, method, device, store.Passkey{})
}

// newSessionWith is newSession for a sign-in with passkey pk (ID 0 for
// none): the session remembers the passkey, so removing it ends the
// session, and the audit names it.
func (s *Server) newSessionWith(ctx context.Context, r *http.Request, u store.User, method string, device bool, pk store.Passkey) (sessionOut, error) {
	sc := s.sc.Auth.Session
	idle, absolute := sc.IdleTimeout.Duration, sc.AbsoluteTimeout.Duration
	device = device && sc.DeviceSessions() && method != methodBreakGlass
	if device {
		idle, absolute = sc.DeviceIdle(), sc.DeviceAbsolute()
	}
	if method == methodBreakGlass {
		absolute = min(absolute, breakGlassMaxAge)
		idle = min(idle, breakGlassMaxAge)
	}
	p, _ := authz.From(ctx)
	tok := auth.NewToken()
	sess, err := s.st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken(tok), UserID: u.ID, Method: method,
		Device: device, Idle: idle, Absolute: absolute, IP: p.ClientIP, UserAgent: clientUA(r), PasskeyID: pk.ID})
	if err != nil {
		return sessionOut{}, err
	}
	if err := s.st.RecordLogin(ctx, u.ID); err != nil {
		slog.Error("record login", "user", u.Username, "error", err)
	}
	detail := map[string]any{"method": method, "ip": p.ClientIP, "ua": clientUA(r), "device": device}
	if pk.ID != 0 {
		detail["passkey_id"], detail["passkey"] = pk.ID, pk.Name
	}
	s.recordAuth(ctx, r, u, auditLogin, detail)
	slog.Info("signed in", "user", u.Username, "method", method, "device", device, "ip", p.ClientIP)
	return sessionAnswer(tok, sess), nil
}

// sessionAnswer is the session part of an answer for sess and its token.
func sessionAnswer(tok string, sess store.Session) sessionOut {
	return sessionOut{Token: tok, MaxAge: max(int64(time.Until(sess.ExpiresAt).Seconds()), 1), Device: sess.Device,
		Method: sess.Method}
}

func userOut(u store.User) signinUser {
	return signinUser{Username: u.Username, DisplayName: u.DisplayName, Role: u.Role}
}

// signIn creates the session and answers 200.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request, u store.User, method string, device bool, out signedIn) {
	s.signInWith(w, r, u, method, device, store.Passkey{}, out)
}

// signInWith is signIn for a sign-in with passkey pk (ID 0 for none).
func (s *Server) signInWith(w http.ResponseWriter, r *http.Request, u store.User, method string, device bool, pk store.Passkey, out signedIn) {
	sess, err := s.newSessionWith(r.Context(), r, u, method, device, pk)
	if errors.Is(err, store.ErrUserDisabled) {
		invalidCredentials(w)
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	out.Result, out.Session, out.User = "session", sess, userOut(u)
	writeJSON(w, http.StatusOK, out)
}

// rotate gives the request's session a new token (after a credential
// change or a step-up) and answers 200 with it.
func (s *Server) rotate(w http.ResponseWriter, r *http.Request, p authz.Principal, u store.User, stepUp bool, out signedIn) {
	tok := auth.NewToken()
	sess, err := s.st.RotateSession(r.Context(), p.SessionID, auth.HashToken(tok), stepUp)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	out.Result, out.Session, out.User = "session", sessionAnswer(tok, sess), userOut(u)
	writeJSON(w, http.StatusOK, out)
}

// afterFirstFactor answers a correct password or setup link: a session, or
// a pending second step when the user has TOTP (totp) or the policy needs
// one they lack (enroll). No session exists before the second factor.
func (s *Server) afterFirstFactor(w http.ResponseWriter, r *http.Request, u store.User, method string, device bool) {
	ctx := r.Context()
	t, err := s.st.TOTPOf(ctx, u.ID)
	if err != nil && !errors.Is(err, store.ErrNoCredential) {
		writeUserError(w, r, err)
		return
	}
	kind, ttl := "", time.Duration(0)
	switch {
	case err == nil && t.Confirmed():
		kind, ttl = store.PendingMFA, mfaTTL
	case s.totpRequired(u):
		kind, ttl = store.PendingEnroll, enrollTTL
	}
	if kind == "" {
		// A password alone never gets a device session.
		s.signIn(w, r, u, method, false, signedIn{})
		return
	}
	if s.signin().sealer == nil {
		slog.Error("two-factor sign-in needs auth.secret_key", "user", u.Username)
		writeJSON(w, http.StatusServiceUnavailable, errorBody("two-factor sign-in is not configured (auth.secret_key)"))
		return
	}
	tok := auth.NewToken()
	// Provider holds the first factor's method, so the session names it.
	if _, err := s.st.CreatePending(ctx, store.Pending{TokenHash: auth.HashToken(tok), Kind: kind, Provider: method,
		Device: device, UserID: u.ID}, ttl); err != nil {
		if errors.Is(err, store.ErrTooManyPending) {
			rateLimited(w, time.Minute)
			return
		}
		writeUserError(w, r, err)
		return
	}
	result := "totp"
	if kind == store.PendingEnroll {
		result = "enroll"
	}
	writeJSON(w, http.StatusOK, pendingOut{Result: result, Pending: tok, MaxAge: int64(ttl / time.Second)})
}

// ---- GET /api/v1/auth/config ----

// authConfigOut is what uptight-web runs by: central decides the mode,
// public_url and the header settings (web/src/centralconfig.js).
type authConfigOut struct {
	Mode           string           `json:"mode"`
	PublicURL      string           `json:"public_url"`
	PublicOrigin   string           `json:"public_origin"`
	Transport      string           `json:"transport"`
	Header         *headerConfigOut `json:"header"`
	Local          localConfigOut   `json:"local"`
	DeviceSessions bool             `json:"device_sessions"`
	Providers      []string         `json:"providers"`
	Admins         bool             `json:"admins"`
	FirstAdminLink bool             `json:"first_admin_link"`
}

// headerConfigOut is auth.header's settings for uptight-web. It is present
// only while header users are accepted: header mode, or native mode with
// auth.header.enabled (combined mode).
type headerConfigOut struct {
	IdentityHeader string   `json:"identity_header"`
	GroupsHeader   string   `json:"groups_header"`
	DefaultUser    string   `json:"default_user"`
	ProxyAddrs     []string `json:"proxy_addrs"`
}

type localConfigOut struct {
	Enabled           bool   `json:"enabled"`
	PasswordMinLength int    `json:"password_min_length"`
	RequireTOTP       string `json:"require_totp"`
	// Passkeys: native mode, auth.local.passkeys and a public_url that
	// passkeys work with (config.PasskeyRP).
	Passkeys bool `json:"passkeys"`
}

func (s *Server) handleAuthConfig(w http.ResponseWriter, r *http.Request) {
	a := s.sc.Auth
	mode := a.Mode
	if mode == "" {
		mode = "header"
	}
	admins, err := s.st.HasUsableAdmin(r.Context(), a.HeaderAllowed())
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	out := authConfigOut{Mode: mode, PublicURL: s.sc.PublicURL, PublicOrigin: s.sc.PublicOrigin(),
		Transport: s.sc.PublicTransport(), Providers: []string{}, Admins: admins, FirstAdminLink: firstAdminLink(a),
		DeviceSessions: a.Session.DeviceSessions() && s.signin().sealer != nil,
		Local: localConfigOut{Enabled: a.Local.On(), PasswordMinLength: s.passwordPolicy().Min(),
			RequireTOTP: a.Local.RequireTOTP, Passkeys: s.passkeysAvailable()}}
	if a.HeaderAllowed() {
		h := a.Header
		out.Header = &headerConfigOut{IdentityHeader: h.IdentityHeader, GroupsHeader: h.GroupsHeader,
			DefaultUser: h.DefaultUser, ProxyAddrs: append([]string{}, h.ProxyAddrs...)}
		if out.Header.IdentityHeader == "" { // a config built in Go
			out.Header.IdentityHeader = config.DefaultIdentityHeader
		}
		if out.Header.DefaultUser == "" {
			out.Header.DefaultUser = "web"
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- POST /api/v1/auth/password ----

type passwordLogin struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Device   bool   `json:"device"`
}

func (s *Server) handleAuthPassword(w http.ResponseWriter, r *http.Request) {
	if s.localDisabled(w) {
		return
	}
	var req passwordLogin
	if !decodeLogin(w, r, &req) || !s.allowIP(w, r) {
		return
	}
	u, ok := s.checkPassword(w, r, req.Username, req.Password)
	if !ok {
		return
	}
	s.afterFirstFactor(w, r, u, methodPassword, req.Device)
}

// checkPassword verifies a username and password with the lockout and
// one answer for every failure. On false the request has been answered.
func (s *Server) checkPassword(w http.ResponseWriter, r *http.Request, username, pw string) (store.User, bool) {
	ctx := r.Context()
	si := s.signin()
	if len(pw) > password.MaxBytes {
		invalidCredentials(w)
		return store.User{}, false
	}
	name := strings.ToLower(strings.TrimSpace(username))
	u, err := s.st.UserByUsername(ctx, name)
	if err != nil && !errors.Is(err, store.ErrUserNotFound) {
		writeUserError(w, r, err)
		return store.User{}, false
	}
	var stored store.Password
	if err == nil && localUser(u) {
		stored, err = s.st.PasswordOf(ctx, u.ID)
		if err != nil && !errors.Is(err, store.ErrNoCredential) {
			writeUserError(w, r, err)
			return store.User{}, false
		}
	}
	reason := ""
	switch {
	case u.ID == 0:
		reason = "unknown_user"
	case !localUser(u):
		reason = "not_local"
		if u.Status != store.StatusActive {
			reason = u.Status
		}
	case stored.Hash == "":
		reason = "no_password"
	case u.Locked:
		reason = "locked"
	}
	if reason != "" {
		// The same cost as a wrong password, so the answer reveals nothing.
		if err := si.hasher.Dummy(ctx, pw); errors.Is(err, password.ErrBusy) {
			rateLimited(w, time.Second)
			return store.User{}, false
		}
		s.loginFailed(ctx, r, u, name, reason)
		invalidCredentials(w)
		return store.User{}, false
	}
	ok, rehash, err := si.hasher.Verify(ctx, pw, stored.Hash)
	if errors.Is(err, password.ErrBusy) {
		rateLimited(w, time.Second)
		return store.User{}, false
	}
	if err != nil {
		slog.Error("verify password", "user", u.Username, "error", err)
		invalidCredentials(w)
		return store.User{}, false
	}
	if !ok {
		s.passwordFailed(ctx, r, u)
		invalidCredentials(w)
		return store.User{}, false
	}
	if rehash {
		if h, err := si.hasher.Hash(ctx, pw); err == nil {
			if _, err := s.st.RehashPassword(ctx, u.ID, stored.Hash, h); err != nil {
				slog.Error("rehash password", "user", u.Username, "error", err)
			}
		}
	}
	return u, true
}

// passwordFailed counts a wrong password toward u's lockout.
func (s *Server) passwordFailed(ctx context.Context, r *http.Request, u store.User) {
	locked, newly, until, err := s.st.RecordLoginFailure(ctx, u.ID, s.lockout())
	if err != nil {
		slog.Error("record login failure", "user", u.Username, "error", err)
	}
	s.loginFailed(ctx, r, u, u.Username, "wrong_password")
	if locked && newly {
		p, _ := authz.From(ctx)
		slog.Warn("account locked after failed sign-ins", "user", u.Username, "until", until, "ip", p.ClientIP)
		s.recordAuth(ctx, r, u, auditLockout, map[string]any{"until": until, "ip": p.ClientIP})
	}
}

// loginFailed logs and audits a failed sign-in, at most once a minute per
// username and client IP. An unknown username is never written out: people
// type passwords into that field.
func (s *Server) loginFailed(ctx context.Context, r *http.Request, u store.User, name, reason string) {
	p, _ := authz.From(ctx)
	if ok, _ := s.signin().failLog.Allow(name + "\x00" + p.ClientIP); !ok {
		return
	}
	shown := name
	if u.ID == 0 {
		shown = "unknown_user"
	}
	slog.Info("sign-in failed", "user", shown, "reason", reason, "ip", p.ClientIP)
	e := store.AuditEntry{At: time.Now(), Actor: shown, Action: auditLoginFailed, Auth: p.Auth(),
		Detail: jsonDetail(map[string]any{"reason": reason, "ip": p.ClientIP, "ua": clientUA(r)})}
	if u.ID != 0 {
		e.TargetKind, e.Target, e.ActorUserID = "user", u.Username, u.ID
	}
	if err := s.st.RecordAudit(context.WithoutCancel(ctx), e); err != nil {
		slog.Error("record audit", "action", auditLoginFailed, "error", err)
	}
}

// recordAuth writes an audit row of a sign-in event of u.
func (s *Server) recordAuth(ctx context.Context, r *http.Request, u store.User, action string, detail map[string]any) {
	p, _ := authz.From(ctx)
	e := store.AuditEntry{At: time.Now(), Actor: u.Username, ActorUserID: u.ID, Action: action, Auth: p.Auth(),
		TargetKind: "user", Target: u.Username, Detail: jsonDetail(detail)}
	if p.Kind == authz.KindRelay {
		// The user acts, through the web; the relay token alone is no actor.
		e.Auth = authz.KindSession
	}
	if err := s.st.RecordAudit(context.WithoutCancel(ctx), e); err != nil {
		slog.Error("record audit", "action", action, "error", err)
	}
}

// ---- POST /api/v1/auth/totp ----

type totpLogin struct {
	Pending string `json:"pending"`
	Code    string `json:"code"`
}

func (s *Server) handleAuthTOTP(w http.ResponseWriter, r *http.Request) {
	var req totpLogin
	if !decodeLogin(w, r, &req) {
		return
	}
	ctx := r.Context()
	h := auth.HashToken(strings.TrimSpace(req.Pending))
	if strings.TrimSpace(req.Code) == "" {
		s.enrollBegin(w, r, h)
		return
	}
	if !s.allowIP(w, r) {
		return
	}
	pend, err := s.st.AttemptPending(ctx, h, store.PendingMFA, mfaAttempts)
	if errors.Is(err, store.ErrPendingNotFound) {
		pend, err = s.st.AttemptPending(ctx, h, store.PendingEnroll, mfaAttempts)
	}
	if errors.Is(err, store.ErrPendingNotFound) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	u, err := s.st.UserByID(ctx, pend.UserID)
	// A lock set after this step began (by wrong codes on other sign-ins)
	// ends it: a correct code must not sign in a locked account.
	if err != nil || !localUser(u) || u.Locked {
		_, _ = s.st.TakePending(ctx, h, pend.Kind)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
		return
	}
	if pend.Kind == store.PendingEnroll {
		s.enrollConfirm(w, r, u, pend, h, req.Code)
		return
	}
	ok, left, err := s.secondFactor(ctx, r, u, req.Code)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if !ok {
		if s.codeFailed(ctx, r, u) {
			// The account is now locked: this sign-in is over.
			_, _ = s.st.TakePending(ctx, h, store.PendingMFA)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_code",
			"attempts_left": max(mfaAttempts-pend.Attempts, 0)})
		return
	}
	if _, err := s.st.TakePending(ctx, h, store.PendingMFA); err != nil {
		// Another request used this step first.
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
		return
	}
	method := methodPasswordMF
	if pend.Provider != "" && pend.Provider != methodPassword {
		method = pend.Provider + "+totp"
	}
	s.signIn(w, r, u, method, pend.Device, signedIn{RecoveryCodesLeft: left})
}

// secondFactor checks a TOTP code or, for anything that is not six digits,
// a recovery code. left is set when a recovery code was used.
func (s *Server) secondFactor(ctx context.Context, r *http.Request, u store.User, code string) (ok bool, left *int, err error) {
	if c := totp.Normalize(code); len(c) == totp.Digits && strings.Trim(c, "0123456789") == "" {
		t, err := s.st.TOTPOf(ctx, u.ID)
		if errors.Is(err, store.ErrNoCredential) || (err == nil && !t.Confirmed()) {
			return false, nil, nil
		}
		if err != nil {
			return false, nil, err
		}
		secret, ok := s.openSeed(u, t.SecretEnc)
		if !ok {
			return false, nil, nil
		}
		step, ok := totp.Verify(secret, c, time.Now(), t.LastStep)
		if !ok {
			return false, nil, nil
		}
		// A replayed code loses the race for the step.
		ok, err = s.st.UseTOTPStep(ctx, u.ID, step)
		return ok, nil, err
	}
	used, err := s.st.UseRecoveryCode(ctx, u.ID, auth.HashRecoveryCode(code))
	if err != nil || !used {
		return false, nil, err
	}
	n, err := s.st.RecoveryCodesLeft(ctx, u.ID)
	if err != nil {
		return false, nil, err
	}
	s.recordAuth(ctx, r, u, auditRecoveryUsed, map[string]any{"left": n})
	return true, &n, nil
}

// openSeed opens u's sealed TOTP seed, resealing it under the current key
// when a previous key sealed it.
func (s *Server) openSeed(u store.User, sealed []byte) ([]byte, bool) {
	si := s.signin()
	if si.sealer == nil {
		return nil, false
	}
	secret, _, err := si.sealer.Open(sealed, auth.SealAD("totp", u.ID))
	if err != nil {
		slog.Error("open TOTP seed: was auth.secret_key changed without previous_secret_keys? "+
			"Reset the user's two-factor: uptight users totp-reset "+u.Username, "error", err)
		return nil, false
	}
	return secret, true
}

// startEnrollment stores a new unconfirmed seed for u and returns it for
// the authenticator app. With reuse, an unconfirmed seed u already has is
// shown again instead, so reloading the enrolment page (or another site
// linking to it) never invalidates a code the person already scanned.
func (s *Server) startEnrollment(ctx context.Context, u store.User, reuse bool) (enrollOut, error) {
	si := s.signin()
	if si.sealer == nil {
		return enrollOut{}, errNoSecretKey
	}
	var secret []byte
	if reuse {
		if t, err := s.st.TOTPOf(ctx, u.ID); err == nil && !t.Confirmed() {
			secret, _ = s.openSeed(u, t.SecretEnc)
		} else if err != nil && !errors.Is(err, store.ErrNoCredential) {
			return enrollOut{}, err
		}
	}
	if secret == nil {
		secret = totp.NewSecret()
		if err := s.st.BeginTOTP(ctx, u.ID, si.sealer.Seal(secret, auth.SealAD("totp", u.ID))); err != nil {
			return enrollOut{}, err
		}
	}
	uri := totp.URI(s.totpIssuer(), u.Username, secret)
	qr, err := auth.QRDataURL(uri)
	if err != nil {
		return enrollOut{}, err
	}
	return enrollOut{Secret: totp.EncodeSecret(secret), URI: uri, QR: qr}, nil
}

var errNoSecretKey = errors.New("two-factor sign-in needs auth.secret_key")

// totpIssuer names this Uptight in authenticator apps: "Uptight
// (host)" when public_url is set, so two installs stay apart.
func (s *Server) totpIssuer() string {
	if u, err := url.Parse(s.sc.PublicURL); err == nil && u.Hostname() != "" {
		return totpIssuer + " (" + u.Hostname() + ")"
	}
	return totpIssuer
}

// enrollBegin starts the enrolment of an enrol-only pending row (no code
// in the request).
func (s *Server) enrollBegin(w http.ResponseWriter, r *http.Request, h []byte) {
	ctx := r.Context()
	pend, err := s.st.PeekPending(ctx, h, store.PendingEnroll)
	if errors.Is(err, store.ErrPendingNotFound) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	u, err := s.st.UserByID(ctx, pend.UserID)
	if err != nil || !localUser(u) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
		return
	}
	s.writeEnrollment(w, r, u, true)
}

// writeEnrollment starts u's enrolment (see startEnrollment for reuse) and
// answers it.
func (s *Server) writeEnrollment(w http.ResponseWriter, r *http.Request, u store.User, reuse bool) {
	out, err := s.startEnrollment(r.Context(), u, reuse)
	switch {
	case errors.Is(err, store.ErrTOTPConfirmed):
		writeJSON(w, http.StatusConflict, refusal("two-factor is already set up; remove it first", "totp_enrolled"))
		return
	case errors.Is(err, errNoSecretKey):
		writeJSON(w, http.StatusServiceUnavailable, errorBody(err.Error()))
		return
	case err != nil:
		writeUserError(w, r, err)
		return
	}
	out.Result = "enroll"
	writeJSON(w, http.StatusOK, out)
}

// confirmEnrollment checks the first code of u's unconfirmed seed and
// finishes the enrolment with new recovery codes, ending u's sessions but
// keepSession. ok is false for a wrong code.
func (s *Server) confirmEnrollment(ctx context.Context, r *http.Request, u store.User, code string, keepSession int64) (codes []string, ok bool, err error) {
	t, err := s.st.TOTPOf(ctx, u.ID)
	if errors.Is(err, store.ErrNoCredential) || (err == nil && t.Confirmed()) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	secret, sok := s.openSeed(u, t.SecretEnc)
	if !sok {
		return nil, false, nil
	}
	step, vok := totp.Verify(secret, code, time.Now(), 0)
	if !vok {
		return nil, false, nil
	}
	codes = auth.NewRecoveryCodes(auth.RecoveryCodeCount)
	hashes := make([][]byte, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(c)
	}
	p, _ := authz.From(ctx)
	a := &store.AuditEntry{At: time.Now(), Actor: u.Username, ActorUserID: u.ID, Action: auditTOTPEnrolled,
		Auth: authz.KindSession, TargetKind: "user", Target: u.Username}
	if p.Kind == authz.KindSession {
		a.Auth = p.Auth()
	}
	if err := s.st.ConfirmTOTP(ctx, u.ID, step, hashes, keepSession, a); err != nil {
		if errors.Is(err, store.ErrNoCredential) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return codes, true, nil
}

// enrollConfirm finishes the enrolment of an enrol-only pending row with
// its first code and signs the user in.
func (s *Server) enrollConfirm(w http.ResponseWriter, r *http.Request, u store.User, pend store.Pending, h []byte, code string) {
	ctx := r.Context()
	codes, ok, err := s.confirmEnrollment(ctx, r, u, code, 0)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_code",
			"attempts_left": max(mfaAttempts-pend.Attempts, 0)})
		return
	}
	if _, err := s.st.TakePending(ctx, h, store.PendingEnroll); err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
		return
	}
	method := methodPasswordMF
	if pend.Provider != "" && pend.Provider != methodPassword {
		method = pend.Provider + "+totp"
	}
	s.signIn(w, r, u, method, pend.Device, signedIn{RecoveryCodes: codes})
}

// ---- POST /api/v1/auth/setup ----

type setupRequest struct {
	Code     string `json:"code"`
	Peek     bool   `json:"peek"`
	Password string `json:"password"`
	Device   bool   `json:"device"`
}

func linkInvalid(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "link_invalid"})
}

// weakPassword answers a password the policy refuses.
func weakPassword(w http.ResponseWriter, err error) bool {
	var pe *password.PolicyError
	if errors.As(err, &pe) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "weak_password", "reason": pe.Reason,
			"message": pe.Message})
		return true
	}
	return false
}

// localDisabled answers 400 local_disabled when auth.local.enabled is
// false: passwords do not sign anyone in then, so neither setup and reset
// links nor password changes are of use. Break-glass links still work.
func (s *Server) localDisabled(w http.ResponseWriter) bool {
	if s.sc.Auth.Local.On() {
		return false
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "reason": "local_disabled"})
	return true
}

func (s *Server) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	if s.localDisabled(w) {
		return
	}
	var req setupRequest
	if !decodeLogin(w, r, &req) || !s.allowIP(w, r) {
		return
	}
	ctx := r.Context()
	h := auth.HashToken(strings.TrimSpace(req.Code))
	l, u, err := s.st.PeekAuthLink(ctx, h)
	if errors.Is(err, store.ErrLinkNotFound) || (err == nil && (l.Purpose == store.LinkBreakGlass || !localUser(u))) {
		linkInvalid(w)
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if retired, err := s.bootstrapLinkRetired(ctx, l); err != nil || retired {
		if err != nil {
			writeUserError(w, r, err)
		} else {
			linkInvalid(w)
		}
		return
	}
	if req.Peek {
		writeJSON(w, http.StatusOK, map[string]any{"username": u.Username, "purpose": l.Purpose,
			"expires_at": l.ExpiresAt.UTC(), "password_min_length": s.passwordPolicy().Min()})
		return
	}
	if err := s.passwordPolicy().Check(req.Password, u.Username, u.Email); err != nil {
		if !weakPassword(w, err) {
			writeUserError(w, r, err)
		}
		return
	}
	hash, err := s.signin().hasher.Hash(ctx, req.Password)
	if errors.Is(err, password.ErrBusy) {
		rateLimited(w, time.Second)
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	// Check again: an admin may have appeared while the password hashed.
	if retired, err := s.bootstrapLinkRetired(ctx, l); err != nil || retired {
		if err != nil {
			writeUserError(w, r, err)
		} else {
			linkInvalid(w)
		}
		return
	}
	// Use the link before setting the password: of two concurrent uses
	// only one gets here.
	l, u, err = s.st.UseAuthLink(ctx, h)
	if errors.Is(err, store.ErrLinkNotFound) || errors.Is(err, store.ErrUserDisabled) {
		linkInvalid(w)
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	a := &store.AuditEntry{At: time.Now(), Actor: u.Username, ActorUserID: u.ID, Action: auditSetupCompleted,
		Auth: authz.KindSession, TargetKind: "user", Target: u.Username}
	if _, err := s.st.SetPassword(ctx, u.ID, hash, 0, a); err != nil {
		writeUserError(w, r, err)
		return
	}
	// A lockout from before the reset no longer applies.
	if u.Locked || u.FailedLogins > 0 {
		if unlocked, err := s.st.UnlockUser(ctx, u.ID, u.Username, nil); err != nil {
			slog.Error("unlock after reset", "user", u.Username, "error", err)
		} else {
			u = unlocked
		}
	}
	method := methodSetup
	if l.Purpose == store.LinkReset {
		method = methodReset
	}
	s.afterFirstFactor(w, r, u, method, req.Device)
}

// ---- POST /api/v1/auth/link ----

func (s *Server) handleAuthLink(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decodeLogin(w, r, &req) || !s.allowIP(w, r) {
		return
	}
	ctx := r.Context()
	h := auth.HashToken(strings.TrimSpace(req.Code))
	l, u, err := s.st.PeekAuthLink(ctx, h)
	if errors.Is(err, store.ErrLinkNotFound) || (err == nil && (l.Purpose != store.LinkBreakGlass ||
		u.Origin != store.OriginNative || u.Kind != store.KindPerson)) {
		linkInvalid(w)
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if _, u, err = s.st.UseAuthLink(ctx, h); err != nil {
		if errors.Is(err, store.ErrLinkNotFound) || errors.Is(err, store.ErrUserDisabled) {
			linkInvalid(w)
			return
		}
		writeUserError(w, r, err)
		return
	}
	slog.Warn("break-glass sign-in", "user", u.Username, "created_by", l.CreatedBy)
	s.recordAuth(ctx, r, u, auditBreakGlassUsed, map[string]any{"created_by": l.CreatedBy})
	s.signIn(w, r, u, methodBreakGlass, false, signedIn{})
}

// ---- POST /api/v1/auth/logout, /auth/reauth ----

// sessionUser is the request's session principal and its user. Other
// principals get 400: logout and reauth belong to a browser session.
func (s *Server) sessionUser(w http.ResponseWriter, r *http.Request) (authz.Principal, store.User, bool) {
	p, u, ok := s.me(w, r)
	if !ok {
		return p, u, false
	}
	if p.Kind != authz.KindSession {
		writeJSON(w, http.StatusBadRequest, refusal("only a signed-in browser session can do this", "no_session"))
		return p, u, false
	}
	return p, u, true
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	if _, err := s.st.DeleteSession(r.Context(), u.ID, p.SessionID); err != nil &&
		!errors.Is(err, store.ErrSessionNotFound) {
		writeUserError(w, r, err)
		return
	}
	s.recordAuth(r.Context(), r, u, auditLogout, map[string]any{"ip": p.ClientIP})
	writeJSON(w, http.StatusOK, map[string]any{})
}

type reauthRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (s *Server) handleAuthReauth(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	var req reauthRequest
	if !decodeLogin(w, r, &req) || !s.allowIP(w, r) {
		return
	}
	if !s.proveIdentity(w, r, u, req.Password, req.Code) {
		return
	}
	s.recordAuth(r.Context(), r, u, auditReauth, map[string]any{"ip": p.ClientIP})
	s.rotate(w, r, p, u, true, signedIn{})
}

// proveIdentity checks a signed-in user's password and, when they have
// TOTP, a code. On false the request has been answered.
func (s *Server) proveIdentity(w http.ResponseWriter, r *http.Request, u store.User, pw, code string) bool {
	if _, ok := s.checkPassword(w, r, u.Username, pw); !ok {
		return false
	}
	t, err := s.st.TOTPOf(r.Context(), u.ID)
	if errors.Is(err, store.ErrNoCredential) || (err == nil && !t.Confirmed()) {
		return true
	}
	if err != nil {
		writeUserError(w, r, err)
		return false
	}
	ok, _, err := s.secondFactor(r.Context(), r, u, code)
	if err != nil {
		writeUserError(w, r, err)
		return false
	}
	if !ok {
		s.codeFailed(r.Context(), r, u)
		invalidCredentials(w)
		return false
	}
	return true
}

// codeFailed counts a wrong second-factor code toward u's account lockout,
// like a wrong password: whoever has the password still cannot guess codes
// without bound by cycling sign-ins or client addresses. It reports
// whether the account is now locked.
func (s *Server) codeFailed(ctx context.Context, r *http.Request, u store.User) bool {
	locked, newly, until, err := s.st.RecordLoginFailure(ctx, u.ID, s.lockout())
	if err != nil {
		slog.Error("record login failure", "user", u.Username, "error", err)
	}
	s.loginFailed(ctx, r, u, u.Username, "wrong_code")
	if locked && newly {
		p, _ := authz.From(ctx)
		slog.Warn("account locked after wrong two-factor codes", "user", u.Username, "until", until, "ip", p.ClientIP)
		s.recordAuth(ctx, r, u, auditLockout, map[string]any{"until": until, "ip": p.ClientIP, "reason": "wrong_code"})
	}
	return locked
}

// ---- your own credentials ----

func (s *Server) handleMyCredentials(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.me(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	out := map[string]any{"password": false, "password_changed_at": nil, "totp": false,
		"totp_required": false, "recovery_codes_left": 0, "passkeys_available": false, "passkeys": []passkeyView{},
		"local": s.sc.Auth.Native() && s.sc.Auth.Local.On() && u.Origin == store.OriginNative && u.Kind == store.KindPerson}
	if out["local"] == false {
		writeJSON(w, http.StatusOK, out)
		return
	}
	out["totp_required"] = s.totpRequired(u)
	pw, err := s.st.PasswordOf(ctx, u.ID)
	switch {
	case err == nil:
		out["password"], out["password_changed_at"] = true, pw.ChangedAt.UTC()
	case !errors.Is(err, store.ErrNoCredential):
		writeUserError(w, r, err)
		return
	}
	t, err := s.st.TOTPOf(ctx, u.ID)
	switch {
	case err == nil:
		out["totp"] = t.Confirmed()
	case !errors.Is(err, store.ErrNoCredential):
		writeUserError(w, r, err)
		return
	}
	n, err := s.st.RecoveryCodesLeft(ctx, u.ID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	out["recovery_codes_left"] = n
	pks, err := s.st.PasskeysOf(ctx, u.ID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	out["passkeys_available"], out["passkeys"] = s.passkeysAvailable(), s.passkeyViews(pks)
	writeJSON(w, http.StatusOK, out)
}

type passwordChange struct {
	Current string `json:"current_password"`
	New     string `json:"new_password"`
}

func (s *Server) handleMyPassword(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok || s.localDisabled(w) {
		return
	}
	var req passwordChange
	if !decodeLogin(w, r, &req) || !s.allowIP(w, r) {
		return
	}
	if _, ok := s.checkPassword(w, r, u.Username, req.Current); !ok {
		return
	}
	if err := s.passwordPolicy().Check(req.New, u.Username, u.Email); err != nil {
		if !weakPassword(w, err) {
			writeUserError(w, r, err)
		}
		return
	}
	hash, err := s.signin().hasher.Hash(r.Context(), req.New)
	if errors.Is(err, password.ErrBusy) {
		rateLimited(w, time.Second)
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if _, err := s.st.SetPassword(r.Context(), u.ID, hash, p.SessionID, selfAudit(p, r, u, auditPasswordChanged)); err != nil {
		writeUserError(w, r, err)
		return
	}
	// A new token against fixation, but no step-up: the current password
	// alone must not stand in for a two-factor user's reauthentication.
	s.rotate(w, r, p, u, false, signedIn{})
}

func (s *Server) handleMyTOTPBegin(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	s.writeEnrollment(w, r, u, false)
}

func (s *Server) handleMyTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decodeLogin(w, r, &req) || !s.allowIP(w, r) {
		return
	}
	codes, ok, err := s.confirmEnrollment(r.Context(), r, u, req.Code, p.SessionID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_code"})
		return
	}
	s.rotate(w, r, p, u, true, signedIn{RecoveryCodes: codes})
}

func (s *Server) handleMyTOTPRemove(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	if s.totpRequired(u) {
		writeJSON(w, http.StatusConflict, refusal("two-factor is required for your account", "totp_required"))
		return
	}
	err := s.st.DeleteTOTP(r.Context(), u.ID, selfAudit(p, r, u, auditTOTPRemoved))
	if errors.Is(err, store.ErrNoCredential) {
		writeJSON(w, http.StatusNotFound, refusal("two-factor is not set up", "no_totp"))
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

// selfAudit is the audit row of p changing their own credential u, with
// the username as its target.
func selfAudit(p authz.Principal, r *http.Request, u store.User, action string) *store.AuditEntry {
	a := auditOf(p, r, action, nil)
	a.TargetKind, a.Target = "user", u.Username
	return a
}

// handleMyRecoveryCodes replaces your recovery codes with a new set, shown
// once. The old codes stop working. It needs a confirmed TOTP.
func (s *Server) handleMyRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	t, err := s.st.TOTPOf(r.Context(), u.ID)
	if errors.Is(err, store.ErrNoCredential) || (err == nil && !t.Confirmed()) {
		writeJSON(w, http.StatusConflict, refusal("two-factor is not set up", "no_totp"))
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	codes := auth.NewRecoveryCodes(auth.RecoveryCodeCount)
	hashes := make([][]byte, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(c)
	}
	if err := s.st.SetRecoveryCodes(r.Context(), u.ID, hashes); err != nil {
		writeUserError(w, r, err)
		return
	}
	s.recordAudit(r.Context(), p, r, auditRecoveryRenewed, "user", u.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

// ---- admin actions on users' credentials ----

// setupLinkTTL is a setup or reset link's lifetime: 1h for an admin, 24h
// otherwise (the CLI's lifetimes).
func setupLinkTTL(u store.User) time.Duration {
	if u.Role == authz.RoleAdmin {
		return time.Hour
	}
	return 24 * time.Hour
}

func (s *Server) handleUserSetupLink(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "")
	if !ok {
		return
	}
	if u.Origin != store.OriginNative || u.Kind != store.KindPerson {
		writeJSON(w, http.StatusBadRequest, refusal("only people who sign in with Uptight have passwords",
			"not_local"))
		return
	}
	purpose, action := store.LinkSetup, auditSetupLinkCreated
	if _, err := s.st.PasswordOf(r.Context(), u.ID); err == nil {
		purpose, action = store.LinkReset, auditPasswordReset
	} else if !errors.Is(err, store.ErrNoCredential) {
		writeUserError(w, r, err)
		return
	}
	code := auth.NewToken()
	a := auditOf(p, r, action, nil)
	a.TargetKind, a.Target = "user", u.Username
	l, err := s.st.CreateAuthLink(r.Context(), store.AuthLink{TokenHash: auth.HashToken(code), UserID: u.ID,
		Purpose: purpose, CreatedBy: actorName(p, r)}, setupLinkTTL(u), a)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": "/auth/setup", "code": code, "purpose": purpose,
		"expires_at": l.ExpiresAt.UTC()})
}

func (s *Server) handleUserTOTPRemove(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "")
	if !ok {
		return
	}
	a := auditOf(p, r, auditTOTPRemoved, nil)
	a.TargetKind, a.Target = "user", u.Username
	err := s.st.DeleteTOTP(r.Context(), u.ID, a)
	if errors.Is(err, store.ErrNoCredential) {
		writeJSON(w, http.StatusNotFound, refusal("the user has no two-factor", "no_totp"))
		return
	}
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (s *Server) handleUserUnlock(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "")
	if !ok {
		return
	}
	a := auditOf(p, r, auditUnlock, nil)
	a.TargetKind, a.Target = "user", u.Username
	u, err := s.st.UnlockUser(r.Context(), u.ID, actorName(p, r), a)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, userResponse{User: userView(u)})
}
