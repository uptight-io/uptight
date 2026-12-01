package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

// The passkey routes (docs/drafts/auth-api.md "Passkeys"). uptight-web
// relays the browser's WebAuthn calls: begin returns the options for
// navigator.credentials, finish takes the credential it returned. The
// ceremony state is an auth_pending row, taken (deleted) before anything
// is verified, so a challenge is used once.

// maxPasskeyBody caps the finish bodies, which carry a credential.
const maxPasskeyBody = 64 << 10

// maxPasskeyName is the longest passkey name, in characters.
const maxPasskeyName = 64

// errHandleMismatch: the user handle the authenticator returned is not
// the credential owner's.
var errHandleMismatch = errors.New("user handle does not match the credential's owner")

func (s *Server) passkeyRoutes(api *http.ServeMux) {
	api.HandleFunc("POST /api/v1/auth/passkey/begin", s.handleAuthPasskeyBegin)
	api.HandleFunc("POST /api/v1/auth/passkey/finish", s.handleAuthPasskeyFinish)
	api.HandleFunc("POST /api/v1/auth/reauth/passkey/begin", s.handleReauthPasskeyBegin)
	api.HandleFunc("POST /api/v1/auth/reauth/passkey/finish", s.handleReauthPasskeyFinish)
	api.HandleFunc("POST /api/v1/me/passkeys/begin", s.handleMyPasskeyBegin)
	api.HandleFunc("POST /api/v1/me/passkeys/finish", s.handleMyPasskeyFinish)
	api.HandleFunc("PATCH /api/v1/me/passkeys/{id}", s.handleMyPasskeyRename)
	api.HandleFunc("DELETE /api/v1/me/passkeys/{id}", s.handleMyPasskeyRemove)
	api.HandleFunc("DELETE /api/v1/users/{id}/passkeys/{passkey}", s.handleUserPasskeyRemove)
}

// passkeysAvailable reports whether passkeys can be added and used here:
// native mode, local accounts and passkeys on, and a public_url they work
// with.
func (s *Server) passkeysAvailable() bool { return s.signin().rp != nil }

// ---- answers and bodies ----

// passkeyBeginOut is the answer of a begin route: the pending token
// (uptight-web keeps it in an HttpOnly cookie) and the options for
// navigator.credentials.get or create, as {"publicKey":{…}}.
type passkeyBeginOut struct {
	Result  string `json:"result,omitempty"`
	Pending string `json:"pending"`
	MaxAge  int64  `json:"max_age"`
	Options any    `json:"options"`
}

// passkeyFinishIn is the body of a finish route. Credential is the
// PublicKeyCredential's JSON, binary fields in base64url.
type passkeyFinishIn struct {
	Pending    string          `json:"pending"`
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"`
}

func passkeysUnavailable(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "reason": "passkeys_unavailable"})
}

func pendingExpired(w http.ResponseWriter) {
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "expired"})
}

// decodeBody decodes a body of at most limit bytes; an empty body leaves v
// as it is.
func decodeBody(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v)
	if err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, errorBody("malformed request"))
		return false
	}
	return true
}

// passkeyName checks a passkey name: trimmed, 1 to 64 characters, no
// control characters.
func passkeyName(s string) (string, bool) {
	n := strings.TrimSpace(s)
	if n == "" || !utf8.ValidString(n) || utf8.RuneCountInString(n) > maxPasskeyName ||
		strings.ContainsFunc(n, unicode.IsControl) {
		return "", false
	}
	return n, true
}

func invalidPasskeyName(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, refusal("a passkey name is 1 to 64 characters, without control characters",
		"invalid_name"))
}

// writePasskeyError maps the store's passkey errors to their answers.
func writePasskeyError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrPasskeyNotFound):
		writeJSON(w, http.StatusNotFound, refusal("passkey not found", "no_passkey"))
	case errors.Is(err, store.ErrPasskeyExists):
		writeJSON(w, http.StatusConflict, refusal("this passkey is already registered", "passkey_exists"))
	case errors.Is(err, store.ErrPasskeyNameTaken):
		writeJSON(w, http.StatusConflict, refusal("you have a passkey of this name", "name_taken"))
	case errors.Is(err, store.ErrTooManyPasskeys):
		writeJSON(w, http.StatusConflict, refusal("you have the most passkeys allowed; remove one first",
			"too_many_passkeys"))
	default:
		writeUserError(w, r, err)
	}
}

// beginCeremony stores pend (its kind and user set by the caller) with the
// library's session data and the session that began it, and answers the
// options.
func (s *Server) beginCeremony(w http.ResponseWriter, r *http.Request, pend store.Pending, sd *webauthn.SessionData,
	sessionID int64, options any, result string) {
	data, err := encodeCeremony(sd, sessionID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	// A user-bound ceremony (registration, reauthentication) replaces the
	// user's earlier one of that kind: one signed-in user cannot fill
	// auth_pending, which the sign-in steps of everyone share.
	if pend.UserID != 0 {
		if err := s.st.DeleteUserPending(r.Context(), pend.UserID, pend.Kind); err != nil {
			writeUserError(w, r, err)
			return
		}
	}
	tok := auth.NewToken()
	pend.TokenHash, pend.Data = auth.HashToken(tok), data
	if _, err := s.st.CreatePending(r.Context(), pend, passkeyTTL); err != nil {
		if errors.Is(err, store.ErrTooManyPending) {
			rateLimited(w, time.Minute)
			return
		}
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, passkeyBeginOut{Result: result, Pending: tok, MaxAge: int64(passkeyTTL / time.Second),
		Options: options})
}

// takeCeremony takes the pending row of kind for the token in the body.
// For register and reauth (u set) it must belong to u and the session p.
// On false the request has been answered 401 expired.
func (s *Server) takeCeremony(w http.ResponseWriter, r *http.Request, token, kind string, p authz.Principal, u *store.User) (store.Pending, ceremony, bool) {
	pend, err := s.st.TakePending(r.Context(), auth.HashToken(strings.TrimSpace(token)), kind)
	if err != nil && !errors.Is(err, store.ErrPendingNotFound) {
		writeUserError(w, r, err)
		return store.Pending{}, ceremony{}, false
	}
	c, ok := decodeCeremony(pend.Data)
	if err != nil || !ok || (u != nil && (pend.UserID != u.ID || c.SessionID != p.SessionID)) {
		pendingExpired(w)
		return store.Pending{}, ceremony{}, false
	}
	return pend, c, true
}

// passkeyLogged logs why the library refused a credential, at most once a
// minute per client address: an error names what failed, never the
// challenge or the credential.
func (s *Server) passkeyLogged(r *http.Request, what string, err error) {
	p, _ := authz.From(r.Context())
	if ok, _ := s.signin().passkeyLog.Allow(what + "\x00" + p.ClientIP); ok {
		slog.Info("passkey refused", "step", what, "ip", p.ClientIP, "error", err)
	}
}

// ---- sign-in ----

func (s *Server) handleAuthPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if s.localDisabled(w) {
		return
	}
	var req struct {
		Device bool `json:"device"`
	}
	if !decodeBody(w, r, &req, maxLoginBody) {
		return
	}
	si := s.signin()
	if si.rp == nil {
		passkeysUnavailable(w)
		return
	}
	if !s.allowIP(w, r) {
		return
	}
	opts, sd, err := si.rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	s.beginCeremony(w, r, store.Pending{Kind: store.PendingPasskeyLogin, Device: req.Device}, sd, 0, opts, "passkey")
}

func (s *Server) handleAuthPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	if s.localDisabled(w) {
		return
	}
	var req passkeyFinishIn
	if !decodeBody(w, r, &req, maxPasskeyBody) {
		return
	}
	si := s.signin()
	if si.rp == nil {
		passkeysUnavailable(w)
		return
	}
	pend, c, ok := s.takeCeremony(w, r, req.Pending, store.PendingPasskeyLogin, authz.Principal{}, nil)
	if !ok {
		return
	}
	ctx := r.Context()
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		s.passkeyLogged(r, "parse assertion", err)
		s.passkeyFailed(w, r, store.User{}, "passkey_invalid", nil)
		return
	}
	var (
		pk     store.Passkey
		owner  store.User
		lookup error
	)
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		p, handle, err := s.st.PasskeyByCredentialID(ctx, rawID)
		if err == nil {
			pk = p
			owner, err = s.st.UserByID(ctx, p.UserID)
		}
		if err == nil && !bytes.Equal(handle, userHandle) {
			err = errHandleMismatch
		}
		var rows []store.Passkey
		if err == nil {
			rows, err = s.st.PasskeysOf(ctx, owner.ID)
		}
		if err != nil {
			lookup = err
			return nil, err
		}
		return newPasskeyUser(owner, handle, rows), nil
	}
	_, cred, err := si.rp.ValidatePasskeyLogin(handler, c.WebAuthn, parsed)
	switch {
	case errors.Is(lookup, store.ErrPasskeyNotFound) || errors.Is(lookup, store.ErrUserNotFound):
		s.passkeyFailed(w, r, store.User{}, "passkey_unknown", map[string]any{"credential": credentialRef(parsed.RawID)})
		return
	case lookup != nil && !errors.Is(lookup, errHandleMismatch):
		writeUserError(w, r, lookup)
		return
	case err != nil:
		s.passkeyLogged(r, "verify assertion", err)
		s.passkeyFailed(w, r, owner, "passkey_invalid", passkeyDetail(pk))
		return
	}
	if !localUser(owner) {
		reason := "not_local"
		if owner.Status != store.StatusActive {
			reason = owner.Status
		}
		s.passkeyFailed(w, r, owner, reason, passkeyDetail(pk))
		return
	}
	if !s.verifiedAssertion(w, r, owner, pk, parsed, cred) {
		return
	}
	// A passkey proves possession and a PIN or biometric: it stands in for
	// password and second factor, satisfies require_totp and ignores the
	// password lockout.
	s.signInWith(w, r, owner, methodPasskey, pend.Device, pk, signedIn{})
}

// verifiedAssertion applies Uptight's checks after the library verified an
// assertion with pk of u: the passkey works here and is not flagged, the
// user was verified, the call was not cross-origin, and the signature
// counter moved forward (a counter that went back flags the passkey as
// cloned). On false the request has been answered 401.
func (s *Server) verifiedAssertion(w http.ResponseWriter, r *http.Request, u store.User, pk store.Passkey,
	parsed *protocol.ParsedCredentialAssertionData, cred *webauthn.Credential) bool {
	flags := parsed.Response.AuthenticatorData.Flags
	switch {
	case pk.CloneWarningAt != nil:
		s.passkeyFailed(w, r, u, "passkey_clone", passkeyDetail(pk))
		return false
	case !s.usablePasskey(pk) || !flags.UserVerified() || parsed.Response.CollectedClientData.CrossOrigin:
		s.passkeyFailed(w, r, u, "passkey_invalid", passkeyDetail(pk))
		return false
	}
	count := parsed.Response.AuthenticatorData.Counter
	if !cred.Authenticator.CloneWarning {
		ok, err := s.st.UsePasskey(r.Context(), pk.ID, count, flags.HasBackupState())
		if err != nil {
			writeUserError(w, r, err)
			return false
		}
		if ok {
			return true
		}
	}
	s.passkeyClone(r.Context(), r, u, pk, count)
	s.passkeyFailed(w, r, u, "passkey_clone", passkeyDetail(pk))
	return false
}

// passkeyClone flags pk as possibly cloned: refused from now on, until
// its owner removes it.
func (s *Server) passkeyClone(ctx context.Context, r *http.Request, u store.User, pk store.Passkey, count uint32) {
	p, _ := authz.From(ctx)
	slog.Warn("a passkey's signature counter did not move forward: it may be cloned, and is refused until it is removed",
		"user", u.Username, "passkey_id", pk.ID, "stored", pk.SignCount, "got", count, "ip", p.ClientIP)
	a := &store.AuditEntry{At: time.Now(), Actor: u.Username, ActorUserID: u.ID, Action: auditPasskeyCloneWarning,
		Auth: authAs(p), TargetKind: "user", Target: u.Username,
		Detail: jsonDetail(map[string]any{"stored_count": pk.SignCount, "sign_count": count, "ip": p.ClientIP})}
	if err := s.st.FlagPasskeyClone(context.WithoutCancel(ctx), pk.ID, a); err != nil &&
		!errors.Is(err, store.ErrPasskeyNotFound) {
		slog.Error("flag passkey", "passkey_id", pk.ID, "error", err)
	}
}

// authAs is the audit auth value of a sign-in event: the user acts
// through the web, so the relay token alone counts as their session.
func authAs(p authz.Principal) string {
	if p.Kind == authz.KindRelay {
		return authz.KindSession
	}
	return p.Auth()
}

func passkeyDetail(pk store.Passkey) map[string]any {
	if pk.ID == 0 {
		return nil
	}
	return map[string]any{"passkey_id": pk.ID}
}

// passkeyFailed answers a refused passkey 401 invalid_credentials, the
// same for every cause. It counts one attempt against the client address
// (never the account's password lockout) and writes auth.login_failed, at
// most once a minute per user (or, for an unknown credential, per
// "passkey") and address.
func (s *Server) passkeyFailed(w http.ResponseWriter, r *http.Request, u store.User, reason string, detail map[string]any) {
	ctx := r.Context()
	p, _ := authz.From(ctx)
	si := s.signin()
	si.ip.Allow("ip\x00" + ipKey(p.ClientIP))
	key, shown := "passkey", "unknown_user"
	if u.ID != 0 {
		key, shown = u.Username, u.Username
	}
	if ok, _ := si.failLog.Allow(key + "\x00" + p.ClientIP); ok {
		slog.Info("passkey sign-in failed", "user", shown, "reason", reason, "ip", p.ClientIP)
		d := map[string]any{"reason": reason, "ip": p.ClientIP, "ua": clientUA(r)}
		for k, v := range detail {
			d[k] = v
		}
		e := store.AuditEntry{At: time.Now(), Actor: shown, Action: auditLoginFailed, Auth: p.Auth(), Detail: jsonDetail(d)}
		if u.ID != 0 {
			e.TargetKind, e.Target, e.ActorUserID = "user", u.Username, u.ID
		}
		if err := s.st.RecordAudit(context.WithoutCancel(ctx), e); err != nil {
			slog.Error("record audit", "action", auditLoginFailed, "error", err)
		}
	}
	invalidCredentials(w)
}

// ---- step-up ----

func (s *Server) handleReauthPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok || !decodeBody(w, r, &struct{}{}, maxLoginBody) {
		return
	}
	si := s.signin()
	if si.rp == nil {
		passkeysUnavailable(w)
		return
	}
	ctx := r.Context()
	rows, err := s.st.PasskeysOf(ctx, u.ID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	usable := s.usablePasskeys(rows)
	if !localUser(u) || len(usable) == 0 {
		writeJSON(w, http.StatusConflict, refusal("you have no passkey that works here", "no_passkey"))
		return
	}
	if !s.allowIP(w, r) {
		return
	}
	handle, err := s.st.WebAuthnHandle(ctx, u.ID, newWebAuthnHandle())
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	opts, sd, err := si.rp.BeginLogin(newPasskeyUser(u, handle, usable),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	s.beginCeremony(w, r, store.Pending{Kind: store.PendingPasskeyReauth, UserID: u.ID}, sd, p.SessionID, opts, "passkey")
}

func (s *Server) handleReauthPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	var req passkeyFinishIn
	if !decodeBody(w, r, &req, maxPasskeyBody) {
		return
	}
	si := s.signin()
	if si.rp == nil {
		passkeysUnavailable(w)
		return
	}
	_, c, ok := s.takeCeremony(w, r, req.Pending, store.PendingPasskeyReauth, p, &u)
	if !ok {
		return
	}
	ctx := r.Context()
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		s.passkeyLogged(r, "parse assertion", err)
		s.passkeyFailed(w, r, u, "passkey_invalid", nil)
		return
	}
	pk, handle, err := s.st.PasskeyByCredentialID(ctx, parsed.RawID)
	switch {
	case errors.Is(err, store.ErrPasskeyNotFound) || (err == nil && pk.UserID != u.ID):
		s.passkeyFailed(w, r, u, "passkey_unknown", map[string]any{"credential": credentialRef(parsed.RawID)})
		return
	case err != nil:
		writeUserError(w, r, err)
		return
	}
	rows, err := s.st.PasskeysOf(ctx, u.ID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	cred, err := si.rp.ValidateLogin(newPasskeyUser(u, handle, s.usablePasskeys(rows)), c.WebAuthn, parsed)
	if err != nil {
		s.passkeyLogged(r, "verify assertion", err)
		s.passkeyFailed(w, r, u, "passkey_invalid", passkeyDetail(pk))
		return
	}
	if !localUser(u) {
		s.passkeyFailed(w, r, u, "not_local", passkeyDetail(pk))
		return
	}
	if !s.verifiedAssertion(w, r, u, pk, parsed, cred) {
		return
	}
	s.recordAuth(ctx, r, u, auditReauth, map[string]any{"method": methodPasskey, "passkey_id": pk.ID, "ip": p.ClientIP})
	s.rotate(w, r, p, u, true, signedIn{})
}

// usablePasskeys are the passkeys of rows that may sign in here.
func (s *Server) usablePasskeys(rows []store.Passkey) []store.Passkey {
	out := make([]store.Passkey, 0, len(rows))
	for _, p := range rows {
		if s.usablePasskey(p) {
			out = append(out, p)
		}
	}
	return out
}

// ---- your passkeys ----

func (s *Server) handleMyPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok || s.localDisabled(w) || !decodeBody(w, r, &struct{}{}, maxLoginBody) || !s.allowIP(w, r) {
		return
	}
	si := s.signin()
	if si.rp == nil {
		passkeysUnavailable(w)
		return
	}
	if !localUser(u) {
		writeJSON(w, http.StatusConflict, refusal("only people who sign in with Uptight can add passkeys", "not_local"))
		return
	}
	ctx := r.Context()
	if _, err := s.st.PasswordOf(ctx, u.ID); errors.Is(err, store.ErrNoCredential) {
		writeJSON(w, http.StatusConflict, refusal("set a password before you add a passkey", "no_password"))
		return
	} else if err != nil {
		writeUserError(w, r, err)
		return
	}
	rows, err := s.st.PasskeysOf(ctx, u.ID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if len(rows) >= store.MaxPasskeys {
		writePasskeyError(w, r, store.ErrTooManyPasskeys)
		return
	}
	handle, err := s.st.WebAuthnHandle(ctx, u.ID, newWebAuthnHandle())
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	opts, sd, err := si.rp.BeginRegistration(newPasskeyUser(u, handle, rows),
		webauthn.WithCredentialParameters(passkeyCredParams),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(descriptorsOf(rows)))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	s.beginCeremony(w, r, store.Pending{Kind: store.PendingPasskeyRegister, UserID: u.ID}, sd, p.SessionID, opts, "")
}

func (s *Server) handleMyPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok || s.localDisabled(w) {
		return
	}
	var req passkeyFinishIn
	if !decodeBody(w, r, &req, maxPasskeyBody) {
		return
	}
	// A bad name leaves the ceremony untaken: the browser asks again.
	name, ok := passkeyName(req.Name)
	if !ok {
		invalidPasskeyName(w)
		return
	}
	si := s.signin()
	if si.rp == nil {
		passkeysUnavailable(w)
		return
	}
	_, c, ok := s.takeCeremony(w, r, req.Pending, store.PendingPasskeyRegister, p, &u)
	if !ok {
		return
	}
	if !localUser(u) {
		writeJSON(w, http.StatusConflict, refusal("only people who sign in with Uptight can add passkeys", "not_local"))
		return
	}
	ctx := r.Context()
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		s.invalidPasskey(w, r, "parse attestation", err)
		return
	}
	rows, err := s.st.PasskeysOf(ctx, u.ID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	cred, err := si.rp.CreateCredential(newPasskeyUser(u, c.WebAuthn.UserID, rows), c.WebAuthn, parsed)
	if err != nil {
		s.invalidPasskey(w, r, "verify attestation", err)
		return
	}
	flags := parsed.Response.AttestationObject.AuthData.Flags
	if !flags.UserVerified() || parsed.Response.CollectedClientData.CrossOrigin {
		s.invalidPasskey(w, r, "verify attestation", errors.New("user not verified, or a cross-origin call"))
		return
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	a := selfAudit(p, r, u, auditPasskeyAdded)
	a.Detail = jsonDetail(map[string]any{"session_method": s.sessionMethod(ctx, u.ID, p.SessionID)})
	pk, err := s.st.AddPasskey(ctx, store.Passkey{UserID: u.ID, CredentialID: cred.ID, PublicKey: cred.PublicKey,
		AAGUID: cred.Authenticator.AAGUID, SignCount: cred.Authenticator.SignCount, Transports: transports,
		AttestationType: cred.AttestationType, Attachment: string(cred.Authenticator.Attachment), RPID: si.rpID,
		Name: name, BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
		UserVerified: cred.Flags.UserVerified}, a)
	if err != nil {
		writePasskeyError(w, r, err)
		return
	}
	slog.Info("passkey added", "user", u.Username, "passkey_id", pk.ID)
	writeJSON(w, http.StatusOK, map[string]any{"passkey": s.passkeyView(pk)})
}

// invalidPasskey answers a registration the library refused 400
// invalid_passkey and logs why, rate-limited.
func (s *Server) invalidPasskey(w http.ResponseWriter, r *http.Request, what string, err error) {
	s.passkeyLogged(r, what, err)
	writeJSON(w, http.StatusBadRequest, refusal("the passkey could not be verified; try again", "invalid_passkey"))
}

// sessionMethod is how session id of user signed in, for audit; "" when
// it cannot be read.
func (s *Server) sessionMethod(ctx context.Context, userID, id int64) string {
	list, err := s.st.SessionsOf(ctx, userID)
	if err != nil {
		slog.Error("read sessions", "error", err)
		return ""
	}
	for _, x := range list {
		if x.ID == id {
			return x.Method
		}
	}
	return ""
}

func (s *Server) handleMyPasskeyRename(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !decodeLogin(w, r, &req) {
		return
	}
	name, ok := passkeyName(req.Name)
	if !ok {
		invalidPasskeyName(w)
		return
	}
	pk, err := s.st.RenamePasskey(r.Context(), u.ID, id, name, selfAudit(p, r, u, auditPasskeyRenamed))
	if err != nil {
		writePasskeyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"passkey": s.passkeyView(pk)})
}

func (s *Server) handleMyPasskeyRemove(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.sessionUser(w, r)
	if !ok {
		return
	}
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return
	}
	// The sessions that signed in with the passkey end; this one stays.
	_, n, err := s.st.DeletePasskey(r.Context(), u.ID, id, p.SessionID, selfAudit(p, r, u, auditPasskeyRemoved))
	if err != nil {
		writePasskeyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"sessions_revoked": n})
}

// handleUserPasskeyRemove removes a user's passkey (an admin after a lost
// device or a suspected compromise), ending the sessions it signed in
// except the caller's own.
func (s *Server) handleUserPasskeyRemove(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "")
	if !ok {
		return
	}
	id, ok := pathInt64(w, r, "passkey")
	if !ok {
		return
	}
	a := auditOf(p, r, auditPasskeyRemoved, nil)
	a.TargetKind, a.Target = "user", u.Username
	_, n, err := s.st.DeletePasskey(r.Context(), u.ID, id, p.SessionID, a)
	if err != nil {
		writePasskeyError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"sessions_revoked": n})
}
