package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// Passkeys (WebAuthn) of local accounts: the relying party, the user
// adapter the library verifies against, and the ceremony state kept in
// auth_pending between begin and finish. The routes are in passkeyapi.go.

// passkeyTTL is how long a ceremony waits between begin and finish, on the
// database clock. The library's own expiry is off.
const passkeyTTL = 5 * time.Minute

// newRelyingParty builds central's WebAuthn relying party from public_url:
// its origin is sc.PublicOrigin() and its RP ID that origin's host
// (config.PasskeyRP).
// rpID is set whenever public_url gives one, so the views can tell which
// passkeys still work; rp is nil when passkeys are not available, and
// reason then says why.
func newRelyingParty(sc *config.ServerConfig) (rp *webauthn.WebAuthn, rpID string, reason string) {
	id, origin, err := config.PasskeyRP(sc.Auth, sc.PublicURL)
	if err != nil {
		return nil, "", err.Error()
	}
	switch {
	case !sc.Auth.Local.On():
		return nil, id, "auth.local.enabled is false"
	case !sc.Auth.Local.PasskeysOn():
		return nil, id, "auth.local.passkeys is false"
	}
	timeout := webauthn.TimeoutConfig{Enforce: false, Timeout: passkeyTTL, TimeoutUVD: passkeyTTL}
	rp, err = webauthn.New(&webauthn.Config{
		RPID:                  id,
		RPDisplayName:         "Uptight",
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		slog.Error("passkeys cannot be set up", "rp_id", id, "origin", origin, "error", err)
		return nil, id, "the relying party cannot be set up: " + err.Error()
	}
	return rp, id, ""
}

// passkeyCredParams are the algorithms a new passkey may use: ES256,
// EdDSA and RS256 (Windows Hello), in that order of preference.
var passkeyCredParams = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

// passkeyUser is a user as the library sees it: the WebAuthn user handle
// (32 random bytes, never the users id) and their passkeys.
type passkeyUser struct {
	u      store.User
	handle []byte
	creds  []webauthn.Credential
}

func newPasskeyUser(u store.User, handle []byte, rows []store.Passkey) *passkeyUser {
	pu := &passkeyUser{u: u, handle: handle, creds: make([]webauthn.Credential, 0, len(rows))}
	for _, p := range rows {
		pu.creds = append(pu.creds, credentialOf(p))
	}
	return pu
}

func (p *passkeyUser) WebAuthnID() []byte   { return p.handle }
func (p *passkeyUser) WebAuthnName() string { return p.u.Username }
func (p *passkeyUser) WebAuthnDisplayName() string {
	if p.u.DisplayName != "" {
		return p.u.DisplayName
	}
	return p.u.Username
}
func (p *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return p.creds }

// credentialOf is a stored passkey as a library credential.
func credentialOf(p store.Passkey) webauthn.Credential {
	tr := make([]protocol.AuthenticatorTransport, len(p.Transports))
	for i, t := range p.Transports {
		tr[i] = protocol.AuthenticatorTransport(t)
	}
	return webauthn.Credential{ID: p.CredentialID, PublicKey: p.PublicKey, AttestationType: p.AttestationType,
		Transport: tr,
		Flags: webauthn.CredentialFlags{UserPresent: true, UserVerified: p.UserVerified,
			BackupEligible: p.BackupEligible, BackupState: p.BackupState},
		Authenticator: webauthn.Authenticator{AAGUID: p.AAGUID, SignCount: p.SignCount,
			Attachment: protocol.AuthenticatorAttachment(p.Attachment)}}
}

// descriptorsOf are the passkeys as the credential list of an options
// object (excludeCredentials).
func descriptorsOf(rows []store.Passkey) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(rows))
	for _, p := range rows {
		c := credentialOf(p)
		out = append(out, c.Descriptor())
	}
	return out
}

// ceremony is the data of a passkey pending row: the library's session
// data and, for register and reauth, the session that began it.
type ceremony struct {
	WebAuthn  webauthn.SessionData `json:"webauthn"`
	SessionID int64                `json:"session_id,omitempty"`
}

func encodeCeremony(sd *webauthn.SessionData, sessionID int64) (json.RawMessage, error) {
	return json.Marshal(ceremony{WebAuthn: *sd, SessionID: sessionID})
}

// decodeCeremony reads a pending row's data. A row that does not decode
// (a library upgrade between begin and finish) is treated as expired.
func decodeCeremony(data json.RawMessage) (ceremony, bool) {
	var c ceremony
	if len(data) == 0 || json.Unmarshal(data, &c) != nil || c.WebAuthn.Challenge == "" {
		return ceremony{}, false
	}
	return c, true
}

// newWebAuthnHandle is a fresh WebAuthn user handle.
func newWebAuthnHandle() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

// credentialRef names a credential id in logs and audit without writing it
// out: the first 8 bytes of its sha256, in hex.
func credentialRef(id []byte) string {
	sum := sha256.Sum256(id)
	return hex.EncodeToString(sum[:8])
}

// passkeyView is one passkey in the account and users APIs. Usable is
// false for a passkey registered for another address (public_url's host
// changed): it no longer works here.
type passkeyView struct {
	ID             int64      `json:"id"`
	Name           string     `json:"name"`
	CreatedAt      time.Time  `json:"created_at"`
	LastUsedAt     *time.Time `json:"last_used_at"`
	Synced         bool       `json:"synced"`
	BackupEligible bool       `json:"backup_eligible"`
	Transports     []string   `json:"transports"`
	RPID           string     `json:"rp_id"`
	Usable         bool       `json:"usable"`
	CloneWarning   bool       `json:"clone_warning"`
}

func (s *Server) passkeyView(p store.Passkey) passkeyView {
	tr := p.Transports
	if tr == nil {
		tr = []string{}
	}
	rpID := s.signin().rpID
	return passkeyView{ID: p.ID, Name: p.Name, CreatedAt: p.CreatedAt.UTC(), LastUsedAt: utcPtr(p.LastUsedAt),
		Synced: p.BackupState, BackupEligible: p.BackupEligible, Transports: tr, RPID: p.RPID,
		Usable: rpID != "" && p.RPID == rpID, CloneWarning: p.CloneWarningAt != nil}
}

func (s *Server) passkeyViews(rows []store.Passkey) []passkeyView {
	out := make([]passkeyView, 0, len(rows))
	for _, p := range rows {
		out = append(out, s.passkeyView(p))
	}
	return out
}

// usablePasskey reports whether p may sign in here: registered for this
// relying party and not flagged as cloned.
func (s *Server) usablePasskey(p store.Passkey) bool {
	rpID := s.signin().rpID
	return rpID != "" && p.RPID == rpID && p.CloneWarningAt == nil
}
