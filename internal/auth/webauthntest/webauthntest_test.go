package webauthntest_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth/webauthntest"
)

const (
	rpID   = "uptight.example.com"
	origin = "https://uptight.example.com"
)

type user struct {
	handle []byte
	creds  []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return u.handle }
func (u *user) WebAuthnName() string                       { return "alice" }
func (u *user) WebAuthnDisplayName() string                { return "Alice" }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// relyingParty is configured as central configures it.
func relyingParty(t *testing.T) *webauthn.WebAuthn {
	t.Helper()
	yes := true
	timeout := webauthn.TimeoutConfig{Timeout: 5 * time.Minute, TimeoutUVD: 5 * time.Minute}
	rp, err := webauthn.New(&webauthn.Config{
		RPID: rpID, RPDisplayName: "Uptight", RPOrigins: []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: &yes, UserVerification: protocol.VerificationRequired},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	require.NoError(t, err)
	return rp
}

func toJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// register runs a registration ceremony and returns the stored credential,
// or the library's error.
func register(t *testing.T, rp *webauthn.WebAuthn, u *user, a *webauthntest.Authenticator) (*webauthn.Credential, error) {
	t.Helper()
	creation, session, err := rp.BeginRegistration(u, webauthn.WithCredentialParameters([]protocol.CredentialParameter{
		{Type: protocol.PublicKeyCredentialType, Algorithm: -7},
		{Type: protocol.PublicKeyCredentialType, Algorithm: -8},
		{Type: protocol.PublicKeyCredentialType, Algorithm: -257},
	}))
	require.NoError(t, err)
	parsed, err := protocol.ParseCredentialCreationResponseBytes(a.Register(t, toJSON(t, creation)))
	if err != nil {
		return nil, err
	}
	return rp.CreateCredential(u, *session, parsed)
}

// login runs a discoverable login and returns the validated credential
// and the user handle the library saw, or the library's error.
func login(t *testing.T, rp *webauthn.WebAuthn, u *user, a *webauthntest.Authenticator) (*webauthn.Credential, []byte, error) {
	t.Helper()
	assertion, session, err := rp.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	require.NoError(t, err)
	require.Empty(t, assertion.Response.AllowedCredentials)
	parsed, err := protocol.ParseCredentialRequestResponseBytes(a.Assert(t, toJSON(t, assertion)))
	if err != nil {
		return nil, nil, err
	}
	var seen []byte
	_, cred, err := rp.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		seen = userHandle
		if !bytes.Equal(userHandle, u.handle) {
			return nil, errors.New("unknown user")
		}
		return u, nil
	}, *session, parsed)
	return cred, seen, err
}

func TestRegisterAndLogin(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    webauthntest.Options
	}{
		{"es256 none synced", webauthntest.Options{UV: true, BE: true, BS: true}},
		{"es256 packed counter", webauthntest.Options{UV: true, Counter: 1, Attestation: "packed"}},
		{"eddsa none", webauthntest.Options{UV: true, Alg: webauthntest.AlgEdDSA, Counter: 5}},
		{"eddsa packed", webauthntest.Options{UV: true, Alg: webauthntest.AlgEdDSA, Attestation: "packed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rp := relyingParty(t)
			u := &user{handle: bytes.Repeat([]byte{7}, 32)}
			a := webauthntest.New(t, tc.o)
			cred, err := register(t, rp, u, a)
			require.NoError(t, err)
			require.Equal(t, a.CredentialID, cred.ID)
			require.Equal(t, a.AAGUID, cred.Authenticator.AAGUID)
			require.Equal(t, tc.o.Counter, cred.Authenticator.SignCount)
			require.True(t, cred.Flags.UserVerified)
			require.Equal(t, tc.o.BE, cred.Flags.BackupEligible)
			require.Equal(t, tc.o.BS, cred.Flags.BackupState)
			require.Equal(t, u.handle, a.UserHandle, "Register keeps the options' user.id")
			require.Equal(t, protocol.Platform, cred.Authenticator.Attachment)
			require.Len(t, cred.Transport, 2)
			u.creds = []webauthn.Credential{*cred}

			for range 2 {
				got, handle, err := login(t, rp, u, a)
				require.NoError(t, err)
				require.Equal(t, u.handle, handle)
				require.False(t, got.Authenticator.CloneWarning)
				require.True(t, got.Flags.UserVerified)
				if tc.o.Counter == 0 {
					require.Zero(t, got.Authenticator.SignCount)
				} else {
					require.Greater(t, got.Authenticator.SignCount, u.creds[0].Authenticator.SignCount)
				}
				u.creds = []webauthn.Credential{*got}
			}
		})
	}
}

func TestRegisterRefusals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		knobs func(a *webauthntest.Authenticator)
	}{
		{"no user verification", func(a *webauthntest.Authenticator) { a.UV = false }},
		{"wrong origin", func(a *webauthntest.Authenticator) { a.Origin = "https://evil.example.com" }},
		{"wrong rp id", func(a *webauthntest.Authenticator) { a.RPID, a.Origin = "evil.example.com", origin }},
		{"cross origin", func(a *webauthntest.Authenticator) { a.CrossOrigin = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := webauthntest.New(t, webauthntest.Options{UV: true})
			tc.knobs(a)
			_, err := register(t, relyingParty(t), &user{handle: bytes.Repeat([]byte{1}, 32)}, a)
			require.Error(t, err)
		})
	}
}

func TestLoginRefusalsAndCloneWarning(t *testing.T) {
	rp := relyingParty(t)
	u := &user{handle: bytes.Repeat([]byte{9}, 32)}
	a := webauthntest.New(t, webauthntest.Options{UV: true, Counter: 10})
	cred, err := register(t, rp, u, a)
	require.NoError(t, err)
	u.creds = []webauthn.Credential{*cred}

	for _, tc := range []struct {
		name  string
		knobs func(a *webauthntest.Authenticator)
	}{
		{"no user verification", func(a *webauthntest.Authenticator) { a.UV = false }},
		{"wrong origin", func(a *webauthntest.Authenticator) { a.Origin = "https://uptight.example.com:8443" }},
		{"wrong rp id", func(a *webauthntest.Authenticator) { a.RPID, a.Origin = "example.com", origin }},
		{"cross origin", func(a *webauthntest.Authenticator) { a.CrossOrigin = true }},
		{"backup eligibility changed", func(a *webauthntest.Authenticator) { a.BE = true }},
		{"another user handle", func(a *webauthntest.Authenticator) { a.UserHandle = bytes.Repeat([]byte{8}, 32) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := *a
			tc.knobs(&b)
			_, _, err := login(t, rp, u, &b)
			require.Error(t, err)
		})
	}

	// A counter that does not move forward is flagged by the library;
	// refusing it is the relying party's decision.
	a.Counter = 3
	got, _, err := login(t, rp, u, a)
	require.NoError(t, err)
	require.True(t, got.Authenticator.CloneWarning)
}

// A key registered with one authenticator does not sign for another.
func TestLoginWithAnotherKey(t *testing.T) {
	rp := relyingParty(t)
	u := &user{handle: bytes.Repeat([]byte{4}, 32)}
	a := webauthntest.New(t, webauthntest.Options{UV: true})
	cred, err := register(t, rp, u, a)
	require.NoError(t, err)
	u.creds = []webauthn.Credential{*cred}
	other := webauthntest.New(t, webauthntest.Options{UV: true})
	other.CredentialID, other.UserHandle = a.CredentialID, a.UserHandle
	_, _, err = login(t, rp, u, other)
	require.Error(t, err)
}
