// Package webauthntest is a software WebAuthn authenticator and client for
// tests: it answers a relying party's creation and request options with
// the credential JSON a browser would send (navigator.credentials.create
// and get, serialised as PublicKeyCredential JSON with base64url fields).
// It builds "none" or "packed" (self) attestation objects and assertions
// for ES256 and EdDSA keys, and its knobs (user verification, backup
// flags, signature counter, origin, RP ID, crossOrigin, user handle) are
// there for negative tests.
//
// It is independent of the relying-party library on purpose: it reads the
// options JSON and writes CBOR and JSON itself (with fxamacker/cbor), so a
// test that passes proves the server accepts what a browser sends.
package webauthntest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// COSE algorithm identifiers the authenticator can use.
const (
	AlgES256 = -7
	AlgEdDSA = -8
)

// Options configure an Authenticator. Every field stays mutable on the
// Authenticator (it embeds Options), for negative tests.
type Options struct {
	// RPID is the relying party ID the authenticator data is bound to
	// (its sha256 is the rpIdHash). Empty takes the options' RP ID.
	RPID string
	// Origin is the origin the client reports in clientDataJSON. Empty
	// is "https://" + the RP ID.
	Origin string
	// UV sets the user verified flag; BE and BS the backup eligible and
	// backup state flags. CrossOrigin is reported in clientDataJSON.
	UV, BE, BS, CrossOrigin bool
	// Counter is the signature counter the next ceremony reports. After
	// each ceremony a counter that is not 0 goes up by one, as a hardware
	// key's does; 0 stays 0, as a synced passkey's does.
	Counter uint32
	// Alg is the key's COSE algorithm: AlgES256 (the default) or AlgEdDSA.
	Alg int
	// Attestation is the attestation statement format: "none" (the
	// default) or "packed" (self attestation, signed with the credential
	// key).
	Attestation string
	// Attachment is the reported authenticatorAttachment: "platform"
	// (the default) or "cross-platform".
	Attachment string
	// Transports are reported at registration; the default is
	// ["internal","hybrid"].
	Transports []string
}

// Authenticator holds one credential: its key pair, its credential id and
// the user handle it was registered with.
type Authenticator struct {
	Options
	// CredentialID is the credential's id, random, 32 bytes.
	CredentialID []byte
	// UserHandle is returned in assertions. Register sets it to the
	// options' user.id; a test may change it.
	UserHandle []byte
	// AAGUID is reported at registration (16 bytes, random).
	AAGUID []byte

	ecKey *ecdsa.PrivateKey
	edKey ed25519.PrivateKey
}

// New makes an authenticator with a fresh key and credential id.
func New(t testing.TB, o Options) *Authenticator {
	t.Helper()
	if o.Alg == 0 {
		o.Alg = AlgES256
	}
	a := &Authenticator{Options: o, CredentialID: randomBytes(t, 32), AAGUID: randomBytes(t, 16)}
	switch o.Alg {
	case AlgES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("webauthntest: %v", err)
		}
		a.ecKey = k
	case AlgEdDSA:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("webauthntest: %v", err)
		}
		a.edKey = k
	default:
		t.Fatalf("webauthntest: unsupported alg %d", o.Alg)
	}
	return a
}

func randomBytes(t testing.TB, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("webauthntest: %v", err)
	}
	return b
}

var b64 = base64.RawURLEncoding

// decode64 reads base64url, with or without padding.
func decode64(t testing.TB, field, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		t.Fatalf("webauthntest: %s is not base64url: %v", field, err)
	}
	return b
}

// creationOptions is what Register reads of PublicKeyCredentialCreationOptions.
type creationOptions struct {
	RP struct {
		ID string `json:"id"`
	} `json:"rp"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Challenge          string      `json:"challenge"`
	PubKeyCredParams   []credParam `json:"pubKeyCredParams"`
	ExcludeCredentials []struct {
		ID string `json:"id"`
	} `json:"excludeCredentials"`
}

type credParam struct {
	Type string `json:"type"`
	Alg  int    `json:"alg"`
}

// requestOptions is what Assert reads of PublicKeyCredentialRequestOptions.
type requestOptions struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rpId"`
}

// unwrap returns the publicKey member of options JSON shaped
// {"publicKey":{…}} (as a relying party library returns it), or the JSON
// itself.
func unwrap(t testing.TB, data []byte) []byte {
	t.Helper()
	var outer map[string]json.RawMessage
	if err := json.Unmarshal(data, &outer); err != nil {
		t.Fatalf("webauthntest: options are not a JSON object: %v", err)
	}
	if pk, ok := outer["publicKey"]; ok {
		return pk
	}
	return data
}

// clientData is collected client data, in the member order browsers use.
type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func (a *Authenticator) rpID(fromOptions string) string {
	if a.RPID != "" {
		return a.RPID
	}
	return fromOptions
}

func (a *Authenticator) origin(rpID string) string {
	if a.Origin != "" {
		return a.Origin
	}
	return "https://" + rpID
}

func (a *Authenticator) clientDataJSON(t testing.TB, typ, challenge, rpID string) []byte {
	t.Helper()
	b, err := json.Marshal(clientData{Type: typ, Challenge: b64.EncodeToString(decode64(t, "challenge", challenge)),
		Origin: a.origin(rpID), CrossOrigin: a.CrossOrigin})
	if err != nil {
		t.Fatalf("webauthntest: %v", err)
	}
	return b
}

// Authenticator data flags.
const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

// authData builds authenticator data for rpID with the current flags and
// counter, then moves the counter on.
func (a *Authenticator) authData(rpID string, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	flags := byte(flagUP)
	if a.UV {
		flags |= flagUV
	}
	if a.BE {
		flags |= flagBE
	}
	if a.BS {
		flags |= flagBS
	}
	if attested != nil {
		flags |= flagAT
	}
	var buf bytes.Buffer
	buf.Write(h[:])
	buf.WriteByte(flags)
	_ = binary.Write(&buf, binary.BigEndian, a.Counter)
	buf.Write(attested)
	if a.Counter != 0 {
		a.Counter++
	}
	return buf.Bytes()
}

var ctap2 = func() cbor.EncMode {
	m, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

func (a *Authenticator) encode(t testing.TB, v any) []byte {
	t.Helper()
	b, err := ctap2.Marshal(v)
	if err != nil {
		t.Fatalf("webauthntest: %v", err)
	}
	return b
}

// coseKey is the credential public key as a COSE_Key.
func (a *Authenticator) coseKey(t testing.TB) []byte {
	t.Helper()
	if a.Alg == AlgEdDSA {
		return a.encode(t, map[int]any{1: 1, 3: AlgEdDSA, -1: 6, -2: []byte(a.edKey.Public().(ed25519.PublicKey))})
	}
	pub, err := a.ecKey.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatalf("webauthntest: %v", err)
	}
	return a.encode(t, map[int]any{1: 2, 3: AlgES256, -1: 1, -2: pub[1:33], -3: pub[33:65]})
}

// sign signs data with the credential key: ES256 is an ASN.1 ECDSA
// signature over its sha256, EdDSA a plain Ed25519 signature.
func (a *Authenticator) sign(t testing.TB, data []byte) []byte {
	t.Helper()
	if a.Alg == AlgEdDSA {
		return ed25519.Sign(a.edKey, data)
	}
	h := sha256.Sum256(data)
	sig, err := ecdsa.SignASN1(rand.Reader, a.ecKey, h[:])
	if err != nil {
		t.Fatalf("webauthntest: %v", err)
	}
	return sig
}

func (a *Authenticator) attachment() string {
	if a.Attachment != "" {
		return a.Attachment
	}
	return "platform"
}

// Register answers creation options (the JSON of
// PublicKeyCredentialCreationOptions, or of {"publicKey":{…}}) with the
// registration credential JSON. It keeps the options' user.id as
// UserHandle. It fails the test when the options do not offer the
// authenticator's algorithm or exclude its credential, as a browser
// would refuse.
func (a *Authenticator) Register(t testing.TB, creationOptionsJSON []byte) []byte {
	t.Helper()
	var o creationOptions
	if err := json.Unmarshal(unwrap(t, creationOptionsJSON), &o); err != nil {
		t.Fatalf("webauthntest: creation options: %v", err)
	}
	if len(o.PubKeyCredParams) > 0 &&
		!slices.ContainsFunc(o.PubKeyCredParams, func(p credParam) bool { return p.Alg == a.Alg }) {
		t.Fatalf("webauthntest: creation options do not offer alg %d", a.Alg)
	}
	for _, x := range o.ExcludeCredentials {
		if bytes.Equal(decode64(t, "excludeCredentials.id", x.ID), a.CredentialID) {
			t.Fatalf("webauthntest: creation options exclude this credential")
		}
	}
	a.UserHandle = decode64(t, "user.id", o.User.ID)
	rpID := a.rpID(o.RP.ID)
	cdj := a.clientDataJSON(t, "webauthn.create", o.Challenge, rpID)

	var attested bytes.Buffer
	attested.Write(a.AAGUID)
	_ = binary.Write(&attested, binary.BigEndian, uint16(len(a.CredentialID)))
	attested.Write(a.CredentialID)
	attested.Write(a.coseKey(t))
	ad := a.authData(rpID, attested.Bytes())

	format, stmt := "none", map[string]any{}
	if a.Attestation == "packed" {
		cdh := sha256.Sum256(cdj)
		format = "packed"
		stmt = map[string]any{"alg": a.Alg, "sig": a.sign(t, append(slices.Clone(ad), cdh[:]...))}
	} else if a.Attestation != "" && a.Attestation != "none" {
		t.Fatalf("webauthntest: unsupported attestation %q", a.Attestation)
	}
	attObj := a.encode(t, map[string]any{"fmt": format, "attStmt": stmt, "authData": ad})

	transports := a.Transports
	if transports == nil {
		transports = []string{"internal", "hybrid"}
	}
	id := b64.EncodeToString(a.CredentialID)
	return a.marshal(t, map[string]any{
		"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": a.attachment(),
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cdj),
			"attestationObject": b64.EncodeToString(attObj),
			"transports":        transports,
		},
		"clientExtensionResults": map[string]any{},
	})
}

// Assert answers request options (the JSON of
// PublicKeyCredentialRequestOptions, or of {"publicKey":{…}}) with the
// assertion credential JSON, signed with the credential key and carrying
// UserHandle (omitted when nil). It ignores allowCredentials, so a test
// can present a credential the relying party did not ask for.
func (a *Authenticator) Assert(t testing.TB, requestOptionsJSON []byte) []byte {
	t.Helper()
	var o requestOptions
	if err := json.Unmarshal(unwrap(t, requestOptionsJSON), &o); err != nil {
		t.Fatalf("webauthntest: request options: %v", err)
	}
	rpID := a.rpID(o.RPID)
	if rpID == "" {
		t.Fatalf("webauthntest: no RP ID in the options or the authenticator")
	}
	cdj := a.clientDataJSON(t, "webauthn.get", o.Challenge, rpID)
	ad := a.authData(rpID, nil)
	cdh := sha256.Sum256(cdj)
	sig := a.sign(t, append(slices.Clone(ad), cdh[:]...))
	resp := map[string]any{
		"clientDataJSON":    b64.EncodeToString(cdj),
		"authenticatorData": b64.EncodeToString(ad),
		"signature":         b64.EncodeToString(sig),
	}
	if a.UserHandle != nil {
		resp["userHandle"] = b64.EncodeToString(a.UserHandle)
	}
	id := b64.EncodeToString(a.CredentialID)
	return a.marshal(t, map[string]any{
		"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": a.attachment(),
		"response": resp, "clientExtensionResults": map[string]any{},
	})
}

func (a *Authenticator) marshal(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("webauthntest: %v", err)
	}
	return b
}
