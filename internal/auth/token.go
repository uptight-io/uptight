package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"strings"
)

// TokenBytes is the entropy of every random token, in bytes (256 bits).
const TokenBytes = 32

// TokenLen is the length of a token made by NewToken: 32 bytes in unpadded
// base64url.
const TokenLen = 43

// Token kinds and their prefixes. The distinct prefixes let secret scanners
// recognise a leaked token.
const (
	KindAPI = "api"
	KindMCP = "mcp"

	PrefixAPI = "upt_api_"
	PrefixMCP = "upt_mcp_"
)

// DisplayPrefixLen is the number of random characters kept in the clear to
// tell DB tokens apart in lists.
const DisplayPrefixLen = 8

// NewToken returns a random 256-bit token in unpadded base64url. It serves for
// sessions, pending flows, links and OIDC bindings. Store only HashToken(t).
func NewToken() string {
	return base64.RawURLEncoding.EncodeToString(randomBytes(TokenBytes))
}

// HashToken is the SHA-256 of a token, the only form stored in the DB. Tokens
// carry 256 bits of entropy, so a plain hash is enough.
func HashToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// EqualHash compares two hashes in constant time.
func EqualHash(a, b []byte) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare(a, b) == 1
}

// NewDBToken returns a new API or MCP token ("upt_api_" or "upt_mcp_" plus 43
// base64url characters) and its display prefix (the first 8 random
// characters). kind is KindAPI or KindMCP; anything else panics.
func NewDBToken(kind string) (token, display string) {
	p := tokenPrefix(kind)
	if p == "" {
		panic("auth: unknown token kind " + kind)
	}
	r := NewToken()
	return p + r, r[:DisplayPrefixLen]
}

// ParseDBToken reports the kind of a string shaped like a DB token, and its
// display prefix. ok is false for anything else, including the api_token and
// server.yaml tokens, so the caller can try those next.
func ParseDBToken(s string) (kind, display string, ok bool) {
	for _, k := range []string{KindAPI, KindMCP} {
		rest, found := strings.CutPrefix(s, tokenPrefix(k))
		if found && len(rest) == TokenLen && isBase64URL(rest) {
			return k, rest[:DisplayPrefixLen], true
		}
	}
	return "", "", false
}

func tokenPrefix(kind string) string {
	switch kind {
	case KindAPI:
		return PrefixAPI
	case KindMCP:
		return PrefixMCP
	}
	return ""
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// recoveryEncoding is lower-case base32 without padding; recovery codes are
// typed by hand, so they avoid upper case and punctuation.
var recoveryEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// RecoveryCodeCount is how many recovery codes a TOTP enrolment gets.
const RecoveryCodeCount = 10

// NewRecoveryCodes returns n recovery codes such as "k7qd-m2xa-9fvp-tr4c":
// 16 base32 characters (80 bits) in groups of four. Store only
// HashRecoveryCode(c).
func NewRecoveryCodes(n int) []string {
	codes := make([]string, n)
	for i := range codes {
		s := recoveryEncoding.EncodeToString(randomBytes(10))
		codes[i] = s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
	}
	return codes
}

// NormalizeRecoveryCode lower-cases a typed recovery code and drops spaces and
// dashes, so "K7QD M2XA-9FVP tr4c" matches "k7qd-m2xa-9fvp-tr4c".
func NormalizeRecoveryCode(code string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '-' || r == ' ' || r == '\t':
			return -1
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return r
	}, code)
}

// HashRecoveryCode is the SHA-256 of a normalised recovery code, the form
// stored in user_recovery_codes.code_hash.
func HashRecoveryCode(code string) []byte {
	return HashToken(NormalizeRecoveryCode(code))
}

// CSRFToken is the CSRF token of a session: base64url(HMAC-SHA256(key =
// session token, "uptight-csrf-v1")). uptight-web computes the same value, so
// it needs no storage and cannot be made without the session cookie.
func CSRFToken(sessionToken string) string {
	m := hmac.New(sha256.New, []byte(sessionToken))
	m.Write([]byte("uptight-csrf-v1"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// CheckCSRF reports whether got is the CSRF token of the session, in constant
// time.
func CheckCSRF(sessionToken, got string) bool {
	want := CSRFToken(sessionToken)
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}
