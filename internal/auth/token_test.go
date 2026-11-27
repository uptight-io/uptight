package auth

import (
	"crypto/sha256"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

var b64url = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func TestNewToken(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		tok := NewToken()
		require.Len(t, tok, TokenLen)
		require.Regexp(t, b64url, tok)
		require.False(t, seen[tok])
		seen[tok] = true
	}
}

func TestHashToken(t *testing.T) {
	want := sha256.Sum256([]byte("abc"))
	require.Equal(t, want[:], HashToken("abc"))
	require.True(t, EqualHash(HashToken("abc"), HashToken("abc")))
	require.False(t, EqualHash(HashToken("abc"), HashToken("abd")))
	require.False(t, EqualHash(HashToken("abc"), nil))
}

func TestDBTokenFormat(t *testing.T) {
	for kind, prefix := range map[string]string{KindAPI: "upt_api_", KindMCP: "upt_mcp_"} {
		tok, display := NewDBToken(kind)
		require.True(t, strings.HasPrefix(tok, prefix))
		require.Len(t, tok, len(prefix)+43)
		require.Regexp(t, b64url, tok[len(prefix):])
		require.Len(t, display, DisplayPrefixLen)
		require.Equal(t, tok[len(prefix):len(prefix)+8], display)

		k, d, ok := ParseDBToken(tok)
		require.True(t, ok)
		require.Equal(t, kind, k)
		require.Equal(t, display, d)
	}
	require.Panics(t, func() { NewDBToken("scim") })
}

func TestParseDBTokenRefusesOtherShapes(t *testing.T) {
	good, _ := NewDBToken(KindAPI)
	for _, s := range []string{
		"",
		"upt_api_",
		good[:len(good)-1],           // short
		good + "A",                   // long
		good[:len(good)-1] + "+",     // not base64url
		"upt_xyz_" + good[8:],        // unknown kind
		"UPT_API_" + good[8:],        // case matters
		strings.Repeat("a", 51),      // an api_token of the same length
		"Bearer " + good,             // header not stripped
		" " + good,                   // leading space
		"upt_mcp_" + good[8:] + "\n", // trailing newline
	} {
		_, _, ok := ParseDBToken(s)
		require.False(t, ok, "%q", s)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes := NewRecoveryCodes(RecoveryCodeCount)
	require.Len(t, codes, 10)
	shape := regexp.MustCompile(`^[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}-[a-z2-7]{4}$`)
	seen := map[string]bool{}
	for _, c := range codes {
		require.Regexp(t, shape, c)
		require.False(t, seen[c])
		seen[c] = true
	}
	c := codes[0]
	typed := strings.ToUpper(strings.ReplaceAll(c, "-", " "))
	require.Equal(t, strings.ReplaceAll(c, "-", ""), NormalizeRecoveryCode(typed))
	require.Equal(t, HashRecoveryCode(c), HashRecoveryCode(typed))
	require.NotEqual(t, HashRecoveryCode(c), HashRecoveryCode(codes[1]))
}

func TestCSRFToken(t *testing.T) {
	// base64url(HMAC-SHA256(key="session-token", "uptight-csrf-v1")); the web
	// computes the same value with Node's crypto.
	tok := CSRFToken("session-token")
	require.Equal(t, "UWYlo1-iLuhCiBsRPkqmdh3xz1DOsD6UcB0J9N5-rKI", tok)
	require.Equal(t, tok, CSRFToken("session-token"))
	require.NotEqual(t, tok, CSRFToken("session-tokeN"))
	require.True(t, CheckCSRF("session-token", tok))
	require.False(t, CheckCSRF("session-token", tok[:42]))
	require.False(t, CheckCSRF("session-token", ""))
	require.False(t, CheckCSRF("other", tok))
}
