package totp

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var rfcSeed = []byte("12345678901234567890")

// RFC 6238 appendix B, SHA-1 column (8 digits).
func TestRFC6238Vectors(t *testing.T) {
	for _, v := range []struct {
		unix int64
		code string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		step := Step(time.Unix(v.unix, 0))
		require.Equal(t, v.code, hotp(rfcSeed, uint64(step), 8), "T=%d", v.unix)
		// The 6-digit code is the last six digits.
		require.Equal(t, v.code[2:], Code(rfcSeed, step), "T=%d", v.unix)
	}
}

// RFC 4226 appendix D.
func TestRFC4226Vectors(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		require.Equal(t, w, Code(rfcSeed, int64(i)), "counter %d", i)
	}
}

func TestVerifyWindowAndReplay(t *testing.T) {
	secret := NewSecret()
	require.Len(t, secret, SecretSize)
	now := time.Unix(1_800_000_015, 0)
	cur := Step(now)

	// ±1 step is accepted; ±2 is not.
	for _, d := range []int64{-1, 0, 1} {
		step, ok := Verify(secret, Code(secret, cur+d), now, 0)
		require.True(t, ok, "offset %d", d)
		require.Equal(t, cur+d, step)
	}
	for _, d := range []int64{-2, 2} {
		_, ok := Verify(secret, Code(secret, cur+d), now, 0)
		require.False(t, ok, "offset %d", d)
	}

	// Replay: once a step is used, that code and older ones are refused.
	step, ok := Verify(secret, Code(secret, cur), now, 0)
	require.True(t, ok)
	_, ok = Verify(secret, Code(secret, cur), now, step)
	require.False(t, ok, "same code twice")
	_, ok = Verify(secret, Code(secret, cur-1), now, step)
	require.False(t, ok, "an older code after a newer one")
	next, ok := Verify(secret, Code(secret, cur+1), now.Add(Period), step)
	require.True(t, ok, "the next step works")
	require.Equal(t, cur+1, next)
}

func TestVerifyInput(t *testing.T) {
	secret := NewSecret()
	now := time.Unix(1_800_000_000, 0)
	c := Code(secret, Step(now))

	_, ok := Verify(secret, c[:3]+" "+c[3:], now, 0)
	require.True(t, ok, "a space in the middle is fine")
	_, ok = Verify(secret, " "+c+"\t", now, 0)
	require.True(t, ok)

	for _, bad := range []string{"", c[:5], c + "0", "12345a", "١٢٣٤٥٦", "+12345"} {
		_, ok := Verify(secret, bad, now, 0)
		require.False(t, ok, "%q", bad)
	}
	_, ok = Verify(NewSecret(), c, now, 0)
	require.False(t, ok, "another secret")
}

func TestURI(t *testing.T) {
	secret := []byte("12345678901234567890")
	u, err := url.Parse(URI("Uptight", "alice@example.com", secret))
	require.NoError(t, err)
	require.Equal(t, "otpauth", u.Scheme)
	require.Equal(t, "totp", u.Host)
	require.Equal(t, "/Uptight:alice@example.com", u.Path)
	q := u.Query()
	require.Equal(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", q.Get("secret"))
	require.Equal(t, "Uptight", q.Get("issuer"))
	require.Equal(t, "SHA1", q.Get("algorithm"))
	require.Equal(t, "6", q.Get("digits"))
	require.Equal(t, "30", q.Get("period"))

	sp := URI("Uptight prod", "bob smith", secret)
	require.True(t, strings.HasPrefix(sp, "otpauth://totp/Uptight%20prod:bob%20smith?"), sp)
	require.Equal(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", EncodeSecret(secret))
}
