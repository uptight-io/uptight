package auth

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, KeySize) }

func TestSealRoundTrip(t *testing.T) {
	s, err := NewSealer(key(1))
	require.NoError(t, err)
	ad := SealAD("totp", 42)
	sealed := s.Seal([]byte("seed-bytes"), ad)
	require.NotContains(t, string(sealed), "seed-bytes")

	pt, stale, err := s.Open(sealed, ad)
	require.NoError(t, err)
	require.False(t, stale)
	require.Equal(t, "seed-bytes", string(pt))

	again := s.Seal([]byte("seed-bytes"), ad)
	require.NotEqual(t, sealed, again, "every seal uses a fresh nonce")
}

func TestSealBindsAdditionalData(t *testing.T) {
	s, err := NewSealer(key(1))
	require.NoError(t, err)
	sealed := s.Seal([]byte("x"), SealAD("totp", 1))

	_, _, err = s.Open(sealed, SealAD("totp", 2))
	require.ErrorIs(t, err, ErrSealed, "another row")
	_, _, err = s.Open(sealed, SealAD("refresh_token", 1))
	require.ErrorIs(t, err, ErrSealed, "another column")
}

func TestSealRejectsDamage(t *testing.T) {
	s, err := NewSealer(key(1))
	require.NoError(t, err)
	ad := SealAD("totp", 1)
	sealed := s.Seal([]byte("secret"), ad)

	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 0x01
		_, _, err := s.Open(bad, ad)
		require.Error(t, err, "byte %d flipped", i)
	}
	_, _, err = s.Open(sealed[:sealOverhead-1], ad)
	require.ErrorIs(t, err, ErrSealed)
	_, _, err = s.Open(nil, ad)
	require.ErrorIs(t, err, ErrSealed)
}

func TestSealRotationThroughPreviousKeys(t *testing.T) {
	old, err := NewSealer(key(1))
	require.NoError(t, err)
	ad := SealAD("totp", 7)
	sealedOld := old.Seal([]byte("seed"), ad)

	// After rotation: key 2 is current, key 1 is a previous key.
	rotated, err := NewSealer(key(2), key(1))
	require.NoError(t, err)
	pt, stale, err := rotated.Open(sealedOld, ad)
	require.NoError(t, err)
	require.True(t, stale)
	require.Equal(t, "seed", string(pt))

	resealed, changed, err := rotated.Reseal(sealedOld, ad)
	require.NoError(t, err)
	require.True(t, changed)
	_, stale, err = rotated.Open(resealed, ad)
	require.NoError(t, err)
	require.False(t, stale)

	same, changed, err := rotated.Reseal(resealed, ad)
	require.NoError(t, err)
	require.False(t, changed)
	require.Equal(t, resealed, same)

	// Once key 1 is dropped, the resealed value still opens and the old one
	// does not.
	only2, err := NewSealer(key(2))
	require.NoError(t, err)
	_, _, err = only2.Open(resealed, ad)
	require.NoError(t, err)
	_, _, err = only2.Open(sealedOld, ad)
	require.ErrorIs(t, err, ErrUnknownKey)
}

func TestSealerKeyChecks(t *testing.T) {
	_, err := NewSealer(make([]byte, 16))
	require.Error(t, err)
	_, err = NewSealer(key(1), make([]byte, 31))
	require.ErrorContains(t, err, "previous_secret_keys[0]")

	s, err := NewSealer(key(1), key(1), key(2))
	require.NoError(t, err)
	require.Len(t, s.keys, 2, "duplicate keys collapse")
}

func TestDecodeKey(t *testing.T) {
	raw := key(0xfb)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		got, err := DecodeKey(" " + enc.EncodeToString(raw) + "\n")
		require.NoError(t, err)
		require.Equal(t, raw, got)
	}
	_, err := DecodeKey(base64.StdEncoding.EncodeToString(make([]byte, 16)))
	require.ErrorContains(t, err, "16 bytes")
	_, err = DecodeKey("not base64!")
	require.Error(t, err)

	g := GenerateKey()
	b, err := DecodeKey(g)
	require.NoError(t, err)
	require.Len(t, b, KeySize)
	require.NotEqual(t, g, GenerateKey())
}

func TestParseSealer(t *testing.T) {
	k1, k2 := GenerateKey(), GenerateKey()
	a, err := ParseSealer(k1, nil)
	require.NoError(t, err)
	sealed := a.Seal([]byte("v"), SealAD("vapid", 0))

	b, err := ParseSealer(k2, []string{k1})
	require.NoError(t, err)
	pt, stale, err := b.Open(sealed, SealAD("vapid", 0))
	require.NoError(t, err)
	require.True(t, stale)
	require.Equal(t, "v", string(pt))

	_, err = ParseSealer(k2, []string{"short"})
	require.ErrorContains(t, err, "previous_secret_keys[0]")
	_, err = ParseSealer("", nil)
	require.ErrorContains(t, err, "secret_key")
}
