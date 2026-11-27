package password

import (
	"context"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/argon2"
)

// fast keeps the tests quick; one test runs DefaultParams.
var fast = Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestHashVerifyRoundTrip(t *testing.T) {
	h := NewHasher(fast, 2, time.Second)
	ctx := context.Background()
	phc, err := h.Hash(ctx, "correct horse battery staple")
	require.NoError(t, err)
	require.Regexp(t, regexp.MustCompile(`^\$argon2id\$v=19\$m=64,t=1,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`), phc)

	ok, rehash, err := h.Verify(ctx, "correct horse battery staple", phc)
	require.NoError(t, err)
	require.True(t, ok)
	require.False(t, rehash)

	ok, rehash, err = h.Verify(ctx, "correct horse battery stapler", phc)
	require.NoError(t, err)
	require.False(t, ok)
	require.False(t, rehash)

	other, err := h.Hash(ctx, "correct horse battery staple")
	require.NoError(t, err)
	require.NotEqual(t, phc, other, "fresh salt per hash")
}

func TestDefaultParams(t *testing.T) {
	require.Equal(t, Params{Memory: 65536, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}, DefaultParams)
	h := Default()
	phc, err := h.Hash(context.Background(), "a long enough password")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=2,p=1$"), phc)
	ok, rehash, err := h.Verify(context.Background(), "a long enough password", phc)
	require.NoError(t, err)
	require.True(t, ok)
	require.False(t, rehash)
}

// A hash made by another implementation (the reference argon2 package with a
// known salt) verifies, so the PHC encoding is the standard one.
func TestVerifyKnownHash(t *testing.T) {
	salt, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	key := argon2.IDKey([]byte("password"), salt, 1, 64, 1, 32)
	phc := encode(fast, salt, key)
	require.Equal(t, "$argon2id$v=19$m=64,t=1,p=1$AAECAwQFBgcICQoLDA0ODw$", phc[:len(phc)-43])
	ok, _, err := NewHasher(fast, 1, time.Second).Verify(context.Background(), "password", phc)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestRehashWhenParamsChange(t *testing.T) {
	ctx := context.Background()
	old := NewHasher(fast, 1, time.Second)
	phc, err := old.Hash(ctx, "pw-pw-pw-pw-pw")
	require.NoError(t, err)

	for name, p := range map[string]Params{
		"memory":  {Memory: 128, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32},
		"time":    {Memory: 64, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32},
		"threads": {Memory: 64, Time: 1, Threads: 2, SaltLen: 16, KeyLen: 32},
		"key":     {Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 24},
		"salt":    {Memory: 64, Time: 1, Threads: 1, SaltLen: 24, KeyLen: 32},
	} {
		ok, rehash, err := NewHasher(p, 1, time.Second).Verify(ctx, "pw-pw-pw-pw-pw", phc)
		require.NoError(t, err, name)
		require.True(t, ok, name)
		require.True(t, rehash, name)
	}
	// A wrong password never asks for a rehash.
	ok, rehash, err := NewHasher(DefaultParams, 1, time.Second).Verify(ctx, "nope", phc)
	require.NoError(t, err)
	require.False(t, ok)
	require.False(t, rehash)
}

func TestVerifyBadHashes(t *testing.T) {
	h := NewHasher(fast, 1, time.Second)
	ctx := context.Background()
	good, err := h.Hash(ctx, "x")
	require.NoError(t, err)
	parts := strings.Split(good, "$")
	salt, key := parts[4], parts[5]
	for _, s := range []string{
		"",
		"plain",
		"$argon2i$v=19$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=16$m=64,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=1,x=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,m=64,t=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=0,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=0$" + salt + "$" + key,
		"$argon2id$v=19$m=4,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=2097152,t=1,p=1$" + salt + "$" + key, // 2 GiB
		"$argon2id$v=19$m=64,t=100,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=300$" + salt + "$" + key,
		"$argon2id$v=19$m=-1,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "=$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$AAAA$" + key,
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "$AAAA",
		"$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + key + "$",
		"x$argon2id$v=19$m=64,t=1,p=1$" + salt + "$" + key,
	} {
		_, _, err := h.Verify(ctx, "x", s)
		require.ErrorIs(t, err, ErrBadHash, "%q", s)
	}
}

func TestLengthCap(t *testing.T) {
	h := NewHasher(fast, 1, time.Second)
	ctx := context.Background()
	max := strings.Repeat("a", MaxBytes)
	phc, err := h.Hash(ctx, max)
	require.NoError(t, err)

	_, err = h.Hash(ctx, max+"a")
	require.ErrorIs(t, err, ErrTooLong)
	_, _, err = h.Verify(ctx, max+"a", phc)
	require.ErrorIs(t, err, ErrTooLong)
	require.ErrorIs(t, h.Dummy(ctx, max+"a"), ErrTooLong)
}

func TestConcurrencyCapAnswersBusy(t *testing.T) {
	h := NewHasher(fast, 2, 50*time.Millisecond)
	ctx := context.Background()
	phc, err := h.Hash(ctx, "pw")
	require.NoError(t, err)

	// Two slow hashes hold both slots.
	h.sem <- struct{}{}
	h.sem <- struct{}{}

	start := time.Now()
	_, err = h.Hash(ctx, "pw")
	require.ErrorIs(t, err, ErrBusy)
	require.GreaterOrEqual(t, time.Since(start), 50*time.Millisecond)
	_, _, err = h.Verify(ctx, "pw", phc)
	require.ErrorIs(t, err, ErrBusy)
	require.ErrorIs(t, h.Dummy(ctx, "pw"), ErrBusy)

	// A cancelled request stops waiting at once.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, err = h.Hash(cctx, "pw")
	require.ErrorIs(t, err, context.Canceled)

	// A slot that frees up within the wait is taken.
	go func() {
		time.Sleep(10 * time.Millisecond)
		<-h.sem
	}()
	h.wait = 5 * time.Second
	ok, _, err := h.Verify(ctx, "pw", phc)
	require.NoError(t, err)
	require.True(t, ok)
	require.Len(t, h.sem, 1, "the finished hash gave its slot back")
}

func TestDummyRunsAHash(t *testing.T) {
	h := NewHasher(fast, 1, time.Second)
	require.NoError(t, h.Dummy(context.Background(), "whatever"))
	require.Empty(t, h.sem)
	require.Equal(t, fast, h.Params())
}
