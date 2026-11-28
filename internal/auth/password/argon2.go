// Package password hashes passwords with Argon2id and checks new passwords
// against the policy.
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

// MaxBytes is the longest password accepted, in bytes. Longer ones are refused
// before any hashing, so a huge body cannot buy CPU time.
const MaxBytes = 1024

// Params are the Argon2id cost parameters.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32 // iterations
	Threads uint8
	SaltLen uint32 // bytes
	KeyLen  uint32 // bytes
}

// DefaultParams: 64 MiB, 2 iterations, 1 thread, a 16-byte salt and a 32-byte
// key.
var DefaultParams = Params{Memory: 64 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}

// Defaults for the concurrency cap: at most 2 hashes at once (about 128 MiB
// with DefaultParams), and a caller waits at most 5s for a slot.
const (
	DefaultConcurrency = 2
	DefaultWait        = 5 * time.Second
)

// Limits on the parameters read from a stored hash. The DB is trusted, but a
// damaged row must not make one login allocate gigabytes.
const (
	maxMemory  = 1 << 20 // 1 GiB, in KiB
	maxTime    = 16
	maxThreads = 16
	minSalt    = 8
	maxSalt    = 64
	minKey     = 16
	maxKey     = 64
)

var (
	// ErrBusy means every hashing slot stayed taken for the whole wait. The
	// API answers 429.
	ErrBusy = errors.New("password hashing is busy, try again")
	// ErrTooLong means the password is over MaxBytes.
	ErrTooLong = fmt.Errorf("password is longer than %d bytes", MaxBytes)
	// ErrBadHash means a stored hash is not an Argon2id PHC string this
	// package can read.
	ErrBadHash = errors.New("stored password hash is not a valid argon2id hash")
)

// Hasher hashes and verifies passwords. A semaphore bounds how many Argon2id
// runs happen at once, and so the memory they use.
type Hasher struct {
	params Params
	sem    chan struct{}
	wait   time.Duration
}

// NewHasher returns a Hasher with the given parameters, at most concurrency
// hashes at once, and a wait of at most wait for a slot.
func NewHasher(p Params, concurrency int, wait time.Duration) *Hasher {
	if concurrency < 1 {
		concurrency = 1
	}
	return &Hasher{params: p, sem: make(chan struct{}, concurrency), wait: wait}
}

// Default returns a Hasher with DefaultParams, DefaultConcurrency and
// DefaultWait.
func Default() *Hasher {
	return NewHasher(DefaultParams, DefaultConcurrency, DefaultWait)
}

// Params returns the parameters new hashes use.
func (h *Hasher) Params() Params { return h.params }

// Hash returns the Argon2id PHC string of password, such as
// "$argon2id$v=19$m=65536,t=2,p=1$<salt>$<key>".
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if len(password) > MaxBytes {
		return "", ErrTooLong
	}
	salt := make([]byte, h.params.SaltLen)
	_, _ = rand.Read(salt)
	key, err := h.run(ctx, password, salt, h.params)
	if err != nil {
		return "", err
	}
	return encode(h.params, salt, key), nil
}

// Verify reports whether password matches the stored PHC hash. rehash is true
// on a match whose parameters differ from the Hasher's, so the caller should
// store Hash(password) again.
func (h *Hasher) Verify(ctx context.Context, password, stored string) (ok, rehash bool, err error) {
	if len(password) > MaxBytes {
		return false, false, ErrTooLong
	}
	p, salt, want, err := decode(stored)
	if err != nil {
		return false, false, err
	}
	got, err := h.run(ctx, password, salt, p)
	if err != nil {
		return false, false, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	rehash = p.Memory != h.params.Memory || p.Time != h.params.Time ||
		p.Threads != h.params.Threads || p.KeyLen != h.params.KeyLen ||
		uint32(len(salt)) != h.params.SaltLen
	return true, rehash, nil
}

// Dummy runs one Argon2id hash with the current parameters and discards it.
// Login calls it for an unknown user or a user without a password, so the
// answer takes as long as a wrong password and reveals nothing.
func (h *Hasher) Dummy(ctx context.Context, password string) error {
	if len(password) > MaxBytes {
		return ErrTooLong
	}
	salt := make([]byte, h.params.SaltLen)
	_, err := h.run(ctx, password, salt, h.params)
	return err
}

// run computes the key once a slot is free. It gives up with ErrBusy after
// h.wait, or with the context's error.
func (h *Hasher) run(ctx context.Context, password string, salt []byte, p Params) ([]byte, error) {
	if err := h.acquire(ctx); err != nil {
		return nil, err
	}
	defer func() { <-h.sem }()
	return argon2.IDKey([]byte(password), salt, p.Time, p.Memory, p.Threads, p.KeyLen), nil
}

func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(h.wait)
	defer t.Stop()
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-t.C:
		return ErrBusy
	case <-ctx.Done():
		return ctx.Err()
	}
}

var b64 = base64.RawStdEncoding

func encode(p Params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decode parses an Argon2id PHC string and checks its parameters against the
// limits.
func decode(s string) (Params, []byte, []byte, error) {
	parts := strings.Split(s, "$")
	// "", "argon2id", "v=19", "m=…,t=…,p=…", salt, key
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return Params{}, nil, nil, ErrBadHash
	}
	var p Params
	seen := 0
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return Params{}, nil, nil, ErrBadHash
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return Params{}, nil, nil, ErrBadHash
		}
		switch k {
		case "m":
			p.Memory = uint32(n)
		case "t":
			p.Time = uint32(n)
		case "p":
			if n > 255 {
				return Params{}, nil, nil, ErrBadHash
			}
			p.Threads = uint8(n)
		default:
			return Params{}, nil, nil, ErrBadHash
		}
		seen++
	}
	if seen != 3 || p.Time < 1 || p.Time > maxTime || p.Threads < 1 || p.Threads > maxThreads ||
		p.Memory < 8*uint32(p.Threads) || p.Memory > maxMemory {
		return Params{}, nil, nil, ErrBadHash
	}
	salt, err := b64.DecodeString(parts[4])
	if err != nil || len(salt) < minSalt || len(salt) > maxSalt {
		return Params{}, nil, nil, ErrBadHash
	}
	key, err := b64.DecodeString(parts[5])
	if err != nil || len(key) < minKey || len(key) > maxKey {
		return Params{}, nil, nil, ErrBadHash
	}
	p.SaltLen = uint32(len(salt))
	p.KeyLen = uint32(len(key))
	return p, salt, key, nil
}
