// Package auth holds the building blocks of sign-in: sealing secrets at rest,
// random tokens and their hashes, the TOTP QR code and in-memory rate limits.
// Password hashing lives in auth/password and TOTP codes in auth/totp.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// KeySize is the length of auth.secret_key once decoded, in bytes.
const KeySize = 32

// sealVersion is the first byte of every sealed value.
const sealVersion = 1

// Sealed layout: version (1) | key id (4) | nonce (12) | ciphertext and tag.
const (
	keyIDSize    = 4
	nonceSize    = 12
	sealOverhead = 1 + keyIDSize + nonceSize + 16
)

var (
	// ErrUnknownKey means the value was sealed with a key that is neither
	// secret_key nor one of previous_secret_keys.
	ErrUnknownKey = errors.New("sealed with an unknown key")
	// ErrSealed means the value is damaged, or was sealed for another row.
	ErrSealed = errors.New("sealed value cannot be opened")
)

// DecodeKey decodes a secret_key: base64 (standard or URL alphabet, with or
// without padding) of exactly 32 bytes.
func DecodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			if len(b) != KeySize {
				return nil, fmt.Errorf("must be base64 of %d bytes, not %d bytes (%s)", KeySize, len(b), keyHint)
			}
			return b, nil
		}
	}
	return nil, fmt.Errorf("must be base64 of %d bytes (%s)", KeySize, keyHint)
}

// keyHint says how to make a secret key, for DecodeKey's errors.
const keyHint = "generate one with: head -c 32 /dev/urandom | base64"

// GenerateKey returns a new random secret_key, base64 encoded.
func GenerateKey() string {
	return base64.StdEncoding.EncodeToString(randomBytes(KeySize))
}

type sealKey struct {
	id   [keyIDSize]byte
	aead cipher.AEAD
}

// Sealer encrypts small secrets (TOTP seeds, IdP tokens, VAPID keys) with
// AES-256-GCM. It seals with the current key and opens with the current key or
// any previous one, so a key can be rotated without losing data.
type Sealer struct {
	current sealKey
	keys    map[[keyIDSize]byte]sealKey
}

// NewSealer returns a Sealer for the current key and the previous keys
// (decrypt only). Every key must be KeySize bytes.
func NewSealer(current []byte, previous ...[]byte) (*Sealer, error) {
	cur, err := newSealKey(current)
	if err != nil {
		return nil, fmt.Errorf("secret_key: %w", err)
	}
	s := &Sealer{current: cur, keys: map[[keyIDSize]byte]sealKey{cur.id: cur}}
	for i, p := range previous {
		k, err := newSealKey(p)
		if err != nil {
			return nil, fmt.Errorf("previous_secret_keys[%d]: %w", i, err)
		}
		if _, dup := s.keys[k.id]; dup {
			continue
		}
		s.keys[k.id] = k
	}
	return s, nil
}

// ParseSealer decodes the base64 current and previous keys and returns a
// Sealer for them.
func ParseSealer(current string, previous []string) (*Sealer, error) {
	cur, err := DecodeKey(current)
	if err != nil {
		return nil, fmt.Errorf("secret_key: %w", err)
	}
	prev := make([][]byte, 0, len(previous))
	for i, p := range previous {
		b, err := DecodeKey(p)
		if err != nil {
			return nil, fmt.Errorf("previous_secret_keys[%d]: %w", i, err)
		}
		prev = append(prev, b)
	}
	return NewSealer(cur, prev...)
}

// newSealKey derives the AES key and the key id from a configured key, so the
// raw key is never used directly and the id reveals nothing about it.
func newSealKey(key []byte) (sealKey, error) {
	if len(key) != KeySize {
		return sealKey{}, fmt.Errorf("key is %d bytes, want %d", len(key), KeySize)
	}
	aesKey, err := hkdf.Key(sha256.New, key, nil, "uptight-seal-v1", 32)
	if err != nil {
		return sealKey{}, err
	}
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return sealKey{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return sealKey{}, err
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte("uptight-seal-key-id-v1"))
	var k sealKey
	copy(k.id[:], m.Sum(nil))
	k.aead = aead
	return k, nil
}

// SealAD is the additional data that binds a sealed value to its place: the
// purpose (for example "totp" or "refresh_token") and the row id. A value
// copied to another row or column then fails to open.
func SealAD(purpose string, id int64) []byte {
	return []byte("uptight:" + purpose + ":" + strconv.FormatInt(id, 10))
}

// Seal encrypts plaintext under the current key, bound to ad.
func (s *Sealer) Seal(plaintext, ad []byte) []byte {
	out := make([]byte, 1+keyIDSize+nonceSize, sealOverhead+len(plaintext))
	out[0] = sealVersion
	copy(out[1:], s.current.id[:])
	copy(out[1+keyIDSize:], randomBytes(nonceSize))
	nonce := out[1+keyIDSize : 1+keyIDSize+nonceSize]
	return s.current.aead.Seal(out, nonce, plaintext, ad)
}

// Open decrypts a value made by Seal with the same ad. stale is true when a
// previous key sealed it, so the caller should seal it again (Reseal).
func (s *Sealer) Open(sealed, ad []byte) (plaintext []byte, stale bool, err error) {
	if len(sealed) < sealOverhead || sealed[0] != sealVersion {
		return nil, false, ErrSealed
	}
	var id [keyIDSize]byte
	copy(id[:], sealed[1:])
	k, ok := s.keys[id]
	if !ok {
		return nil, false, ErrUnknownKey
	}
	nonce := sealed[1+keyIDSize : 1+keyIDSize+nonceSize]
	pt, err := k.aead.Open(nil, nonce, sealed[1+keyIDSize+nonceSize:], ad)
	if err != nil {
		return nil, false, ErrSealed
	}
	return pt, id != s.current.id, nil
}

// Reseal opens a sealed value and, when a previous key sealed it, seals it
// again under the current key. changed is false when it was already current,
// and then out is the input unchanged.
func (s *Sealer) Reseal(sealed, ad []byte) (out []byte, changed bool, err error) {
	pt, stale, err := s.Open(sealed, ad)
	if err != nil {
		return nil, false, err
	}
	if !stale {
		return sealed, false, nil
	}
	return s.Seal(pt, ad), true, nil
}

// randomBytes returns n bytes from crypto/rand, which never fails.
func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
