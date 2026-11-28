// Package totp implements RFC 6238 time-based one-time passwords as
// authenticator apps use them: HMAC-SHA1, 6 digits, a 30-second step.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"net/url"
	"strings"
	"time"
)

const (
	// SecretSize is the seed length in bytes (160 bits, as RFC 4226 advises).
	SecretSize = 20
	// Digits is the code length.
	Digits = 6
	// Period is the step length.
	Period = 30 * time.Second
	// Skew is how many steps before and after now a code may be from.
	Skew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a random seed. Seal it before storing it.
func NewSecret() []byte {
	s := make([]byte, SecretSize)
	_, _ = rand.Read(s)
	return s
}

// EncodeSecret is the seed in unpadded base32, for typing into an app by hand.
func EncodeSecret(secret []byte) string {
	return b32.EncodeToString(secret)
}

// URI is the otpauth:// URI an authenticator app reads from the QR code. The
// label is "issuer:account", and the parameters spell out the defaults so
// every app agrees on them.
func URI(issuer, account string, secret []byte) string {
	v := url.Values{}
	v.Set("secret", EncodeSecret(secret))
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", "6")
	v.Set("period", "30")
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	return "otpauth://totp/" + label + "?" + v.Encode()
}

// Step is the time step number of t.
func Step(t time.Time) int64 {
	return t.Unix() / int64(Period/time.Second)
}

// Code is the code for a step.
func Code(secret []byte, step int64) string {
	return hotp(secret, uint64(step), Digits)
}

// hotp is RFC 4226 HOTP with SHA-1 and the given number of digits.
func hotp(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	s := make([]byte, digits)
	v %= mod
	for i := digits - 1; i >= 0; i-- {
		s[i] = byte('0' + v%10)
		v /= 10
	}
	return string(s)
}

// Normalize drops spaces and dashes from a typed code ("123 456").
func Normalize(code string) string {
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, code)
}

// Verify checks a typed code at time now. It accepts the steps from now-Skew
// to now+Skew, and only a step after lastStep, so a code works once. On
// success it returns the matched step, which the caller stores as the new
// last_step in the same transaction.
func Verify(secret []byte, code string, now time.Time, lastStep int64) (step int64, ok bool) {
	code = Normalize(code)
	if len(code) != Digits {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	cur := Step(now)
	for s := cur - Skew; s <= cur+Skew; s++ {
		if s <= lastStep || s < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1 {
			return s, true
		}
	}
	return 0, false
}
