package password

import (
	_ "embed"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Length rules: the default minimum, and the floor no setting may go under.
const (
	DefaultMinLength = 12
	FloorMinLength   = 8
)

// Policy is the rule for new passwords, in the NIST 800-63B style: a minimum
// length, no composition rules, and no password that is common or equal to
// the user's name or email.
type Policy struct {
	// MinLength in characters. Zero means DefaultMinLength; values under
	// FloorMinLength are raised to it.
	MinLength int
}

// Reasons a password is refused.
const (
	ReasonTooShort    = "too_short"
	ReasonTooLong     = "too_long"
	ReasonInvalid     = "invalid"
	ReasonSameAsName  = "same_as_username"
	ReasonSameAsEmail = "same_as_email"
	ReasonCommon      = "common"
)

// PolicyError says why a password was refused. Message is plain text for the
// person choosing the password.
type PolicyError struct {
	Reason  string
	Message string
}

func (e *PolicyError) Error() string { return e.Message }

// Min is the effective minimum length.
func (p Policy) Min() int {
	switch {
	case p.MinLength == 0:
		return DefaultMinLength
	case p.MinLength < FloorMinLength:
		return FloorMinLength
	}
	return p.MinLength
}

// Check returns nil when password may be used by the user with this username
// and email, or a *PolicyError saying why not.
func (p Policy) Check(password, username, email string) error {
	if len(password) > MaxBytes {
		return &PolicyError{ReasonTooLong, "Use at most 1024 bytes."}
	}
	if !utf8.ValidString(password) {
		return &PolicyError{ReasonInvalid, "The password contains invalid characters."}
	}
	if n := p.Min(); utf8.RuneCountInString(password) < n {
		return &PolicyError{ReasonTooShort, "Use at least " + strconv.Itoa(n) + " characters."}
	}
	lower := strings.ToLower(password)
	if username != "" && lower == strings.ToLower(username) {
		return &PolicyError{ReasonSameAsName, "The password cannot be your username."}
	}
	if email != "" && lower == strings.ToLower(email) {
		return &PolicyError{ReasonSameAsEmail, "The password cannot be your email address."}
	}
	if IsCommon(password) {
		return &PolicyError{ReasonCommon, "This password is too common. Choose another."}
	}
	return nil
}

//go:embed common.txt
var commonTxt string

var common = sync.OnceValue(func() map[string]struct{} {
	m := make(map[string]struct{}, 10_000)
	for line := range strings.Lines(commonTxt) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m[line] = struct{}{}
	}
	return m
})

// IsCommon reports whether password, ignoring case, is in the embedded list of
// the 10,000 most common passwords.
func IsCommon(password string) bool {
	_, ok := common()[strings.ToLower(password)]
	return ok
}
