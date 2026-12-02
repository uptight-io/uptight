// Package selfupdate replaces the running uptight-agent binary with a newer
// signed release, for installs that are not upgraded by apt (macOS, Windows,
// FreeBSD and Linux binary installs).
//
// The trust anchors are compiled into the agent and never come from
// central: ReleaseKey, the Ed25519 public keys releases are signed with, and
// DefaultBaseURL, where releases are downloaded from (agent.yaml may
// override the URL with upgrade_url, never the key). Central only names a
// version, exactly as it does for apt upgrades. The agent downloads that
// version's binary and its .sig file, and replaces itself only when the
// signature verifies under one of the compiled-in keys and names this very
// version, OS and architecture, and the binary's SHA-256. A compromised
// central can therefore only choose among releases signed with an offline
// release key, and never downgrade: it cannot make a host run anything
// else.
//
// Before the swap the verified download is run once as `<file> selftest -c
// <agent.yaml>` (RunSelftest), so a signed release that cannot start on
// this host, or would refuse its agent.yaml, is refused while the running
// binary can still say so. After the swap the
// agent exits with ExitRestart, and the service manager
// (systemd, launchd, daemon(8) or the Windows service manager) starts the
// new binary. The new binary must reach central within ConfirmWindow, and
// within MaxStarts starts; otherwise the previous binary is put back.
package selfupdate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"uptight.io/uptight/internal/agentproto"
)

// ReleaseKey is the list of Ed25519 public keys that release binaries may
// be signed with: base64 (standard encoding) keys separated by commas, at
// most MaxReleaseKeys of them. A release is accepted when its signature
// verifies under any one of them, so the list holds the current key and
// spares kept offline elsewhere: if the current key is lost or
// compromised, the next release is signed with a spare (and drops the bad
// key from the list). It is set at build time:
//
//	-ldflags "-X uptight.io/uptight/internal/agent/selfupdate.ReleaseKey=<base64>[,<base64>...]"
//
// Empty (the default for development builds) means self-update is
// unavailable: "this build has no release key".
var ReleaseKey = ""

// DefaultBaseURL is where releases are downloaded from unless agent.yaml
// sets upgrade_url. It is set at build time like ReleaseKey. The files are
// <base>/<version>/uptight-agent-<version>-<goos>-<goarch>[.exe] and the
// same name with ".sig" appended.
var DefaultBaseURL = ""

const (
	// sigMagic is the first line of the signed message and of a .sig file;
	// it names the format, so a signature made for anything else never
	// verifies as an agent release.
	sigMagic = "uptight-agent-release-v1"

	// MaxBinaryBytes caps a downloaded release binary.
	MaxBinaryBytes = 100 << 20
	// MaxSigBytes caps a .sig file. A valid one is about 200 bytes.
	MaxSigBytes = 1 << 10

	// ExitRestart is the exit status that asks the service manager to start
	// the agent again: after a swap, to run the new binary, and after a
	// rollback, to run the previous one. It is EX_TEMPFAIL from
	// sysexits.h; 78 (EX_CONFIG) stays "fix agent.yaml, do not restart".
	ExitRestart = 75

	// MaxReleaseKeys caps the keys in a ReleaseKey list.
	MaxReleaseKeys = 3
)

// ErrRestart is returned by the agent's Run when it stopped so that the
// service manager starts it again (ExitRestart).
var ErrRestart = errors.New("restart requested to run another agent binary")

// tokenRe is a GOOS or GOARCH value.
var tokenRe = regexp.MustCompile(`^[a-z0-9]{1,16}$`)

// sha256Re is a lowercase hex SHA-256.
var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Release names one signed agent binary.
type Release struct {
	Version string // strict x.y.z
	GOOS    string
	GOARCH  string
	SHA256  string // lowercase hex of the binary
}

// Message is the canonical message that is signed for r:
//
//	uptight-agent-release-v1\n<version>\n<goos>\n<goarch>\n<sha256 hex>\n
func (r Release) Message() []byte {
	return []byte(sigMagic + "\n" + r.Version + "\n" + r.GOOS + "\n" + r.GOARCH + "\n" + r.SHA256 + "\n")
}

// validate checks every field's syntax.
func (r Release) validate() error {
	if _, ok := agentproto.ParseStrictVersion(r.Version); !ok {
		return fmt.Errorf("version %q is not x.y.z", clip(r.Version))
	}
	if !tokenRe.MatchString(r.GOOS) {
		return fmt.Errorf("goos %q is not valid", clip(r.GOOS))
	}
	if !tokenRe.MatchString(r.GOARCH) {
		return fmt.Errorf("goarch %q is not valid", clip(r.GOARCH))
	}
	if !sha256Re.MatchString(r.SHA256) {
		return errors.New("sha256 is not 64 lowercase hex digits")
	}
	return nil
}

// BinaryName is the file name of a release binary:
// uptight-agent-<version>-<goos>-<goarch>, plus ".exe" on Windows. It is
// the name `make build-agents` writes.
func BinaryName(version, goos, goarch string) string {
	name := "uptight-agent-" + version + "-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// Signature is a parsed .sig file: the signed fields and the signature.
type Signature struct {
	Release
	Sig []byte // 64 bytes
}

// FormatSig is the .sig file for r and its signature sig: the five lines
// of r.Message(), then the base64 signature and a newline.
func FormatSig(r Release, sig []byte) []byte {
	return append(r.Message(), []byte(base64.StdEncoding.EncodeToString(sig)+"\n")...)
}

// ParseSig parses a .sig file strictly: at most MaxSigBytes, exactly six
// newline-terminated lines (no carriage returns), the first being the
// format line, each field well-formed and the signature canonical base64
// of 64 bytes.
func ParseSig(b []byte) (Signature, error) {
	if len(b) > MaxSigBytes {
		return Signature{}, fmt.Errorf("signature file is larger than %d bytes", MaxSigBytes)
	}
	if bytes.ContainsRune(b, '\r') {
		return Signature{}, errors.New("signature file has a carriage return")
	}
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return Signature{}, errors.New("signature file does not end with a newline")
	}
	lines := strings.Split(string(b[:len(b)-1]), "\n")
	if len(lines) != 6 {
		return Signature{}, fmt.Errorf("signature file has %d lines, want 6", len(lines))
	}
	if lines[0] != sigMagic {
		return Signature{}, fmt.Errorf("signature file does not start with %q", sigMagic)
	}
	s := Signature{Release: Release{Version: lines[1], GOOS: lines[2], GOARCH: lines[3], SHA256: lines[4]}}
	if err := s.Release.validate(); err != nil {
		return Signature{}, fmt.Errorf("signature file: %w", err)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(lines[5])
	if err != nil || len(sig) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(sig) != lines[5] {
		return Signature{}, errors.New("signature file: the signature is not 64 bytes of base64")
	}
	s.Sig = sig
	return s, nil
}

// Verify checks the signature of s's fields under any of keys.
func (s Signature) Verify(keys []ed25519.PublicKey) error {
	if len(keys) == 0 {
		return errors.New("this build has no release key")
	}
	for _, pub := range keys {
		if len(pub) != ed25519.PublicKeySize {
			return errors.New("the release key is not an Ed25519 public key")
		}
	}
	for _, pub := range keys {
		if ed25519.Verify(pub, s.Release.Message(), s.Sig) {
			return nil
		}
	}
	if len(keys) == 1 {
		return errors.New("the signature does not verify with this build's release key")
	}
	return fmt.Errorf("the signature does not verify with any of this build's %d release keys", len(keys))
}

// Check verifies s under any of keys and that it names want's version, OS
// and architecture (and SHA-256, when want has one).
func (s Signature) Check(keys []ed25519.PublicKey, want Release) error {
	if err := s.Verify(keys); err != nil {
		return err
	}
	switch {
	case s.Version != want.Version:
		return fmt.Errorf("the signature is for version %s, not %s", s.Version, want.Version)
	case s.GOOS != want.GOOS || s.GOARCH != want.GOARCH:
		return fmt.Errorf("the signature is for %s/%s, not %s/%s", s.GOOS, s.GOARCH, want.GOOS, want.GOARCH)
	case want.SHA256 != "" && s.SHA256 != want.SHA256:
		return fmt.Errorf("the binary's sha256 %s does not match the signed %s", want.SHA256, s.SHA256)
	}
	return nil
}

// ParsePublicKey decodes a base64 (standard encoding) Ed25519 public key.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("not a base64 Ed25519 public key (32 bytes)")
	}
	return ed25519.PublicKey(b), nil
}

// ParsePublicKeys decodes a ReleaseKey list: one to MaxReleaseKeys base64
// Ed25519 public keys separated by commas, with no spaces, empty entries
// or repeats. Space around the whole list (a trailing newline) is ignored.
func ParsePublicKeys(s string) ([]ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("no release key")
	}
	parts := strings.Split(s, ",")
	if len(parts) > MaxReleaseKeys {
		return nil, fmt.Errorf("%d release keys, at most %d", len(parts), MaxReleaseKeys)
	}
	keys := make([]ed25519.PublicKey, 0, len(parts))
	for i, p := range parts {
		if p == "" || strings.TrimSpace(p) != p {
			return nil, fmt.Errorf("release key %d of %d is empty or has spaces around it", i+1, len(parts))
		}
		k, err := ParsePublicKey(p)
		if err != nil {
			return nil, fmt.Errorf("release key %d of %d: %w", i+1, len(parts), err)
		}
		for _, prev := range keys {
			if prev.Equal(k) {
				return nil, fmt.Errorf("release key %d of %d is listed twice", i+1, len(parts))
			}
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// FormatPublicKeys is the ReleaseKey list of keys: their base64, joined
// with commas. It is the exact string ParsePublicKeys accepts back, and
// the one a binary built with these keys contains.
func FormatPublicKeys(keys []ed25519.PublicKey) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = base64.StdEncoding.EncodeToString(k)
	}
	return strings.Join(parts, ",")
}

// ValidateBaseURL checks a release base URL: https (http only when
// allowHTTP), a host, and no credentials, query or fragment. It returns the
// URL without a trailing slash.
func ValidateBaseURL(raw string, allowHTTP bool) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("upgrade_url is not a URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !allowHTTP {
			return "", errors.New("upgrade_url must use https (set allow_insecure_http: true to override)")
		}
	default:
		return "", errors.New("upgrade_url must be an https URL")
	}
	if u.Host == "" {
		return "", errors.New("upgrade_url has no host")
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", errors.New("upgrade_url must not have credentials, a query or a fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}

// clip shortens s for an error message.
func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "…"
	}
	return s
}
