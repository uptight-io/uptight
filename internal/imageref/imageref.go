// Package imageref normalises container image references, so a discovery
// rule's image patterns select an image wherever it is pulled from.
//
// A reference is [registry[:port]/]path[:tag][@digest]. Its normalised name
// is the path alone, in lower case: the registry host, Docker Hub's
// "library/" namespace, the tag and the digest are stripped, so
// "quay.io/oauth2-proxy/oauth2-proxy:v7.6.0",
// "123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop/api@sha256:…" and
// "docker.io/library/nginx:1.25" name "oauth2-proxy/oauth2-proxy",
// "shop/api" and "nginx". A pattern is a normalised name in which "*"
// matches any run of characters, "/" included, and "?" any one character.
package imageref

import (
	"fmt"
	"strings"
)

// MaxPattern is the longest pattern Check accepts, in bytes.
const MaxPattern = 256

// dockerHub are the registry hosts of Docker Hub, whose official images
// live under "library/".
var dockerHub = map[string]bool{"docker.io": true, "index.docker.io": true, "registry-1.docker.io": true}

// StripUserinfo removes a "user:password@" prefix from the registry part of
// ref (the part before the first "/"), and a "scheme://" before it, so no
// credential a reference was written with is kept. A digest ("@sha256:…",
// after the path) is left alone.
func StripUserinfo(ref string) string {
	if _, rest, ok := strings.Cut(ref, "://"); ok {
		ref = rest
	}
	head, tail, hasSlash := strings.Cut(ref, "/")
	if !hasSlash {
		// No path: an "@" here is a digest unless something precedes a
		// ":" that is followed by an "@" (user:pass@host).
		if i := strings.LastIndex(ref, "@"); i >= 0 && !strings.HasPrefix(ref[i+1:], "sha256:") &&
			!strings.HasPrefix(ref[i+1:], "sha512:") {
			return ref[i+1:]
		}
		return ref
	}
	if i := strings.LastIndex(head, "@"); i >= 0 {
		return head[i+1:] + "/" + tail
	}
	return ref
}

// Normalize returns the normalised name of an image reference (see the
// package documentation): "" for an empty reference or one that names no
// image, such as an image ID ("sha256:…").
func Normalize(ref string) string {
	ref = strings.ToLower(strings.TrimSpace(StripUserinfo(ref)))
	if isImageID(ref) {
		return ""
	}
	ref, _, _ = strings.Cut(ref, "@") // the digest
	parts := strings.Split(ref, "/")
	hub := true
	if len(parts) > 1 && isRegistry(parts[0]) {
		hub = dockerHub[parts[0]]
		parts = parts[1:]
	}
	last := len(parts) - 1
	parts[last], _, _ = strings.Cut(parts[last], ":") // the tag
	if hub && len(parts) == 2 && parts[0] == "library" {
		parts = parts[1:]
	}
	return strings.Trim(strings.Join(parts, "/"), "/")
}

// isRegistry reports whether the first component of a reference is a
// registry host, by Docker's rule: it has a "." or a ":", or is localhost.
func isRegistry(s string) bool {
	return strings.ContainsAny(s, ".:") || s == "localhost"
}

// isImageID reports whether ref is an image ID: "sha256:<hex>" or bare hex
// of 64 digits.
func isImageID(ref string) bool {
	if h, ok := strings.CutPrefix(ref, "sha256:"); ok {
		return isHex(h)
	}
	return len(ref) == 64 && isHex(ref)
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// Check reports what is wrong with a pattern, or nil. A pattern must be a
// normalised name (registry host, tag and digest left out, lower case), so
// what it selects never depends on where an image is pulled from.
func Check(pattern string) error {
	switch {
	case pattern == "":
		return fmt.Errorf("image pattern is empty")
	case len(pattern) > MaxPattern:
		return fmt.Errorf("image pattern %q is longer than %d bytes", pattern[:32]+"…", MaxPattern)
	case strings.ContainsFunc(pattern, func(r rune) bool { return r <= ' ' || r == 0x7f }):
		return fmt.Errorf("image pattern %q contains a space or control character", pattern)
	}
	n := Normalize(pattern)
	if n == "" {
		return fmt.Errorf("image pattern %q names no image", pattern)
	}
	if n != pattern {
		return fmt.Errorf("image pattern %q: images match by name without registry host, tag or digest; use %q",
			pattern, n)
	}
	return nil
}

// Match reports whether pattern matches image, a reference that Match
// normalises first. An image that names no image matches nothing.
func Match(pattern, image string) bool {
	n := Normalize(image)
	return n != "" && glob(pattern, n)
}

// glob matches s against pattern, where "*" matches any run of bytes ("/"
// included) and "?" any one character.
func glob(pattern, s string) bool {
	// The classic linear backtracking matcher over runes.
	p, t := []rune(pattern), []rune(s)
	pi, ti := 0, 0
	star, mark := -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
