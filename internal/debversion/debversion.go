// Package debversion compares Debian package versions the way dpkg does
// (deb-version(7)): [epoch:]upstream_version[-debian_revision]. The agent
// uses it to refuse a remediation that would not upgrade an installed
// package; the root helper asks dpkg --compare-versions as well.
package debversion

import "strings"

// version is a parsed Debian version.
type version struct {
	epoch              int
	upstream, revision string
}

func parse(v string) version {
	var p version
	if i := strings.IndexByte(v, ':'); i > 0 && allDigits(v[:i]) {
		for _, c := range v[:i] {
			p.epoch = min(p.epoch*10+int(c-'0'), 1<<30)
		}
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		p.upstream, p.revision = v[:i], v[i+1:]
	} else {
		p.upstream = v
	}
	return p
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return s != ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// Compare returns a negative number, zero or a positive number as a is
// lower than, equal to or higher than b: the epoch (missing is 0)
// numerically, then the upstream version, then the revision (missing
// sorts as "0"), each with dpkg's verrevcmp. Callers should check both
// with Valid first.
func Compare(a, b string) int {
	va, vb := parse(a), parse(b)
	switch {
	case va.epoch < vb.epoch:
		return -1
	case va.epoch > vb.epoch:
		return 1
	}
	if c := verrevcmp(va.upstream, vb.upstream); c != 0 {
		return c
	}
	return verrevcmp(va.revision, vb.revision)
}

// weight is dpkg's order of a non-digit character: '~' sorts before
// everything, the end of the string next, then letters, then the rest.
func weight(s string, i int) int {
	if i >= len(s) {
		return 0
	}
	switch c := s[i]; {
	case isDigit(c):
		return 0
	case isAlpha(c):
		return int(c)
	case c == '~':
		return -1
	default:
		return int(c) + 256
	}
}

// verrevcmp compares two upstream versions or two revisions: alternating
// runs of non-digits (by weight) and digits (numerically).
func verrevcmp(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if wa, wb := weight(a, i), weight(b, j); wa != wb {
				return wa - wb
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		diff := 0
		for i < len(a) && j < len(b) && isDigit(a[i]) && isDigit(b[j]) {
			if diff == 0 {
				diff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if i < len(a) && isDigit(a[i]) {
			return 1
		}
		if j < len(b) && isDigit(b[j]) {
			return -1
		}
		if diff != 0 {
			return diff
		}
	}
	return 0
}

// MaxLen is the longest version Valid accepts.
const MaxLen = 128

// Valid reports whether v is a well-formed Debian version made only of
// the characters a version may hold (deb-version(7)): an optional numeric
// epoch and ':', an upstream version that starts with a digit and holds
// only letters, digits and . + ~ - (a '-' only when there is a revision),
// and an optional revision of letters, digits and . + ~. Nothing a shell
// or apt would read as anything but a version passes.
func Valid(v string) bool {
	if v == "" || len(v) > MaxLen {
		return false
	}
	if i := strings.IndexByte(v, ':'); i >= 0 {
		if !allDigits(v[:i]) {
			return false
		}
		v = v[i+1:]
	}
	upstream, revision, hasRev := v, "", false
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		upstream, revision, hasRev = v[:i], v[i+1:], true
	}
	if upstream == "" || !isDigit(upstream[0]) {
		return false
	}
	for i := 0; i < len(upstream); i++ {
		if c := upstream[i]; !isDigit(c) && !isAlpha(c) && !strings.ContainsRune(".+~-", rune(c)) {
			return false
		}
	}
	if hasRev {
		if revision == "" {
			return false
		}
		for i := 0; i < len(revision); i++ {
			if c := revision[i]; !isDigit(c) && !isAlpha(c) && !strings.ContainsRune(".+~", rune(c)) {
				return false
			}
		}
	}
	return true
}
