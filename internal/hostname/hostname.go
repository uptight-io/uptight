// Package hostname holds the one definition of an agent's display host, shared
// by the store (which assigns it at enrollment) and the agents manager.
package hostname

import "strings"

// MaxDisplay is the longest display host, in bytes (a DNS label's limit).
const MaxDisplay = 63

// Display normalises a hostname for use in check names: lowercased, every
// char outside [a-z0-9.-] replaced by '-', leading and trailing '-' trimmed
// and the result cut to MaxDisplay bytes. An empty result is "unknown-host".
func Display(h string) string {
	s := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(h))
	s = strings.Trim(s, "-")
	if len(s) > MaxDisplay {
		s = strings.TrimRight(s[:MaxDisplay], "-")
	}
	if s == "" {
		return "unknown-host"
	}
	return s
}
