package check

import (
	"strings"
	"unicode/utf8"
)

// CleanText makes s safe for PostgreSQL text and jsonb: NUL and the other C0
// control characters except tab, newline and carriage return, and invalid
// UTF-8 sequences, become U+FFFD.
func CleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
			return utf8.RuneError
		}
		return r
	}, strings.ToValidUTF8(s, string(utf8.RuneError)))
}
