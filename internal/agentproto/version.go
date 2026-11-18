package agentproto

import "regexp"

// strictVersionRe is a release version x.y.z: no "v", no suffix, no
// leading zeros, at most nine digits per part.
var strictVersionRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

// ParseStrictVersion parses a release version x.y.z. It is the single
// definition of a version central may order and an agent may write for its
// upgrade unit.
func ParseStrictVersion(s string) ([3]int, bool) {
	m := strictVersionRe.FindStringSubmatch(s)
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range m[1:] {
		for _, c := range p {
			out[i] = out[i]*10 + int(c-'0')
		}
	}
	return out, true
}

// CompareVersions returns -1, 0 or 1 as a is lower than, equal to or
// higher than b.
func CompareVersions(a, b [3]int) int {
	for i := range a {
		switch {
		case a[i] < b[i]:
			return -1
		case a[i] > b[i]:
			return 1
		}
	}
	return 0
}
