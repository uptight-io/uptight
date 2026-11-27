// Package agents holds central-side agent management.
package agents

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"uptight.io/uptight/internal/agentproto"
)

// Slug turns a process identity into a check-name segment.
func Slug(identity string) string {
	s := mapChars(strings.ToLower(identity), func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
	})
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	s = strings.Trim(s, "-")
	if len(s) > 80 {
		s = s[:80]
	}
	if s == "" {
		return "x"
	}
	return s
}

func mapChars(s string, keep func(rune) bool) string {
	return strings.Map(func(r rune) rune {
		if keep(r) {
			return r
		}
		return '-'
	}, s)
}

// DiskSlug is the check-name segment of a disk's mount point: "/" is
// "root", and "/root" is "root-dir" so the two never collide.
func DiskSlug(mount string) string {
	if mount == "/" {
		return "root"
	}
	s := Slug(mount)
	if s == "root" {
		return "root-dir"
	}
	return s
}

// DiscoveredName is the central check name of a discovered item. A kind with
// a naming hook (KindHooks.Name) names its own items. A disk's identity is
// its mount point, named by DiskSlug; a cpu, memory or io item (identity
// equal to its kind) is named <host>:<kind>.
func DiscoveredName(host, kind, identity string) string {
	if h, _ := hooksFor(kind); h.Name != nil {
		return h.Name(host, identity)
	}
	return standardName(host, kind, identity)
}

// standardName is DiscoveredName without a naming hook.
func standardName(host, kind, identity string) string {
	if agentproto.IsHostKind(kind) && identity == kind {
		return host + ":" + kind
	}
	if kind == "disk" {
		return host + ":disk:" + DiskSlug(identity)
	}
	return host + ":" + kind + ":" + Slug(identity)
}

// AgentCheckName is the central check name of a configured agent check.
func AgentCheckName(host, name string) string { return host + ":" + name }

// HeartbeatName is the central check name of an agent's heartbeat.
func HeartbeatName(host string) string { return host + ":agent" }

// Disambiguate maps identity -> candidate name to identity -> final name,
// suffixing names shared by more than one identity.
func Disambiguate(identityToName map[string]string) map[string]string {
	count := make(map[string]int, len(identityToName))
	for _, n := range identityToName {
		count[n]++
	}
	out := make(map[string]string, len(identityToName))
	for id, n := range identityToName {
		if count[n] > 1 {
			sum := sha256.Sum256([]byte(id))
			n += "-" + hex.EncodeToString(sum[:])[:6]
		}
		out[id] = n
	}
	return out
}
