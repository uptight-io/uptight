package config

import (
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/imageref"
)

// A discovery rule's image field selects container items by the image
// their containers were created from:
//
//	- { name: ignore-sidecars, action: ignore, kind: container, image: ["oauth2-proxy/*", "datadog/agent"] }
//
// Each pattern is an image name without registry host, tag or digest
// (imageref), so "oauth2-proxy/*" matches
// quay.io/oauth2-proxy/oauth2-proxy:v7.6.0 wherever it is pulled from; its
// "*" crosses "/". A rule with image matches only items whose image
// matches one of the patterns, on top of its kind, identity and on.

// MatchesImage reports whether image (a container item's image reference,
// "" when none or unknown) passes the rule's image patterns: always for a
// rule without any, else when one matches.
func (r DiscoveryRule) MatchesImage(image string) bool {
	if len(r.Image) == 0 {
		return true
	}
	for _, p := range r.Image {
		if imageref.Match(p, image) {
			return true
		}
	}
	return false
}

// ruleImage validates a discovery rule's image patterns: only on kind
// container, each a valid pattern (imageref.Check).
func (v *validator) ruleImage(it item, r DiscoveryRule) {
	if len(r.Image) == 0 {
		return
	}
	if r.Kind != agentproto.ContainerKind {
		v.problem(it, "image", "only allowed for kind "+agentproto.ContainerKind)
		return
	}
	for _, p := range r.Image {
		if err := imageref.Check(p); err != nil {
			v.problem(it, "image", err.Error())
		}
	}
}
