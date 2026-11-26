package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestValidateRuleImage: a discovery rule's image patterns are allowed on
// kind container only and must be normalised image names.
func TestValidateRuleImage(t *testing.T) {
	rule := func(body string) string {
		return okChannel + okRule + "discovery:\n  rules:\n    - name: r\n" + body
	}
	for _, tc := range []struct{ name, yaml, want string }{
		{"ignore sidecars", rule("      action: ignore\n      kind: container\n      image: [\"oauth2-proxy/*\", datadog/agent]\n"), ``},
		{"watch one", rule("      action: watch\n      kind: container\n      image: nginx\n      identity: [\"shop/*\"]\n"), ``},
		{"star", rule("      action: watch\n      kind: container\n      image: \"*\"\n"), ``},
		{"other kind", rule("      action: watch\n      kind: systemd\n      image: [nginx]\n"), `image: only allowed for kind container`},
		{"no kind", rule("      action: watch\n      image: [nginx]\n"), `image: only allowed for kind container`},
		{"runtime", rule("      action: watch\n      kind: container-runtime\n      image: [nginx]\n"), `only allowed for kind container`},
		{"registry", rule("      action: ignore\n      kind: container\n      image: [\"quay.io/oauth2-proxy/*\"]\n"),
			`image: image pattern "quay.io/oauth2-proxy/*": images match by name without registry host, tag or digest; use "oauth2-proxy/*"`},
		{"tag", rule("      action: ignore\n      kind: container\n      image: [\"nginx:1.25\"]\n"), `use "nginx"`},
		{"empty", rule("      action: ignore\n      kind: container\n      image: [\"\"]\n"), `image pattern is empty`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": tc.yaml}))
			require.NoError(t, err)
			_, err = Validate(cfg, ValidateOptions{})
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestDiscoveryRuleMatchesImage(t *testing.T) {
	require.True(t, DiscoveryRule{}.MatchesImage(""), "a rule without image matches any item")
	require.True(t, DiscoveryRule{}.MatchesImage("nginx"))
	r := DiscoveryRule{Image: StringList{"oauth2-proxy/*", "datadog/agent"}}
	require.True(t, r.MatchesImage("quay.io/oauth2-proxy/oauth2-proxy:v7.6.0"))
	require.True(t, r.MatchesImage("docker.io/datadog/agent:7@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"))
	require.False(t, r.MatchesImage("nginx:1.25"))
	require.False(t, r.MatchesImage(""), "an item without an image never matches an image rule")
}
