package config

import (
	"testing"

	"github.com/brandonmc21/uptight/internal/secrets"
	"github.com/stretchr/testify/require"
)

type mapResolver map[string]string

func (m mapResolver) Lookup(n string) (string, bool) { v, ok := m[n]; return v, ok }

var _ secrets.Resolver = mapResolver{}

func TestInterpolateExpandsNestedAndReturnsValues(t *testing.T) {
	cfg := &Config{
		Checks: []Check{{
			Name:    "portal",
			Headers: map[string]string{"Authorization": "Bearer ${secret:tok}"},
			Steps: []Step{
				{Name: "a", URL: "https://x"},
				{Name: "b", Form: map[string]string{"pass": "${secret:pp}"}, JSON: map[string]any{"k": []any{"${secret:tok}"}}},
			},
		}},
		Channels: []Channel{{Name: "s", WebhookURL: "https://h/${secret:hook}"}},
	}
	r := mapResolver{"pp": "pw-1234", "tok": "tok-5678", "hook": "hk-9999"}
	out, vals, err := Interpolate(cfg, r)
	require.NoError(t, err)
	require.Equal(t, "pw-1234", out.Checks[0].Steps[1].Form["pass"])
	require.Equal(t, "Bearer tok-5678", out.Checks[0].Headers["Authorization"])
	require.Equal(t, []any{"tok-5678"}, out.Checks[0].Steps[1].JSON.(map[string]any)["k"])
	require.Equal(t, "https://h/hk-9999", out.Channels[0].WebhookURL)
	require.Equal(t, "${secret:pp}", cfg.Checks[0].Steps[1].Form["pass"])
	require.Equal(t, "Bearer ${secret:tok}", cfg.Checks[0].Headers["Authorization"])
	require.Equal(t, []any{"${secret:tok}"}, cfg.Checks[0].Steps[1].JSON.(map[string]any)["k"])
	require.ElementsMatch(t, []string{"pw-1234", "tok-5678", "hk-9999"}, vals)
}

func TestInterpolateErrorsArePrefixed(t *testing.T) {
	cfg := &Config{
		Checks:   []Check{{Name: "c1", URL: "${secret:nope}"}},
		Channels: []Channel{{Name: "ch1", Token: "${secret:nada}"}},
	}
	_, _, err := Interpolate(cfg, mapResolver{})
	require.ErrorContains(t, err, `check "c1": secret "nope" not found`)
	require.ErrorContains(t, err, `channel "ch1": secret "nada" not found`)
}
