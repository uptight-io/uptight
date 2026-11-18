package config

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func stripFile(v any) any {
	switch o := v.(type) {
	case Check:
		o.File = ""
		return o
	case Channel:
		o.File = ""
		return o
	case AlertRule:
		o.File = ""
		return o
	case Service:
		o.File = ""
		return o
	case DiscoveryRule:
		o.File = ""
		return o
	case TagRule:
		o.File = ""
		return o
	case Maintenance:
		o.File = ""
		return o
	case StatusPage:
		o.File = ""
		return o
	case Escalation:
		o.File = ""
		return o
	case OnCall:
		o.File = ""
		return o
	}
	return v
}

func decodedValue(t *testing.T, kind string, cfg *Config) any {
	objs := Objects(cfg, kind)
	require.Len(t, objs, 1)
	return stripFile(objs[0].Value)
}

func TestExportRoundTrip(t *testing.T) {
	cfg, err := LoadDir("testdata/basic")
	require.NoError(t, err)
	for _, k := range UIKinds {
		objs := Objects(cfg, k.DB)
		require.NotEmpty(t, objs, k.DB)
		for _, o := range objs {
			b, err := ObjectYAML(o.Value)
			require.NoError(t, err, o.Name)
			got, err := DecodeObject(k.DB, b)
			require.NoError(t, err, "%s %s:\n%s", k.DB, o.Name, b)
			require.Equal(t, stripFile(o.Value), decodedValue(t, k.DB, got), "%s:\n%s", o.Name, b)
		}
	}

	flow := Check{Name: "f", Type: "http-flow", Env: "p", Severity: "info", Steps: []Step{
		{Method: "GET", URL: "https://x/a"},
		{Method: "POST", URL: "https://x/b", Form: map[string]string{"a": "b"},
			Expect: Expect{Status: StatusSet{{200, 200}, {300, 399}}}},
	}}
	b, err := ObjectYAML(flow)
	require.NoError(t, err)
	require.Contains(t, string(b), "post: https://x/b")
	got, err := DecodeObject("check", b)
	require.NoError(t, err, string(b))
	require.Equal(t, flow, stripFile(got.Checks[0]))
}

func TestExportYAMLShape(t *testing.T) {
	c := Check{Name: "portal", Type: "http", Env: "prod", Severity: "critical", URL: "https://p/h",
		SettingsPatch: SettingsPatch{Interval: &Duration{30 * time.Second}},
		Expect:        Expect{Status: StatusSet{{200, 299}}}}
	b, err := ExportYAML("check", c)
	require.NoError(t, err)
	s := string(b)
	require.True(t, strings.HasPrefix(s, "checks:\n"), s)
	require.Contains(t, s, "interval: 30s")
	require.Contains(t, s, "- 2xx")
	for _, bad := range []string{"port:", "null", "method:", "{}"} {
		require.NotContains(t, s, bad)
	}

	b, err = ExportYAML("discovery_rule", DiscoveryRule{Name: "r", Action: "ignore", Kind: "pm2"})
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(b), "discovery:\n  rules:\n"), string(b))

	_, err = ExportYAML("nope", c)
	require.EqualError(t, err, `unknown config kind "nope"`)
}
