package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestLoadDirMergesFiles(t *testing.T) {
	cfg, err := LoadDir("testdata/basic")
	require.NoError(t, err)
	require.Len(t, cfg.Checks, 2)
	require.Equal(t, "checks.yaml", cfg.Checks[0].File)
	require.Equal(t, 60*time.Second, cfg.Defaults.Interval.Duration)
	require.Len(t, cfg.AlertRules, 2)
	require.Len(t, cfg.Channels, 4)
	require.Len(t, cfg.Services, 1)
	require.Equal(t, "services.yaml", cfg.Services[0].File)
	require.Equal(t, "alerting.yaml", cfg.Channels[0].File)
	require.Equal(t, StringList{"ops@example.com"}, cfg.Channels[2].To)
	flow := cfg.Checks[1]
	require.Equal(t, []string{"customer-portal"}, flow.Services)
	require.Equal(t, "POST", flow.Steps[1].Method)
	require.Equal(t, "https://portal.example.com/login", flow.Steps[1].URL)
	require.True(t, flow.Steps[1].Expect.Status.Contains(302))
	require.False(t, flow.Steps[1].Expect.Status.Contains(500))
	require.Equal(t, 21, *flow.Cert.WarnDays)
	require.Equal(t, 1500, flow.Steps[2].Expect.MaxMS)
	require.True(t, cfg.AlertRules[0].Match.IsEmpty())
	require.False(t, cfg.AlertRules[1].Match.IsEmpty())
	require.Equal(t, StringList{"prod"}, cfg.AlertRules[1].Match.Env)
}

func writeDir(t *testing.T, files map[string]string) string {
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	return dir
}

func TestLoadDirRejectsUnknownKeys(t *testing.T) {
	for _, tc := range []struct{ yaml, key string }{
		{"checks:\n  - name: x\n    urll: http://x\n", "urll"},
		{"checks:\n  - name: x\n    type: http-flow\n    steps:\n      - get: http://x\n        expct: {status: 200}\n", "expct"},
		{"checks:\n  - name: x\n    type: http-flow\n    steps:\n      - get: http://x\n        expect: {body_contans: y}\n", "body_contans"},
		{"checks:\n  - name: x\n    url: http://x\n    expect: {statuss: 200}\n", "statuss"},
	} {
		dir := writeDir(t, map[string]string{"a.yaml": tc.yaml})
		_, err := LoadDir(dir)
		require.ErrorContains(t, err, "a.yaml")
		require.ErrorContains(t, err, tc.key)
	}
}

func TestLoadDirRejectsDuplicateDefaults(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"a.yaml": "defaults: {interval: 30s}\n",
		"b.yaml": "defaults: {interval: 40s}\n",
	})
	_, err := LoadDir(dir)
	require.ErrorContains(t, err, "a.yaml")
	require.ErrorContains(t, err, "b.yaml")
}

func TestLoadDirWalksRecursivelySkipsDotDirs(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"sub/b.yml":   "checks:\n  - name: b\n",
		"a.yaml":      "checks:\n  - name: a\n",
		".git/c.yaml": "checks:\n  - name: c\n",
		"notes.txt":   "not yaml: [",
	})
	cfg, err := LoadDir(dir)
	require.NoError(t, err)
	require.Len(t, cfg.Checks, 2)
	require.Equal(t, "a.yaml", cfg.Checks[0].File)
	require.Equal(t, filepath.Join("sub", "b.yml"), cfg.Checks[1].File)
}

func TestStepNeedsOneMethod(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"a.yaml": "checks:\n  - name: x\n    type: http-flow\n    steps:\n      - get: http://x\n        post: http://y\n",
	})
	_, err := LoadDir(dir)
	require.ErrorContains(t, err, "exactly one of get/post/put/patch/delete/head")
	dir = writeDir(t, map[string]string{
		"a.yaml": "checks:\n  - name: x\n    type: http-flow\n    steps:\n      - name: none\n",
	})
	_, err = LoadDir(dir)
	require.ErrorContains(t, err, "exactly one of get/post/put/patch/delete/head")
}

func TestStatusSet(t *testing.T) {
	var s StatusSet
	require.NoError(t, yaml.Unmarshal([]byte(`[200, "3xx"]`), &s))
	require.True(t, s.Contains(301))
	require.False(t, s.Contains(404))
	require.Equal(t, "200, 3xx", s.String())
	require.True(t, StatusSet(nil).Contains(204))
	require.Equal(t, "2xx", StatusSet(nil).String())

	var one StatusSet
	require.NoError(t, yaml.Unmarshal([]byte(`200`), &one))
	require.Equal(t, "200", one.String())
	var two StatusSet
	require.NoError(t, yaml.Unmarshal([]byte(`"2xx"`), &two))
	require.True(t, two.Contains(250))
	require.Error(t, yaml.Unmarshal([]byte(`"abc"`), &two))
}

func TestDurationAndStringList(t *testing.T) {
	var v struct {
		D Duration   `yaml:"d"`
		L StringList `yaml:"l"`
		M StringList `yaml:"m"`
	}
	require.NoError(t, yaml.Unmarshal([]byte("d: 1h30m\nl: one\nm: [a, b]\n"), &v))
	require.Equal(t, 90*time.Minute, v.D.Duration)
	require.Equal(t, StringList{"one"}, v.L)
	require.Equal(t, StringList{"a", "b"}, v.M)
	out, err := yaml.Marshal(v.D)
	require.NoError(t, err)
	require.Equal(t, "1h30m0s\n", string(out))
	require.Error(t, yaml.Unmarshal([]byte("d: nope\n"), &v))
}

func TestHTTPStepsForSingleCheck(t *testing.T) {
	c := Check{Name: "x", Type: "http", URL: "http://x", Expect: Expect{BodyContains: "ok"}}
	steps := c.HTTPSteps()
	require.Len(t, steps, 1)
	require.Equal(t, "GET", steps[0].Method)
	require.Equal(t, "http://x", steps[0].URL)
	require.Equal(t, "ok", steps[0].Expect.BodyContains)

	c.Method = "POST"
	require.Equal(t, "POST", c.HTTPSteps()[0].Method)

	flow := Check{Type: "http-flow", Steps: []Step{{Method: "GET", URL: "a"}, {Method: "GET", URL: "b"}}}
	require.Len(t, flow.HTTPSteps(), 2)
}

func TestLoadDirDiscoveryRulesAcrossFiles(t *testing.T) {
	dir := writeDir(t, map[string]string{
		"a.yaml": "discovery:\n  severity: {systemd: warning}\n  rules:\n    - {name: r1, action: ignore, kind: pm2}\n",
		"b.yaml": "discovery:\n  rules:\n    - {name: r2, action: ignore, kind: pm2}\n",
	})
	cfg, err := LoadDir(dir)
	require.NoError(t, err)
	require.Len(t, cfg.Discovery.Rules, 2)
	require.Equal(t, "r1", cfg.Discovery.Rules[0].Name)
	require.Equal(t, "r2", cfg.Discovery.Rules[1].Name)
	require.Equal(t, "a.yaml", cfg.Discovery.Rules[0].File)
	require.Equal(t, "b.yaml", cfg.Discovery.Rules[1].File)
	require.Equal(t, "warning", cfg.Discovery.Severity["systemd"])

	dir = writeDir(t, map[string]string{
		"a.yaml": "discovery:\n  severity: {systemd: warning}\n",
		"b.yaml": "discovery:\n  severity: {pm2: info}\n  rules:\n    - {name: r2, action: ignore, kind: pm2}\n",
	})
	_, err = LoadDir(dir)
	require.ErrorContains(t, err, "discovery.severity defined in both a.yaml and b.yaml")
}
