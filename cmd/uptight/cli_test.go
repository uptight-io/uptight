package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/check"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func TestValidateExamples(t *testing.T) {
	for _, s := range []string{"PORTAL_USER", "PORTAL_PASS", "SLACK_ALERTS_URL", "SLACK_ALERTS_PROD_URL",
		"SLACK_STAGING_URL", "SMTP_PASSWORD", "PUSHOVER_TOKEN", "PUSHOVER_USER", "NTFY_TOKEN", "WEBHOOK_TOKEN", "STATUS_API_PASS"} {
		t.Setenv("UPTIGHT_SECRET_"+s, "value-"+s)
	}
	var out, errb bytes.Buffer
	code := runValidate([]string{"--strict-secrets", "../../examples/config"}, &out, &errb)
	require.Equal(t, 0, code, out.String()+errb.String())
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.True(t, strings.HasPrefix(lines[len(lines)-1], "ok: 6 checks, 7 channels, 3 rules, 2 services, 2 agent checks"), out.String())
	require.NotContains(t, out.String(), "warning: ")
}

func TestValidateExamplesWarnsOnMissingSecrets(t *testing.T) {
	var out, errb bytes.Buffer
	code := runValidate([]string{"../../examples/config"}, &out, &errb)
	require.Equal(t, 0, code, out.String()+errb.String())
	require.Contains(t, out.String(), "warning: ")
}

func TestValidateBadConfig(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "c.yaml", "checks:\n  - name: a\n    type: tcp\n    severity: info\n    host: h\n    port: 1\n")
	var out, errb bytes.Buffer
	code := runValidate([]string{dir}, &out, &errb)
	require.Equal(t, 1, code)
	require.Contains(t, out.String(), "error: ")
	require.Contains(t, out.String(), "env is required")
	require.Contains(t, out.String(), "invalid: ")
}

func TestValidateUsage(t *testing.T) {
	var out, errb bytes.Buffer
	require.Equal(t, 2, runValidate(nil, &out, &errb))
}

func failServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(500)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestTestCommandAgainstLocalServer(t *testing.T) {
	srv := failServer(t)
	dir := t.TempDir()
	writeFile(t, dir, "c.yaml", "checks:\n  - name: t1\n    type: http\n    env: dev\n    severity: info\n    url: "+srv.URL+"/\n")
	var out, errb bytes.Buffer
	code := runTest([]string{"--config", dir, "t1"}, &out, &errb)
	require.Equal(t, 2, code, out.String()+errb.String())
	first := strings.Split(out.String(), "\n")[0]
	require.True(t, strings.HasPrefix(first, "t1 (http): DOWN  step 1 GET / returned 500 (expected 2xx)"), out.String())
}

func TestTestCommandFile(t *testing.T) {
	srv := failServer(t)
	dir := t.TempDir()
	p := writeFile(t, dir, "c.yaml", "checks:\n"+
		"  - name: good\n    type: http\n    env: dev\n    severity: info\n    url: "+srv.URL+"/ok\n"+
		"  - name: bad\n    type: http\n    env: dev\n    severity: info\n    url: "+srv.URL+"/\n"+
		"    extra_channels: [not-defined-here]\n")
	var out, errb bytes.Buffer
	code := runTest([]string{p}, &out, &errb)
	require.Equal(t, 2, code, out.String()+errb.String())
	require.Equal(t, 1, strings.Count(out.String(), "good (http): UP"))
	require.Equal(t, 1, strings.Count(out.String(), "bad (http): DOWN"))
	require.Less(t, strings.Index(out.String(), "good ("), strings.Index(out.String(), "bad ("))
}

func TestTestUnknownCheck(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "c.yaml", "checks:\n  - name: a\n    type: tcp\n    env: dev\n    severity: info\n    host: h\n    port: 1\n")
	var out, errb bytes.Buffer
	code := runTest([]string{"--config", dir, "nope"}, &out, &errb)
	require.Equal(t, 3, code)
	require.Contains(t, errb.String(), `unknown check "nope"`)
}

func TestTestMissingSecretIsConfigError(t *testing.T) {
	dir := t.TempDir()
	p := writeFile(t, dir, "c.yaml", "checks:\n  - name: a\n    type: http\n    env: dev\n    severity: info\n    url: http://x/${secret:nothere}\n")
	var out, errb bytes.Buffer
	require.Equal(t, 3, runTest([]string{p}, &out, &errb))
	require.Contains(t, errb.String(), "error: ")
	require.Empty(t, out.String())
}

func TestPrintResultLayout(t *testing.T) {
	var b bytes.Buffer
	printResult(&b, "portal-orders", "http-flow", check.Result{
		Status:  check.StatusDown,
		Message: "step 2 GET /b returned 500 (expected 200)",
		Steps: []check.StepResult{
			{Index: 1, Method: "GET", URL: "https://p/a", HTTPStatus: 200, Latency: 120 * time.Millisecond, Status: check.StatusUp},
			{Index: 2, Method: "POST", URL: "https://p/bb", HTTPStatus: 500, Latency: 40 * time.Millisecond, Status: check.StatusDown},
		},
		Certs: []check.CertInfo{{Host: "p", DaysLeft: 61}, {Host: "q", DaysLeft: -3}},
	})
	require.Equal(t, "portal-orders (http-flow): DOWN  step 2 GET /b returned 500 (expected 200)\n"+
		"  1  GET   https://p/a   200   120ms  up\n"+
		"  2  POST  https://p/bb  500    40ms  down\n"+
		"  cert p: expires in 61 days\n"+
		"  cert q: expired 3 days ago\n", b.String())
}

func TestServerCommandErrors(t *testing.T) {
	var out, errb bytes.Buffer
	require.Equal(t, 2, runServer([]string{"extra"}, &out, &errb))
	require.Contains(t, errb.String(), "usage: uptight server")
	require.Equal(t, 78, runServer([]string{"-c", filepath.Join(t.TempDir(), "missing.yaml")}, &out, &errb))
}

// TestServerConfigErrorsExit78 checks that server.yaml problems exit with
// EX_CONFIG (the units' RestartPreventExitStatus) in one log line naming the
// file and the key, while a database that cannot be reached stays exit 1.
func TestServerConfigErrorsExit78(t *testing.T) {
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	dir := t.TempDir()
	base := "api_token: \"" + strings.Repeat("a", 64) + "\"\nconfig:\n  dir: " + dir + "\nauth:\n  mode: header\n"
	for _, tc := range []struct{ name, yaml, want string }{
		{"no database_url", "database_url: \"\"\n" + base, "database_url is required"},
		{"missing secrets_file", "database_url: postgres://x@127.0.0.1:1/x\nsecrets_file: " + filepath.Join(dir, "nope.yaml") + "\n" + base, "secrets_file"},
		{"no auth.mode and nothing for native", "database_url: postgres://x@127.0.0.1:1/x\n" + strings.Replace(base, "auth:\n  mode: header\n", "", 1),
			"server.yaml has no auth.mode, and built-in sign-in (native, the default) needs: auth.secret_key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, dir, "server.yaml", tc.yaml)
			var out, errb bytes.Buffer
			require.Equal(t, 78, runServer([]string{"-c", p}, &out, &errb))
			require.Contains(t, out.String(), tc.want)
			require.Contains(t, out.String(), "fix "+p+", then restart uptight")
			require.Equal(t, 1, strings.Count(strings.TrimSpace(out.String()), "\n")+1, "one log line")
		})
	}
	t.Run("database unreachable", func(t *testing.T) {
		p := writeFile(t, dir, "server.yaml", "database_url: postgres://x@127.0.0.1:1/x?connect_timeout=1\n"+base)
		var out, errb bytes.Buffer
		require.Equal(t, 1, runServer([]string{"-c", p}, &out, &errb), out.String())
	})
}
