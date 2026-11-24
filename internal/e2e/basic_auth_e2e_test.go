package e2e

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/server"
)

// writeRaw writes the git config.yaml with exactly yaml. The shared webConfig
// has its own defaults block, so a test that needs other defaults writes the
// whole file (still declaring channel hook at c.hookURL and rule all).
func (c *webCentral) writeRaw(t *testing.T, yaml string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(c.dir, "config.yaml"), []byte(yaml), 0o600))
}

// reload asks central to apply the git config and requires it applied.
func (c *webCentral) reload(t *testing.T) {
	t.Helper()
	var reload server.ReloadResult
	code, body := c.webAPI(t, http.MethodPost, "/api/v1/config/reload", nil)
	require.Equal(t, http.StatusOK, code, string(body))
	require.NoError(t, json.Unmarshal(body, &reload))
	require.True(t, reload.Applied, string(body))
}

// basicTarget is an HTTP endpoint answering 200 when the request's Basic
// credentials are user and any of passwords, else 401. ok counts the
// requests it accepted.
func basicTarget(t *testing.T, user string, passwords ...string) (url string, ok func() int64) {
	t.Helper()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, has := r.BasicAuth()
		if !has || u != user || !slices.Contains(passwords, p) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		n.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/", n.Load
}

// TestCertWarnDaysPerEnvironment: one certificate with 11 days left, checked
// by a prod check (override cert_warn_days 14) and a staging check (defaults
// cert_warn_days 5). Only prod warns, and the API shows each check's
// effective warn days.
func TestCertWarnDaysPerEnvironment(t *testing.T) {
	rc := newReceiver(t)
	url, _ := roundRobinTLS(t, expiringCert(t, 11*24*time.Hour+time.Hour))
	c := startWebCentral(t, rc.URL)

	c.writeRaw(t, fmt.Sprintf(`defaults:
  config_quiet: 0s # these tests expect alerts at once after a reload
  interval: 200ms
  fail_threshold: 1
  recovery_threshold: 1
  cert_warn_days: 5
  overrides:
    - match: { env: prod }
      cert_warn_days: 14
channels:
  - name: hook
    type: webhook
    url: %[1]s
alert_rules:
  - name: all
    channels: [hook]
checks:
  - name: cw-prod
    type: http
    env: prod
    severity: warning
    url: %[2]s
    insecure_skip_verify: true
  - name: cw-staging
    type: http
    env: staging
    severity: warning
    url: %[2]s
    insecure_skip_verify: true
`, c.hookURL, url))
	c.reload(t)

	var prod server.CheckDetail
	eventually(t, func() bool {
		return c.webGet(t, "/api/v1/checks/cw-prod", &prod) && prod.Check.Status == check.StatusWarning &&
			strings.Contains(prod.Check.Message, "expires in 11 days")
	}, "cw-prod warns at 14 days")
	var staging server.CheckDetail
	eventually(t, func() bool {
		var results webList[server.ResultView]
		return c.webGet(t, "/api/v1/checks/cw-staging", &staging) && staging.Check.Status == check.StatusUp &&
			c.webGet(t, "/api/v1/checks/cw-staging/results?limit=10", &results) && len(results.Items) >= 3
	}, "cw-staging is up at 5 days")
	for _, r := range func() []server.ResultView {
		var results webList[server.ResultView]
		require.True(t, c.webGet(t, "/api/v1/checks/cw-staging/results?limit=50", &results))
		return results.Items
	}() {
		require.Equal(t, check.StatusUp, r.Status, r.Message)
	}

	require.Equal(t, 14, prod.Settings.CertWarnDays)
	require.Equal(t, 5, staging.Settings.CertWarnDays)
	eventually(t, func() bool { return len(rc.events("cw-prod", alert.EventOpened)) == 1 }, "opened for cw-prod")
	require.Empty(t, rc.events("cw-staging", alert.EventOpened))
}

// TestBasicAuthEndToEnd: basic_auth from a secret and from a literal logs
// in; the literal password never shows in results, alerts or definition
// views; a UI check saved back from its redacted edit form keeps logging in.
func TestBasicAuthEndToEnd(t *testing.T) {
	const (
		secretPass  = "s3cret-pass-41"
		uiPass      = "ui-pass-5678"
		literalPass = "literal-pass-0451"
	)
	t.Setenv("UPTIGHT_SECRET_BA_PASS", secretPass)
	rc := newReceiver(t)
	good, goodOK := basicTarget(t, "monitor", secretPass, uiPass)
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, "user=%s pass=%s raw=%s", u, p, r.Header.Get("Authorization"))
	}))
	t.Cleanup(echo.Close)
	c := startWebCentral(t, rc.URL)

	// 1. Git checks: one password from a secret, one literal.
	c.writeConfig(t, fmt.Sprintf(`checks:
  - name: ba-secret
    type: http
    env: prod
    severity: critical
    url: %s
    basic_auth: { username: monitor, password: "${secret:ba_pass}" }
  - name: ba-echo
    type: http
    env: prod
    severity: critical
    url: %s
    basic_auth: { username: monitor, password: %s }
`, good, echo.URL+"/", literalPass))
	c.reload(t)
	var status server.ConfigStatusView
	require.True(t, c.webGet(t, "/api/v1/config/status", &status))
	require.True(t, slices.ContainsFunc(status.Warnings, func(w string) bool {
		return strings.Contains(w, `check "ba-echo": basic_auth.password: literal password`)
	}), "%q", status.Warnings)

	// 2. The secret logs in; the echo target fails and alerts.
	eventually(t, func() bool {
		var d server.CheckDetail
		return c.webGet(t, "/api/v1/checks/ba-secret", &d) && d.Check.Status == check.StatusUp
	}, "ba-secret is up")
	require.Positive(t, goodOK())
	eventually(t, func() bool {
		var d server.CheckDetail
		return c.webGet(t, "/api/v1/checks/ba-echo", &d) && d.Check.Status == check.StatusDown
	}, "ba-echo is down")
	eventually(t, func() bool { return len(rc.events("ba-echo", alert.EventOpened)) == 1 }, "opened for ba-echo")

	// 3. Neither the password nor its base64 form leaves central.
	encoded := base64.StdEncoding.EncodeToString([]byte("monitor:" + literalPass))
	noLeak := func(what string, b []byte) {
		t.Helper()
		require.NotContains(t, string(b), literalPass, what)
		require.NotContains(t, string(b), encoded, what)
	}
	code, body := c.webAPI(t, http.MethodGet, "/api/v1/checks/ba-echo/results?limit=20", nil)
	require.Equal(t, http.StatusOK, code, string(body))
	noLeak("results", body)
	require.Contains(t, string(body), "[redacted]", "the echoed credentials are scrubbed")
	events, err := json.Marshal(rc.events("ba-echo", alert.EventOpened))
	require.NoError(t, err)
	noLeak("alerts", events)
	for _, path := range []string{"/api/v1/checks/ba-echo", "/api/v1/config/checks/ba-echo"} {
		code, body := c.webAPI(t, http.MethodGet, path, nil)
		require.Equal(t, http.StatusOK, code, string(body))
		noLeak(path, body)
		require.Contains(t, string(body), `'[redacted]'`, path)
	}

	// 4. A UI check with a literal password, saved back from its redacted
	// edit form, keeps the stored password.
	code, body = c.webAPI(t, http.MethodPost, "/api/v1/config/checks", map[string]string{"spec": fmt.Sprintf(
		"name: ba-ui\ntype: http\nenv: prod\nseverity: info\nurl: %s\nbasic_auth: {username: monitor, password: %s}\n",
		good, uiPass)})
	require.Equal(t, http.StatusCreated, code, string(body))
	eventually(t, func() bool {
		var d server.CheckDetail
		return c.webGet(t, "/api/v1/checks/ba-ui", &d) && d.Check.Status == check.StatusUp
	}, "ba-ui is up")
	var form server.ConfigObjectView
	require.True(t, c.webGet(t, "/api/v1/config/checks/ba-ui", &form))
	require.Contains(t, form.Spec, `'[redacted]'`)
	require.NotContains(t, form.Spec, uiPass)
	require.Contains(t, form.Spec, "severity: info")
	code, body = c.webAPI(t, http.MethodPut, "/api/v1/config/checks/ba-ui", map[string]any{
		"version": 1, "spec": strings.Replace(form.Spec, "severity: info", "severity: warning", 1)})
	require.Equal(t, http.StatusOK, code, string(body))
	require.NotContains(t, string(body), uiPass)
	put := time.Now()
	eventually(t, func() bool {
		var d server.CheckDetail
		var results webList[server.ResultView]
		if !c.webGet(t, "/api/v1/checks/ba-ui", &d) || d.Check.Severity != "warning" ||
			!c.webGet(t, "/api/v1/checks/ba-ui/results?limit=5", &results) || len(results.Items) == 0 {
			return false
		}
		latest := results.Items[0]
		return latest.Time.After(put) && latest.Status == check.StatusUp
	}, "ba-ui still logs in after the save")
}
