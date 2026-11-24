package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/server"
)

// TestMaxMSDefaultEndToEnd: a by_type max_ms default makes slow http checks
// and flow steps without their own expect.max_ms degraded (warning) and
// alerts on them; a check's own expect.max_ms wins; the check detail shows
// the effective value without it leaking into the definition; and a UI
// check's never-fires warning survives grouping with a git check.
func TestMaxMSDefaultEndToEnd(t *testing.T) {
	rc := newReceiver(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(target.Close)
	c := startWebCentral(t, rc.URL)

	c.writeRaw(t, fmt.Sprintf(`defaults:
  config_quiet: 0s # these tests expect alerts at once after a reload
  interval: 200ms
  fail_threshold: 1
  recovery_threshold: 1
  by_type:
    http:      { timeout: 5s, max_ms: 100 }
    http-flow: { timeout: 5s, max_ms: 100 }
channels:
  - name: hook
    type: webhook
    url: %[1]s
alert_rules:
  - name: all
    channels: [hook]
checks:
  - name: mx-default
    type: http
    env: prod
    severity: warning
    url: %[2]s/
  - name: mx-own
    type: http
    env: prod
    severity: warning
    url: %[2]s/
    expect: { max_ms: 2000 }
  - name: mx-flow
    type: http-flow
    env: prod
    severity: warning
    steps:
      - get: %[2]s/one
      - get: %[2]s/two
        expect: { max_ms: 2000 }
  - name: mx-git
    type: http
    env: prod
    severity: warning
    url: %[2]s/
    timeout: 100ms
    interval: 1h
`, c.hookURL, target.URL))
	c.reload(t)

	var def server.CheckDetail
	eventually(t, func() bool {
		return c.webGet(t, "/api/v1/checks/mx-default", &def) && def.Check.Status == check.StatusWarning &&
			strings.Contains(def.Check.Message, "(limit 100ms)")
	}, "mx-default is degraded by the inherited max_ms")

	var flow server.CheckDetail
	eventually(t, func() bool {
		if !c.webGet(t, "/api/v1/checks/mx-flow", &flow) || flow.Check.Status != check.StatusWarning {
			return false
		}
		var results webList[server.ResultView]
		if !c.webGet(t, "/api/v1/checks/mx-flow/results?limit=1", &results) || len(results.Items) != 1 {
			return false
		}
		var steps []check.StepResult
		return json.Unmarshal(results.Items[0].Steps, &steps) == nil && len(steps) == 2 &&
			steps[0].Status == check.StatusWarning && steps[1].Status == check.StatusUp
	}, "mx-flow: the step without max_ms inherits, the step with its own is up")

	var own server.CheckDetail
	eventually(t, func() bool {
		var results webList[server.ResultView]
		return c.webGet(t, "/api/v1/checks/mx-own", &own) && own.Check.Status == check.StatusUp &&
			c.webGet(t, "/api/v1/checks/mx-own/results?limit=10", &results) && len(results.Items) >= 3
	}, "mx-own is up with its own max_ms")
	var ownResults webList[server.ResultView]
	require.True(t, c.webGet(t, "/api/v1/checks/mx-own/results?limit=50", &ownResults))
	for _, r := range ownResults.Items {
		require.Equal(t, check.StatusUp, r.Status, r.Message)
	}

	require.Equal(t, 100, def.Settings.MaxMS)
	require.Equal(t, 2000, own.Settings.MaxMS)
	require.Equal(t, 100, flow.Settings.MaxMS)
	require.NotContains(t, def.DefinitionYAML, "max_ms")

	eventually(t, func() bool { return len(rc.events("mx-default", alert.EventOpened)) == 1 }, "opened for mx-default")
	require.Empty(t, rc.events("mx-own", alert.EventOpened))

	// The editor's dry run keeps only the UI check's own lines: its
	// inherited never-fires warning must not be grouped with mx-git's.
	spec := "name: mx-ui\ntype: http\nenv: prod\nseverity: info\nurl: " + target.URL + "/\ntimeout: 100ms\n"
	code, body := c.webAPI(t, http.MethodPost, "/api/v1/config/checks/validate", map[string]string{"spec": spec})
	require.Equal(t, http.StatusOK, code, string(body))
	var res struct {
		OK       bool     `json:"ok"`
		Warnings []string `json:"warnings"`
	}
	require.NoError(t, json.Unmarshal(body, &res))
	require.True(t, slices.ContainsFunc(res.Warnings, func(w string) bool {
		return strings.Contains(w, `ui: check "mx-ui": max_ms 100 (inherited from defaults) is not below timeout 100ms`)
	}), "%q", res.Warnings)
}
