package e2e

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/server"
	"uptight.io/uptight/internal/testutil"
)

// deployToken is the maintenance token (named "jenkins") of the deploy
// window end-to-end tests.
const deployToken = "e2e-deploy-token-0123456789abcdef0123"

// deployConfig is the git config of the deploy window e2e tests: check site
// against %[3]s (1s, fail 1) in service shop, channels rule (the catch-all
// rule, %[1]s) and deploys (%[2]s), and maintenance_announce: [deploys].
const deployConfig = `defaults:
  config_quiet: 0s # these tests expect alerts at once after a reload
  interval: 1s
  fail_threshold: 1
  recovery_threshold: 1
checks:
  - name: site
    type: http
    env: prod
    severity: critical
    url: %[3]s
services:
  - name: shop
    display: Shop
    members:
      checks: [site]
channels:
  - name: rule
    type: webhook
    url: %[1]s
  - name: deploys
    type: webhook
    url: %[2]s
alert_rules:
  - name: all
    channels: [rule]
maintenance_announce: [deploys]
`

// deployFCL opens a 30m window over service shop.
const deployFCL = `{"targets":[{"service":"shop"}],"duration":"30m","reason":"Deploy shop #482"}`

// withDeployToken adds the maintenance token "jenkins" (deployToken).
func withDeployToken(sc *config.ServerConfig) {
	sc.Maintenance.Tokens = []config.MaintenanceToken{{Name: "jenkins", Token: deployToken}}
}

// writeDeployConfig writes deployConfig into dir.
func writeDeployConfig(t *testing.T, dir, ruleURL, deploysURL, targetURL string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"),
		[]byte(fmt.Sprintf(deployConfig, ruleURL, deploysURL, targetURL)), 0o600))
}

// deployReq sends one request to base+path with Authorization "Bearer
// <token>" and body (if not "") as JSON, and returns the status code and
// the response body.
func deployReq(t *testing.T, base, token, method, path, body string) (int, string) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, base+path, rd)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(out)
}

// phases returns the maintenance announcements rc got in phase.
func phases(rc *receiver, phase string) []alert.Notification {
	var out []alert.Notification
	for _, n := range rc.events("", alert.EventMaintenance) {
		if n.Maintenance != nil && n.Maintenance.Phase == phase {
			out = append(out, n)
		}
	}
	return out
}

// windowAudit returns the maintenance_window audit rows of the node at base,
// newest first.
func windowAudit(t *testing.T, base string) []server.AuditView {
	t.Helper()
	editiontest.With(t, edition.AuditLog)
	var list webList[server.AuditView]
	require.True(t, haGet(t, base, "/api/v1/audit?target_kind=maintenance_window", &list))
	return list.Items
}

func TestDeployWindowEndToEnd(t *testing.T) {
	dbURL := testutil.NewDB(t)
	dir := t.TempDir()
	rule, deploys := newReceiver(t), newReceiver(t)
	tg := newTarget(t, http.StatusOK)
	writeDeployConfig(t, dir, rule.URL, deploys.URL, tg.URL)
	n := startHANodeWith(t, dbURL, dir, rule.URL, "solo", withDeployToken, nil)
	base := n.srv.URL

	// 1. The token reaches only the maintenance routes.
	code, body := deployReq(t, base, deployToken, http.MethodGet, "/api/v1/checks", "")
	require.Equal(t, http.StatusForbidden, code, body)
	code, body = deployReq(t, base, deployToken, http.MethodPost, "/api/v1/mutes",
		`{"check":"site","duration":"30m"}`)
	require.Equal(t, http.StatusForbidden, code, body)
	code, body = deployReq(t, base, deployToken, http.MethodGet, "/api/v1/maintenance", "")
	require.Equal(t, http.StatusOK, code, body)

	// 2. Jenkins opens a window over service shop.
	code, body = deployReq(t, base, deployToken, http.MethodPost, "/api/v1/maintenance/windows", deployFCL)
	require.Equal(t, http.StatusCreated, code, body)
	var v server.WindowView
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.Equal(t, "jenkins", v.CreatedBy)
	require.True(t, v.Active)

	// 3. deploys hears the start once.
	eventually(t, func() bool { return len(phases(deploys, "started")) == 1 }, "started announced")
	require.Contains(t, phases(deploys, "started")[0].Message, "Maintenance started: service shop — Deploy shop #482 (by jenkins)")

	// 4. site fails during the window: the incident opens, held.
	tg.code.Store(http.StatusInternalServerError)
	eventually(t, func() bool { _, ok := haIncident(t, base, "site"); return ok }, "site incident opens")
	time.Sleep(haSettle)
	require.Empty(t, rule.events("site", alert.EventOpened), "held during the window")

	// 5. Jenkins ends the window: the end is announced with its counts and
	// the held incident is released exactly once.
	path := "/api/v1/maintenance/windows/" + strconv.FormatInt(v.ID, 10)
	code, body = deployReq(t, base, deployToken, http.MethodDelete, path, "")
	require.Equal(t, http.StatusOK, code, body)
	eventually(t, func() bool { return len(phases(deploys, "ended")) == 1 }, "ended announced")
	end := phases(deploys, "ended")[0].Maintenance
	require.Equal(t, 1, end.Opened)
	require.Equal(t, 1, end.StillOpen)
	require.Equal(t, "jenkins", end.EndedBy)
	require.Eventually(t, func() bool { return len(rule.events("site", alert.EventOpened)) >= 1 },
		2*time.Second, tick, "released within 2s")
	time.Sleep(haSettle)
	require.Len(t, rule.events("site", alert.EventOpened), 1, "released once")
	require.Len(t, phases(deploys, "ended"), 1, "ended once")
	require.Empty(t, rule.events("", alert.EventMaintenance), "announcements bypass alert rules")

	// 6. The audit log names jenkins for both.
	rows := windowAudit(t, base)
	require.Len(t, rows, 2)
	require.Equal(t, "maintenance.window.end", rows[0].Action)
	require.Equal(t, "maintenance.window.create", rows[1].Action)
	for _, r := range rows {
		require.Equal(t, "jenkins", r.Actor, r.Action)
	}
}
