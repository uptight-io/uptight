package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// newUpgradeEnv starts a server of build version on a fresh database with
// agentConfig(hook, extra) and the Manager's clock now (nil: real).
func newUpgradeEnv(t *testing.T, extra string, now func() time.Time, version string) *agentEnv {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	writeConfig(t, dir, agentConfig(rc.URL, extra))
	return startAgentServerVersion(t, st, dir, now, version)
}

// upgradePush pushes as agent id on host with version, tag env=env and
// the upgrade report rep (nil: none), sent at sent.
func (e *agentEnv) upgradePush(t *testing.T, key, id, host, version, env string, rep *agentproto.UpgradeReport,
	sent time.Time) agentproto.PushResponse {
	t.Helper()
	req := pushReq(id, host, nil)
	req.Version, req.Tags, req.Upgrade, req.SentAt = version, map[string]string{"env": env}, rep, sent
	return e.push(t, key, req)
}

func supportedReport() *agentproto.UpgradeReport {
	return &agentproto.UpgradeReport{Auto: true, Supported: true}
}

const qaRingNoWindow = `
agent_upgrades:
  - name: qa
    on: { tags: { env: [qa] } }
    version: latest
    canary: 0
`

var upgradingReasonRE = regexp.MustCompile(`^upgrading to 0\.8\.1 \(requested \d\d:\d\d UTC\)$`)

func TestUpgradeNowAPI(t *testing.T) {
	clk := newFakeClock()
	e := newUpgradeEnv(t, `
agent_upgrades:
  - name: qa
    on: { tags: { env: [qa] } }
    version: latest
    window: { days: [tue], at: "14:00", duration: 2h }
`, clk.Now, "0.8.1")
	ok, old, quiet := agentID(1), agentID(2), agentID(3)
	e.upgradePush(t, e.enroll(t, ok, "dev-1"), ok, "dev-1", "0.8.0", "dev", supportedReport(), clk.Now())
	e.upgradePush(t, e.enroll(t, old, "qa-1"), old, "qa-1", "0.7.4", "qa", nil, clk.Now())

	upgrade := func(id string) (int, string) {
		return admin(t, http.MethodPost, e.url+"/api/v1/agents/"+id+"/upgrade", "", "X-Forwarded-User", "alice")
	}
	code, body := upgrade(ok)
	require.Equal(t, http.StatusOK, code, body)
	var resp map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Equal(t, ok, resp["agent_id"])
	require.Equal(t, "0.8.1", resp["version"])
	require.NotEmpty(t, resp["requested_at"])
	require.NotContains(t, resp, "note")
	rows := auditRows(t, e.st, "agent.upgrade")
	require.Len(t, rows, 1)
	require.Equal(t, "alice", rows[0].Actor)
	require.Equal(t, "agent", rows[0].TargetKind)
	require.Equal(t, ok, rows[0].Target)
	require.JSONEq(t, `{"version":"0.8.1"}`, string(rows[0].Detail))

	code, body = upgrade(ok)
	require.Equal(t, http.StatusConflict, code, body)
	var conflict map[string]string
	require.NoError(t, json.Unmarshal([]byte(body), &conflict))
	require.Regexp(t, `^an upgrade to 0\.8\.1 is already in progress \(requested \d\d:\d\d UTC\)$`, conflict["error"])

	code, body = upgrade(old)
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"agent runs 0.7.4; install 0.8.0 once by hand"}`, body)

	code, body = upgrade(agentID(99))
	require.Equal(t, http.StatusNotFound, code, body)
	require.JSONEq(t, `{"error":"agent not found"}`, body)
	require.Len(t, auditRows(t, e.st, "agent.upgrade"), 1, "refusals are not audited")

	e.upgradePush(t, e.enroll(t, quiet, "dev-2"), quiet, "dev-2", "0.8.0", "dev", supportedReport(), clk.Now())
	clk.Advance(time.Minute)
	code, body = upgrade(quiet)
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Equal(t, "the agent is not reporting; it installs on its next push within 15 minutes, else the request fails as no_report",
		resp["note"])

	dev := newUpgradeEnv(t, "", nil, "dev")
	dev.upgradePush(t, dev.enroll(t, ok, "dev-1"), ok, "dev-1", "0.8.0", "dev", supportedReport(), time.Now())
	code, body = admin(t, http.MethodPost, dev.url+"/api/v1/agents/"+ok+"/upgrade", "")
	require.Equal(t, http.StatusConflict, code, body)
	require.JSONEq(t, `{"error":"central is a dev build"}`, body)
}
