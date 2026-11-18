package e2e

import (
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

	"github.com/brandonmc21/uptight/internal/agent"
	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/server"
)

// probeTarget is an internal site that answers 200 only with the agent's
// token, and 503 while failing is set.
type probeTarget struct {
	*httptest.Server
	failing atomic.Bool
	authed  atomic.Int64
}

func newProbeTarget(t *testing.T) *probeTarget {
	t.Helper()
	pt := &probeTarget{}
	pt.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != "agent-only" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		pt.authed.Add(1)
		if pt.failing.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(pt.Close)
	return pt
}

// probesCentralConfig is the run_from config; its %%s is the webhook URL
// and the target URL is filled in by probesConfig.
const probesCentralConfig = `channels:
  - name: hook
    type: webhook
    url: %%s
alert_rules:
  - name: all
    channels: [hook]
checks:
  - name: billing-internal
    type: http
    env: qa
    severity: critical
    url: %[1]s
    headers: { X-Token: "${secret:billing_token}" }
    interval: 1s
    timeout: 1s
    fail_threshold: 1
    recovery_threshold: 1
    run_from:
      agents: { host: ["app-qa-01"] }
  - name: billing-slow
    type: http
    env: qa
    severity: warning
    url: %[1]s
    headers: { X-Token: "${secret:billing_token}" }
    interval: 1h
    timeout: 1s
    run_from:
      agents: { host: ["app-qa-01"] }
`

// probeAgent builds an agent named host with machine id id, allowed to
// probe loopback (the target listens on 127.0.0.1).
func probeAgent(t *testing.T, c *central, host, id string) (*agent.Config, agent.Deps) {
	t.Helper()
	cfg, deps, _ := fakeAgentHost(t, c.srv.URL, c.caFile)
	deps.Hostname = func() (string, error) { return host, nil }
	deps.MachineIDPath = filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(deps.MachineIDPath, []byte(id+"\n"), 0o644))
	cfg.Probes.AllowLoopback = true
	return cfg, deps
}

func TestRunFromAgent(t *testing.T) {
	const name = "billing-internal"
	const slow = "billing-slow"
	rc := newReceiver(t)
	target := newProbeTarget(t)
	c := startCentralTuned(t, fmt.Sprintf(probesCentralConfig, target.URL), rc.URL, func(sc *config.ServerConfig) {
		sc.Agents.SilentAfter = config.Duration{Duration: 3 * time.Second}
		sc.Agents.PushInterval = config.Duration{Duration: time.Second}
	})

	// 1. Central applies the config, though it has no billing_token secret.
	eventually(t, func() bool {
		var st server.ConfigStatusView
		return c.get("/api/v1/config/status", &st) == nil && st.LastReload.Applied && len(st.LastReload.Problems) == 0
	}, "central applies its config")

	// 2. Two agents; only app-qa-01 matches, and only it has the secret.
	qaCfg, qaDeps := probeAgent(t, c, "app-qa-01", "e2e-app-qa-01")
	secrets := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(secrets, []byte("billing_token: agent-only\n"), 0o600))
	qaCfg.SecretsFile = secrets
	webCfg, webDeps := probeAgent(t, c, "web-01", "e2e-web-01")
	stopQA := startAgent(t, qaCfg, qaDeps)
	startAgent(t, webCfg, webDeps)

	eventually(t, func() bool { return slices.Contains(assigned(qaCfg.StateDir), name) },
		"app-qa-01 is assigned %s", name)
	eventually(t, func() bool { return len(assigned(webCfg.StateDir)) > 0 }, "web-01 has an assignment")
	require.NotContains(t, assigned(webCfg.StateDir), name)

	detail := func() server.CheckDetail {
		var d server.CheckDetail
		_ = c.get("/api/v1/checks/"+name, &d)
		return d
	}
	eventually(t, func() bool {
		d := detail()
		return len(d.Locations) == 1 && d.Locations[0].Name == "app-qa-01" &&
			d.Locations[0].Status == check.StatusUp && d.Check.Status == check.StatusUp && d.Quorum == 1
	}, "%s is up from app-qa-01", name)
	row, ok := c.checkRow(name)
	require.True(t, ok)
	require.Equal(t, check.StatusUp, row.Status)
	require.NotNil(t, row.RunFrom)
	require.Equal(t, []string{"app-qa-01"}, row.RunFrom.Locations)

	// 3. The secret stayed on the agent, and the target saw it.
	require.Positive(t, target.authed.Load())
	n, err := c.count(`SELECT count(*) FROM checks WHERE spec::text LIKE '%agent-only%'`)
	require.NoError(t, err)
	require.Zero(t, n, "no checks row holds the secret")
	n, err = c.count(`SELECT count(*) FROM checks WHERE name = $1 AND spec::text LIKE '%${secret:billing_token}%'`, name)
	require.NoError(t, err)
	require.Equal(t, 1, n, "the check's spec keeps the reference")
	for _, dir := range []string{qaCfg.StateDir, webCfg.StateDir} {
		raw, err := os.ReadFile(filepath.Join(dir, "assignment.json"))
		require.NoError(t, err)
		require.NotContains(t, string(raw), "agent-only")
	}
	raw, err := os.ReadFile(filepath.Join(qaCfg.StateDir, "assignment.json"))
	require.NoError(t, err)
	require.Contains(t, string(raw), "${secret:billing_token}")
	n, err = c.count(`SELECT count(*) FROM results WHERE coalesce(message, '') LIKE '%agent-only%'
		OR coalesce(detail::text, '') LIKE '%agent-only%'`)
	require.NoError(t, err)
	require.Zero(t, n, "no results row holds the secret")

	downOpened := func() []alert.Notification {
		var out []alert.Notification
		for _, ev := range rc.events(name, alert.EventOpened) {
			if ev.Level == check.StatusDown {
				out = append(out, ev)
			}
		}
		return out
	}
	openIncidents := func() int {
		n, err := c.count(`SELECT count(*) FROM incidents WHERE check_name = $1 AND resolved_at IS NULL`, name)
		if err != nil {
			return -1
		}
		return n
	}
	newest := func() (server.ResultView, bool) {
		var l resultList
		if err := c.get("/api/v1/checks/"+name+"/results?limit=1", &l); err != nil || len(l.Items) == 0 {
			return server.ResultView{}, false
		}
		return l.Items[0], true
	}

	// 4. Down through the location, then back up.
	target.failing.Store(true)
	eventually(t, func() bool {
		ns := downOpened()
		return detail().Check.Status == check.StatusDown && openIncidents() == 1 && len(ns) == 1 &&
			strings.Contains(ns[0].Message, "app-qa-01: ") && strings.Contains(ns[0].Message, "503")
	}, "%s is down with one incident and one down notification", name)
	r, ok := newest()
	require.True(t, ok)
	require.Equal(t, check.StatusDown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "[app-qa-01] "), r.Message)
	target.failing.Store(false)
	eventually(t, func() bool {
		return detail().Check.Status == check.StatusUp && openIncidents() == 0 &&
			len(rc.events(name, alert.EventResolved)) == 1
	}, "%s recovers", name)

	// 5. A silent probing agent never pages.
	target.failing.Store(true)
	eventually(t, func() bool {
		return detail().Check.Status == check.StatusDown && openIncidents() == 1 && len(downOpened()) == 2
	}, "%s is down again", name)
	stopQA()
	eventually(t, func() bool {
		d := detail()
		return d.Check.Status == check.StatusUnknown && d.Check.Message == "app-qa-01: agent app-qa-01 is silent"
	}, "%s is unknown while app-qa-01 is silent", name)
	require.Equal(t, 1, openIncidents(), "the incident stays open")
	opened := len(rc.events(name, alert.EventOpened))
	time.Sleep(5 * time.Second)
	require.Len(t, rc.events(name, alert.EventOpened), opened, "no new notification while silent")
	require.Len(t, rc.events(name, alert.EventResolved), 1)
	require.Equal(t, check.StatusUnknown, detail().Check.Status)

	target.failing.Store(false)
	restartAt := time.Now()
	startAgent(t, qaCfg, qaDeps)
	eventually(t, func() bool {
		return detail().Check.Status == check.StatusUp && openIncidents() == 0 &&
			len(rc.events(name, alert.EventResolved)) == 2
	}, "%s recovers after app-qa-01 returns", name)

	// 6. Test now queues a run on app-qa-01. billing-slow runs hourly, so
	// after its first run since the restart only Run now adds a row.
	slowRows := func(since time.Time) int {
		n, err := c.count(`SELECT count(*) FROM results r JOIN checks c ON c.id = r.check_id
			WHERE c.name = $1 AND r.time >= $2`, slow, since)
		if err != nil {
			return -1
		}
		return n
	}
	eventually(t, func() bool { return slowRows(restartAt) >= 1 }, "%s has its first result since the restart", slow)
	before := slowRows(time.Time{})
	code, body, err := c.api(http.MethodPost, "/api/v1/checks/"+slow+"/test")
	require.NoError(t, err)
	require.Equal(t, http.StatusAccepted, code, string(body))
	var pv server.ProbeRunView
	require.NoError(t, json.Unmarshal(body, &pv))
	require.True(t, pv.Probe)
	require.Len(t, pv.Locations, 1)
	require.Equal(t, "app-qa-01", pv.Locations[0].Name)
	require.True(t, pv.Locations[0].Queued, pv.Locations[0].Message)
	require.Eventually(t, func() bool { return slowRows(time.Time{}) > before }, 5*time.Second, tick,
		"the Run now result of %s is stored", slow)

	// Over the whole test, the location going silent never counted as
	// flapping.
	require.Empty(t, rc.events(name, alert.EventFlapping))
}
