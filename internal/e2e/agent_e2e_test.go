// Package e2e runs central and uptight-agent together in one process.
package e2e

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent"
	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agent/discover/proctest"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/server"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// TestMain silences central's and the agent's logs so test output stays
// readable.
func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

const (
	waitFor     = 10 * time.Second
	tick        = 50 * time.Millisecond
	apiToken    = "e2e-api-token"
	enrollToken = "e2e-enroll-0123456789abcdef0123"
	hostname    = "web-1"
)

// eventually is the one wait every assertion of the end-to-end test uses.
func eventually(t *testing.T, cond func() bool, msgAndArgs ...any) {
	t.Helper()
	require.Eventually(t, cond, waitFor, tick, msgAndArgs...)
}

// receiver is a webhook endpoint that records every notification.
type receiver struct {
	*httptest.Server
	mu  sync.Mutex
	got []alert.Notification
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	rc := &receiver{}
	rc.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n alert.Notification
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		rc.mu.Lock()
		rc.got = append(rc.got, n)
		rc.mu.Unlock()
	}))
	t.Cleanup(rc.Close)
	return rc
}

// events returns every received notification for check with event ev.
func (rc *receiver) events(check string, ev alert.Event) []alert.Notification {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	var out []alert.Notification
	for _, n := range rc.got {
		if n.Check == check && n.Event == ev {
			out = append(out, n)
		}
	}
	return out
}

// hit is one /agent/v1/* response.
type hit struct {
	path string
	code int
}

// recorder wraps central's handler and logs the path and status code of every
// /agent/v1/* response.
type recorder struct {
	next http.Handler
	mu   sync.Mutex
	hits []hit
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/agent/v1/") {
		rec.next.ServeHTTP(w, r)
		return
	}
	sw := &statusWriter{ResponseWriter: w}
	rec.next.ServeHTTP(sw, r)
	if sw.code == 0 {
		sw.code = http.StatusOK
	}
	rec.mu.Lock()
	rec.hits = append(rec.hits, hit{path: r.URL.Path, code: sw.code})
	rec.mu.Unlock()
}

// mark returns the number of responses logged so far.
func (rec *recorder) mark() int {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return len(rec.hits)
}

// pushesSince returns the number of /agent/v1/push 200 responses logged
// after the first from responses.
func (rec *recorder) pushesSince(from int) int {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	n := 0
	for _, h := range rec.hits[from:] {
		if h == (hit{"/agent/v1/push", http.StatusOK}) {
			n++
		}
	}
	return n
}

// sequence reports whether, after the first from responses, a response with
// path/code a was logged and a response with path/code b after it.
func (rec *recorder) sequence(from int, a, b hit) bool {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	i := slices.Index(rec.hits[from:], a)
	return i >= 0 && slices.Contains(rec.hits[from+i+1:], b)
}

// fakeHost answers the agent's fixed commands. The pm2 app list can be
// switched while the agent runs.
type fakeHost struct {
	mu    sync.Mutex
	jlist string
}

const (
	jlistOnline  = `[{"name":"worker","pm2_env":{"status":"online","restart_time":0}}]`
	jlistErrored = `[{"name":"worker","pm2_env":{"status":"errored","restart_time":0}}]`
	jlistEmpty   = `[]`
	hostUnits    = "app-api.service loaded active running Orders API\n" +
		"nginx.service loaded active running A high performance web server\n"
)

func (h *fakeHost) setJlist(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.jlist = s
}

func (h *fakeHost) Run(_ context.Context, cmd discover.Cmd) ([]byte, error) {
	switch {
	case filepath.Base(cmd.Name) == "pm2" && slices.Equal(cmd.Args, []string{"jlist"}):
		h.mu.Lock()
		defer h.mu.Unlock()
		return []byte(h.jlist), nil
	case cmd.Name == "systemctl" && len(cmd.Args) > 0 && cmd.Args[0] == "list-units":
		return []byte(hostUnits), nil
	case cmd.Name == "systemctl" && len(cmd.Args) > 0 && cmd.Args[0] == "show":
		var blocks []string
		names := cmd.Args[slices.Index(cmd.Args, "--")+1:]
		for _, n := range names {
			blocks = append(blocks, "Id="+n+"\nLoadState=loaded\nActiveState=active\nSubState=running\nNRestarts=0\n")
		}
		return []byte(strings.Join(blocks, "\n")), nil
	}
	return nil, fmt.Errorf("unexpected command %s %v", cmd.Name, cmd.Args)
}

// fakeAgentHost builds the agent's config and fake host: a pm2 daemon (UID
// 1000) running worker, and a long-running java billing.jar.
func fakeAgentHost(t *testing.T, centralURL, caFile string) (*agent.Config, agent.Deps, *fakeHost) {
	t.Helper()
	root := t.TempDir()
	base := t.TempDir()
	home := proctest.PM2Home(t, 100) // a live daemon's PM2_HOME: rpc.sock and pm2.pid
	bin := filepath.Join(base, "home/deploy/.nvm/versions/node/v20/bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "pm2"), []byte("#!/bin/sh\n"), 0o755))
	node := filepath.Join(bin, "node")
	// A UID 0 daemon would be skipped: the test's files are not root-owned.
	proctest.WriteProc(t, root, 100, 1, "PM2 v5.3.1: God", node, "/home/deploy", "PM2 v5.3.1: God Daemon ("+home+")\x00", 1000, 1000, 0, 0)
	proctest.WriteProc(t, root, 101, 100, "node", node, "/srv/worker", "node\x00/srv/worker/index.js\x00", 1000, 1000, 0, 0)
	proctest.WriteProc(t, root, 200, 1, "java", "/usr/bin/java", "/opt/billing", "java\x00-jar\x00/opt/billing/billing.jar\x00", 1001, 1001, 0, 0)

	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte("e2e-machine-id\n"), 0o644))
	host := &fakeHost{jlist: jlistOnline}
	off := false
	cfg := &agent.Config{
		CentralURL:        centralURL,
		EnrollmentToken:   enrollToken,
		Tags:              map[string]string{"role": "web"},
		StateDir:          t.TempDir(),
		CAFile:            caFile,
		DiscoveryInterval: config.Duration{Duration: 200 * time.Millisecond},
		ObserveInterval:   config.Duration{Duration: 100 * time.Millisecond},
		LongRunning:       config.Duration{Duration: 5 * time.Minute},
		AWSMetadata:       &off,
	}
	deps := agent.Deps{
		ProcFS: discover.ProcFS{Root: root, ClockTicks: 100,
			BootTime: func() (time.Time, error) { return time.Now().Add(-time.Hour), nil }},
		Runner:        host,
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		MachineIDPath: machineID,
		IMDSBase:      "http://127.0.0.1:1",
		Now:           time.Now,
		Hostname:      func() (string, error) { return hostname, nil },
	}
	return cfg, deps, host
}

// startAgent runs an agent and returns a function that stops it and waits for
// Run to return. Stopping twice is harmless.
func startAgent(t *testing.T, cfg *agent.Config, deps agent.Deps) func() {
	t.Helper()
	return startAgentVersion(t, cfg, deps, "1.0.0")
}

// startAgentVersion is startAgent for an agent that reports version.
func startAgentVersion(t *testing.T, cfg *agent.Config, deps agent.Deps, version string) func() {
	t.Helper()
	a, err := agent.New(cfg, version, deps)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(waitFor):
				t.Fatal("agent did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// central is a running central server behind a TLS listener.
type central struct {
	st     *store.Store
	srv    *httptest.Server
	rec    *recorder
	caFile string
}

const centralConfig = `defaults:
  config_quiet: 0s # these tests expect alerts at once after a reload
  by_type:
    pm2: { interval: 200ms, fail_threshold: 3, recovery_threshold: 2 }
    java: { interval: 200ms, fail_threshold: 3, recovery_threshold: 2 }
    node: { interval: 200ms, fail_threshold: 3, recovery_threshold: 2 }
    systemd: { interval: 200ms, fail_threshold: 3, recovery_threshold: 2 }
    agent-tcp: { interval: 200ms, fail_threshold: 3, recovery_threshold: 2 }
    agent-http: { interval: 200ms, fail_threshold: 3, recovery_threshold: 2 }
channels:
  - name: hook
    type: webhook
    url: %s
alert_rules:
  - name: all
    channels: [hook]
services:
  - name: orders
    display: Orders
    members:
      match:
        - check: ["*:pm2:worker"]
discovery:
  rules:
    - name: web-units
      action: watch
      kind: systemd
      identity: "app-*.service"
      on: { tags: { role: web } }
`

func startCentral(t *testing.T, hookURL string) *central {
	t.Helper()
	return startCentralWith(t, centralConfig, hookURL)
}

// startCentralWith starts central with configTmpl, whose one %s is the
// webhook URL.
func startCentralWith(t *testing.T, configTmpl, hookURL string) *central {
	t.Helper()
	return startCentralTuned(t, configTmpl, hookURL, nil)
}

// startCentralTuned is startCentralWith, with tune (when not nil) applied to
// server.yaml's settings before central starts.
func startCentralTuned(t *testing.T, configTmpl, hookURL string, tune func(*config.ServerConfig)) *central {
	t.Helper()
	return startCentralVersion(t, configTmpl, hookURL, tune, "")
}

// startCentralVersion is startCentralTuned for a central whose build version
// is version ("" is "dev").
func startCentralVersion(t *testing.T, configTmpl, hookURL string, tune func(*config.ServerConfig), version string) *central {
	t.Helper()
	return startCentralServerTuned(t, configTmpl, hookURL, tune, func(s *server.Server) { s.Version = version })
}

// startCentralServerTuned is startCentralTuned, with tuneServer (when not
// nil) applied to the server's knobs right after server.New.
func startCentralServerTuned(t *testing.T, configTmpl, hookURL string, tune func(*config.ServerConfig),
	tuneServer func(*server.Server)) *central {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, testutil.NewDB(t))
	require.NoError(t, err)
	t.Cleanup(st.Close)

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(fmt.Sprintf(configTmpl, hookURL)), 0o600))
	sc := &config.ServerConfig{
		Listen:    "127.0.0.1:0",
		APIToken:  apiToken,
		PublicURL: "https://uptight.example.com",
		Config:    config.ConfigSource{Dir: dir, Poll: config.Duration{Duration: time.Hour}},
		Retention: config.RetentionConfig{
			Raw:    config.Duration{Duration: 720 * time.Hour},
			Hourly: config.Duration{Duration: 9600 * time.Hour},
		},
		Agents: config.AgentsConfig{
			EnrollmentTokens: []config.EnrollmentToken{{Name: "e2e", Token: enrollToken,
				Tags: map[string]string{"env": "prod"}}},
			PushInterval: config.Duration{Duration: 200 * time.Millisecond},
			SilentAfter:  config.Duration{Duration: 3 * time.Second},
		},
	}
	if tune != nil {
		tune(sc)
	}
	s := server.New(sc, st, configsrc.Dir{Path: dir})
	if tuneServer != nil {
		tuneServer(s)
	}
	s.SweepInterval = 100 * time.Millisecond
	s.DispatchInterval = 50 * time.Millisecond

	rctx, cancel := context.WithCancel(ctx)
	runErr := make(chan error, 1)
	go func() { runErr <- s.Run(rctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-runErr:
			require.NoError(t, err)
		case <-time.After(15 * time.Second):
			t.Error("central did not stop")
		}
	})
	// Serving is true until Run has built its elector; a live lease on this
	// fresh database means it has.
	require.Eventually(t, func() bool {
		l, ok, err := st.LeaseInfo(ctx)
		return err == nil && ok && l.Valid() && s.Serving()
	}, 10*time.Second, 20*time.Millisecond)

	rec := &recorder{next: s.Handler()}
	srv := httptest.NewTLSServer(rec)
	t.Cleanup(srv.Close)
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644))
	return &central{st: st, srv: srv, rec: rec, caFile: caFile}
}

// api sends an admin API request and returns the status code and body.
func (c *central) api(method, path string) (int, []byte, error) {
	req, err := http.NewRequest(method, c.srv.URL+path, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	resp, err := c.srv.Client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// get decodes the 200 response of GET path into v.
func (c *central) get(path string, v any) error {
	code, body, err := c.api(http.MethodGet, path)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("GET %s: %d %s", path, code, body)
	}
	return json.Unmarshal(body, v)
}

// count runs a count(*) query.
func (c *central) count(query string, args ...any) (int, error) {
	var n int
	err := c.st.Pool().QueryRow(context.Background(), query, args...).Scan(&n)
	return n, err
}

func (c *central) serviceStatus(name string) string {
	var svcs []server.ServiceStatus
	if err := c.get("/api/v1/services", &svcs); err != nil {
		return ""
	}
	for _, s := range svcs {
		if s.Name == name {
			return s.Status
		}
	}
	return ""
}

// assigned returns the check names in the agent's saved assignment.
func assigned(stateDir string) []string {
	raw, err := os.ReadFile(filepath.Join(stateDir, "assignment.json"))
	if err != nil {
		return nil
	}
	var as agentproto.Assignment
	if err := json.Unmarshal(raw, &as); err != nil {
		return nil
	}
	names := make([]string, len(as.Checks))
	for i, c := range as.Checks {
		names[i] = c.Name
	}
	return names
}

func TestAgentLifecycle(t *testing.T) {
	rc := newReceiver(t)
	c := startCentral(t, rc.URL)
	// The runtime is live once the configured service is listed.
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	cfg, deps, host := fakeAgentHost(t, c.srv.URL, c.caFile)
	stopAgent := startAgent(t, cfg, deps)

	// 1. Central lists the agent, and nginx.service waits for approval.
	var ag server.AgentView
	eventually(t, func() bool {
		var list []server.AgentView
		if err := c.get("/api/v1/agents", &list); err != nil || len(list) != 1 {
			return false
		}
		ag = list[0]
		return ag.Hostname == hostname && ag.DisplayHost == hostname && ag.LastSeenAt != nil &&
			ag.Tags["env"] == "prod" && ag.Tags["role"] == "web"
	}, "central lists the agent with its tags")
	eventually(t, func() bool {
		var groups []server.DiscoveredGroup
		if err := c.get("/api/v1/discovered", &groups); err != nil {
			return false
		}
		return slices.ContainsFunc(groups, func(g server.DiscoveredGroup) bool {
			return g.Kind == "systemd" && g.Identity == "nginx.service" && g.Status == "waiting" &&
				slices.Equal(g.Agents, []string{hostname})
		})
	}, "nginx.service is waiting")
	h := ag.DisplayHost
	worker := h + ":pm2:worker"
	billing := h + ":java:billing.jar"
	appAPI := h + ":systemd:app-api.service"
	heartbeat := h + ":agent"

	// 2. The agent has its assigned checks.
	eventually(t, func() bool {
		names := assigned(cfg.StateDir)
		return slices.Contains(names, worker) && slices.Contains(names, billing) && slices.Contains(names, appAPI)
	}, "assignment holds the watched checks")

	// 3. worker errors: one opened, env prod, and its service is down.
	host.setJlist(jlistErrored)
	eventually(t, func() bool {
		ns := rc.events(worker, alert.EventOpened)
		return len(ns) == 1 && ns[0].Env == "prod" && ns[0].Type == "pm2" &&
			ns[0].Message == "status errored · 0 restarts"
	}, "one opened for %s", worker)
	eventually(t, func() bool { return c.serviceStatus("orders") == "down" }, "orders is down")

	// 4. worker recovers.
	host.setJlist(jlistOnline)
	eventually(t, func() bool { return len(rc.events(worker, alert.EventResolved)) == 1 }, "resolved for %s", worker)
	require.Len(t, rc.events(worker, alert.EventOpened), 1)

	// 5. worker vanishes from pm2: it stays assigned and goes down again.
	host.setJlist(jlistEmpty)
	eventually(t, func() bool {
		ns := rc.events(worker, alert.EventOpened)
		return len(ns) == 2 && ns[1].Message == "pm2 app worker not running"
	}, "%s opens again", worker)
	eventually(t, func() bool {
		n, err := c.count(`SELECT count(*) FROM agents WHERE id = $1 AND inventory @> '[{"kind":"pm2","identity":"worker"}]'`, ag.ID)
		return err == nil && n == 0 && slices.Contains(assigned(cfg.StateDir), worker)
	}, "worker left the inventory but stays assigned")

	// 6. The agent stops: one heartbeat incident.
	stopAgent()
	eventually(t, func() bool {
		ns := rc.events(heartbeat, alert.EventOpened)
		return len(ns) == 1 && strings.HasPrefix(ns[0].Message, "agent silent for ")
	}, "one opened for %s", heartbeat)

	// Results buffered during the outage: three fresh downs for billing.jar
	// and three for app-api.service from 10m ago.
	buf, err := agent.OpenBuffer(filepath.Join(cfg.StateDir, "buffer"), 24*time.Hour, 50<<20, nil)
	require.NoError(t, err)
	const outage = "buffered during the outage"
	now := time.Now()
	for i := range 3 {
		require.NoError(t, buf.Add(
			agentproto.ResultMsg{Check: appAPI, Status: check.StatusDown, Message: outage,
				At: now.Add(-10*time.Minute + time.Duration(i)*time.Second)},
			agentproto.ResultMsg{Check: billing, Status: check.StatusDown, Message: outage,
				At: now.Add(time.Duration(i-3) * 100 * time.Millisecond)},
		))
	}

	// 7. The agent restarts: the heartbeat resolves, fresh buffered results
	// are evaluated and old ones only go to history.
	stopAgent = startAgent(t, cfg, deps)
	eventually(t, func() bool { return len(rc.events(heartbeat, alert.EventResolved)) == 1 }, "resolved for %s", heartbeat)
	eventually(t, func() bool {
		ns := rc.events(billing, alert.EventOpened)
		return len(ns) == 1 && ns[0].Message == outage && len(rc.events(billing, alert.EventResolved)) == 1
	}, "fresh buffered results for %s are evaluated", billing)
	eventually(t, func() bool {
		n, err := c.count(`SELECT count(*) FROM results r JOIN checks c ON c.id = r.check_id
			WHERE c.name = $1 AND r.message = $2 AND r.time < now() - interval '5 minutes'`, appAPI, outage)
		return err == nil && n == 3
	}, "old buffered results for %s are stored", appAPI)
	require.Empty(t, rc.events(appAPI, alert.EventOpened), "old buffered results never alert")
	require.Len(t, rc.events(heartbeat, alert.EventOpened), 1)

	// 8. Retire the agent while it runs: its incidents resolve, its pushes
	// are refused and no check comes back.
	from := c.rec.mark()
	code, body, err := c.api(http.MethodDelete, "/api/v1/agents/"+ag.ID)
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, code, string(body))
	eventually(t, func() bool {
		n, err := c.count(`SELECT count(*) FROM incidents i JOIN checks c ON c.name = i.check_name
			WHERE c.agent_id = $1 AND i.resolved_at IS NULL`, ag.ID)
		ns := rc.events(worker, alert.EventResolved)
		return err == nil && n == 0 && len(ns) == 2 && ns[1].Message == "agent retired"
	}, "the agent's incidents resolve")
	eventually(t, func() bool {
		return c.rec.sequence(from, hit{"/agent/v1/push", http.StatusUnauthorized}, hit{"/agent/v1/enroll", http.StatusForbidden})
	}, "push 401 then enroll 403")
	eventually(t, func() bool {
		n, err := c.count(`SELECT count(*) FROM checks WHERE agent_id = $1 AND retired_at IS NULL`, ag.ID)
		return err == nil && n == 0
	}, "no check of the retired agent is active")
	stopAgent()
}

// fakeDisks is the agent's statfs, keyed by mount point.
type fakeDisks struct {
	mu sync.Mutex
	fs map[string]agent.FSStats
}

func (d *fakeDisks) statfs(path string) (agent.FSStats, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.fs[path]
	if !ok {
		return agent.FSStats{}, fmt.Errorf("unexpected statfs %s", path)
	}
	return st, nil
}

func (d *fakeDisks) set(path string, f func(*agent.FSStats)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.fs[path]
	f(&st)
	d.fs[path] = st
}

const (
	mountRoot = "28 1 259:1 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p1 rw\n"
	mountVar  = "29 28 253:1 / /var rw,relatime shared:2 - xfs /dev/mapper/vg0-var rw\n"
	mountEFI  = "30 28 259:2 / /boot/efi rw,relatime shared:3 - vfat /dev/nvme0n1p2 rw,fmask=0077\n"
	mountRun  = "31 28 0:24 / /run rw,nosuid,nodev shared:4 - tmpfs tmpfs rw,size=1631412k,mode=755\n"
)

// diskCentralConfig adds the disk settings and the /boot/efi ignore rule to
// centralConfig.
var diskCentralConfig = strings.Replace(
	strings.Replace(centralConfig,
		"    agent-tcp:", "    disk: { interval: 200ms, fail_threshold: 2, recovery_threshold: 2 }\n    agent-tcp:", 1),
	"  rules:\n", "  rules:\n    - name: ignore-efi\n      action: ignore\n      kind: disk\n      identity: /boot/efi\n", 1)

// postJSON sends an admin API POST with a JSON body and returns the status
// code and body.
func (c *central) postJSON(path string, v any) (int, []byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.srv.URL+path, strings.NewReader(string(raw)))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.srv.Client().Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

// checkRow returns the /api/v1/checks row named name.
func (c *central) checkRow(name string) (server.CheckStatus, bool) {
	var rows []server.CheckStatus
	if err := c.get("/api/v1/checks", &rows); err != nil {
		return server.CheckStatus{}, false
	}
	i := slices.IndexFunc(rows, func(r server.CheckStatus) bool { return r.Name == name })
	if i < 0 {
		return server.CheckStatus{}, false
	}
	return rows[i], true
}

func TestAgentDiskMonitoring(t *testing.T) {
	rc := newReceiver(t)
	c := startCentralWith(t, diskCentralConfig, rc.URL)
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	cfg, deps, _ := fakeAgentHost(t, c.srv.URL, c.caFile)
	mountinfo := filepath.Join(t.TempDir(), "mountinfo")
	require.NoError(t, os.WriteFile(mountinfo, []byte(mountRoot+mountVar+mountEFI+mountRun), 0o644))
	disks := &fakeDisks{fs: map[string]agent.FSStats{
		"/": {Type: 0xEF53, BlockSize: 1 << 20, Blocks: 1000, Bfree: 600, Bavail: 600},
		"/var": {Type: 0x58465342, BlockSize: 4096, Blocks: 13107200, Bfree: 6553600, Bavail: 6553600,
			Files: 3276800, Ffree: 2949120},
	}}
	deps.MountInfoPath = mountinfo
	deps.IsDir = func(string) (bool, error) { return true, nil }
	deps.Statfs = disks.statfs
	stopAgent := startAgent(t, cfg, deps)

	rootDisk := hostname + ":disk:root"
	varDisk := hostname + ":disk:var"

	// 1. / and /var are watched, /boot/efi is ignored by its rule.
	eventually(t, func() bool {
		var rows []server.CheckStatus
		if err := c.get("/api/v1/checks", &rows); err != nil {
			return false
		}
		found := 0
		for _, r := range rows {
			switch r.Name {
			case rootDisk, varDisk:
				if r.Type == "disk" && r.Owner == "agent" && r.Source == "discovered" && r.Host == hostname {
					found++
				}
			case hostname + ":disk:boot-efi":
				return false
			}
		}
		return found == 2
	}, "/ and /var are watched disks")
	eventually(t, func() bool {
		var groups []server.DiscoveredGroup
		if err := c.get("/api/v1/discovered?status=ignored", &groups); err != nil {
			return false
		}
		return slices.ContainsFunc(groups, func(g server.DiscoveredGroup) bool {
			return g.Kind == "disk" && g.Identity == "/boot/efi"
		})
	}, "/boot/efi is ignored")
	_, ok := c.checkRow(hostname + ":disk:boot-efi")
	require.False(t, ok)

	// 2. /var fills to 91%: a warning.
	disks.set("/var", func(s *agent.FSStats) { s.Bfree, s.Bavail = 1258291, 1258291 })
	const warnMsg = "/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free)"
	eventually(t, func() bool {
		r, ok := c.checkRow(varDisk)
		return ok && r.Status == check.StatusWarning && r.Message == warnMsg
	}, "%s is a warning", varDisk)
	eventually(t, func() bool {
		var d server.CheckDetail
		return c.get("/api/v1/checks/"+varDisk, &d) == nil && d.Disk != nil &&
			d.Disk.UsedPct == 91 && d.Disk.Mount == "/var"
	}, "the check detail has the disk measurement")
	eventually(t, func() bool {
		ns := rc.events(varDisk, alert.EventOpened)
		return len(ns) == 1 && ns[0].Type == "disk" && ns[0].Level == check.StatusWarning
	}, "one opened for %s", varDisk)

	// 3. The inodes run out: down.
	disks.set("/var", func(s *agent.FSStats) { s.Ffree = 98304 })
	eventually(t, func() bool {
		r, ok := c.checkRow(varDisk)
		return ok && r.Status == check.StatusDown && strings.HasSuffix(r.Message, ", inodes 97% used")
	}, "%s is down on inodes", varDisk)
	eventually(t, func() bool {
		ns := rc.events(varDisk, alert.EventEscalated)
		return len(ns) == 1 && alert.Title(ns[0]) == "WARNING → CRITICAL: web-1:disk:var [prod/critical]"
	}, "one escalated for %s, titled WARNING → CRITICAL", varDisk)

	// 4. Space and inodes recover.
	disks.set("/var", func(s *agent.FSStats) { s.Bfree, s.Bavail, s.Ffree = 6553600, 6553600, 2949120 })
	eventually(t, func() bool {
		r, ok := c.checkRow(varDisk)
		return ok && r.Status == check.StatusUp && len(rc.events(varDisk, alert.EventResolved)) == 1
	}, "%s recovers", varDisk)

	// 5. /var is unmounted: it stays assigned and goes down.
	require.NoError(t, os.WriteFile(mountinfo, []byte(mountRoot+mountEFI+mountRun), 0o644))
	eventually(t, func() bool {
		r, ok := c.checkRow(varDisk)
		return ok && r.Status == check.StatusDown && r.StatusLabel == "critical" && r.Message == "/var not mounted" &&
			slices.Contains(assigned(cfg.StateDir), varDisk)
	}, "%s is down (critical), not mounted", varDisk)

	// 6. Stop watching: an ignore decision for this agent retires the check.
	var d server.CheckDetail
	require.NoError(t, c.get("/api/v1/checks/"+varDisk, &d))
	require.NotNil(t, d.Discovered)
	agentID := d.Discovered.AgentID
	require.NotEmpty(t, agentID)
	require.Equal(t, server.CheckDiscovered{AgentID: agentID, Kind: "disk", Identity: "/var"}, *d.Discovered)
	require.NotNil(t, d.Discovery)
	require.Equal(t, agentID, d.Discovery.AgentID)
	require.Equal(t, "disk", d.Discovery.Kind)
	require.Equal(t, "/var", d.Discovery.Identity)
	require.Equal(t, "default", d.Discovery.Reason)
	code, body, err := c.postJSON("/api/v1/discovery/decisions", map[string]string{
		"agent_id": agentID, "kind": "disk", "identity": "/var", "action": "ignore"})
	require.NoError(t, err)
	require.Less(t, code, 300, string(body))
	eventually(t, func() bool {
		_, ok := c.checkRow(varDisk)
		return !ok && !slices.Contains(assigned(cfg.StateDir), varDisk) &&
			len(rc.events(varDisk, alert.EventResolved)) == 2
	}, "%s is retired and its incident resolves", varDisk)
	_, ok = c.checkRow(rootDisk)
	require.True(t, ok, "%s stays watched", rootDisk)
	stopAgent()
}

// TestAgentDiskCriticalLabel checks that a full disk reads CRITICAL in its
// alert and the API while its status stays down: an alert rule that matches
// level: [down] still routes it, and a warning disk is not routed.
func TestAgentDiskCriticalLabel(t *testing.T) {
	rc := newReceiver(t)
	cfgTmpl := strings.Replace(diskCentralConfig,
		"  - name: all\n    channels: [hook]\n",
		"  - name: pages\n    match: { level: [down] }\n    channels: [hook]\n", 1)
	require.NotEqual(t, diskCentralConfig, cfgTmpl, "the alert rule is replaced")
	c := startCentralWith(t, cfgTmpl, rc.URL)
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	cfg, deps, _ := fakeAgentHost(t, c.srv.URL, c.caFile)
	mountinfo := filepath.Join(t.TempDir(), "mountinfo")
	require.NoError(t, os.WriteFile(mountinfo, []byte(mountRoot+mountVar+mountEFI+mountRun), 0o644))
	disks := &fakeDisks{fs: map[string]agent.FSStats{
		"/": {Type: 0xEF53, BlockSize: 1 << 20, Blocks: 1000, Bfree: 90, Bavail: 90},
		"/var": {Type: 0x58465342, BlockSize: 4096, Blocks: 13107200, Bfree: 524288, Bavail: 524288,
			Files: 3276800, Ffree: 2949120},
	}}
	deps.MountInfoPath = mountinfo
	deps.IsDir = func(string) (bool, error) { return true, nil }
	deps.Statfs = disks.statfs
	stopAgent := startAgent(t, cfg, deps)

	rootDisk := hostname + ":disk:root"
	varDisk := hostname + ":disk:var"

	// 1. /var at 96% opens one incident whose notification reads CRITICAL;
	// its level stays down.
	eventually(t, func() bool { return len(rc.events(varDisk, alert.EventOpened)) == 1 }, "one opened for %s", varDisk)
	n := rc.events(varDisk, alert.EventOpened)[0]
	require.Equal(t, check.StatusDown, n.Level)
	require.Equal(t, "critical", n.LevelLabel)
	require.Equal(t, "disk", n.Type)
	require.Equal(t, "CRITICAL: web-1:disk:var [prod/critical]", alert.Title(n))
	require.True(t, strings.HasPrefix(alert.Body(n), "/var 96% used (48.0 of 50.0 GiB, 2.0 GiB free)"), alert.Body(n))

	// 2. The check rows carry the label next to the unchanged status.
	eventually(t, func() bool {
		r, ok := c.checkRow(varDisk)
		return ok && r.Status == check.StatusDown && r.StatusLabel == "critical"
	}, "%s is down, labelled critical", varDisk)
	eventually(t, func() bool {
		r, ok := c.checkRow(rootDisk)
		return ok && r.Status == check.StatusWarning && r.StatusLabel == "warning"
	}, "%s is a warning, labelled warning", rootDisk)

	// 3. Both incidents are open; only the down one is routed by level: [down].
	var incs struct{ Items []server.IncidentView }
	find := func(name string) (server.IncidentView, bool) {
		i := slices.IndexFunc(incs.Items, func(v server.IncidentView) bool { return v.Check == name })
		if i < 0 {
			return server.IncidentView{}, false
		}
		return incs.Items[i], true
	}
	eventually(t, func() bool {
		incs.Items = nil
		if c.get("/api/v1/incidents", &incs) != nil {
			return false
		}
		_, okVar := find(varDisk)
		root, okRoot := find(rootDisk)
		return okVar && okRoot && root.LevelLabel == "warning"
	}, "the /var and / incidents are open")
	varInc, _ := find(varDisk)
	require.Equal(t, check.StatusDown, varInc.Level)
	require.Equal(t, "critical", varInc.LevelLabel)
	require.Equal(t, []string{"hook"}, varInc.Channels)
	rootInc, _ := find(rootDisk)
	require.Equal(t, "warning", rootInc.LevelLabel)
	require.Empty(t, rootInc.Channels, "a warning is not routed by level: [down]")
	require.Empty(t, rc.events(rootDisk, alert.EventOpened))

	// 4. The agent's dashboard group counts the full disk as down and as
	// critical, and status=down still selects it.
	eventually(t, func() bool {
		var dv server.DashboardView
		if c.get("/api/v1/dashboard?view=server", &dv) != nil {
			return false
		}
		i := slices.IndexFunc(dv.Groups, func(g server.DashboardGroup) bool { return g.Kind == "agent" && g.Title == hostname })
		if i < 0 {
			return false
		}
		g := dv.Groups[i]
		return g.Counts.Down >= 1 && g.Counts.Critical == g.Counts.Down && g.Status == "down" && g.StatusLabel == "critical"
	}, "the %s group reads critical", hostname)
	var downRows []server.CheckStatus
	require.NoError(t, c.get("/api/v1/checks?status=down", &downRows))
	require.True(t, slices.ContainsFunc(downRows, func(r server.CheckStatus) bool { return r.Name == varDisk }),
		"status=down lists %s", varDisk)

	// 5. /var drops to 50%: RESOLVED, with the critical label of its level.
	disks.set("/var", func(s *agent.FSStats) { s.Bfree, s.Bavail = 6553600, 6553600 })
	eventually(t, func() bool { return len(rc.events(varDisk, alert.EventResolved)) == 1 }, "one resolved for %s", varDisk)
	res := rc.events(varDisk, alert.EventResolved)[0]
	require.True(t, strings.HasPrefix(alert.Title(res), "RESOLVED after "), alert.Title(res))
	require.Equal(t, "critical", res.LevelLabel)
	stopAgent()
}

// waitPastHourEdge sleeps until 1s past the next UTC hour when less than
// margin is left before it, so the steps that follow share one clock hour
// (and one UTC day).
func waitPastHourEdge(t *testing.T, margin time.Duration) {
	t.Helper()
	now := time.Now().UTC()
	if left := now.Truncate(time.Hour).Add(time.Hour).Sub(now); left < margin {
		time.Sleep(left + time.Second)
	}
}

// historyBucketAt returns the bucket of check name's history over rng that
// starts at at.
func (c *central) historyBucketAt(name, rng string, at time.Time) (server.HistoryBucket, bool) {
	var h server.HistoryView
	if err := c.get("/api/v1/checks/"+name+"/history?range="+rng, &h); err != nil {
		return server.HistoryBucket{}, false
	}
	i := slices.IndexFunc(h.Buckets, func(b server.HistoryBucket) bool { return b.T.Equal(at) })
	if i < 0 {
		return server.HistoryBucket{}, false
	}
	return h.Buckets[i], true
}

func TestAgentDiskUsageHistory(t *testing.T) {
	rc := newReceiver(t)
	c := startCentralWith(t, diskCentralConfig, rc.URL)
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	cfg, deps, _ := fakeAgentHost(t, c.srv.URL, c.caFile)
	mountinfo := filepath.Join(t.TempDir(), "mountinfo")
	require.NoError(t, os.WriteFile(mountinfo, []byte(mountRoot+mountVar+mountRun), 0o644))
	disks := &fakeDisks{fs: map[string]agent.FSStats{
		// 40% used, no inode counts.
		"/": {Type: 0xEF53, BlockSize: 1 << 20, Blocks: 1000, Bfree: 600, Bavail: 600},
		// 30% used, inodes 10%.
		"/var": {Type: 0x58465342, BlockSize: 4096, Blocks: 13107200, Bfree: 9175040, Bavail: 9175040,
			Files: 3276800, Ffree: 2949120},
	}}
	deps.MountInfoPath = mountinfo
	deps.IsDir = func(string) (bool, error) { return true, nil }
	deps.Statfs = disks.statfs
	stopAgent := startAgent(t, cfg, deps)

	rootDisk := hostname + ":disk:root"
	varDisk := hostname + ":disk:var"
	usedPrefix := func(name, prefix string) func() bool {
		return func() bool {
			r, ok := c.checkRow(name)
			return ok && r.Status == check.StatusUp && strings.HasPrefix(r.Message, prefix)
		}
	}

	// 1. /var reports 30%.
	eventually(t, usedPrefix(varDisk, "/var 30% used"), "%s reports 30%%", varDisk)

	// 2. 70% and then 40% within one clock hour.
	waitPastHourEdge(t, 60*time.Second)
	disks.set("/var", func(s *agent.FSStats) { s.Bfree, s.Bavail, s.Ffree = 3932160, 3932160, 2621440 })
	eventually(t, usedPrefix(varDisk, "/var 70% used"), "%s reports 70%%", varDisk)
	t70 := time.Now().UTC()
	disks.set("/var", func(s *agent.FSStats) { s.Bfree, s.Bavail, s.Ffree = 7864320, 7864320, 2949120 })
	eventually(t, usedPrefix(varDisk, "/var 40% used"), "%s reports 40%%", varDisk)
	require.Empty(t, rc.events(varDisk, alert.EventOpened), "%s stayed up", varDisk)

	// 3. The up row stores the values and nothing else.
	n, err := c.count(`SELECT count(*) FROM results r JOIN checks c ON c.id = r.check_id
		WHERE c.name = $1 AND r.status = 1 AND r.value = 70 AND r.value2 = 20
		AND r.message IS NULL AND r.detail IS NULL`, varDisk)
	require.NoError(t, err)
	require.GreaterOrEqual(t, n, 1, "an up row stores value 70 and value2 20")

	// 4. The current hour's peak is 70%, inodes 20%.
	hour := t70.Truncate(time.Hour)
	require.True(t, hour.Equal(time.Now().UTC().Truncate(time.Hour)), "the 70%% result is in the current hour")
	b, ok := c.historyBucketAt(varDisk, "24h", hour)
	require.True(t, ok, "24h history has the current hour")
	require.NotNil(t, b.MaxValue)
	require.Equal(t, 70, *b.MaxValue)
	require.NotNil(t, b.MaxValue2)
	require.Equal(t, 20, *b.MaxValue2)

	// 5. The day bucket of 30d keeps it.
	b, ok = c.historyBucketAt(varDisk, "30d", t70.Truncate(24*time.Hour))
	require.True(t, ok, "30d history has today")
	require.NotNil(t, b.MaxValue)
	require.Equal(t, 70, *b.MaxValue)

	// 6. / has no inode counts.
	b, ok = c.historyBucketAt(rootDisk, "24h", hour)
	require.True(t, ok, "24h history of %s has the current hour", rootDisk)
	require.NotNil(t, b.MaxValue)
	require.Equal(t, 40, *b.MaxValue)
	require.Nil(t, b.MaxValue2)

	// 7. A non-disk check has no values.
	worker := hostname + ":pm2:worker"
	eventually(t, func() bool {
		var h server.HistoryView
		if err := c.get("/api/v1/checks/"+worker+"/history?range=24h", &h); err != nil || len(h.Buckets) == 0 {
			return false
		}
		for _, b := range h.Buckets {
			if b.MaxValue != nil || b.MaxValue2 != nil {
				return false
			}
		}
		return true
	}, "%s history has buckets without values", worker)

	// 8. The check detail carries the effective thresholds.
	var d server.CheckDetail
	require.NoError(t, c.get("/api/v1/checks/"+varDisk, &d))
	require.Equal(t, &agentproto.DiskSpec{WarnPct: 85, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}, d.DiskSpec)
	stopAgent()
}

// tagsCentralConfig adds a systemd watch rule scoped by tier=app, and a tag
// rule that sets tier=app on hosts that run the pm2 app worker. centralConfig
// ends inside discovery.rules, so the watch rule continues that list.
const tagsCentralConfig = centralConfig +
	"    - name: tier-nginx\n      action: watch\n      kind: systemd\n      identity: nginx.service\n      on: { tags: { tier: app } }\n" +
	"tag_rules:\n  - name: workers\n    match: { runs: [\"pm2:worker\"] }\n    tags: { tier: app }\n"

const ubuntu2404OSRelease = `PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.1 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
`

// writeFactsRoot builds a host root with an Ubuntu 24.04 os-release and the
// DMI files of a Proxmox/QEMU guest.
func writeFactsRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"etc/os-release":                ubuntu2404OSRelease,
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC (Q35 + ICH9, 2009)\n",
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(body), 0o644))
	}
	return root
}

func TestAgentFactsAndRunsTags(t *testing.T) {
	rc := newReceiver(t)
	c := startCentralWith(t, tagsCentralConfig, rc.URL)
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	cfg, deps, host := fakeAgentHost(t, c.srv.URL, c.caFile)
	deps.FactsRoot = writeFactsRoot(t)
	deps.Uname = func() (string, error) { return "6.8.0-45-generic", nil }
	stopAgent := startAgent(t, cfg, deps)

	agentTags := func() (server.AgentView, bool) {
		var list []server.AgentView
		if err := c.get("/api/v1/agents", &list); err != nil || len(list) != 1 {
			return server.AgentView{}, false
		}
		return list[0], true
	}

	// 1. The facts, the agent.yaml tag and the runs rule's tag.
	want := map[string]string{
		"os": "ubuntu", "os_version": "24.04", "os_name": "Ubuntu 24.04.1 LTS",
		"kernel": "6.8.0-45-generic", "arch": runtime.GOARCH, "virt": "kvm",
		"role": "web", "tier": "app",
	}
	var ag server.AgentView
	eventually(t, func() bool {
		var ok bool
		if ag, ok = agentTags(); !ok || ag.Hostname != hostname {
			return false
		}
		for k, v := range want {
			if ag.Tags[k] != v {
				return false
			}
		}
		return true
	}, "the agent has its facts and the runs tag")

	// 2. The watch rule scoped by tier=app applies: not circular.
	nginx := hostname + ":systemd:nginx.service"
	worker := hostname + ":pm2:worker"
	eventually(t, func() bool {
		r, ok := c.checkRow(nginx)
		return ok && r.Tags["tier"] == "app"
	}, "%s is watched through the tier rule", nginx)

	// 3. The dashboard tag filter works on a fact.
	var dv server.DashboardView
	require.NoError(t, c.get("/api/v1/dashboard?tag=os_version:24.04", &dv))
	i := slices.IndexFunc(dv.Groups, func(g server.DashboardGroup) bool { return g.Key == "agent:"+ag.ID })
	require.GreaterOrEqual(t, i, 0, "the agent group matches os_version:24.04")
	require.NotNil(t, dv.Groups[i].Agent)
	require.Equal(t, "kvm", dv.Groups[i].Agent.Facts["virt"])
	require.Equal(t, "Ubuntu 24.04.1 LTS", dv.Groups[i].Agent.Facts["os_name"])
	require.NoError(t, c.get("/api/v1/dashboard?tag=os_version:22.04", &dv))
	require.False(t, slices.ContainsFunc(dv.Groups, func(g server.DashboardGroup) bool {
		return strings.HasPrefix(g.Key, "agent:")
	}), "no agent group matches os_version:22.04")

	// 4. worker leaves pm2: tier goes away at the next push, worker and
	// nginx.service stay watched.
	host.setJlist(jlistEmpty)
	eventually(t, func() bool {
		a, ok := agentTags()
		if !ok {
			return false
		}
		_, has := a.Tags["tier"]
		return !has && a.Tags["os"] == "ubuntu"
	}, "tier is gone")
	eventually(t, func() bool {
		r, ok := c.checkRow(worker)
		return ok && r.Tags["tier"] == ""
	}, "%s stays, without tier", worker)
	_, ok := c.checkRow(nginx)
	require.True(t, ok, "%s stays watched", nginx)

	// 5. worker is back: so is tier.
	host.setJlist(jlistOnline)
	eventually(t, func() bool {
		a, ok := agentTags()
		return ok && a.Tags["tier"] == "app"
	}, "tier is back")
	stopAgent()
}

// ipCentralConfig is tagsCentralConfig plus a tag rule that matches the ip
// fact.
var ipCentralConfig = func() string {
	const workers = "  - name: workers\n    match: { runs: [\"pm2:worker\"] }\n    tags: { tier: app }\n"
	if !strings.HasSuffix(tagsCentralConfig, workers) {
		panic("tagsCentralConfig no longer ends with the workers tag rule")
	}
	return tagsCentralConfig +
		"  - name: lab-subnet\n    match: { tags: { ip: [\"10.20.30.106\"] } }\n    tags: { subnet: lab }\n"
}()

// routeEth0 is a /proc/net/route with one default route, via eth0.
const routeEth0 = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
	"eth0\t00000000\t011E140A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"

// hostIfaces is the e2e agent's interface list, with eth0 at eth0Addr.
func hostIfaces(eth0Addr string) []agent.NetInterface {
	return []agent.NetInterface{
		{Index: 1, Name: "lo", Loopback: true, Up: true, Running: true,
			Addrs: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
		{Index: 2, Name: "eth0", Up: true, Running: true,
			Addrs: []netip.Prefix{netip.MustParsePrefix(eth0Addr)}},
		{Index: 3, Name: "docker0", Up: true, Running: true,
			Addrs: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}},
	}
}

func TestAgentIPFacts(t *testing.T) {
	rc := newReceiver(t)
	c := startCentralWith(t, ipCentralConfig, rc.URL)
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	cfg, deps, _ := fakeAgentHost(t, c.srv.URL, c.caFile)
	deps.FactsRoot = writeFactsRoot(t)
	route := filepath.Join(deps.FactsRoot, "proc/net/route")
	require.NoError(t, os.MkdirAll(filepath.Dir(route), 0o755))
	require.NoError(t, os.WriteFile(route, []byte(routeEth0), 0o644))
	deps.Uname = func() (string, error) { return "6.8.0-45-generic", nil }
	var ifaces atomic.Pointer[[]agent.NetInterface]
	initial := hostIfaces("10.20.30.106/24")
	ifaces.Store(&initial)
	deps.Interfaces = func(func(string) bool) ([]agent.NetInterface, error) {
		return slices.Clone(*ifaces.Load()), nil
	}
	stopAgent := startAgent(t, cfg, deps)

	agentView := func() (server.AgentView, bool) {
		var list []server.AgentView
		if err := c.get("/api/v1/agents", &list); err != nil || len(list) != 1 {
			return server.AgentView{}, false
		}
		return list[0], true
	}
	isAgentGroup := func(g server.DashboardGroup) bool { return strings.HasPrefix(g.Key, "agent:") }

	// 1. ip and ips (docker0 filtered), the tag rule on ip, the other facts.
	var ag server.AgentView
	eventually(t, func() bool {
		var ok bool
		if ag, ok = agentView(); !ok {
			return false
		}
		return ag.Tags["ip"] == "10.20.30.106" && ag.Tags["ips"] == "10.20.30.106" &&
			ag.Tags["subnet"] == "lab" && ag.Tags["virt"] == "kvm"
	}, "the agent reports ip and ips, and the ip tag rule matches")

	// 2. The server view's group header facts carry ip, not the rule's tag.
	var dv server.DashboardView
	require.NoError(t, c.get("/api/v1/dashboard?view=server", &dv))
	i := slices.IndexFunc(dv.Groups, func(g server.DashboardGroup) bool { return g.Key == "agent:"+ag.ID })
	require.GreaterOrEqual(t, i, 0, "the agent has a group")
	require.NotNil(t, dv.Groups[i].Agent)
	require.Equal(t, "10.20.30.106", dv.Groups[i].Agent.Facts["ip"])
	require.NotContains(t, dv.Groups[i].Agent.Facts, "subnet")

	// 3. The dashboard tag filter works on ip.
	require.NoError(t, c.get("/api/v1/dashboard?tag=ip:10.20.30.106", &dv))
	require.True(t, slices.ContainsFunc(dv.Groups, func(g server.DashboardGroup) bool {
		return g.Key == "agent:"+ag.ID
	}), "the agent group matches ip:10.20.30.106")
	require.NoError(t, c.get("/api/v1/dashboard?tag=ip:10.20.30.199", &dv))
	require.False(t, slices.ContainsFunc(dv.Groups, isAgentGroup), "no agent group matches ip:10.20.30.199")

	// 4. eth0 is renumbered: the agent adopts the new ip on the second pass
	// that sees it, the rule stops matching and the agent check's tags follow.
	changed := hostIfaces("10.20.30.107/24")
	ifaces.Store(&changed)
	eventually(t, func() bool {
		a, ok := agentView()
		if !ok {
			return false
		}
		_, has := a.Tags["subnet"]
		return a.Tags["ip"] == "10.20.30.107" && a.Tags["ips"] == "10.20.30.107" && !has
	}, "the agent reports the new ip, without subnet")
	eventually(t, func() bool {
		r, ok := c.checkRow(hostname + ":agent")
		return ok && r.Tags["ip"] == "10.20.30.107"
	}, "the agent check carries the new ip")
	stopAgent()
}

// resultList is the body of GET /api/v1/checks/{name}/results.
type resultList struct {
	Items []server.ResultView `json:"items"`
}

func TestAgentRunNow(t *testing.T) {
	rc := newReceiver(t)
	// worker's scheduled runs are an hour apart, and pushes four seconds
	// apart: without the early push, a Run now result would arrive one push
	// interval after its delivery.
	cfgTmpl := strings.Replace(centralConfig,
		"pm2: { interval: 200ms, fail_threshold: 3, recovery_threshold: 2 }",
		"pm2: { interval: 1h, fail_threshold: 3, recovery_threshold: 2 }", 1)
	require.NotEqual(t, centralConfig, cfgTmpl)
	const pushInterval = 4 * time.Second
	c := startCentralTuned(t, cfgTmpl, rc.URL, func(sc *config.ServerConfig) {
		sc.Agents.PushInterval = config.Duration{Duration: pushInterval}
		sc.Agents.SilentAfter = config.Duration{Duration: 30 * time.Second}
	})
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	cfg, deps, host := fakeAgentHost(t, c.srv.URL, c.caFile)
	stopAgent := startAgent(t, cfg, deps)

	worker := hostname + ":pm2:worker"
	results := func() []server.ResultView {
		var l resultList
		if err := c.get("/api/v1/checks/"+worker+"/results?limit=50", &l); err != nil {
			return nil
		}
		return l.Items
	}

	// 1. worker is assigned and its one scheduled run (376ms after its job
	// starts; the next is an hour later) is stored. Discovery, assignment and
	// the result each wait for a push, so this takes a few push intervals.
	require.Eventually(t, func() bool {
		return slices.Contains(assigned(cfg.StateDir), worker) && len(results()) >= 1
	}, 6*pushInterval, tick, "worker's scheduled result is stored")
	n0 := len(results())

	var d server.CheckDetail
	require.NoError(t, c.get("/api/v1/checks/"+worker, &d))

	// 2. worker errors, and Run now is queued.
	host.setJlist(jlistErrored)
	code, body, err := c.api(http.MethodPost, "/api/v1/checks/"+worker+"/test")
	require.NoError(t, err)
	// Taking the mark after the POST can only shorten the measured gap.
	mark := c.rec.mark()
	require.Equal(t, http.StatusAccepted, code, string(body))
	var v server.RunNowView
	require.NoError(t, json.Unmarshal(body, &v))
	require.True(t, v.Queued)
	require.Equal(t, hostname, v.Host)
	require.Equal(t, "0.3.8", v.RunNowSince)
	require.NotEmpty(t, v.AgentID)
	require.False(t, v.QueuedAt.IsZero())
	require.Equal(t, 2*pushInterval.Milliseconds()+d.Settings.TimeoutMS, v.ExpectedWithinMS)

	// 3. The push that takes the request, then the Run now result: well
	// under one push interval apart, so the agent pushed early.
	fresh := func() (server.ResultView, bool) {
		for _, r := range results() {
			if !r.Time.Before(v.QueuedAt) {
				return r, true
			}
		}
		return server.ResultView{}, false
	}
	var t1, t2 time.Time
	var got server.ResultView
	deadline := time.Now().Add(pushInterval + 3*time.Second)
	for time.Now().Before(deadline) && (t1.IsZero() || t2.IsZero()) {
		if t1.IsZero() && c.rec.pushesSince(mark) >= 1 {
			t1 = time.Now()
		}
		if t2.IsZero() {
			if r, ok := fresh(); ok {
				t2, got = time.Now(), r
			}
		}
		time.Sleep(tick)
	}
	require.False(t, t1.IsZero(), "a push took the request")
	require.False(t, t2.IsZero(), "the Run now result is stored")
	t.Logf("Run now result %v after the delivering push", t2.Sub(t1))
	require.Less(t, t2.Sub(t1), 2500*time.Millisecond, "the agent pushed early")

	// 4. It is the errored run, and the only new result.
	require.Equal(t, check.StatusDown, got.Status)
	require.Contains(t, got.Message, "errored")
	require.Len(t, results(), n0+1)

	// 5. A full push interval later: the request was delivered once.
	time.Sleep(pushInterval + 500*time.Millisecond)
	require.Len(t, results(), n0+1)

	// 6. The request is audited.
	var audit struct {
		Items []server.AuditView `json:"items"`
	}
	require.NoError(t, c.get("/api/v1/audit", &audit))
	require.True(t, slices.ContainsFunc(audit.Items, func(e server.AuditView) bool {
		return e.Action == "check.run_now" && e.Target == worker
	}), "check.run_now is audited")

	// 7. The heartbeat check has nothing to run.
	code, body, err = c.api(http.MethodPost, "/api/v1/checks/"+hostname+":agent/test")
	require.NoError(t, err)
	require.Equal(t, http.StatusConflict, code, string(body))
	require.Contains(t, string(body), "there is nothing to run")
	stopAgent()
}

// hostCentralConfig adds the cpu, memory and io settings, 1m windows and an
// io ignore rule for web-* hosts to centralConfig.
var hostCentralConfig = strings.Replace(
	strings.Replace(
		strings.Replace(centralConfig,
			"    agent-tcp:",
			"    cpu: { interval: 200ms, fail_threshold: 2, recovery_threshold: 2 }\n"+
				"    memory: { interval: 200ms, fail_threshold: 2, recovery_threshold: 2 }\n"+
				"    io: { interval: 200ms, fail_threshold: 2, recovery_threshold: 2 }\n"+
				"    agent-tcp:", 1),
		"discovery:\n",
		"discovery:\n  cpu: { window: 1m }\n  memory: { window: 1m }\n  io: { window: 1m }\n", 1),
	"  rules:\n",
	"  rules:\n    - name: no-io-here\n      action: ignore\n      kind: io\n      on: { host: [\"web-*\"] }\n", 1)

// resTree is the agent's fake /proc for the cpu, memory and io checks.
type resTree struct {
	t    *testing.T
	root string
}

// write replaces proc/<name> in one rename, so a concurrent read never sees
// a half-written file.
func (r resTree) write(name, body string) {
	r.t.Helper()
	dst := filepath.Join(r.root, "proc", name)
	tmp := dst + ".tmp"
	require.NoError(r.t, os.WriteFile(tmp, []byte(body), 0o644))
	require.NoError(r.t, os.Rename(tmp, dst))
}

func (r resTree) meminfo(availKB int) {
	r.write("meminfo", fmt.Sprintf("MemTotal:        8388608 kB\nMemFree:         1048576 kB\nMemAvailable:    %d kB\n", availKB))
}

func (r resTree) oomKills(n int) {
	r.write("vmstat", fmt.Sprintf("nr_free_pages 262144\noom_kill %d\n", n))
}

func TestAgentHostResources(t *testing.T) {
	rc := newReceiver(t)
	require.NotEqual(t, centralConfig, hostCentralConfig)
	require.Contains(t, hostCentralConfig, "  memory: { window: 1m }\n")
	require.Contains(t, hostCentralConfig, "name: no-io-here")
	require.Contains(t, hostCentralConfig, "    io: { interval: 200ms")
	c := startCentralWith(t, hostCentralConfig, rc.URL)
	eventually(t, func() bool { return c.serviceStatus("orders") != "" }, "central applies its config")

	// A host (not a container) on a 4.15 kernel: no proc/pressure.
	res := resTree{t: t, root: t.TempDir()}
	require.NoError(t, os.MkdirAll(filepath.Join(res.root, "proc"), 0o755))
	for _, name := range []string{"stat", "diskstats"} {
		raw, err := os.ReadFile("../agent/hostres/testdata/host/proc/" + name)
		require.NoError(t, err)
		res.write(name, string(raw))
	}
	res.meminfo(4194304) // 50%
	res.oomKills(0)

	cfg, deps, _ := fakeAgentHost(t, c.srv.URL, c.caFile)
	start := time.Now()
	deps.ResRoot = res.root
	// 15x fast: a 1m window is covered in 4s. The agent runs checks at most
	// once a second (minCentralInterval), so an OOM kill stays in the window
	// for about 4 results, enough for fail_threshold 2; at 60x the window
	// would hold one result and the kill would never alert.
	deps.HostClock = func() time.Time { return start.Add(time.Since(start) * 15) }
	stopAgent := startAgent(t, cfg, deps)

	cpuCheck := hostname + ":cpu"
	memCheck := hostname + ":memory"
	ioCheck := hostname + ":io"
	within := func(cond func() bool, msgAndArgs ...any) {
		t.Helper()
		require.Eventually(t, cond, 15*time.Second, tick, msgAndArgs...)
	}

	// 1. cpu and memory are watched; io is ignored by its rule.
	eventually(t, func() bool {
		var rows []server.CheckStatus
		if err := c.get("/api/v1/checks", &rows); err != nil {
			return false
		}
		found := 0
		for _, r := range rows {
			switch r.Name {
			case cpuCheck, memCheck:
				if r.Type == strings.TrimPrefix(r.Name, hostname+":") && r.Owner == "agent" &&
					r.Source == "discovered" && r.Host == hostname {
					found++
				}
			case ioCheck:
				return false
			}
		}
		return found == 2
	}, "cpu and memory are watched host checks")
	eventually(t, func() bool {
		var groups []server.DiscoveredGroup
		if err := c.get("/api/v1/discovered?status=ignored", &groups); err != nil {
			return false
		}
		return slices.ContainsFunc(groups, func(g server.DiscoveredGroup) bool {
			return g.Kind == "io" && g.Identity == "io"
		})
	}, "io is ignored")
	_, ok := c.checkRow(ioCheck)
	require.False(t, ok)

	// The 96% results of step 3 fall in this clock hour.
	waitPastHourEdge(t, 60*time.Second)
	hour := time.Now().UTC().Truncate(time.Hour)

	// 2. After one window: memory 50%, cpu 0% (static counters).
	within(func() bool {
		r, ok := c.checkRow(memCheck)
		return ok && r.Status == check.StatusUp && r.Message == "memory 50% used (4.0 of 8.0 GiB, 1m avg)"
	}, "%s is up at 50%%", memCheck)
	within(func() bool {
		var d server.CheckDetail
		return c.get("/api/v1/checks/"+memCheck, &d) == nil && d.Host != nil &&
			d.Host.Pct != nil && *d.Host.Pct == 50 && !d.Host.WarmingUp && d.Host.PressurePct == nil
	}, "the check detail has the memory measurement")
	var d server.CheckDetail
	require.NoError(t, c.get("/api/v1/checks/"+memCheck, &d))
	require.Equal(t, &agentproto.HostSpec{WarnPct: 90, CritPct: 95, WindowS: 60, PressureWarnPct: 40}, d.HostSpec)
	within(func() bool {
		r, ok := c.checkRow(cpuCheck)
		return ok && r.Status == check.StatusUp && r.Message == "cpu 0% busy (1m avg, 4 CPUs)"
	}, "%s is up at 0%%", cpuCheck)

	// 3. Memory climbs to 96%: down, with one opened. The window mean passes
	// through the warning band, so the level is not asserted.
	res.meminfo(335544)
	within(func() bool {
		r, ok := c.checkRow(memCheck)
		return ok && r.Status == check.StatusDown && r.Message == "memory 96% used (7.7 of 8.0 GiB, 1m avg)"
	}, "%s is down at 96%%", memCheck)
	within(func() bool {
		ns := rc.events(memCheck, alert.EventOpened)
		return len(ns) == 1 && ns[0].Type == "memory"
	}, "one opened for %s", memCheck)

	// 4. Back to 50%: resolved.
	res.meminfo(4194304)
	within(func() bool {
		r, ok := c.checkRow(memCheck)
		return ok && r.Status == check.StatusUp && len(rc.events(memCheck, alert.EventResolved)) == 1
	}, "%s recovers", memCheck)
	require.Len(t, rc.events(memCheck, alert.EventOpened), 1)

	// 5. One OOM kill: a warning, then resolved once the window has passed.
	res.oomKills(1)
	within(func() bool {
		r, ok := c.checkRow(memCheck)
		return ok && r.Status == check.StatusWarning && strings.Contains(r.Message, "OOM killer ran 1 time since")
	}, "%s warns on the OOM kill", memCheck)
	within(func() bool { return len(rc.events(memCheck, alert.EventOpened)) == 2 }, "a second opened for %s", memCheck)
	// That resolve is the check's fifth status change in 30 minutes (up,
	// warning or down, up, warning, up), so the check starts flapping and the
	// resolve is not announced on its own: count resolved incidents instead.
	within(func() bool {
		r, ok := c.checkRow(memCheck)
		if !ok || r.Status != check.StatusUp {
			return false
		}
		n, err := c.count(`SELECT count(*) FROM incidents WHERE check_name = $1 AND resolved_at IS NOT NULL`, memCheck)
		open, err2 := c.count(`SELECT count(*) FROM incidents WHERE check_name = $1 AND resolved_at IS NULL`, memCheck)
		return err == nil && err2 == nil && n == 2 && open == 0
	}, "%s resolves after the window", memCheck)

	// 6. The hour's peak is 96%: the warm-up after the agent start stored no
	// value, and the rest of the hour stayed at 50%.
	b, ok := c.historyBucketAt(memCheck, "24h", hour)
	require.True(t, ok, "24h history has the current hour")
	require.NotNil(t, b.MaxValue)
	require.Equal(t, 96, *b.MaxValue)

	// 7. Stop watching cpu: the check is retired, memory stays.
	require.NoError(t, c.get("/api/v1/checks/"+cpuCheck, &d))
	require.NotNil(t, d.Discovered)
	agentID := d.Discovered.AgentID
	require.NotEmpty(t, agentID)
	require.Equal(t, server.CheckDiscovered{AgentID: agentID, Kind: "cpu", Identity: "cpu"}, *d.Discovered)
	code, body, err := c.postJSON("/api/v1/discovery/decisions", map[string]string{
		"agent_id": agentID, "kind": "cpu", "identity": "cpu", "action": "ignore"})
	require.NoError(t, err)
	require.Less(t, code, 300, string(body))
	within(func() bool {
		_, ok := c.checkRow(cpuCheck)
		return !ok && !slices.Contains(assigned(cfg.StateDir), cpuCheck)
	}, "%s is retired", cpuCheck)
	_, ok = c.checkRow(memCheck)
	require.True(t, ok, "%s stays watched", memCheck)
	stopAgent()
}
