package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agent/discover"
	"uptight.io/uptight/internal/agent/discover/proctest"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// hostRunner answers the agent's fixed commands from fixtures.
type hostRunner struct {
	mu         sync.Mutex
	pm2UIDs    []int
	jlist      string // pm2 jlist output; empty means hostJlist
	jlistCalls int    // pm2 jlist runs
}

// setJlist changes what pm2 jlist answers from now on.
func (h *hostRunner) setJlist(s string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.jlist = s
}

// jlists is how many times pm2 jlist ran.
func (h *hostRunner) jlists() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.jlistCalls
}

const hostJlist = `[{"name":"worker","pm2_env":{"status":"online","restart_time":0}}]`

const hostUnits = `app-api.service loaded active running Orders API
nginx.service loaded active running A high performance web server
`

func (h *hostRunner) Run(_ context.Context, cmd discover.Cmd) ([]byte, error) {
	switch {
	case filepath.Base(cmd.Name) == "pm2" && len(cmd.Args) == 1 && cmd.Args[0] == "jlist":
		h.mu.Lock()
		h.pm2UIDs = append(h.pm2UIDs, cmd.UID)
		h.jlistCalls++
		out := h.jlist
		h.mu.Unlock()
		if out == "" {
			out = hostJlist
		}
		return []byte(out), nil
	case cmd.Name == "systemctl" && len(cmd.Args) > 0 && cmd.Args[0] == "list-units":
		return []byte(hostUnits), nil
	case cmd.Name == "systemctl" && len(cmd.Args) > 0 && cmd.Args[0] == "show":
		return []byte("Id=app-api.service\nLoadState=loaded\nActiveState=active\nSubState=running\nNRestarts=0\n"), nil
	}
	return nil, fmt.Errorf("unexpected command %s %v", cmd.Name, cmd.Args)
}

type fixture struct {
	cfg    *Config
	deps   Deps
	runner *hostRunner
}

// newFixture builds a fake host: a pm2 daemon (UID 1000) with a worker child,
// and a long-running java billing service.
func newFixture(t *testing.T, centralURL, caFile string) fixture {
	t.Helper()
	root := t.TempDir()
	base := t.TempDir()
	home := proctest.PM2Home(t, 100) // a live daemon's PM2_HOME: rpc.sock and pm2.pid
	bin := filepath.Join(base, "home/deploy/.nvm/versions/node/v20/bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "pm2"), []byte("#!/bin/sh\n"), 0o755))
	node := filepath.Join(bin, "node")
	proctest.WriteProc(t, root, 100, 1, "PM2 v5.3.1: God", node, "/home/deploy", "PM2 v5.3.1: God Daemon ("+home+")\x00", 1000, 1000, 0, 0)
	proctest.WriteProc(t, root, 101, 100, "node", node, "/srv/worker", "node\x00/srv/worker/index.js\x00", 1000, 1000, 0, 0)
	proctest.WriteProc(t, root, 200, 1, "java", "/usr/bin/java", "/opt/billing", "java\x00-jar\x00/opt/billing/billing-svc-2.3.1.jar\x00", 1001, 1001, 0, 0)

	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte("0123456789abcdef\n"), 0o644))
	r := &hostRunner{}
	off := false
	return fixture{
		runner: r,
		deps: Deps{
			ProcFS: discover.ProcFS{Root: root, ClockTicks: 100,
				BootTime: func() (time.Time, error) { return time.Now().Add(-time.Hour), nil }},
			Runner:        r,
			LookPath:      func(string) (string, error) { return "", errors.New("not found") },
			MachineIDPath: machineID,
			IMDSBase:      "http://127.0.0.1:1",
			Now:           time.Now,
			Hostname:      func() (string, error) { return "web-1", nil },
		},
		cfg: &Config{
			CentralURL:        centralURL,
			EnrollmentToken:   "tok",
			Tags:              map[string]string{"role": "web"},
			StateDir:          t.TempDir(),
			CAFile:            caFile,
			ObserveInterval:   config.Duration{Duration: 50 * time.Millisecond},
			DiscoveryInterval: config.Duration{Duration: 100 * time.Millisecond},
			LongRunning:       config.Duration{Duration: 5 * time.Minute},
			AWSMetadata:       &off,
		},
	}
}

// fakeCentral enrolls agents, hands out one assignment and records pushes.
type fakeCentral struct {
	t      *testing.T
	srv    *httptest.Server
	caFile string

	mu         sync.Mutex
	enrolls    int
	pushes     []agentproto.PushRequest
	refused    map[int]int
	assignment *agentproto.Assignment
	intervalMS int
	// status, when set, decides the HTTP status of a push from its
	// decompressed body (0 or 200 = accept). Refused bodies are not decoded.
	status func(raw []byte) int
	// runNow is delivered in the next 200 response's RunNow and then cleared,
	// unless runNowSticky is set (then every response carries it).
	runNow       []string
	runNowSticky bool
	deliveredAt  time.Time   // when runNow was last delivered
	pushTimes    []time.Time // receive time of each decoded push, aligned with pushes
}

func newFakeCentral(t *testing.T) *fakeCentral {
	t.Helper()
	fc := &fakeCentral{t: t, refused: map[int]int{}}
	fc.srv = httptest.NewTLSServer(http.HandlerFunc(fc.serve))
	t.Cleanup(fc.srv.Close)
	fc.caFile = filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fc.srv.Certificate().Raw})
	require.NoError(t, os.WriteFile(fc.caFile, pemBytes, 0o644))
	return fc
}

func (fc *fakeCentral) serve(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/agent/v1/enroll":
		fc.mu.Lock()
		fc.enrolls++
		fc.mu.Unlock()
		reply(200, agentproto.EnrollResponse{AgentKey: "key-1", DisplayHost: "web-1"})
	case "/agent/v1/push":
		if r.Header.Get("Authorization") != "Bearer key-1" {
			reply(401, map[string]string{"error": "unauthorized"})
			return
		}
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			fc.t.Errorf("push body is not gzip: %v", err)
			reply(400, map[string]string{"error": "bad gzip"})
			return
		}
		raw, err := io.ReadAll(zr)
		if err != nil {
			fc.t.Errorf("read push body: %v", err)
			return
		}
		fc.mu.Lock()
		status := 200
		if fc.status != nil {
			if s := fc.status(raw); s != 0 {
				status = s
			}
		}
		if status != 200 {
			fc.refused[status]++
			fc.mu.Unlock()
			// central's own error bodies
			msg := map[int]string{
				http.StatusRequestEntityTooLarge: "request body too large",
				http.StatusBadRequest:            "malformed request",
			}[status]
			if msg == "" {
				msg = http.StatusText(status)
			}
			reply(status, map[string]string{"error": msg})
			return
		}
		var req agentproto.PushRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			fc.mu.Unlock()
			fc.t.Errorf("decode push: %v", err)
			reply(400, map[string]string{"error": "bad json"})
			return
		}
		fc.pushes = append(fc.pushes, req)
		fc.pushTimes = append(fc.pushTimes, time.Now())
		resp := agentproto.PushResponse{PushIntervalMS: fc.intervalMS}
		if len(fc.runNow) > 0 {
			resp.RunNow = append([]string(nil), fc.runNow...)
			fc.deliveredAt = time.Now()
			if !fc.runNowSticky {
				fc.runNow = nil
			}
		}
		if fc.assignment != nil {
			resp.AssignmentVersion = fc.assignment.Version
			if req.AssignmentVersion != fc.assignment.Version {
				as := *fc.assignment
				resp.Assignment = &as
			}
		}
		fc.mu.Unlock()
		reply(200, resp)
	default:
		http.NotFound(w, r)
	}
}

func (fc *fakeCentral) received() []agentproto.PushRequest {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return append([]agentproto.PushRequest(nil), fc.pushes...)
}

func (fc *fakeCentral) refusedCount(code int) int {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.refused[code]
}

// results returns every received result keyed by check name.
func (fc *fakeCentral) results() map[string][]agentproto.ResultMsg {
	out := map[string][]agentproto.ResultMsg{}
	for _, p := range fc.received() {
		for _, r := range p.Results {
			out[r.Check] = append(out[r.Check], r)
		}
	}
	return out
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// captureLogs sends the default slog logger to a buffer for the test. Call it
// before startAgent so the agent stops before the logger is restored.
func captureLogs(t *testing.T) *logBuf {
	t.Helper()
	old := slog.Default()
	lb := &logBuf{}
	slog.SetDefault(slog.New(slog.NewJSONHandler(lb, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return lb
}

func startAgent(t *testing.T, fx fixture) *Agent {
	t.Helper()
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("agent did not stop")
		}
	})
	return a
}

func hasItem(items []agentproto.InventoryItem, kind, identity string) bool {
	for _, it := range items {
		if it.Kind == kind && it.Identity == identity {
			return true
		}
	}
	return false
}

func TestAgentEndToEndWithFakeCentral(t *testing.T) {
	captureLogs(t)
	fc := newFakeCentral(t)
	var failing atomic.Bool
	fc.intervalMS = 100
	fc.assignment = &agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{
		{Name: "web-1:pm2:worker", Kind: "pm2", Target: "worker", IntervalMS: 50, TimeoutMS: 1000},
		{Name: "web-1:systemd:app-api.service", Kind: "systemd", Target: "app-api.service", IntervalMS: 50, TimeoutMS: 1000},
	}}
	fc.status = func([]byte) int {
		if failing.Load() {
			return http.StatusInternalServerError
		}
		return 0
	}
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	a := startAgent(t, fx)

	require.Eventually(t, func() bool {
		ps := fc.received()
		return len(ps) > 0 && hasItem(ps[0].Inventory, "pm2", "worker")
	}, 5*time.Second, 20*time.Millisecond)
	first := fc.received()[0]
	require.True(t, hasItem(first.Inventory, "systemd", "app-api.service"))
	require.True(t, hasItem(first.Inventory, "systemd", "nginx.service"))
	require.True(t, hasItem(first.Inventory, "java", "billing-svc.jar"))
	require.False(t, hasItem(first.Inventory, "node", "/srv/worker/index.js"), "pm2 children are not inventoried")
	require.Equal(t, agentproto.InventoryHash(first.Inventory), first.InventoryHash)
	require.Equal(t, "web", first.Tags["role"])
	require.Equal(t, "web-1", first.Hostname)
	require.Equal(t, "1.0.0", first.Version)
	require.Len(t, first.AgentID, 32)
	require.False(t, first.SentAt.IsZero())

	upFor := func(name string) bool {
		for _, r := range fc.results()[name] {
			if r.Status == check.StatusUp {
				return true
			}
		}
		return false
	}
	require.Eventually(t, func() bool {
		return upFor("web-1:pm2:worker") && upFor("web-1:systemd:app-api.service")
	}, 5*time.Second, 20*time.Millisecond)

	// The assignment is acknowledged, saved, and the inventory is not resent.
	ps := fc.received()
	last := ps[len(ps)-1]
	require.Equal(t, "v1", last.AssignmentVersion)
	require.Nil(t, last.Inventory)
	_, err := os.Stat(filepath.Join(fx.cfg.StateDir, "assignment.json"))
	require.NoError(t, err)
	fx.runner.mu.Lock()
	uids := append([]int(nil), fx.runner.pm2UIDs...)
	fx.runner.mu.Unlock()
	require.NotEmpty(t, uids)
	require.Equal(t, 1000, uids[0], "pm2 jlist runs as the daemon's user")

	// Central fails until a push was refused and a check ran (intervals from
	// central are at least 1s): results are buffered, then arrive with their
	// original At and a fresh sent_at.
	failStart := time.Now()
	failing.Store(true)
	require.Eventually(t, func() bool {
		return fc.refusedCount(http.StatusInternalServerError) > 0 && time.Since(failStart) > 1500*time.Millisecond
	}, 10*time.Second, 20*time.Millisecond)
	require.Positive(t, a.buf.Len(), "results are buffered while central fails")
	failing.Store(false)
	failEnd := time.Now()

	require.Eventually(t, func() bool {
		for _, p := range fc.received() {
			if p.SentAt.Before(failEnd) {
				continue
			}
			for _, r := range p.Results {
				if !r.At.Before(failStart) && r.At.Before(failEnd) && p.SentAt.After(r.At) {
					return true
				}
			}
		}
		return false
	}, 10*time.Second, 20*time.Millisecond)
	fc.mu.Lock()
	enrolls := fc.enrolls
	fc.mu.Unlock()
	require.Equal(t, 1, enrolls)
}

func TestAgentDrainsOn413(t *testing.T) {
	logs := captureLogs(t)
	fc := newFakeCentral(t)
	fc.intervalMS = 100
	body := strings.Repeat("x", 4096)
	truncatedTries := 0 // guarded by fc.mu
	fc.status = func(raw []byte) int {
		if bytes.Contains(raw, []byte(`"check":"web-1:big"`)) && !bytes.Contains(raw, []byte(body)) {
			truncatedTries++
		}
		if len(raw) > 64<<10 {
			return http.StatusRequestEntityTooLarge
		}
		return 0
	}
	fx := newFixture(t, fc.srv.URL, fc.caFile)

	buf, err := OpenBuffer(filepath.Join(fx.cfg.StateDir, "buffer"), 24*time.Hour, 50<<20, nil)
	require.NoError(t, err)
	normal := func(i int) agentproto.ResultMsg {
		return agentproto.ResultMsg{Check: fmt.Sprintf("web-1:c%03d", i), Status: check.StatusUp, At: time.Now(),
			Steps: []check.StepResult{{Index: 1, Method: "GET", URL: "http://x/", Body: body}}}
	}
	big := agentproto.ResultMsg{Check: "web-1:big", Status: check.StatusDown, At: time.Now()}
	for i := 0; i < 300; i++ {
		big.Steps = append(big.Steps, check.StepResult{Index: i + 1, Method: "GET", URL: "http://x/", Body: body})
	}
	require.NoError(t, buf.Add(big))
	for i := 0; i < 200; i++ {
		require.NoError(t, buf.Add(normal(i)))
	}

	a := startAgent(t, fx)
	require.Eventually(t, func() bool {
		return a.buf.Len() == 0 && len(fc.results()) == 200
	}, 10*time.Second, 20*time.Millisecond)

	got := fc.results()
	require.NotContains(t, got, "web-1:big")
	total := 0
	for _, rs := range got {
		total += len(rs)
	}
	require.Equal(t, 200, total, "every normal result is delivered exactly once")
	require.Positive(t, fc.refusedCount(http.StatusRequestEntityTooLarge))
	fc.mu.Lock()
	tries := truncatedTries
	fc.mu.Unlock()
	require.Equal(t, 1, tries, "the oversized result is retried once with 512-byte bodies")
	out := logs.String()
	require.Contains(t, out, "dropping result central refuses as too large")
	require.Contains(t, out, `"check":"web-1:big"`)
}

func TestAgentDropsOn400(t *testing.T) {
	logs := captureLogs(t)
	fc := newFakeCentral(t)
	fc.intervalMS = 100
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	a := startAgent(t, fx)
	require.Eventually(t, func() bool { return len(fc.received()) > 0 }, 5*time.Second, 20*time.Millisecond)

	at := time.Now()
	fc.mu.Lock()
	rejected := false
	fc.status = func(raw []byte) int {
		if !rejected && bytes.Contains(raw, []byte(`"check":"web-1:a1"`)) {
			rejected = true
			if err := a.buf.Add(agentproto.ResultMsg{Check: "web-1:b1", Status: check.StatusUp, At: at}); err != nil {
				t.Errorf("add: %v", err)
			}
			return http.StatusBadRequest
		}
		return 0
	}
	fc.mu.Unlock()
	require.NoError(t, a.buf.Add(
		agentproto.ResultMsg{Check: "web-1:a1", Status: check.StatusUp, At: at},
		agentproto.ResultMsg{Check: "web-1:a2", Status: check.StatusUp, At: at},
	))

	require.Eventually(t, func() bool {
		return len(fc.results()["web-1:b1"]) == 1 && a.buf.Len() == 0
	}, 5*time.Second, 20*time.Millisecond)
	got := fc.results()
	require.NotContains(t, got, "web-1:a1")
	require.NotContains(t, got, "web-1:a2")
	require.Equal(t, 1, fc.refusedCount(http.StatusBadRequest))
	require.Contains(t, logs.String(), `"level":"ERROR"`)
}

func TestPushBackoff(t *testing.T) {
	zero := func() float64 { return 0 }
	transport := errors.New("dial tcp: connection refused")
	cases := []struct {
		name    string
		err     error
		attempt int
		jitter  func() float64
		want    time.Duration
	}{
		{"transport 1", transport, 1, zero, 2 * time.Second},
		{"transport 2", transport, 2, zero, 4 * time.Second},
		{"transport 3", transport, 3, zero, 8 * time.Second},
		{"transport 4", transport, 4, zero, 15 * time.Second},
		{"transport 5", transport, 5, zero, 15 * time.Second},
		{"transport 4 jitter", transport, 4, func() float64 { return 0.2 }, 18 * time.Second},
		{"enrolled 1", ErrAlreadyEnrolled, 1, zero, 15 * time.Second},
		{"enrolled 2", ErrAlreadyEnrolled, 2, zero, 30 * time.Second},
		{"enrolled 3", ErrAlreadyEnrolled, 3, zero, time.Minute},
		{"enrolled 4", ErrAlreadyEnrolled, 4, zero, 2 * time.Minute},
		{"enrolled 5", ErrAlreadyEnrolled, 5, zero, 4 * time.Minute},
		{"enrolled 6", ErrAlreadyEnrolled, 6, zero, 5 * time.Minute},
		{"enrolled 7", ErrAlreadyEnrolled, 7, zero, 5 * time.Minute},
		{"revoked 1", ErrRevoked, 1, zero, 5 * time.Minute},
		{"revoked 9", ErrRevoked, 9, zero, 5 * time.Minute},
		{"retired 1", ErrRetired, 1, zero, 5 * time.Minute},
		{"retired 9", ErrRetired, 9, zero, 5 * time.Minute},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, pushBackoff(c.err, c.attempt, c.jitter))
		})
	}
}

func TestAgentResumesSavedAssignment(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	as := agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{
		{Name: "web-1:pm2:worker", Kind: "pm2", Target: "worker", IntervalMS: 50, TimeoutMS: 1000},
	}}
	b, err := json.Marshal(as)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(fx.cfg.StateDir, "assignment.json"), b, 0o600))

	a := startAgent(t, fx)
	require.Eventually(t, func() bool {
		rs, _, err := a.buf.Peek(100, 1<<20)
		if err != nil {
			return false
		}
		for _, r := range rs {
			if r.Check == "web-1:pm2:worker" && r.Status == check.StatusUp {
				return true
			}
		}
		return false
	}, 5*time.Second, 20*time.Millisecond)
}

// A pm2 daemon that is skipped (no pm2 binary, or an unsafe root daemon) still
// hides its node children from the inventory and the checkers.
func TestSkippedPM2DaemonChildrenNotObserved(t *testing.T) {
	cases := []struct {
		name    string
		uid     int
		withPM2 bool // write a pm2 binary beside node, in a world-writable dir
	}{
		{name: "no pm2 binary", uid: 1000},
		{name: "unsafe root daemon", uid: 0, withPM2: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			base := t.TempDir()
			home := filepath.Join(base, "home/deploy/.pm2")
			bin := filepath.Join(base, "node/bin")
			require.NoError(t, os.MkdirAll(bin, 0o755))
			if c.withPM2 {
				require.NoError(t, os.WriteFile(filepath.Join(bin, "pm2"), []byte("#!/bin/sh\n"), 0o755))
				require.NoError(t, os.Chmod(bin, 0o777))
			}
			node := filepath.Join(bin, "node")
			proctest.WriteProc(t, root, 100, 1, "PM2 v5.3.1: God", node, "/home/deploy", "PM2 v5.3.1: God Daemon ("+home+")\x00", c.uid, c.uid, 0, 0)
			proctest.WriteProc(t, root, 101, 100, "node", node, "/srv/worker", "node\x00/srv/worker/index.js\x00", c.uid, c.uid, 0, 0)
			proctest.WriteProc(t, root, 300, 1, "node", node, "/srv/other", "node\x00/srv/other/server.js\x00", 1000, 1000, 0, 0)
			deps := Deps{
				ProcFS: discover.ProcFS{Root: root, ClockTicks: 100,
					BootTime: func() (time.Time, error) { return time.Now().Add(-time.Hour), nil }},
				Runner:   &hostRunner{},
				LookPath: func(string) (string, error) { return "", errors.New("not found") },
				Now:      time.Now,
			}
			cfg := &Config{LongRunning: config.Duration{Duration: 5 * time.Minute}}

			o, err := observeHost(context.Background(), cfg, deps)
			require.NoError(t, err)
			require.Len(t, o.pm2Errs, 1)
			require.Contains(t, sortedValues(o.pm2Errs)[0], "skipping pm2 daemon 100")
			require.Empty(t, o.pm2, "a skipped daemon is not asked for its apps")
			require.False(t, hasItem(o.items, "node", "/srv/worker/index.js"), "children of a skipped pm2 daemon are not inventoried")
			require.NotContains(t, o.procs, "node|/srv/worker/index.js", "children of a skipped pm2 daemon are not watchable")
			require.True(t, hasItem(o.items, "node", "/srv/other/server.js"), "unrelated node services are still inventoried")
		})
	}
}

func TestAgentRetryIntervalJobsAndFastPush(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	a := startAgent(t, fx)
	as := agentproto.Assignment{
		Version: "v-retry",
		Checks: []agentproto.CheckSpec{
			{Name: "web-1:fast", Kind: "pm2", Target: "fast", IntervalMS: 30000, RetryIntervalMS: 500, TimeoutMS: 1000},
			{Name: "web-1:slow", Kind: "pm2", Target: "slow", IntervalMS: 60000, RetryIntervalMS: 20000, TimeoutMS: 1000},
		},
	}
	jobs := a.buildJobs(as)
	require.Len(t, jobs, 2)
	require.Equal(t, 30*time.Second, jobs[0].Interval)
	require.Equal(t, minCentralInterval, jobs[0].RetryInterval, "retry_interval clamps at minCentralInterval")
	require.Equal(t, 20*time.Second, jobs[1].RetryInterval)

	a.mu.Lock()
	a.retrySpecs = map[string]time.Duration{
		"web-1:fast": jobs[0].RetryInterval,
		"web-1:slow": jobs[1].RetryInterval,
	}
	a.mu.Unlock()

	// Fast retry (< pushEvery=15s) signals immediate push on StatusDown and once on recovery.
	require.True(t, a.shouldPushRetry("web-1:fast", check.StatusDown))
	require.True(t, a.shouldPushRetry("web-1:fast", check.StatusDown))
	require.True(t, a.shouldPushRetry("web-1:fast", check.StatusWarning), "transition out of down signals push")
	require.False(t, a.shouldPushRetry("web-1:fast", check.StatusWarning))

	// Slow retry (>= pushEvery=15s) signals on transitions only, letting pushLoop batch repeats.
	require.True(t, a.shouldPushRetry("web-1:slow", check.StatusDown))
	require.False(t, a.shouldPushRetry("web-1:slow", check.StatusDown))
	require.True(t, a.shouldPushRetry("web-1:slow", check.StatusUp))
	require.False(t, a.shouldPushRetry("web-1:slow", check.StatusUp))
}
