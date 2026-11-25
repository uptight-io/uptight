package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// newPushAgent builds an agent on the fake host whose central is h (plain
// HTTP). Its pushCycle can be driven directly.
func newPushAgent(t *testing.T, h http.HandlerFunc) *Agent {
	t.Helper()
	return newPushAgentVersion(t, h, "1.0.0", UpgradePaths{})
}

// newPushAgentVersion is newPushAgent with the agent's version and its
// upgrade paths.
func newPushAgentVersion(t *testing.T, h http.HandlerFunc, version string, paths UpgradePaths) *Agent {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	fx := newFixture(t, srv.URL, "")
	fx.cfg.AllowInsecureHTTP = true
	fx.deps.Upgrade = paths
	a, err := New(fx.cfg, version, fx.deps)
	require.NoError(t, err)
	a.jitter = func() float64 { return 0 }
	return a
}

func addResults(t *testing.T, a *Agent, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		require.NoError(t, a.buf.Add(agentproto.ResultMsg{Check: "web-1:c", Status: check.StatusUp, At: time.Now()}))
	}
}

// F11: a 400 or 413 that central did not write (a proxy's HTML page) is a
// retryable error: the results stay buffered and the batch is not halved.
func TestPushProxyErrorsKeepResults(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			captureLogs(t)
			a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/agent/v1/enroll" {
					writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "k"})
					return
				}
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(code)
				_, _ = w.Write([]byte("<html><body>nginx</body></html>"))
			})
			addResults(t, a, 3)
			st := pushState{n: maxBatchResults}
			wait := a.pushCycle(context.Background(), &st)
			require.Equal(t, 3, a.buf.Len(), "results stay buffered")
			require.Equal(t, maxBatchResults, st.n, "the batch is not halved")
			require.Equal(t, 1, st.attempt)
			require.Equal(t, 2*time.Second, wait, "transport backoff")

			_, err := a.session.Push(context.Background(), agentproto.PushRequest{})
			require.Error(t, err)
			require.NotErrorIs(t, err, ErrBadRequest)
			require.NotErrorIs(t, err, ErrTooLarge)
		})
	}
}

// F10: when central refuses the inventory as too large, the results are sent
// without it, none are dropped, and the inventory is not attached again until
// it changes.
func TestPushInventoryTooLarge(t *testing.T) {
	logs := captureLogs(t)
	var mu sync.Mutex
	var delivered, refused int
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/enroll" {
			writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "k"})
			return
		}
		zr, err := gzip.NewReader(r.Body)
		require.NoError(t, err)
		raw, err := io.ReadAll(zr)
		require.NoError(t, err)
		mu.Lock()
		defer mu.Unlock()
		if bytes.Contains(raw, []byte(`"inventory"`)) {
			refused++
			writeJSONBody(w, 413, map[string]string{"error": "request body too large"})
			return
		}
		var req agentproto.PushRequest
		require.NoError(t, json.Unmarshal(raw, &req))
		delivered += len(req.Results)
		writeJSONBody(w, 200, agentproto.PushResponse{NeedInventory: true})
	})
	a.discover(context.Background())
	require.NotEmpty(t, a.inventory)
	addResults(t, a, 20)

	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	addResults(t, a, 5)
	a.pushCycle(context.Background(), &st) // central still asks for the inventory

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 25, delivered, "every result is delivered, none dropped")
	require.Equal(t, 1, refused, "the refused inventory is not sent again")
	require.Zero(t, a.buf.Len())
	require.Equal(t, 1, strings.Count(logs.String(), "central refused inventory as too large; sending results without it"))
	require.NotContains(t, logs.String(), "dropping result")
}

// F32: when the buffer cannot be read, the agent still pushes with zero
// results so central sees its heartbeat.
func TestPushHeartbeatWhenBufferUnreadable(t *testing.T) {
	logs := captureLogs(t)
	var pushes []agentproto.PushRequest
	var mu sync.Mutex
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/enroll" {
			writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "k"})
			return
		}
		zr, err := gzip.NewReader(r.Body)
		require.NoError(t, err)
		var req agentproto.PushRequest
		require.NoError(t, json.NewDecoder(zr).Decode(&req))
		mu.Lock()
		pushes = append(pushes, req)
		mu.Unlock()
		writeJSONBody(w, 200, agentproto.PushResponse{PushIntervalMS: 15000})
	})
	// A directory where a segment file should be makes every Peek fail.
	require.NoError(t, os.Mkdir(filepath.Join(a.cfg.StateDir, "buffer", "seg-1.jsonl"), 0o700))
	_, _, err := a.buf.Peek(10, 1<<20)
	require.Error(t, err, "precondition: Peek fails")

	st := pushState{n: maxBatchResults}
	wait := a.pushCycle(context.Background(), &st)
	require.Equal(t, 15*time.Second, wait)
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, pushes, 1, "a push is still sent")
	require.Empty(t, pushes[0].Results)
	require.Contains(t, logs.String(), `"level":"ERROR"`)
}

// F33: the backoff counter restarts when the error class changes, so the
// first 409 after transport errors waits the 409 base delay.
func TestPushBackoffResetsOnErrorClassChange(t *testing.T) {
	captureLogs(t)
	var enrolls atomic.Int32
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if enrolls.Add(1) <= 3 {
			// a transport error: the connection drops without a response
			conn, _, err := w.(http.Hijacker).Hijack()
			require.NoError(t, err)
			_ = conn.Close()
			return
		}
		writeJSONBody(w, 409, map[string]string{"error": "agent already enrolled"})
	})
	st := pushState{n: maxBatchResults}
	var waits []time.Duration
	for i := 0; i < 5; i++ {
		waits = append(waits, a.pushCycle(context.Background(), &st))
	}
	require.Equal(t, []time.Duration{
		2 * time.Second, 4 * time.Second, 8 * time.Second, // transport
		15 * time.Second, 30 * time.Second, // 409 already enrolled, from its base
	}, waits)
}

// F27: intervals sent by central are clamped to at least 1s.
func TestCentralIntervalsClamped(t *testing.T) {
	captureLogs(t)
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {})
	jobs := a.buildJobs(agentproto.Assignment{Checks: []agentproto.CheckSpec{
		{Name: "h:fast", Kind: "pm2", Target: "worker", IntervalMS: 1},
		{Name: "h:unset", Kind: "pm2", Target: "worker"},
		{Name: "h:slow", Kind: "pm2", Target: "worker", IntervalMS: 5000},
	}})
	require.Len(t, jobs, 3)
	require.Equal(t, time.Second, jobs[0].Interval)
	require.Equal(t, defaultCheckInterval, jobs[1].Interval)
	require.Equal(t, 5*time.Second, jobs[2].Interval)

	a.apply(agentproto.PushResponse{PushIntervalMS: 1}, sentPush{})
	require.Equal(t, time.Second, a.interval())
}

// The agent host's log tells the story of an outage: one WARN when central
// becomes unreachable, a reminder at most once a minute while the error is
// unchanged, an immediate line when it changes, one INFO on recovery with the
// outage length, and a WARN when the buffer limits drop unsent results.
func TestPushOutageLogging(t *testing.T) {
	logs := captureLogs(t)
	var up atomic.Bool
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			conn, _, err := w.(http.Hijacker).Hijack()
			require.NoError(t, err)
			_ = conn.Close()
			return
		}
		if r.URL.Path == "/agent/v1/enroll" {
			writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "k"})
			return
		}
		writeJSONBody(w, 200, agentproto.PushResponse{})
	})
	now := time.Unix(1700000000, 0)
	a.deps.Now = func() time.Time { return now }
	addResults(t, a, 3)
	st := pushState{n: maxBatchResults}
	count := func(msg string) int { return strings.Count(logs.String(), msg) }

	a.pushCycle(context.Background(), &st)
	require.Equal(t, 1, count("cannot reach central; results are buffered on disk"))
	for i := 0; i < 3; i++ { // 15s apart: no new lines
		now = now.Add(15 * time.Second)
		a.pushCycle(context.Background(), &st)
	}
	require.Equal(t, 0, count("central still unreachable"))
	now = now.Add(20 * time.Second) // 65s after the last line
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 1, count("central still unreachable"))
	require.Contains(t, logs.String(), `"failed_pushes":5`)
	require.Contains(t, logs.String(), `"down_for":"1m5s"`)
	require.Contains(t, logs.String(), `"buffered":3`)
	require.Equal(t, 3, a.buf.Len())

	up.Store(true)
	now = now.Add(10 * time.Second)
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 1, count("connection to central restored"))
	require.Contains(t, logs.String(), `"down_for":"1m15s"`)
	require.Equal(t, 0, a.buf.Len(), "the buffered results were delivered")
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 1, count("connection to central restored"), "logged once per outage")

	// A new outage starts with a new first line.
	up.Store(false)
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 2, count("cannot reach central; results are buffered on disk"))
}

func TestPruneBufferLogsDroppedResults(t *testing.T) {
	logs := captureLogs(t)
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {})
	addResults(t, a, 2)
	a.pruneBuffer()
	require.NotContains(t, logs.String(), "result buffer limit reached")
	a.buf.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	a.pruneBuffer()
	require.Contains(t, logs.String(), "result buffer limit reached; dropped the oldest unsent results")
	require.Contains(t, logs.String(), `"dropped":2`)
}

// A reset connection names a new local port each time; it is still the same
// failure for the once-a-minute limit.
func TestErrKeyIgnoresAddresses(t *testing.T) {
	mk := func(port int) error {
		return &url.Error{Op: "Post", URL: "https://central/agent/v1/push", Err: &net.OpError{
			Op: "read", Net: "tcp",
			Source: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: port},
			Addr:   &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 443},
			Err:    syscall.ECONNRESET,
		}}
	}
	require.NotEqual(t, mk(51234).Error(), mk(51235).Error())
	require.Equal(t, errKey(mk(51234)), errKey(mk(51235)))
	require.Equal(t, "net read: connection reset by peer", errKey(mk(1)))
	require.Equal(t, "boom", errKey(errors.New("boom")))
}

// A batch central could not ingest in time (its 500) must get smaller, or the
// agent resends the same batch forever and never drains its buffer.
func TestPushHalvesBatchOnServerError(t *testing.T) {
	captureLogs(t)
	var sizes []int
	var mu sync.Mutex
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agent/v1/enroll" {
			writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "k"})
			return
		}
		var req agentproto.PushRequest
		body := io.Reader(r.Body)
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(r.Body)
			require.NoError(t, err)
			body = zr
		}
		require.NoError(t, json.NewDecoder(body).Decode(&req))
		mu.Lock()
		sizes = append(sizes, len(req.Results))
		mu.Unlock()
		if len(req.Results) > 2 {
			writeJSONBody(w, 500, map[string]string{"error": "ingest results: context deadline exceeded"})
			return
		}
		writeJSONBody(w, 200, agentproto.PushResponse{PushIntervalMS: 15000})
	})
	addResults(t, a, 8)
	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 4, st.n, "halved after the 500")
	require.Equal(t, 8, a.buf.Len(), "results stay buffered")
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 2, st.n)
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 0, a.buf.Len(), "the buffer drains in batches central accepts")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []int{8, 4, 2, 2, 2, 2}, sizes[:6])
}

// pushRequests answers every push with resp and records the decoded
// requests.
func pushRequests(t *testing.T, resp agentproto.PushResponse) (http.HandlerFunc, func() []agentproto.PushRequest) {
	var mu sync.Mutex
	var got []agentproto.PushRequest
	return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agent/v1/enroll" {
				writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "k"})
				return
			}
			zr, err := gzip.NewReader(r.Body)
			require.NoError(t, err)
			var req agentproto.PushRequest
			require.NoError(t, json.NewDecoder(zr).Decode(&req))
			mu.Lock()
			got = append(got, req)
			mu.Unlock()
			writeJSONBody(w, 200, resp)
		}, func() []agentproto.PushRequest {
			mu.Lock()
			defer mu.Unlock()
			return append([]agentproto.PushRequest(nil), got...)
		}
}

func TestPushCarriesUpgradeReport(t *testing.T) {
	h, got := pushRequests(t, agentproto.PushResponse{})
	a := newPushAgent(t, h)
	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	reqs := got()
	require.Len(t, reqs, 1)
	require.Equal(t, &agentproto.UpgradeReport{Auto: true, Supported: false,
		Reason: "not installed from the deb (nix/docker/binary)"}, reqs[0].Upgrade)
}

func TestPushAppliesUpgradeOrder(t *testing.T) {
	h, got := pushRequests(t, agentproto.PushResponse{Upgrade: &agentproto.UpgradeOrder{Version: "0.8.1"}})
	p := debHost(t)
	a := newPushAgentVersion(t, h, "0.8.0", p)
	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	reqs := got()
	require.Len(t, reqs, 1)
	require.Equal(t, &agentproto.UpgradeReport{Auto: true, Supported: true, Method: "apt"}, reqs[0].Upgrade)
	raw, err := os.ReadFile(filepath.Join(p.Dir, "request"))
	require.NoError(t, err)
	require.Equal(t, "0.8.1\n", string(raw))
}

// pkgCentral is a fake central for the package push tests. It records every
// push it accepts, refuses (413) the pushes refuse picks, and answers with
// resp.
type pkgCentral struct {
	t       *testing.T
	mu      sync.Mutex
	pushes  []agentproto.PushRequest
	refused int
	refuse  func(req agentproto.PushRequest) bool
	resp    agentproto.PushResponse
}

func (c *pkgCentral) handle(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/agent/v1/enroll" {
		writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "k"})
		return
	}
	zr, err := gzip.NewReader(r.Body)
	require.NoError(c.t, err)
	raw, err := io.ReadAll(zr)
	require.NoError(c.t, err)
	var req agentproto.PushRequest
	require.NoError(c.t, json.Unmarshal(raw, &req))
	if !bytes.Contains(raw, []byte(`"packages_hash"`)) {
		req.PackagesHash = "<absent>"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.refuse != nil && c.refuse(req) {
		c.refused++
		writeJSONBody(w, 413, map[string]string{"error": "request body too large"})
		return
	}
	c.pushes = append(c.pushes, req)
	writeJSONBody(w, 200, c.resp)
}

func (c *pkgCentral) got() []agentproto.PushRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]agentproto.PushRequest(nil), c.pushes...)
}

func (c *pkgCentral) setResp(resp agentproto.PushResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.resp = resp
}

// last is the last accepted push.
func (c *pkgCentral) last() agentproto.PushRequest {
	got := c.got()
	require.NotEmpty(c.t, got)
	return got[len(got)-1]
}

func TestPushSendsPackagesOnce(t *testing.T) {
	c := &pkgCentral{t: t}
	a := newPushAgent(t, c.handle)
	root := ubuntuRoot(t)
	a.deps.PackagesRoot = root
	a.refreshPackages(context.Background())
	h := a.pkgHash
	require.NotEmpty(t, h)
	st := pushState{n: maxBatchResults}

	a.pushCycle(context.Background(), &st)
	p := c.last()
	require.Equal(t, h, p.PackagesHash)
	require.NotNil(t, p.Packages)
	require.Len(t, p.Packages.Packages, 10)

	a.pushCycle(context.Background(), &st)
	p = c.last()
	require.Equal(t, h, p.PackagesHash)
	require.Nil(t, p.Packages, "an acked hash is not resent")

	c.setResp(agentproto.PushResponse{NeedPackages: true})
	a.pushCycle(context.Background(), &st)
	require.Nil(t, c.last().Packages, "the push that got need_packages")
	c.setResp(agentproto.PushResponse{})
	a.pushCycle(context.Background(), &st)
	require.NotNil(t, c.last().Packages, "central asked for them")
	a.pushCycle(context.Background(), &st)
	require.Nil(t, c.last().Packages)

	status, err := os.ReadFile(filepath.Join(root, "var/lib/dpkg/status"))
	require.NoError(t, err)
	writeRootFile(t, root, "var/lib/dpkg/status", strings.Replace(string(status), "Version: 5.1-6ubuntu1.1", "Version: 5.1-6ubuntu1.2", 1))
	a.refreshPackages(context.Background())
	require.NotEqual(t, h, a.pkgHash)
	a.pushCycle(context.Background(), &st)
	p = c.last()
	require.Equal(t, a.pkgHash, p.PackagesHash)
	require.NotNil(t, p.Packages)
	require.Equal(t, a.pkgHash, agentproto.PackagesHash(*p.Packages))
}

func TestPushPackagesTooLarge(t *testing.T) {
	logs := captureLogs(t)
	c := &pkgCentral{t: t, refuse: func(req agentproto.PushRequest) bool { return req.Packages != nil }}
	a := newPushAgent(t, c.handle)
	now := time.Now()
	var clock atomic.Int64
	clock.Store(now.UnixNano())
	a.deps.Now = func() time.Time { return time.Unix(0, clock.Load()) }
	root := ubuntuRoot(t)
	a.deps.PackagesRoot = root
	a.refreshPackages(context.Background())
	addResults(t, a, 3)
	st := pushState{n: maxBatchResults}

	a.pushCycle(context.Background(), &st)
	require.Equal(t, 1, c.refused)
	got := c.got()
	require.Len(t, got, 1)
	require.Len(t, got[0].Results, 3, "the same batch went without packages")
	require.Nil(t, got[0].Packages)
	require.Equal(t, a.pkgHash, got[0].PackagesHash)
	require.Zero(t, a.buf.Len())
	require.Equal(t, maxBatchResults, st.n, "the batch is not halved")
	require.Contains(t, logs.String(), "central refused packages as too large; sending results without them")

	a.pushCycle(context.Background(), &st)
	require.Equal(t, 1, c.refused, "the refused hash is not resent")

	// After 6h the unchanged list is tried again (central may have been
	// upgraded).
	clock.Store(now.Add(6*time.Hour + time.Second).UnixNano())
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 2, c.refused)
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 2, c.refused)

	// A changed list is sent at once.
	writeRootFile(t, root, "proc/sys/kernel/osrelease", "5.15.0-1066-aws\n")
	a.refreshPackages(context.Background())
	a.pushCycle(context.Background(), &st)
	require.Equal(t, 3, c.refused)
	require.Equal(t, 5, len(c.got()), "every push was retried without packages")
}

func TestPushPackagesTooLargeKeepsInventory(t *testing.T) {
	captureLogs(t)
	c := &pkgCentral{t: t, refuse: func(req agentproto.PushRequest) bool { return req.Packages != nil }}
	a := newPushAgent(t, c.handle)
	a.deps.PackagesRoot = ubuntuRoot(t)
	a.discover(context.Background())
	require.NotEmpty(t, a.inventory)
	a.refreshPackages(context.Background())
	st := pushState{n: maxBatchResults}

	a.pushCycle(context.Background(), &st)
	require.Equal(t, 1, c.refused)
	got := c.got()
	require.Len(t, got, 1)
	require.NotEmpty(t, got[0].Inventory, "the retry carries the inventory")
	require.Nil(t, got[0].Packages)
	a.mu.Lock()
	defer a.mu.Unlock()
	require.Empty(t, a.invTooLarge)
	require.Equal(t, a.invHash, a.ackedInvHash)
}

func TestPushWithoutPackagesRoot(t *testing.T) {
	c := &pkgCentral{t: t}
	a := newPushAgent(t, c.handle)
	a.refreshPackages(context.Background())
	require.Nil(t, a.pkgs)
	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	p := c.last()
	require.Equal(t, "<absent>", p.PackagesHash, "no packages_hash key")
	require.Nil(t, p.Packages)
}
