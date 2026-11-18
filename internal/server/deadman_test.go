package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

const deadmanSecret = "secret-token-123"

// deadmanPing is one request a deadmanReceiver got.
type deadmanPing struct {
	Method      string
	UserAgent   string
	ContentType string
	Body        []byte
}

// deadmanReceiver is a dead-man's switch that answers code and records every
// request.
type deadmanReceiver struct {
	*httptest.Server
	mu    sync.Mutex
	pings []deadmanPing
}

func newDeadmanReceiver(t *testing.T, code int) *deadmanReceiver {
	t.Helper()
	d := &deadmanReceiver{}
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.pings = append(d.pings, deadmanPing{Method: r.Method, UserAgent: r.UserAgent(),
			ContentType: r.Header.Get("Content-Type"), Body: b})
		d.mu.Unlock()
		if code == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(d.Close)
	return d
}

func (d *deadmanReceiver) url() string { return d.URL + "/ping/" + deadmanSecret }

func (d *deadmanReceiver) all() []deadmanPing {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]deadmanPing(nil), d.pings...)
}

func (d *deadmanReceiver) count() int { return len(d.all()) }

// deadmanBody is the JSON a POST heartbeat carries.
type deadmanBody struct {
	Node    string `json:"node"`
	Epoch   int64  `json:"epoch"`
	Version string `json:"version"`
	At      string `json:"at"`
}

// nodes is the node of every POST received, in order.
func (d *deadmanReceiver) nodes(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, p := range d.all() {
		var b deadmanBody
		require.NoError(t, json.Unmarshal(p.Body, &b), string(p.Body))
		out = append(out, b.Node)
	}
	return out
}

// deadmanConfig is serverConfig with the dead-man URL and method.
func deadmanConfig(url, method string) *config.ServerConfig {
	sc := serverConfig()
	sc.Deadman = config.DeadmanConfig{URL: url, Method: method,
		Interval: config.Duration{Duration: time.Minute}, Timeout: config.Duration{Duration: 2 * time.Second}}
	return sc
}

// newDeadmanNode is an HA node for node that pings url with method every
// 100ms, reporting Version "test".
func newDeadmanNode(t *testing.T, st *store.Store, dir, node, url, method string) *Server {
	t.Helper()
	s := newHANodeConfig(t, st, configsrc.Dir{Path: dir}, node, deadmanConfig(url, method))
	s.DeadmanInterval = 100 * time.Millisecond
	s.Version = "test"
	return s
}

// startDeadmanLeader starts one dead-man node and waits until it serves.
func startDeadmanLeader(t *testing.T, url, method string) *Server {
	t.Helper()
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := newDeadmanNode(t, st, dir, "a", url, method)
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	return s
}

// clusterDeadman is GET /api/v1/cluster's deadman block on s.
func clusterDeadman(t *testing.T, s *Server) DeadmanView {
	t.Helper()
	hs := httptest.NewServer(s.Handler())
	defer hs.Close()
	code, body := get(t, hs.URL+"/api/v1/cluster", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var v ClusterView
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	return v.Deadman
}

func TestDeadmanHost(t *testing.T) {
	for raw, want := range map[string]string{
		"https://hc-ping.com/abc/def?x=1":           "https://hc-ping.com",
		"http://user:pw@127.0.0.1:8080/ping/secret": "http://127.0.0.1:8080",
		"http://":       "invalid url",
		"not a url":     "invalid url",
		"http://h/%zz":  "invalid url",
		"":              "invalid url",
		"ftp://h/x":     "ftp://h",
		"//h.example/x": "invalid url",
	} {
		require.Equal(t, want, deadmanHost(raw), raw)
	}
}

func TestDeadmanPingsAtPromotionAndInterval(t *testing.T) {
	rc := newDeadmanReceiver(t, http.StatusOK)
	startDeadmanLeader(t, rc.url(), "GET")
	require.Eventually(t, func() bool { return rc.count() >= 1 }, 200*time.Millisecond, 5*time.Millisecond)
	require.Eventually(t, func() bool { return rc.count() >= 4 }, 600*time.Millisecond, 5*time.Millisecond)
	for _, p := range rc.all() {
		require.Equal(t, http.MethodGet, p.Method)
		require.Equal(t, "uptight/test", p.UserAgent)
		require.Empty(t, p.Body)
	}
}

func TestDeadmanPostBody(t *testing.T) {
	rc := newDeadmanReceiver(t, http.StatusOK)
	s := startDeadmanLeader(t, rc.url(), "POST")
	require.Eventually(t, func() bool { return rc.count() >= 1 }, waitFor, tick)
	p := rc.all()[0]
	require.Equal(t, http.MethodPost, p.Method)
	require.Equal(t, "application/json", p.ContentType)
	require.Equal(t, "uptight/test", p.UserAgent)
	var b deadmanBody
	require.NoError(t, json.Unmarshal(p.Body, &b), string(p.Body))
	require.Equal(t, "a", b.Node)
	require.GreaterOrEqual(t, b.Epoch, int64(1))
	require.Equal(t, "test", b.Version)
	at, err := time.Parse(time.RFC3339, b.At)
	require.NoError(t, err, b.At)
	require.WithinDuration(t, time.Now(), at, time.Minute)
	require.True(t, strings.HasSuffix(b.At, "Z"), "UTC: %s", b.At)

	require.Eventually(t, func() bool {
		v := clusterDeadman(t, s)
		return v.LastOKAt != nil
	}, waitFor, tick)
	v := clusterDeadman(t, s)
	require.True(t, v.Configured)
	require.Zero(t, v.ConsecutiveFailures)
	require.Empty(t, v.LastError)
}

func TestDeadmanOnlyOnLeader(t *testing.T) {
	rc := newDeadmanReceiver(t, http.StatusOK)
	dbURL := testutil.NewDB(t)
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	a := newDeadmanNode(t, openStore(t, dbURL), dir, "a", rc.url(), "POST")
	stopA := startRun(t, a)
	require.Eventually(t, a.serving, waitFor, tick)
	b := newDeadmanNode(t, openStore(t, dbURL), dir, "b", rc.url(), "POST")
	startRun(t, b)
	holder := a.elector.Load().Holder()
	require.Eventually(t, func() bool {
		l, ok := b.elector.Load().Known()
		return ok && l.Holder == holder
	}, waitFor, tick)
	time.Sleep(500 * time.Millisecond)
	require.False(t, b.serving())
	nodes := rc.nodes(t)
	require.GreaterOrEqual(t, len(nodes), 4)
	for _, n := range nodes {
		require.Equal(t, "a", n)
	}

	require.NoError(t, stopA())
	stopped := len(rc.nodes(t))
	require.Eventually(t, b.serving, waitFor, tick)
	require.Eventually(t, func() bool {
		ns := rc.nodes(t)
		return len(ns) > stopped && ns[len(ns)-1] == "b"
	}, waitFor, tick)
	for _, n := range rc.nodes(t)[stopped:] {
		require.Equal(t, "b", n, "a pinged after it stopped")
	}
}

func TestDeadmanFailureNeverLeaksURL(t *testing.T) {
	buf := captureServerLogs(t)
	rc := newDeadmanReceiver(t, http.StatusServiceUnavailable)
	s := startDeadmanLeader(t, rc.url(), "GET")
	require.Eventually(t, func() bool {
		st := s.deadman.Load()
		return st != nil && st.Consecutive >= 3
	}, waitFor, tick)

	logs := buf.String()
	require.NotContains(t, logs, deadmanSecret)
	require.Contains(t, logs, "host=http://127.0.0.1:")
	require.Contains(t, logs, "status 503")
	require.Contains(t, logs, "level=ERROR")
	require.Contains(t, logs, "dead-man heartbeat failed")

	v := clusterDeadman(t, s)
	require.True(t, v.Configured)
	require.GreaterOrEqual(t, v.ConsecutiveFailures, 3)
	require.Equal(t, "status 503", v.LastError)
	require.NotContains(t, v.LastError, deadmanSecret)
	require.Nil(t, v.LastOKAt)
}

func TestDeadmanUnreachableErrorHasNoURL(t *testing.T) {
	s := startDeadmanLeader(t, "http://127.0.0.1:1/ping/"+deadmanSecret, "GET")
	var v DeadmanView
	require.Eventually(t, func() bool {
		v = clusterDeadman(t, s)
		return v.ConsecutiveFailures >= 1
	}, waitFor, tick)
	require.NotEmpty(t, v.LastError)
	require.NotContains(t, v.LastError, deadmanSecret)
	require.NotContains(t, v.LastError, "/ping/")
}

func TestDeadmanRedirectIsFailure(t *testing.T) {
	rc := newDeadmanReceiver(t, http.StatusFound)
	s := startDeadmanLeader(t, rc.url(), "GET")
	var v DeadmanView
	require.Eventually(t, func() bool {
		v = clusterDeadman(t, s)
		return v.ConsecutiveFailures >= 1
	}, waitFor, tick)
	require.Equal(t, "status 302", v.LastError)

	hs := httptest.NewServer(s.Handler())
	defer hs.Close()
	code, body := get(t, hs.URL+"/api/v1/config/status", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var cs ConfigStatusView
	require.NoError(t, json.Unmarshal([]byte(body), &cs))
	require.True(t, cs.Deadman.Configured)
	require.Equal(t, "status 302", cs.Deadman.LastError)
}

func TestDeadmanScrubbed(t *testing.T) {
	rc := newDeadmanReceiver(t, http.StatusOK)
	url := rc.url()
	s := startDeadmanLeader(t, url, "GET")
	rt := s.runtime()
	require.NotNil(t, rt)
	require.NotContains(t, rt.Scrubber.Scrub("x "+url), deadmanSecret)
}

func TestDeadmanOffByDefault(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := siteDir(t, newTarget(t, http.StatusOK), newReceiver(t))
	s := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	startRun(t, s)
	require.Eventually(t, s.serving, waitFor, tick)
	v := clusterDeadman(t, s)
	require.False(t, v.Configured)
	require.Nil(t, v.LastOKAt)
	require.Nil(t, s.deadman.Load())
}
