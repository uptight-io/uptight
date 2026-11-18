package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/server"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

const (
	// haLeaseTTL and haRenew are the short lease of the HA end-to-end nodes.
	haLeaseTTL = 900 * time.Millisecond
	haRenew    = 300 * time.Millisecond
	// haFailover bounds how long a takeover may take.
	haFailover = 15 * time.Second
	// haSettle is how long a test waits for a duplicate that must not come.
	haSettle = 2 * time.Second
)

// haNode is one uptight server node of a cluster, behind a plain HTTP front
// end whose URL is its advertise_url.
type haNode struct {
	s    *server.Server
	srv  *httptest.Server
	stop func() error
}

// startHANode starts node nodeID on the database dbURL with config dir dir.
// When dir holds no config.yaml it writes webConfig with hookURL and no
// checks. mod (may be nil) changes the server config and knobs before Run.
// It returns once the node leads and has finished promoting, or follows a
// known leader that is another node, so no request meets a "not ready" 503.
func startHANode(t *testing.T, dbURL, dir, hookURL, nodeID string, mod func(*config.ServerConfig, *server.Server)) *haNode {
	t.Helper()
	return startHANodeWith(t, dbURL, dir, hookURL, nodeID, nil, mod)
}

// startHANodeWith is startHANode, with pre (may be nil) applied to the server
// config before server.New: settings New copies, such as agents, go there.
func startHANodeWith(t *testing.T, dbURL, dir, hookURL, nodeID string, pre func(*config.ServerConfig),
	mod func(*config.ServerConfig, *server.Server)) *haNode {
	t.Helper()
	ctx := context.Background()
	if _, err := os.Stat(filepath.Join(dir, "config.yaml")); errors.Is(err, os.ErrNotExist) {
		writeHAConfig(t, dir, hookURL, "")
	}
	st, err := store.Open(ctx, dbURL)
	require.NoError(t, err)
	t.Cleanup(st.Close)

	sc := &config.ServerConfig{
		Listen:    "127.0.0.1:0",
		APIToken:  apiToken,
		PublicURL: "https://uptight.example.com",
		Config:    config.ConfigSource{Dir: dir, Poll: config.Duration{Duration: time.Hour}},
		Retention: config.RetentionConfig{
			Raw:    config.Duration{Duration: 720 * time.Hour},
			Hourly: config.Duration{Duration: 9600 * time.Hour},
		},
		HA: config.HAConfig{NodeID: nodeID},
		// In the literal: Handler() reads the MCP tokens before mod runs.
		MCP: config.MCPConfig{Tokens: []config.MCPToken{{Name: "e2e", Token: mcpToken}}},
	}
	if pre != nil {
		pre(sc)
	}
	s := server.New(sc, st, configsrc.Dir{Path: dir})
	s.DispatchInterval = 50 * time.Millisecond
	s.SweepInterval = 100 * time.Millisecond
	s.ReminderInterval = 100 * time.Millisecond
	s.LeaseTTL = haLeaseTTL
	s.RenewInterval = haRenew

	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	sc.HA.AdvertiseURL = srv.URL
	if mod != nil {
		mod(sc, s)
	}

	rctx, cancel := context.WithCancel(ctx)
	runErr := make(chan error, 1)
	go func() { runErr <- s.Run(rctx) }()
	var once sync.Once
	var stopErr error
	stop := func() error {
		once.Do(func() {
			cancel()
			select {
			case stopErr = <-runErr:
			case <-time.After(15 * time.Second):
				stopErr = fmt.Errorf("node %s: Run did not return", nodeID)
			}
		})
		return stopErr
	}
	t.Cleanup(func() { require.NoError(t, stop()) })

	// Serving is also true before Run has built its elector, so it counts
	// only once the cluster view says this node leads.
	eventually(t, func() bool {
		v, ok := haCluster(t, srv.URL)
		if !ok {
			return false
		}
		if v.Role == "leader" {
			return s.Serving()
		}
		return v.Leader != nil && v.Leader.Node != nodeID
	}, "node %s settles", nodeID)
	return &haNode{s: s, srv: srv, stop: stop}
}

// writeHAConfig writes dir/config.yaml: webConfig with hookURL and checks.
func writeHAConfig(t *testing.T, dir, hookURL, checks string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"),
		[]byte(fmt.Sprintf(webConfig, hookURL, checks)), 0o600))
}

// siteCheck is the git check site against url.
func siteCheck(url string) string {
	return fmt.Sprintf(`checks:
  - name: site
    type: http
    env: prod
    severity: critical
    url: %s
`, url)
}

// haAPI sends an API request to the node at base as the SSO user webUser,
// with body (if not nil) as JSON, and returns the status code and body.
func haAPI(t *testing.T, base, method, path string, body any) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, rd)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+apiToken)
	req.Header.Set("X-Forwarded-User", webUser)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, out
}

// haGet decodes the 200 response of GET base+path into v; false on any other
// answer.
func haGet(t *testing.T, base, path string, v any) bool {
	t.Helper()
	code, body := haAPI(t, base, http.MethodGet, path, nil)
	return code == http.StatusOK && json.Unmarshal(body, v) == nil
}

// haCluster is GET /api/v1/cluster of the node at base.
func haCluster(t *testing.T, base string) (server.ClusterView, bool) {
	t.Helper()
	var v server.ClusterView
	ok := haGet(t, base, "/api/v1/cluster", &v)
	return v, ok
}

// haRole is the role GET /api/v1/cluster of the node at base reports, or ""
// when it does not answer 200.
func haRole(t *testing.T, base string) string {
	t.Helper()
	v, _ := haCluster(t, base)
	return v.Role
}

// haHealthz is the body of a 200 GET /healthz of the node at base.
func haHealthz(t *testing.T, base string) string {
	t.Helper()
	resp, err := http.Get(base + "/healthz")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		return ""
	}
	return string(b)
}

// haIncident returns the open incident of check as the node at base lists
// it, if there is one.
func haIncident(t *testing.T, base, check string) (server.IncidentView, bool) {
	t.Helper()
	var list webList[server.IncidentView]
	if !haGet(t, base, "/api/v1/incidents?state=open&check="+check, &list) || len(list.Items) != 1 {
		return server.IncidentView{}, false
	}
	return list.Items[0], true
}

// deadmanReceiver records the node of every dead-man POST.
type deadmanReceiver struct {
	*httptest.Server
	mu    sync.Mutex
	nodes []string
}

func newDeadmanReceiver(t *testing.T) *deadmanReceiver {
	t.Helper()
	d := &deadmanReceiver{}
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Node string `json:"node"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		d.mu.Lock()
		d.nodes = append(d.nodes, body.Node)
		d.mu.Unlock()
	}))
	t.Cleanup(d.Close)
	return d
}

// sent returns the nodes of every heartbeat received so far, in order.
func (d *deadmanReceiver) sent() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.nodes...)
}

func TestHAFailoverDoesNotResend(t *testing.T) {
	dbURL := testutil.NewDB(t)
	dir := t.TempDir()
	rc := newReceiver(t)
	tg := newTarget(t, http.StatusInternalServerError)
	writeHAConfig(t, dir, rc.URL, siteCheck(tg.URL))
	dm := newDeadmanReceiver(t)
	deadman := func(sc *config.ServerConfig, s *server.Server) {
		sc.Deadman = config.DeadmanConfig{URL: dm.URL, Method: http.MethodPost,
			Timeout: config.Duration{Duration: time.Second}}
		s.DeadmanInterval = 200 * time.Millisecond
	}

	a := startHANode(t, dbURL, dir, rc.URL, "a", func(sc *config.ServerConfig, s *server.Server) {
		deadman(sc, s)
		s.SkipLeaseRelease = true // a crash: the lease is left to expire
	})
	eventually(t, func() bool { return haRole(t, a.srv.URL) == "leader" }, "a leads")
	b := startHANode(t, dbURL, dir, rc.URL, "b", deadman)
	eventually(t, func() bool { return haRole(t, b.srv.URL) == "follower" }, "b follows")

	eventually(t, func() bool { return len(rc.events("site", alert.EventOpened)) == 1 }, "opened for site")
	eventually(t, func() bool { return len(dm.sent()) > 0 }, "a dead-man heartbeat")
	for _, n := range dm.sent() {
		require.Equal(t, "a", n, "only the leader sends the heartbeat")
	}

	// Hard-stop a: b takes over once a's lease expires.
	require.NoError(t, a.stop())
	a.srv.Close()
	require.Eventually(t, func() bool { return haRole(t, b.srv.URL) == "leader" }, haFailover, tick, "b leads")
	// Order, not count: a heartbeat a sent just before it stopped can still
	// land after Run returned, but never after b's first one.
	eventually(t, func() bool { s := dm.sent(); return len(s) > 0 && s[len(s)-1] == "b" }, "a heartbeat after the failover")
	sent := dm.sent()
	first := slices.Index(sent, "b")
	for _, n := range sent[first:] {
		require.Equal(t, "b", n, "the heartbeat now comes from b")
	}

	// site recovers: one resolved, and the open is never sent again.
	tg.code.Store(http.StatusOK)
	eventually(t, func() bool { return len(rc.events("site", alert.EventResolved)) == 1 }, "resolved for site")
	time.Sleep(haSettle)
	require.Len(t, rc.events("site", alert.EventOpened), 1, "the open is not re-sent after failover")
	require.Len(t, rc.events("site", alert.EventResolved), 1)
}
