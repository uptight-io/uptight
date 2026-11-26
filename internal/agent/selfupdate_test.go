package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agent/selfupdate"
	"uptight.io/uptight/internal/agentproto"
)

// selfHost is a non-deb install with a self-updater: the binary in a temp
// directory and a TLS release server with signed releases.
type selfHost struct {
	exe   string
	state string
	key   string
	priv  ed25519.PrivateKey
	files map[string][]byte
	rel   *httptest.Server
}

func newSelfHost(t *testing.T) *selfHost {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	h := &selfHost{exe: filepath.Join(dir, "uptight-agent"), key: base64.StdEncoding.EncodeToString(pub), priv: priv,
		files: map[string][]byte{}}
	require.NoError(t, os.WriteFile(h.exe, []byte("binary 0.10.0"), 0o755))
	h.rel = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := h.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(h.rel.Close)
	return h
}

// publish serves a signed release of version for this platform. Call it
// before the release server is used.
func (h *selfHost) publish(version string, bin []byte) {
	sum := sha256.Sum256(bin)
	rel := selfupdate.Release{Version: version, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, SHA256: hex.EncodeToString(sum[:])}
	name := "/" + version + "/" + selfupdate.BinaryName(version, runtime.GOOS, runtime.GOARCH)
	h.files[name] = bin
	h.files[name+".sig"] = selfupdate.FormatSig(rel, ed25519.Sign(h.priv, rel.Message()))
}

// updater is the self-updater of the binary running version, keeping its
// state in stateDir.
func (h *selfHost) updater(version, stateDir string) *selfupdate.Updater {
	return &selfupdate.Updater{Version: version, StateDir: stateDir, BaseURL: h.rel.URL, Key: h.key,
		Executable: func() (string, error) { return h.exe, nil }, Client: h.rel.Client(),
		Supervised: func() bool { return true },
		// The fake binaries are text, so the trial run before the swap
		// is faked too (the real one: cmd/uptight-release's end-to-end test).
		Probe: func(context.Context, string, string) error { return nil }}
}

func (h *selfHost) binary(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(h.exe)
	require.NoError(t, err)
	return string(b)
}

// newSelfAgent is an agent at version with h's self-updater, pushing to a
// plain-http central running handler.
func newSelfAgent(t *testing.T, h *selfHost, handler http.HandlerFunc, version string) *Agent {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	fx := newFixture(t, srv.URL, "")
	fx.cfg.AllowInsecureHTTP = true
	if h.state == "" {
		h.state = fx.cfg.StateDir
	}
	fx.cfg.StateDir = h.state
	fx.deps.SelfUpdate = h.updater(version, h.state)
	a, err := New(fx.cfg, version, fx.deps)
	require.NoError(t, err)
	a.jitter = func() float64 { return 0 }
	return a
}

// TestSelfUpdateFromCentralsOrder: central orders 0.10.1; the agent reports
// method self, downloads and verifies the release, swaps it in and stops
// with ErrRestart. The new binary then confirms on its first push and
// reports ok.
func TestSelfUpdateFromCentralsOrder(t *testing.T) {
	h := newSelfHost(t)
	h.publish("0.10.1", []byte("binary 0.10.1"))
	handler, got := pushRequests(t, agentproto.PushResponse{Upgrade: &agentproto.UpgradeOrder{Version: "0.10.1"}})
	a := newSelfAgent(t, h, handler, "0.10.0")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	require.ErrorIs(t, a.Run(ctx), selfupdate.ErrRestart)
	require.NoError(t, ctx.Err(), "Run stopped by itself")
	require.Equal(t, "binary 0.10.1", h.binary(t))
	require.Equal(t, &agentproto.UpgradeReport{Auto: true, Supported: true, Method: agentproto.UpgradeMethodSelf}, got()[0].Upgrade)

	// The service manager starts the new binary.
	handler2, got2 := pushRequests(t, agentproto.PushResponse{})
	su := h.updater("0.10.1", h.state)
	require.False(t, su.Boot())
	b := newSelfAgent(t, h, handler2, "0.10.1")
	b.deps.SelfUpdate, b.upg.self = su, su
	st := pushState{n: maxBatchResults}
	b.pushCycle(context.Background(), &st)
	b.pushCycle(context.Background(), &st)
	reqs := got2()
	require.Len(t, reqs, 2)
	require.Nil(t, reqs[0].Upgrade.Last, "the first push confirms")
	last := reqs[1].Upgrade.Last
	require.NotNil(t, last)
	require.Equal(t, "0.10.1", last.Version)
	require.Equal(t, "ok", last.State)
	require.NoFileExists(t, h.exe+".previous")
}

// TestSelfUpdateRollsBackWithoutCentral: a new binary that never gets a
// push through is rolled back when its deadline passes, and Run stops for
// the restart into the previous binary.
func TestSelfUpdateRollsBackWithoutCentral(t *testing.T) {
	h := newSelfHost(t)
	h.publish("0.10.1", []byte("binary 0.10.1"))
	h.state = t.TempDir()
	require.NoError(t, h.updater("0.10.0", h.state).Apply(context.Background(), "0.10.1"))
	require.Equal(t, "binary 0.10.1", h.binary(t))

	su := h.updater("0.10.1", h.state)
	su.ConfirmWindow = 300 * time.Millisecond
	require.False(t, su.Boot())
	var pushes atomic.Int32
	a := newSelfAgent(t, h, func(w http.ResponseWriter, r *http.Request) {
		pushes.Add(1)
		http.Error(w, "down", http.StatusServiceUnavailable)
	}, "0.10.1")
	a.deps.SelfUpdate, a.upg.self = su, su
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	require.ErrorIs(t, a.Run(ctx), selfupdate.ErrRestart)
	require.NoError(t, ctx.Err())
	require.Equal(t, "binary 0.10.0", h.binary(t))
	require.Positive(t, pushes.Load())
	o, err := su.LastOutcome()
	require.NoError(t, err)
	require.Equal(t, "rolled_back", o.State)
}

func TestSelfUpdateOrderRefusals(t *testing.T) {
	h := newSelfHost(t)
	h.publish("0.10.0", []byte("binary 0.10.0 again"))
	h.publish("0.9.9", []byte("binary 0.9.9"))
	h.state = t.TempDir()
	u := newUpgrader(true, UpgradePaths{}, "0.10.0", time.Now)
	u.self = h.updater("0.10.0", h.state)
	require.False(t, u.order(agentproto.UpgradeOrder{Version: "0.10.1"}), "not bound to a running agent")
	restarted := make(chan struct{}, 1)
	u.bind(context.Background(), func() { restarted <- struct{}{} })
	for _, v := range []string{"0.10.0", "0.9.9", "0.10.1-rc1", "../../x"} {
		require.False(t, u.order(agentproto.UpgradeOrder{Version: v}), v)
	}
	require.Equal(t, "binary 0.10.0", h.binary(t))

	off := newUpgrader(false, UpgradePaths{}, "0.10.0", time.Now)
	off.self = u.self
	off.bind(context.Background(), func() {})
	require.False(t, off.order(agentproto.UpgradeOrder{Version: "0.10.1"}), "auto_upgrade: false")

	// A release that is not published fails, is reported, and is not
	// retried for an hour.
	require.True(t, u.order(agentproto.UpgradeOrder{Version: "0.10.1"}))
	require.Eventually(t, func() bool { r := u.report(); return r.Last != nil }, 5*time.Second, 10*time.Millisecond)
	r := u.report()
	require.Equal(t, "not_in_repo", r.Last.State)
	require.Equal(t, agentproto.UpgradeMethodSelf, r.Method)
	require.False(t, u.order(agentproto.UpgradeOrder{Version: "0.10.1"}), "the local one hour backoff")
	select {
	case <-restarted:
		t.Fatal("no restart after a failed update")
	default:
	}
}

func TestSelfUpdateReportsWhyNot(t *testing.T) {
	h := newSelfHost(t)
	su := h.updater("0.10.0", t.TempDir())
	su.Key = ""
	u := newUpgrader(true, UpgradePaths{}, "0.10.0", time.Now)
	u.self = su
	require.Equal(t, &agentproto.UpgradeReport{Auto: true, Method: agentproto.UpgradeMethodSelf,
		Reason: "this build has no release key"}, u.report())
	_, ok, method, reason := UpgradeSupport(&Config{}, Deps{SelfUpdate: su})
	require.False(t, ok)
	require.Equal(t, "self", method)
	require.Equal(t, "this build has no release key", reason)

	// A deb install keeps apt even with a self-updater.
	p := debHost(t)
	_, ok, method, _ = UpgradeSupport(&Config{}, Deps{Upgrade: p, SelfUpdate: su})
	require.True(t, ok)
	require.Equal(t, "apt", method)
}

func TestUpgradeURLConfig(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ yaml, want string }{
		{"upgrade_url: https://dl.example.com/agent\n", ""},
		{"upgrade_url: http://dl.example.com/agent\n", "upgrade_url must use https (set allow_insecure_http: true to override)"},
		{"upgrade_url: http://dl.example.com/agent\nallow_insecure_http: true\n", ""},
		{"upgrade_url: https://dl.example.com/agent?x=1\n", "must not have credentials, a query or a fragment"},
	} {
		p := filepath.Join(dir, "agent.yaml")
		require.NoError(t, os.WriteFile(p, []byte("central_url: https://c.example.com\nenrollment_token: t\n"+tc.yaml), 0o600))
		cfg, err := LoadConfig(p)
		if tc.want != "" {
			require.ErrorContains(t, err, tc.want)
			continue
		}
		require.NoError(t, err)
		su := NewSelfUpdater(cfg, "0.10.0", "")
		require.Equal(t, cfg.UpgradeURL, su.BaseURL)
	}
	cfg := &Config{StateDir: dir}
	selfupdate.DefaultBaseURL = "https://built.in/agent"
	t.Cleanup(func() { selfupdate.DefaultBaseURL = "" })
	require.Equal(t, "https://built.in/agent", NewSelfUpdater(cfg, "0.10.0", "").BaseURL)

	// The trial run of a download gets agent.yaml as an absolute path.
	t.Chdir(dir)
	wd, err := os.Getwd()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(wd, "agent.yaml"), NewSelfUpdater(cfg, "0.10.0", "agent.yaml").ConfigPath)
	require.Empty(t, NewSelfUpdater(cfg, "0.10.0", "").ConfigPath)
	// It runs in the agent's working directory, where agent.yaml's
	// relative paths resolve.
	require.Equal(t, wd, NewSelfUpdater(cfg, "0.10.0", "agent.yaml").WorkDir)
}
