package agent

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
	"github.com/stretchr/testify/require"
)

func noSecrets(t *testing.T) secrets.Resolver {
	t.Helper()
	r, err := secrets.NewResolver("")
	require.NoError(t, err)
	return r
}

func build(t *testing.T, spec agentproto.CheckSpec, o *Observer, res secrets.Resolver) check.Checker {
	t.Helper()
	if res == nil {
		res = noSecrets(t)
	}
	if spec.TimeoutMS == 0 {
		spec.TimeoutMS = 3000
	}
	c, err := BuildChecker(spec, o, res, ProbeConfig{})
	require.NoError(t, err)
	return c
}

func TestPM2Checker(t *testing.T) {
	o := &Observer{}
	c := build(t, agentproto.CheckSpec{Name: "h:worker", Kind: "pm2", Target: "worker"}, o, nil)
	run := func() check.Result { return c.Run(context.Background()) }

	o.Update(nil, map[string]discover.PM2App{"worker": {Name: "worker", Instances: 4, Online: 4, Restarts: 6, Statuses: []string{"online"}}})
	r := run()
	require.Equal(t, check.StatusUp, r.Status)
	require.Equal(t, "online · 4 instances", r.Message)

	o.Update(nil, map[string]discover.PM2App{"worker": {Name: "worker", Instances: 4, Online: 4, Restarts: 7}})
	r = run()
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "restarted (7 restarts)", r.Message)

	o.Update(nil, map[string]discover.PM2App{"worker": {Name: "worker", Instances: 4, Online: 3, Restarts: 7}})
	r = run()
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "3/4 instances online", r.Message)

	o.Update(nil, map[string]discover.PM2App{"worker": {Name: "worker", Instances: 4, Online: 0, Restarts: 7, Statuses: []string{"errored"}}})
	r = run()
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "status errored · 7 restarts", r.Message)

	o.Update(nil, nil)
	r = run()
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "pm2 app worker not running", r.Message)
}

func TestPM2FirstRunNeverWarns(t *testing.T) {
	o := &Observer{}
	o.Update(nil, map[string]discover.PM2App{"w": {Name: "w", Instances: 1, Online: 1, Restarts: 50}})
	c := build(t, agentproto.CheckSpec{Kind: "pm2", Target: "w"}, o, nil)
	require.Equal(t, check.StatusUp, c.Run(context.Background()).Status)
}

func TestProcessChecker(t *testing.T) {
	o := &Observer{}
	spec := agentproto.CheckSpec{Name: "h:java:billing", Kind: "java", Target: "billing.jar"}
	c := build(t, spec, o, nil)

	o.Update(map[string][]discover.Process{"java|billing.jar": {{PID: 11}, {PID: 10}}}, nil)
	r := c.Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status)
	require.Equal(t, "running · pid 10, 11", r.Message)

	young := discover.Process{PID: 12, StartedAt: time.Now().Add(-time.Minute)}
	o.Update(map[string][]discover.Process{"java|billing.jar": {young}}, nil)
	r = c.Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status)
	require.Equal(t, "running · pid 12", r.Message)

	o.Update(map[string][]discover.Process{"java|other.jar": {{PID: 1}}}, nil)
	r = c.Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "process not running", r.Message)

	n := build(t, agentproto.CheckSpec{Kind: "node", Target: "/srv/app/current/server.js"}, o, nil)
	require.Equal(t, check.StatusDown, n.Run(context.Background()).Status)
	o.Update(map[string][]discover.Process{"node|/srv/app/current/server.js": {{PID: 7}}}, nil)
	require.Equal(t, "running · pid 7", n.Run(context.Background()).Message)
}

type fakeRunner struct {
	mu  sync.Mutex
	out string
}

func (f *fakeRunner) set(s string) { f.mu.Lock(); f.out = s; f.mu.Unlock() }
func (f *fakeRunner) Run(_ context.Context, cmd discover.Cmd) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cmd.Name != "systemctl" {
		return nil, fmt.Errorf("unexpected command %s", cmd.Name)
	}
	return []byte(f.out), nil
}

func unit(load, active, sub string, restarts int) string {
	return fmt.Sprintf("Id=app.service\nLoadState=%s\nActiveState=%s\nSubState=%s\nNRestarts=%d\n", load, active, sub, restarts)
}

func TestSystemdChecker(t *testing.T) {
	fr := &fakeRunner{}
	o := &Observer{Runner: fr}
	c := build(t, agentproto.CheckSpec{Name: "h:app", Kind: "systemd", Target: "app.service"}, o, nil)
	run := func() check.Result { return c.Run(context.Background()) }

	fr.set(unit("loaded", "active", "running", 0))
	r := run()
	require.Equal(t, check.StatusUp, r.Status)
	require.Equal(t, "active (running)", r.Message)

	fr.set(unit("loaded", "active", "running", 1))
	r = run()
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "restarted (1 restarts)", r.Message)

	fr.set(unit("loaded", "failed", "failed", 1))
	r = run()
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "failed (failed)", r.Message)

	fr.set(unit("loaded", "inactive", "dead", 1))
	r = run()
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "inactive (dead)", r.Message)

	fr.set(unit("not-found", "inactive", "dead", 0))
	r = run()
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "unit not found", r.Message)
}

func healthServer(t *testing.T, code int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestHealthURLAllKinds(t *testing.T) {
	fr := &fakeRunner{}
	fr.set(unit("loaded", "active", "running", 0))
	o := &Observer{Runner: fr}
	o.Update(map[string][]discover.Process{"java|billing.jar": {{PID: 10}}},
		map[string]discover.PM2App{"worker": {Name: "worker", Instances: 4, Online: 4}})

	specs := map[string]agentproto.CheckSpec{
		"java":    {Kind: "java", Target: "billing.jar"},
		"pm2":     {Kind: "pm2", Target: "worker"},
		"systemd": {Kind: "systemd", Target: "app.service"},
	}
	prefix := map[string]string{"java": "running · pid 10", "pm2": "online · 4 instances", "systemd": "active (running)"}

	bad := healthServer(t, 500)
	good := healthServer(t, 200)
	for kind, spec := range specs {
		spec.HealthURL = bad.URL + "/h"
		r := build(t, spec, o, nil).Run(context.Background())
		require.Equal(t, check.StatusDown, r.Status, kind)
		require.True(t, strings.HasPrefix(r.Message, prefix[kind]+" · "), r.Message)
		require.Contains(t, r.Message, "500")
		require.Len(t, r.Steps, 1)

		spec.HealthURL = good.URL + "/h"
		r = build(t, spec, o, nil).Run(context.Background())
		require.Equal(t, check.StatusUp, r.Status, kind)
		require.True(t, strings.HasPrefix(r.Message, prefix[kind]+" · "), r.Message)
		require.Len(t, r.Steps, 1)
	}

	absent := build(t, agentproto.CheckSpec{Kind: "java", Target: "gone.jar", HealthURL: good.URL}, o, nil).Run(context.Background())
	require.Equal(t, check.StatusDown, absent.Status)
	require.True(t, strings.HasPrefix(absent.Message, "process not running · "), absent.Message)

	// health expectations come from Spec.Expect
	r := build(t, agentproto.CheckSpec{Kind: "java", Target: "billing.jar", HealthURL: good.URL,
		Expect: &agentproto.Expect{Status: []string{"204"}}}, o, nil).Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)
	r = build(t, agentproto.CheckSpec{Kind: "java", Target: "billing.jar", HealthURL: good.URL,
		Expect: &agentproto.Expect{Status: []string{"banana"}}}, o, nil).Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "misconfigured: "), r.Message)
}

func TestHTTPAndTCPCheckers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte("hello world"))
	}))
	defer srv.Close()

	r := build(t, agentproto.CheckSpec{Kind: "http", Target: srv.URL + "/x", Expect: &agentproto.Expect{BodyContains: "hello"}}, &Observer{}, nil).Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	r = build(t, agentproto.CheckSpec{Kind: "http", Target: srv.URL + "/x", Expect: &agentproto.Expect{BodyContains: "nope"}}, &Observer{}, nil).Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)
	r = build(t, agentproto.CheckSpec{Kind: "http", Target: srv.URL + "/missing"}, &Observer{}, nil).Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)
	r = build(t, agentproto.CheckSpec{Kind: "http", Target: srv.URL + "/missing", Expect: &agentproto.Expect{Status: []string{"404"}}}, &Observer{}, nil).Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	r = build(t, agentproto.CheckSpec{Kind: "tcp", Target: ln.Addr().String()}, &Observer{}, nil).Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	addr := ln.Addr().String()
	ln.Close()
	r = build(t, agentproto.CheckSpec{Kind: "tcp", Target: addr}, &Observer{}, nil).Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)

	_, err = BuildChecker(agentproto.CheckSpec{Kind: "tcp", Target: "nohostport"}, &Observer{}, noSecrets(t), ProbeConfig{})
	require.Error(t, err)
	_, err = BuildChecker(agentproto.CheckSpec{Kind: "bogus", Target: "x"}, &Observer{}, noSecrets(t), ProbeConfig{})
	require.Error(t, err)
}

func TestLocalSecretInHealthURL(t *testing.T) {
	const token = "s3cr3t-token-value"
	var got string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = r.URL.Query().Get("token")
		mu.Unlock()
		w.WriteHeader(500)
		_, _ = w.Write([]byte("bad token " + token))
	}))
	defer srv.Close()

	file := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(file, []byte("t: "+token+"\n"), 0o600))
	res, err := secrets.NewResolver(file)
	require.NoError(t, err)

	spec := agentproto.CheckSpec{Kind: "http", Target: srv.URL + "/h?token=${secret:t}", TimeoutMS: 3000}
	r := build(t, spec, &Observer{}, res).Run(context.Background())
	mu.Lock()
	require.Equal(t, token, got)
	mu.Unlock()
	require.Equal(t, check.StatusDown, r.Status)
	require.NotContains(t, r.Message, token)
	require.NotEmpty(t, r.Steps)
	for _, s := range r.Steps {
		require.NotContains(t, s.URL, token)
		require.NotContains(t, s.Message, token)
		require.NotContains(t, s.Body, token)
	}

	// same for a health URL on a process check
	o := &Observer{}
	o.Update(map[string][]discover.Process{"java|a.jar": {{PID: 1}}}, nil)
	r = build(t, agentproto.CheckSpec{Kind: "java", Target: "a.jar", HealthURL: srv.URL + "/h?token=${secret:t}"}, o, res).Run(context.Background())
	require.NotContains(t, r.Message, token)

	// missing secret
	spec.Target = srv.URL + "/h?token=${secret:nope}"
	r = build(t, spec, &Observer{}, res).Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, `misconfigured: secret "nope" not found`, r.Message)
	r = build(t, agentproto.CheckSpec{Kind: "java", Target: "a.jar", HealthURL: "http://x/${secret:t2}"}, o, res).Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, `misconfigured: secret "t2" not found`, r.Message)
}

// F9: systemctl show answers with the unit's real Id; a target without
// ".service", or an alias, is the one unit it returns.
func TestSystemdCheckerAliases(t *testing.T) {
	for target, id := range map[string]string{"nginx": "nginx.service", "sshd.service": "ssh.service"} {
		fr := &fakeRunner{}
		fr.set(fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=active\nSubState=running\nNRestarts=0\n", id))
		r := build(t, agentproto.CheckSpec{Kind: "systemd", Target: target}, &Observer{Runner: fr}, nil).Run(context.Background())
		require.Equal(t, check.StatusUp, r.Status, "%s: %s", target, r.Message)
	}
}

// F31/NB-2: transitional states. A crash loop (auto-restart) stays Down.
func TestSystemdTransitionalStates(t *testing.T) {
	cases := []struct {
		active, sub string
		want        check.Status
		msg         string
	}{
		{"reloading", "reload", check.StatusUp, "reloading (reload)"},
		{"activating", "start-pre", check.StatusWarning, "activating (start-pre)"},
		{"activating", "start", check.StatusWarning, "activating (start)"},
		{"activating", "auto-restart", check.StatusDown, "activating (auto-restart)"},
		{"activating", "auto-restart-queued", check.StatusDown, "activating (auto-restart-queued)"},
		{"activating", "mounting", check.StatusWarning, "activating (mounting)"},
		{"deactivating", "stop-sigterm", check.StatusDown, "deactivating (stop-sigterm)"},
	}
	for _, c := range cases {
		fr := &fakeRunner{}
		fr.set(unit("loaded", c.active, c.sub, 0))
		r := build(t, agentproto.CheckSpec{Kind: "systemd", Target: "app.service"}, &Observer{Runner: fr}, nil).Run(context.Background())
		require.Equal(t, c.want, r.Status, c.active)
		require.Equal(t, c.msg, r.Message)
	}
}

func TestNewGetCertWarnDays(t *testing.T) {
	f, err := newGet("https://127.0.0.1:1/", nil, time.Second, 9, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 9, f.CertWarnDays())
	f, err = newGet("https://127.0.0.1:1/", nil, time.Second, 0, nil, nil)
	require.NoError(t, err)
	require.Equal(t, config.DefaultCertWarnDays, f.CertWarnDays())
}

// pm2App is a one-instance online app with the given restart count.
func pm2App(restarts int) map[string]discover.PM2App {
	return map[string]discover.PM2App{"w": {Name: "w", Instances: 1, Online: 1, Restarts: restarts, Statuses: []string{"online"}}}
}

// An app that keeps restarting is online at almost every look. The check
// must say so for as long as the loop lasts, not for one run per restart:
// one warning result between up results never reaches fail_threshold.
func TestPM2CrashLoop(t *testing.T) {
	now := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	o := &Observer{Now: func() time.Time { return now }}
	c := build(t, agentproto.CheckSpec{Kind: "pm2", Target: "w"}, o, nil)
	step := func(d time.Duration, restarts int) check.Result {
		now = now.Add(d)
		o.Update(nil, pm2App(restarts))
		return c.Run(context.Background())
	}

	require.Equal(t, check.StatusUp, step(0, 10).Status, "baseline")
	r := step(time.Minute, 11)
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "restarted (11 restarts)", r.Message, "one restart is not a loop")
	require.Equal(t, check.StatusUp, step(30*time.Second, 11).Status)
	step(time.Minute, 12)
	r = step(time.Minute, 13)
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "crash loop: 3 restarts in the last 10m (online now)", r.Message)

	// It stays a warning between restarts, so it can reach fail_threshold.
	r = step(30*time.Second, 13)
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "crash loop: 3 restarts in the last 10m (online now)", r.Message)

	// It keeps going: six restarts seen inside the window is an outage.
	step(time.Minute, 14)
	step(time.Minute, 15)
	r = step(time.Minute, 17)
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "crash loop: 7 restarts in the last 10m (online now)", r.Message)

	// Quiet for longer than the window: the loop is over.
	r = step(11*time.Minute, 17)
	require.Equal(t, check.StatusUp, r.Status)
}

// A deploy restarts every instance at once: many restarts, one event.
func TestPM2DeployIsNotACrashLoop(t *testing.T) {
	now := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	o := &Observer{Now: func() time.Time { return now }}
	c := build(t, agentproto.CheckSpec{Kind: "pm2", Target: "w"}, o, nil)
	o.Update(nil, pm2App(0))
	require.Equal(t, check.StatusUp, c.Run(context.Background()).Status)

	now = now.Add(time.Minute)
	o.Update(nil, pm2App(8))
	r := c.Run(context.Background())
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "restarted (8 restarts)", r.Message)
	now = now.Add(30 * time.Second)
	require.Equal(t, check.StatusUp, c.Run(context.Background()).Status)
}

func TestSystemdCrashLoop(t *testing.T) {
	now := time.Date(2026, 11, 12, 10, 0, 0, 0, time.UTC)
	fr := &fakeRunner{}
	o := &Observer{Runner: fr, Now: func() time.Time { return now }}
	c := build(t, agentproto.CheckSpec{Kind: "systemd", Target: "app.service"}, o, nil)
	step := func(restarts int) check.Result {
		now = now.Add(time.Minute)
		fr.set(unit("loaded", "active", "running", restarts))
		return c.Run(context.Background())
	}
	require.Equal(t, check.StatusUp, step(0).Status)
	step(1)
	step(2)
	r := step(3)
	require.Equal(t, check.StatusWarning, r.Status)
	require.Equal(t, "crash loop: 3 restarts in the last 10m (active (running) now)", r.Message)
	step(4)
	step(5)
	r = step(6)
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "crash loop: 6 restarts in the last 10m (active (running) now)", r.Message)
}
