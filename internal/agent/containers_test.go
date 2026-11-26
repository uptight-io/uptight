package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agent/discover/dockertest"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// enableContainers turns containers on for the test on any OS, with a
// short engine timeout.
func enableContainers(t *testing.T, timeout time.Duration) {
	t.Helper()
	prevS, prevT := containersSupported, engineTimeout
	containersSupported, engineTimeout = true, timeout
	t.Cleanup(func() { containersSupported, engineTimeout = prevS, prevT })
}

// existsTrust qualifies any socket that exists: the fake engine's is owned
// by the test's user.
func existsTrust(path string) error {
	_, err := os.Lstat(path)
	return err
}

type ctrHarness struct {
	t   *testing.T
	eng *dockertest.Engine
	clk *clock
	w   *containerWatch
}

func newCtrHarness(t *testing.T, mode ContainersEnabled) *ctrHarness {
	t.Helper()
	enableContainers(t, time.Second)
	clk := &clock{t: t0}
	eng := dockertest.New(t, "1.54", "29.5.2", clk.now)
	h := &ctrHarness{t: t, eng: eng, clk: clk}
	h.w = h.watch(mode, eng.Socket, existsTrust)
	return h
}

func (h *ctrHarness) watch(mode ContainersEnabled, socket string, trust func(string) error) *containerWatch {
	return newContainerWatch(SubsystemEnv{
		Config: &Config{LongRunning: config.Duration{Duration: 5 * time.Minute}, Containers: ContainersConfig{Enabled: mode}},
		Deps:   Deps{Now: h.clk.now, DockerSocket: socket, SocketTrust: trust},
	})
}

// step advances the clock and runs one pass.
func (h *ctrHarness) step(d time.Duration) {
	h.clk.add(d)
	h.w.pass(context.Background())
}

func (h *ctrHarness) run(c check.Checker) check.Result { return c.Run(context.Background()) }

func (h *ctrHarness) checker(kind, target string, removed check.Status) check.Checker {
	spec := agentproto.CheckSpec{Name: "app-01:" + kind + ":" + target, Kind: kind, Target: target}
	if removed != check.StatusUnknown {
		spec.Container = &agentproto.ContainerSpec{RemovedLevel: removed}
	}
	c, ok := h.w.Checker(spec)
	require.True(h.t, ok)
	return c
}

func (h *ctrHarness) items() map[string]agentproto.InventoryItem {
	out := map[string]agentproto.InventoryItem{}
	for _, it := range h.w.Inventory() {
		out[it.Kind+"|"+it.Identity] = it
	}
	return out
}

func (h *ctrHarness) hash() string { return agentproto.InventoryHash(h.w.Inventory()) }

// composeCtr is a running compose container started two days ago.
func composeCtr(seed, project, service string, n int, mods ...func(*dockertest.Container)) dockertest.Container {
	c := dockertest.Container{
		ID: dockertest.ID(seed), Name: fmt.Sprintf("%s-%s-%d", project, service, n), Image: "nginx:1.25.4",
		Labels: map[string]string{"com.docker.compose.project": project, "com.docker.compose.service": service,
			"com.docker.compose.container-number": fmt.Sprint(n)},
		State: "running", RestartPolicy: "unless-stopped",
		Created: t0.Add(-48 * time.Hour), StartedAt: t0.Add(-48 * time.Hour),
		Env: []string{"PATH=/usr/bin"}, Cmd: []string{"nginx", "-g", "daemon off;"},
	}
	for _, m := range mods {
		m(&c)
	}
	return c
}

func TestContainersFixtures(t *testing.T) {
	for _, v := range []struct{ dir, api, version string }{
		{"v24", "1.43", "24.0.9"}, {"v27", "1.47", "27.5.1"}, {"v29", "1.54", "29.5.2"},
	} {
		t.Run(v.dir, func(t *testing.T) {
			logs := captureLogs(t)
			enableContainers(t, time.Second)
			eng := dockertest.NewFixture(t, filepath.Join("discover", "testdata", "docker", v.dir))
			h := &ctrHarness{t: t, eng: eng, clk: &clock{t: time.Date(2026, 11, 26, 21, 0, 0, 0, time.UTC)}}
			h.w = h.watch(ContainersAuto, eng.Socket, existsTrust)
			h.w.Prime(context.Background())

			items := h.items()
			require.Len(t, items, 4, "the runtime and three containers; the --rm one is builtin")
			rt := items["container-runtime|docker"]
			require.Equal(t, agentproto.ContainerStateRunning, rt.State)
			require.Equal(t, "Docker Engine "+v.version, rt.Description)
			require.Equal(t, &agentproto.ContainerItem{Runtime: "docker", Version: v.version, APIVersion: v.api, Socket: eng.Socket}, rt.Container)

			web := items["container|shop/web"]
			require.Equal(t, agentproto.ContainerStateRunning, web.State)
			require.Equal(t, &agentproto.ContainerItem{Runtime: "docker", Image: "debian:12", Project: "shop", Service: "web",
				Replicas: []agentproto.ContainerReplica{{Name: "uptight-c1fx-web", RestartPolicy: "unless-stopped"}}}, web.Container)
			api := items["container|billing/api"]
			require.Equal(t, "true", api.Container.Watch)
			require.True(t, api.Container.RunsUntilStopped())
			exit := items["container|uptight-c1fx-exit"]
			require.Equal(t, agentproto.ContainerStateStopped, exit.State)
			require.False(t, exit.Container.RunsUntilStopped())

			var req agentproto.PushRequest
			h.w.Contribute(&req)
			require.Equal(t, map[string]int{agentproto.BuiltinContainerAutoRemove: 1}, req.BuiltinCounts)

			r := h.run(h.checker("container", "shop/web", 0))
			require.Equal(t, check.StatusUp, r.Status, r.Message)
			require.Contains(t, r.Message, "running 1/1 · healthy · debian:12")
			r = h.run(h.checker("container", "billing/api", check.StatusDown))
			require.Equal(t, check.StatusDown, r.Status)
			require.Equal(t, "failing-check", r.Container.HealthOutput)
			r = h.run(h.checker("container", "uptight-c1fx-exit", 0))
			require.Equal(t, check.StatusDown, r.Status)
			require.Contains(t, r.Message, "exited (code 3)")
			r = h.run(h.checker("container-runtime", "docker", 0))
			require.Equal(t, check.StatusUp, r.Status)
			require.Equal(t, fmt.Sprintf("docker %s · API %s · 3 containers, 2 running", v.version, v.api), r.Message)

			// The fixture's secrets: Env DB_PASSWORD and a basicauth label.
			raw, err := os.ReadFile(filepath.Join("discover", "testdata", "docker", v.dir, "inspect_web.json"))
			require.NoError(t, err)
			require.Contains(t, string(raw), "hunter2-supersecret-pw")
			require.Contains(t, string(raw), "Xb0Qn0SecretHashValue")
			out, err := json.Marshal([]any{h.w.Inventory(), req, r, h.w.Summary()})
			require.NoError(t, err)
			for _, secret := range []string{"hunter2", "Xb0Qn0SecretHashValue", "basicauth", "DB_PASSWORD"} {
				require.NotContains(t, string(out), secret)
				require.NotContains(t, logs.String(), secret)
			}
		})
	}
}

// TestContainersSecretsNeverLeave: Env, Cmd, mounts and labels outside the
// allowlist reach neither the inventory, a push, a result nor a log; the
// health output is redacted.
func TestContainersSecretsNeverLeave(t *testing.T) {
	logs := captureLogs(t)
	h := newCtrHarness(t, ContainersAuto)
	h.eng.Add(composeCtr("db", "shop", "db", 1, func(c *dockertest.Container) {
		c.Env = []string{"DB_PASSWORD=hunter2-pw", "AWS_SECRET_ACCESS_KEY=AKIASECRET"}
		c.Cmd = []string{"postgres", "--password=hunter2-pw"}
		c.Labels["traefik.http.middlewares.auth.basicauth.users"] = "admin:$apr1$hunter2hash"
		c.Health, c.HealthOutput = "unhealthy", "connect postgres://app:hunter2-pw@db:5432 failed: password=hunter2-pw"
	}))
	h.step(0)
	r := h.run(h.checker("container", "shop/db", 0))
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "connect postgres://[redacted]@db:5432 failed: password=[redacted]", r.Container.HealthOutput)
	var req agentproto.PushRequest
	h.w.Contribute(&req)
	req.Inventory = h.w.Inventory()
	req.Results = []agentproto.ResultMsg{{Check: "x", Status: r.Status, Message: r.Message, Container: r.Container}}
	out, err := json.Marshal(req)
	require.NoError(t, err)
	for _, secret := range []string{"hunter2", "AKIASECRET", "apr1", "/srv/secret", "postgres --password"} {
		require.NotContains(t, string(out), secret)
		require.NotContains(t, logs.String(), secret)
		require.NotContains(t, fmt.Sprintf("%+v", h.w.snapshot()), secret)
	}
}

func TestContainersInventoryHashStable(t *testing.T) {
	h := newCtrHarness(t, ContainersAuto)
	web1 := composeCtr("web1", "shop", "web", 1)
	web2 := composeCtr("web2", "shop", "web", 2)
	h.eng.Add(web1, web2)
	h.step(0)
	h0 := h.hash()
	require.Contains(t, h.items(), "container|shop/web")
	check := h.checker("container", "shop/web", 0)
	require.Equal(t, "running 2/2 · nginx:1.25.4 · up 2d", h.run(check).Message)

	// 100 short CI containers come and go: none lives long enough.
	for batch := range 2 {
		var ids []string
		for i := range 100 {
			c := dockertest.Container{ID: dockertest.ID(fmt.Sprintf("ci-%d-%d", batch, i)), Name: fmt.Sprintf("ci-job-%d-%d", batch, i),
				Image: "golang:1.27", State: "running", Created: h.clk.now(), StartedAt: h.clk.now()}
			h.eng.Add(c)
			ids = append(ids, c.ID)
		}
		h.step(10 * time.Second)
		require.Equal(t, h0, h.hash())
		h.step(30 * time.Second)
		h.eng.Remove(ids...)
		h.step(10 * time.Second)
		require.Equal(t, h0, h.hash())
	}

	// A crash loop changes nothing in the inventory.
	for i := 1; i <= 3; i++ {
		h.eng.Update(web1.ID, func(c *dockertest.Container) { c.RestartCount, c.StartedAt = i, h.clk.now() })
		h.step(time.Minute)
		require.Equal(t, h0, h.hash())
	}

	// A compose recreate: the old containers go, then new ones come.
	h.eng.Remove(web1.ID, web2.ID)
	h.step(10 * time.Second)
	require.Equal(t, h0, h.hash(), "held through removedGrace")
	require.True(t, isSilent(h.run(check)), "a recreate in progress sends nothing")
	h.eng.Add(composeCtr("web1b", "shop", "web", 1, func(c *dockertest.Container) { c.Created, c.StartedAt = h.clk.now(), h.clk.now() }),
		composeCtr("web2b", "shop", "web", 2, func(c *dockertest.Container) { c.Created, c.StartedAt = h.clk.now(), h.clk.now() }))
	h.step(10 * time.Second)
	require.Equal(t, h0, h.hash(), "a recreate of the same image keeps the hash")
	r := h.run(check)
	require.Equal(t, agentproto.ContainerStateRunning, h.items()["container|shop/web"].State)
	require.Contains(t, r.Message, "recreated: nginx:1.25.4")
}

func TestContainersBuiltinNeverInventoried(t *testing.T) {
	h := newCtrHarness(t, ContainersAuto)
	self := dockertest.ID("self")
	proc := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(proc, "self"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(proc, "self", "cgroup"), []byte("12:pids:/docker/"+self+"\n"), 0o644))
	h.w.procRoot = proc
	plain := func(seed, name string, labels map[string]string, mods ...func(*dockertest.Container)) dockertest.Container {
		c := dockertest.Container{ID: dockertest.ID(seed), Name: name, Image: "alpine:3", Labels: labels, State: "running",
			Created: t0.Add(-time.Hour), StartedAt: t0.Add(-time.Hour)}
		for _, m := range mods {
			m(&c)
		}
		return c
	}
	h.eng.Add(
		plain("k8s", "k8s_app_pod", map[string]string{"io.kubernetes.pod.name": "p", "io.kubernetes.pod.namespace": "default"}),
		plain("swarm", "web.1.x", map[string]string{"com.docker.swarm.task.id": "t1"}),
		plain("oneoff", "shop-web-run-1", map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web",
			"com.docker.compose.oneoff": "True"}),
		plain("gitlab", "runner-x", map[string]string{"com.gitlab.gitlab-runner.job.id": "9"}),
		plain("tc", "pg-tc", map[string]string{"org.testcontainers": "true"}),
		plain("dev", "vsc-x", map[string]string{"devcontainer.local_folder": "/src"}),
		plain("gen", "focused_turing", nil),
		plain("rm", "scratch", nil, func(c *dockertest.Container) { c.AutoRemove = true }),
		plain("self", "uptight-agent", nil, func(c *dockertest.Container) { c.ID = self }),
		plain("keep", "billing", nil, func(c *dockertest.Container) { c.RestartPolicy = "always" }),
	)
	h.step(0)
	require.Equal(t, []string{"container-runtime|docker", "container|billing"}, sortedKeys(h.items()))
	var req agentproto.PushRequest
	h.w.Contribute(&req)
	require.Equal(t, map[string]int{
		agentproto.BuiltinContainerKubernetes: 1, agentproto.BuiltinContainerSwarm: 1, agentproto.BuiltinContainerOneOff: 1,
		agentproto.BuiltinContainerCI: 2, agentproto.BuiltinContainerDevcontainer: 1, agentproto.BuiltinContainerGenerated: 1,
		agentproto.BuiltinContainerAutoRemove: 1, agentproto.BuiltinContainerSelf: 1,
	}, req.BuiltinCounts)
	// Only the plain container and the --rm one (told by its inspect) are
	// inspected; the rest are classified from the listing alone.
	var inspected []string
	for _, r := range h.eng.Requests() {
		if strings.HasSuffix(r, "/json") && !strings.HasSuffix(r, "containers/json") {
			inspected = append(inspected, r)
		}
	}
	require.ElementsMatch(t, []string{"GET /v1.54/containers/" + dockertest.ID("keep") + "/json",
		"GET /v1.54/containers/" + dockertest.ID("rm") + "/json"}, inspected)
	// A later listing does not inspect the --rm container again.
	h.step(time.Minute)
	for _, r := range h.eng.Requests() {
		require.NotContains(t, r, dockertest.ID("rm"))
	}
	require.Contains(t, h.w.Summary()[0], "not inventoried: auto-remove 1, ci 2, devcontainer 1, generated-name 1, kubernetes 1, one-off 1, self 1, swarm 1")
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

func TestContainersInspectCache(t *testing.T) {
	h := newCtrHarness(t, ContainersAuto)
	c := composeCtr("web1", "shop", "web", 1)
	h.eng.Add(c)
	inspects := func() int {
		n := 0
		for _, r := range h.eng.Requests() {
			if strings.Contains(r, c.ID) {
				n++
			}
		}
		return n
	}
	h.step(0)
	require.Equal(t, 1, inspects())
	h.step(10 * time.Second)
	require.Equal(t, 0, inspects(), "unchanged: the cache answers")
	h.eng.Update(c.ID, func(c *dockertest.Container) { c.Health = "unhealthy" })
	h.step(10 * time.Second)
	require.Equal(t, 1, inspects(), "health changed")
	h.step(10 * time.Second)
	require.Equal(t, 0, inspects())
	h.eng.Update(c.ID, func(c *dockertest.Container) { c.RestartCount, c.StartedAt = 1, h.clk.now() })
	h.step(5 * time.Second)
	require.Equal(t, 1, inspects(), "it started since its inspect")
	h.step(time.Minute)
	require.Equal(t, 1, inspects(), "the inspect is refreshed at least every minute")
	// A running container that stopped leaves the running listing: it is
	// inspected by ID, and shows exited at once.
	h.eng.Update(c.ID, func(c *dockertest.Container) { c.State, c.ExitCode, c.FinishedAt = "exited", 2, h.clk.now() })
	h.step(10 * time.Second)
	require.Equal(t, 1, inspects())
	r := h.run(h.checker("container", "shop/web", 0))
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "exited (code 2)")
}

// TestContainersDaemonDown: while the engine cannot be used the runtime
// check is down, naming the socket, the container checks send nothing,
// and the inventory keeps the containers.
func TestContainersDaemonDown(t *testing.T) {
	logs := captureLogs(t)
	h := newCtrHarness(t, ContainersAuto)
	h.eng.Add(composeCtr("web1", "shop", "web", 1))
	h.step(0)
	rt, web := h.checker("container-runtime", "docker", 0), h.checker("container", "shop/web", 0)
	require.Equal(t, check.StatusUp, h.run(rt).Status)
	require.Equal(t, check.StatusUp, h.run(web).Status)
	h0 := h.items()

	for _, tc := range []struct {
		name   string
		break_ func()
		fix    func()
		want   string
	}{
		{"refused", h.eng.Refuse, h.eng.Restart, "docker daemon unreachable at " + h.eng.Socket + ": connection refused"},
		{"timeout", func() { h.eng.Hang(true) }, func() { h.eng.Hang(false) },
			"docker daemon unreachable at " + h.eng.Socket + ": timeout"},
		{"error status", func() { h.eng.Fail(500, "boom") }, func() { h.eng.Fail(0, "") },
			"docker daemon unreachable at " + h.eng.Socket + ": HTTP 500"},
		{"permission", func() {
			h.w.closeClient() // a connection already open stays usable
			require.NoError(t, os.Chmod(h.eng.Socket, 0))
		},
			func() { require.NoError(t, os.Chmod(h.eng.Socket, 0o660)) },
			"docker daemon unreachable at " + h.eng.Socket + ": permission denied"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "permission" && os.Geteuid() == 0 {
				t.Skip("root ignores the socket's mode")
			}
			tc.break_()
			h.step(10 * time.Second)
			r := h.run(rt)
			require.Equal(t, check.StatusDown, r.Status)
			require.True(t, strings.HasPrefix(r.Message, tc.want+" (since "), r.Message)
			require.True(t, isSilent(h.run(web)), "no container result while the daemon is down")
			items := h.items()
			require.Equal(t, h0["container|shop/web"], items["container|shop/web"], "the inventory keeps the containers")
			require.Equal(t, agentproto.ContainerStateStopped, items["container-runtime|docker"].State)

			tc.fix()
			h.step(10 * time.Second)
			require.Equal(t, check.StatusUp, h.run(rt).Status)
			require.Equal(t, check.StatusUp, h.run(web).Status)
			require.Equal(t, h0, h.items())
		})
	}
	require.Contains(t, logs.String(), "docker daemon reachable again")

	// A socket that disappears after it was found: the runtime is down.
	h.eng.Close()
	h.step(10 * time.Second)
	require.Equal(t, "no Docker socket at "+h.eng.Socket, strings.SplitN(h.run(rt).Message, " (since", 2)[0])
	require.True(t, isSilent(h.run(web)))

	// A stale cache (the loop stopped) silences the containers too.
	h2 := newCtrHarness(t, ContainersAuto)
	h2.eng.Add(composeCtr("web1", "shop", "web", 1))
	h2.step(0)
	h2.clk.add(time.Minute)
	web2 := h2.checker("container", "shop/web", 0)
	require.True(t, isSilent(h2.run(web2)))
	require.Contains(t, h2.run(h2.checker("container-runtime", "docker", 0)).Message, "no answer from the docker daemon")
}

// TestContainersDaemonDownSendsNoResults goes through the agent: a silent
// result is never buffered, so central never gets one.
func TestContainersDaemonDownSendsNoResults(t *testing.T) {
	captureLogs(t)
	enableContainers(t, time.Second)
	clk := &clock{t: t0}
	eng := dockertest.New(t, "1.54", "29.5.2", clk.now)
	eng.Add(composeCtr("web1", "shop", "web", 1))
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.Now = clk.now
	fx.deps.DockerSocket, fx.deps.SocketTrust = eng.Socket, existsTrust
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	for _, s := range a.subs {
		s.Prime(context.Background())
	}
	spec := agentproto.CheckSpec{Name: "web-1:container:shop-web", Kind: "container", Target: "shop/web"}
	c, err := BuildChecker(spec, a.obs, a.res, a.cfg.Probes)
	require.NoError(t, err)
	a.handleResult(spec.Name, c.Run(context.Background()))
	require.Equal(t, 1, a.buf.Len())

	eng.Refuse()
	clk.add(10 * time.Second)
	for _, s := range a.subs {
		s.Prime(context.Background())
	}
	a.handleResult(spec.Name, c.Run(context.Background()))
	require.Equal(t, 1, a.buf.Len(), "a container check sends nothing while the daemon is down")
	rt, err := BuildChecker(agentproto.CheckSpec{Name: "web-1:docker-daemon", Kind: "container-runtime", Target: "docker"},
		a.obs, a.res, a.cfg.Probes)
	require.NoError(t, err)
	a.handleResult("web-1:docker-daemon", rt.Run(context.Background()))
	msgs, _, err := a.buf.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, msgs, 2)
	require.Equal(t, check.StatusDown, msgs[1].Status)
	require.Equal(t, "container-runtime", msgs[1].Container.Kind)
}

// TestContainersHungSocketLeavesProcessChecksFresh: a socket that never
// answers holds up only the containers loop.
func TestContainersHungSocketLeavesProcessChecksFresh(t *testing.T) {
	captureLogs(t)
	enableContainers(t, 2*time.Second)
	eng := dockertest.New(t, "1.54", "29.5.2", nil)
	eng.Hang(true)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.DockerSocket, fx.deps.SocketTrust = eng.Socket, existsTrust
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	w := a.subs[0].(*containerWatch)

	passDone := make(chan struct{})
	start := time.Now()
	go func() {
		w.pass(context.Background())
		close(passDone)
	}()
	time.Sleep(100 * time.Millisecond) // the pass is waiting on the socket
	java, err := BuildChecker(agentproto.CheckSpec{Name: "web-1:java:billing", Kind: "java", Target: "billing-svc"}, a.obs, a.res, a.cfg.Probes)
	require.NoError(t, err)
	for range 3 {
		_, ok := a.observe(context.Background())
		require.True(t, ok)
		r := java.Run(context.Background())
		require.NotEqual(t, check.StatusUnknown, r.Status, r.Message)
		require.NotContains(t, r.Message, "stale")
	}
	require.Less(t, time.Since(start), time.Second, "observe never waits on the docker socket")
	select {
	case <-passDone:
		t.Fatal("the pass should still be waiting on the hung socket")
	default:
	}
	<-passDone
	r := runtimeResult(w.snapshot(), eng.Socket, time.Now())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "timeout")
}

func TestContainersEnabledModes(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "docker.sock")

	t.Run("auto without a socket", func(t *testing.T) {
		h := newCtrHarness(t, ContainersAuto)
		h.w = h.watch(ContainersAuto, missing, qualifyDockerSocket)
		h.step(0)
		require.Empty(t, h.w.Inventory())
		require.Equal(t, []string{"Runtimes: none (no Docker socket at " + missing + ")"}, h.w.Summary())
		require.True(t, isSilent(h.run(h.checker("container", "shop/web", 0))))
		r := h.run(h.checker("container-runtime", "docker", 0))
		require.Equal(t, check.StatusDown, r.Status)
		require.Equal(t, "no Docker socket at "+missing, r.Message)
	})
	t.Run("true without a socket", func(t *testing.T) {
		logs := captureLogs(t)
		h := newCtrHarness(t, ContainersOn)
		h.w = h.watch(ContainersOn, missing, qualifyDockerSocket)
		h.step(0)
		items := h.items()
		require.Len(t, items, 1)
		require.Equal(t, agentproto.ContainerStateStopped, items["container-runtime|docker"].State)
		require.Contains(t, logs.String(), "no Docker socket at "+missing)
	})
	t.Run("false", func(t *testing.T) {
		h := newCtrHarness(t, ContainersOff)
		h.eng.Add(composeCtr("web1", "shop", "web", 1))
		h.step(0)
		// The runtime alone, disabled: central retires the container checks.
		require.Equal(t, []agentproto.InventoryItem{{Kind: "container-runtime", Identity: "docker", Display: "Docker",
			State: agentproto.ContainerStateDisabled, Description: "Docker Engine (containers.enabled: false)",
			Container: &agentproto.ContainerItem{Runtime: "docker", Socket: h.eng.Socket}}}, h.w.Inventory())
		require.Empty(t, h.eng.Requests(), "containers off: the socket is never connected to")
		r := h.run(h.checker("container", "shop/web", 0))
		require.Equal(t, check.StatusUnknown, r.Status)
		require.Contains(t, r.Message, "containers.enabled: false")
		require.Equal(t, []string{"Runtimes: none (containers.enabled: false)"}, h.w.Summary())

		// Without an engine on the host, nothing at all.
		h.w = h.watch(ContainersOff, missing, qualifyDockerSocket)
		h.step(0)
		require.Empty(t, h.w.Inventory())
	})
	t.Run("unsupported system", func(t *testing.T) {
		h := newCtrHarness(t, ContainersOn)
		containersSupported = false
		h.w = h.watch(ContainersOn, h.eng.Socket, existsTrust)
		h.step(0)
		require.Empty(t, h.w.Inventory())
		require.Empty(t, h.eng.Requests())
		r := h.run(h.checker("container-runtime", "docker", 0))
		require.Equal(t, check.StatusUnknown, r.Status)
		require.Equal(t, "containers are watched on Linux only", r.Message)
		require.Equal(t, []string{"Runtimes: none (containers are watched on Linux only)"}, h.w.Summary())
	})
}

// TestContainersUnqualifiedSocketIgnored: a socket owned by another user
// (the test's, uid 1000 on a CI box) is never connected to.
func TestContainersUnqualifiedSocketIgnored(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the fake socket is root's when the tests run as root")
	}
	h := newCtrHarness(t, ContainersAuto)
	h.w = h.watch(ContainersAuto, h.eng.Socket, qualifyDockerSocket)
	h.step(0)
	require.Empty(t, h.w.Inventory())
	require.Empty(t, h.eng.Requests())
	require.Equal(t, []string{fmt.Sprintf("Runtimes: none (Docker socket %s refused: owned by uid %d, not root)", h.eng.Socket, os.Geteuid())},
		h.w.Summary())
}

func TestContainersLongRunning(t *testing.T) {
	h := newCtrHarness(t, ContainersAuto)
	fresh := composeCtr("new1", "shop", "api", 1, func(c *dockertest.Container) { c.Created, c.StartedAt = t0, t0 })
	h.eng.Add(fresh)
	h.step(0)
	require.NotContains(t, h.items(), "container|shop/api", "first seen just now")
	r := h.run(h.checker("container", "shop/api", 0))
	require.Equal(t, check.StatusUp, r.Status, "an agent check can target it already")
	h.step(4 * time.Minute)
	require.NotContains(t, h.items(), "container|shop/api")
	// Recreated before it is long-running: its first-seen time stays.
	h.eng.Remove(fresh.ID)
	h.eng.Add(composeCtr("new2", "shop", "api", 1, func(c *dockertest.Container) { c.Created, c.StartedAt = h.clk.now(), h.clk.now() }))
	h.step(time.Minute)
	require.Contains(t, h.items(), "container|shop/api")

	// An agent restart: containers long there are items at once.
	w := h.watch(ContainersAuto, h.eng.Socket, existsTrust)
	h.eng.Add(composeCtr("old", "shop", "web", 1))
	w.pass(context.Background())
	require.True(t, hasItem(w.Inventory(), "container", "shop/web"))
	require.False(t, hasItem(w.Inventory(), "container", "shop/api"), "created a minute ago")
}

func TestContainersRemoved(t *testing.T) {
	h := newCtrHarness(t, ContainersAuto)
	c := composeCtr("web1", "shop", "web", 1)
	h.eng.Add(c)
	h.step(0)
	byDefault, chosen := h.checker("container", "shop/web", 0), h.checker("container", "shop/web", check.StatusDown)
	h.run(byDefault)
	h.run(chosen)
	h.eng.Remove(c.ID)
	h.step(10 * time.Second)
	require.True(t, isSilent(h.run(byDefault)), "within removedGrace")
	require.True(t, hasItem(h.w.Inventory(), "container", "shop/web"))
	h.step(30 * time.Second)
	r := h.run(byDefault)
	require.Equal(t, check.StatusWarning, r.Status)
	require.True(t, r.Container.Removed)
	require.Equal(t, check.StatusDown, h.run(chosen).Status)
	require.False(t, hasItem(h.w.Inventory(), "container", "shop/web"), "central keeps the check of a missing item")
	// An identity the agent never saw is removed too.
	require.Equal(t, check.StatusWarning, h.run(h.checker("container", "never/seen", 0)).Status)
}

// TestContainersDockerdRestart: a dockerd restart (live-restore off)
// starts every container again with the same ID. With the outage seen it
// is not counted, even when the engine bumps RestartCount; without one it
// is not counted either, as the daemon's restore leaves RestartCount alone.
func TestContainersDockerdRestart(t *testing.T) {
	for _, outage := range []bool{true, false} {
		t.Run(fmt.Sprintf("outage=%v", outage), func(t *testing.T) {
			captureLogs(t)
			h := newCtrHarness(t, ContainersAuto)
			a := composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) { c.RestartPolicy = "always" })
			b := composeCtr("b", "shop", "api", 1, func(c *dockertest.Container) { c.RestartPolicy = "always" })
			h.eng.Add(a, b)
			h.step(0)
			ca, cb := h.checker("container", "shop/web", 0), h.checker("container", "shop/api", 0)
			h.run(ca)
			h.run(cb)
			for i := 1; i <= 4; i++ {
				if outage {
					h.eng.Refuse()
					h.step(10 * time.Second)
					h.eng.Restart()
				}
				for _, id := range []string{a.ID, b.ID} {
					h.eng.Update(id, func(c *dockertest.Container) {
						c.StartedAt = h.clk.now()
						if outage {
							c.RestartCount = i // adversarial: the engine even bumps it
						}
					})
				}
				h.step(10 * time.Second)
				ra, rb := h.run(ca), h.run(cb)
				require.Equal(t, check.StatusUp, ra.Status, ra.Message)
				require.Equal(t, check.StatusUp, rb.Status, rb.Message)
				require.Zero(t, ra.Container.Runs)
				h.clk.add(time.Minute)
			}
		})
	}
	// One container restarting on its own is still a crash loop.
	h := newCtrHarness(t, ContainersAuto)
	a := composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) { c.RestartPolicy = "always" })
	b := composeCtr("b", "shop", "api", 1)
	h.eng.Add(a, b)
	h.step(0)
	ca := h.checker("container", "shop/web", 0)
	h.run(ca)
	var r check.Result
	for i := 1; i <= 3; i++ {
		h.eng.Update(a.ID, func(c *dockertest.Container) { c.RestartCount, c.StartedAt = i, h.clk.now() })
		h.step(time.Minute)
		r = h.run(ca)
	}
	require.Equal(t, check.StatusWarning, r.Status)
	require.Contains(t, r.Message, "crash loop: 3 restarts")
}

// TestContainersCrashLoopTogether: every container of a host crash-looping
// at once (an app and its worker, their database unreachable) is a crash
// loop, not a daemon restart.
func TestContainersCrashLoopTogether(t *testing.T) {
	h := newCtrHarness(t, ContainersAuto)
	a := composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) { c.RestartPolicy = "always" })
	b := composeCtr("b", "shop", "worker", 1, func(c *dockertest.Container) { c.RestartPolicy = "always" })
	h.eng.Add(a, b)
	h.step(0)
	ca, cb := h.checker("container", "shop/web", 0), h.checker("container", "shop/worker", 0)
	h.run(ca)
	h.run(cb)
	var ra, rb check.Result
	for i := 1; i <= 6; i++ {
		for _, id := range []string{a.ID, b.ID} {
			h.eng.Update(id, func(c *dockertest.Container) { c.RestartCount, c.StartedAt = i, h.clk.now() })
		}
		h.step(time.Minute)
		ra, rb = h.run(ca), h.run(cb)
		if i == 3 {
			require.Equal(t, check.StatusWarning, ra.Status, ra.Message)
			require.Contains(t, ra.Message, "crash loop: 3 restarts")
		}
	}
	require.Equal(t, check.StatusDown, ra.Status, ra.Message)
	require.Equal(t, check.StatusDown, rb.Status, rb.Message)
	require.Equal(t, 6, rb.Container.Runs)
}

// TestContainersOOM: an out-of-memory kill the engine restarted is a
// warning. A real engine restarts the container within a fraction of a
// second and clears OOMKilled, so a pass almost never sees it: the oom
// event, read when a container started again, says so. A pass that does
// catch the restarting state with OOMKilled counts too.
func TestContainersOOM(t *testing.T) {
	t.Run("restarted between passes", func(t *testing.T) {
		h := newCtrHarness(t, ContainersAuto)
		c := composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) { c.RestartPolicy = "always" })
		h.eng.Add(c)
		h.step(0)
		chk := h.checker("container", "shop/web", 0)
		require.Equal(t, check.StatusUp, h.run(chk).Status)
		h.eng.Requests()
		h.step(10 * time.Second)
		for _, r := range h.eng.Requests() {
			require.NotContains(t, r, "/events", "no restart, no events query")
		}
		h.clk.add(4 * time.Second)
		h.eng.OOM(c.ID)
		h.eng.Update(c.ID, func(c *dockertest.Container) {
			// What the next inspect sees: running again, OOMKilled cleared.
			c.FinishedAt, c.StartedAt = h.clk.now(), h.clk.now().Add(120*time.Millisecond)
			c.RestartCount, c.ExitCode, c.OOMKilled = 1, 0, false
		})
		h.step(6 * time.Second)
		r := h.run(chk)
		require.Equal(t, check.StatusWarning, r.Status, r.Message)
		require.Contains(t, r.Message, "restarted after an out-of-memory kill")
		require.True(t, r.Container.OOMKilled)
		require.Equal(t, 1, r.Container.Runs)
		h.step(11 * time.Minute)
		require.Equal(t, check.StatusUp, h.run(chk).Status)
	})
	t.Run("restarting seen", func(t *testing.T) {
		h := newCtrHarness(t, ContainersAuto)
		c := composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) { c.RestartPolicy = "on-failure" })
		h.eng.Add(c)
		h.step(0)
		chk := h.checker("container", "shop/web", 0)
		require.Equal(t, check.StatusUp, h.run(chk).Status)
		h.eng.Update(c.ID, func(c *dockertest.Container) {
			c.State, c.ExitCode, c.OOMKilled, c.FinishedAt = "restarting", 137, true, h.clk.now()
		})
		h.step(10 * time.Second)
		h.eng.Update(c.ID, func(c *dockertest.Container) {
			c.State, c.ExitCode, c.OOMKilled, c.RestartCount, c.StartedAt = "running", 0, false, 1, h.clk.now()
		})
		h.step(10 * time.Second)
		r := h.run(chk)
		require.Equal(t, check.StatusWarning, r.Status, r.Message)
		require.Contains(t, r.Message, "restarted after an out-of-memory kill")
		require.True(t, r.Container.OOMKilled)
		h.step(11 * time.Minute)
		require.Equal(t, check.StatusUp, h.run(chk).Status)
	})
	t.Run("another restart", func(t *testing.T) {
		h := newCtrHarness(t, ContainersAuto)
		c := composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) { c.RestartPolicy = "always" })
		other := composeCtr("b", "shop", "api", 1)
		h.eng.Add(c, other)
		h.step(0)
		chk := h.checker("container", "shop/web", 0)
		h.run(chk)
		h.eng.OOM(other.ID) // another container's oom
		h.eng.Update(c.ID, func(c *dockertest.Container) { c.RestartCount, c.StartedAt = 1, h.clk.now() })
		h.step(10 * time.Second)
		r := h.run(chk)
		require.Equal(t, check.StatusUp, r.Status, r.Message)
		require.False(t, r.Container.OOMKilled)
	})
}

func TestContainersUptightNameConflict(t *testing.T) {
	logs := captureLogs(t)
	h := newCtrHarness(t, ContainersAuto)
	h.eng.Add(
		composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) { c.Labels["uptight.name"] = "frontend" }),
		composeCtr("b", "blog", "web", 1, func(c *dockertest.Container) { c.Labels["uptight.name"] = "frontend" }),
		composeCtr("c", "shop", "api", 1, func(c *dockertest.Container) { c.Labels["uptight.name"] = "backend|x" }),
		composeCtr("d", "shop", "api", 2, func(c *dockertest.Container) { c.Labels["uptight.name"] = "backend|x" }),
	)
	h.step(0)
	h.step(10 * time.Second)
	require.Equal(t, []string{"container-runtime|docker", "container|backendx", "container|blog/web", "container|shop/web"},
		sortedKeys(h.items()))
	require.Len(t, h.items()["container|backendx"].Container.Replicas, 2)
	require.Equal(t, 1, strings.Count(logs.String(), "shared by different compose projects"))
}

func TestContainersCapabilityWarning(t *testing.T) {
	logs := captureLogs(t)
	h := newCtrHarness(t, ContainersAuto)
	h.eng.Add(composeCtr("a", "shop", "web", 1))
	h.step(0)
	h.w.Accept(agentproto.PushResponse{})
	h.w.Accept(agentproto.PushResponse{})
	require.Equal(t, 1, strings.Count(logs.String(), "central does not accept containers"))
	h.w.Accept(agentproto.PushResponse{Capabilities: []string{agentproto.CapContainers}})
	h.w.Accept(agentproto.PushResponse{})
	require.Equal(t, 2, strings.Count(logs.String(), "central does not accept containers"))
}

func TestContainersConfig(t *testing.T) {
	dir := t.TempDir()
	load := func(block string) (*Config, error) {
		p := filepath.Join(dir, "agent.yaml")
		require.NoError(t, os.WriteFile(p, []byte("central_url: https://c.example.com\nenrollment_token: t\nstate_dir: "+dir+"\n"+block), 0o600))
		return LoadConfig(p)
	}
	c, err := load("")
	require.NoError(t, err)
	require.Equal(t, ContainersAuto, c.Containers.Enabled)
	for in, want := range map[string]ContainersEnabled{"true": ContainersOn, "false": ContainersOff, "auto": ContainersAuto,
		`"true"`: ContainersOn, "Auto": ContainersAuto, "FALSE": ContainersOff} {
		c, err := load("containers:\n  enabled: " + in + "\n")
		require.NoError(t, err, in)
		require.Equal(t, want, c.Containers.Enabled, in)
	}
	for _, bad := range []string{"containers:\n  enabled: yes\n", "containers:\n  enabled: [true]\n",
		"containers:\n  socket: /x\n", "containers: true\n"} {
		_, err := load(bad)
		require.Error(t, err, bad)
	}
}

func TestQualifyDockerSocketFile(t *testing.T) {
	// A regular file is never a socket.
	p := filepath.Join(t.TempDir(), "docker.sock")
	require.NoError(t, os.WriteFile(p, nil, 0o600))
	require.ErrorContains(t, qualifyDockerSocket(p), "not a socket")
	require.True(t, errors.Is(qualifyDockerSocket(p+"x"), os.ErrNotExist))
}

func TestDiscoverReportsContainers(t *testing.T) {
	captureLogs(t)
	enableContainers(t, time.Second)
	eng := dockertest.NewFixture(t, filepath.Join("discover", "testdata", "docker", "v29"))
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.DockerSocket, fx.deps.SocketTrust = eng.Socket, existsTrust
	res, err := Discover(context.Background(), fx.cfg, fx.deps)
	require.NoError(t, err)
	require.True(t, hasItem(res.Inventory, "container", "shop/web"))
	require.True(t, hasItem(res.Inventory, "container-runtime", "docker"))
	require.Equal(t, []string{"Runtimes: docker 29.5.2 (API 1.54) at " + eng.Socket +
		" · 3 containers, 2 running · 3 items · not inventoried: auto-remove 1"}, res.Summary)
	// Container items come before the systemd units, which central's item
	// limit cuts first.
	lastContainer, firstUnit := -1, len(res.Inventory)
	for i, it := range res.Inventory {
		if it.Kind == "container" {
			lastContainer = i
		}
		if it.Kind == "systemd" && i < firstUnit {
			firstUnit = i
		}
	}
	require.Less(t, lastContainer, firstUnit)
}

// TestAgentPushesContainers runs the agent against a fake central: the
// first inventory already has the containers, and pushes carry the
// builtin counts.
func TestAgentPushesContainers(t *testing.T) {
	logs := captureLogs(t)
	enableContainers(t, time.Second)
	eng := dockertest.New(t, "1.54", "29.5.2", nil)
	now := time.Now()
	eng.Add(composeCtr("web1", "shop", "web", 1, func(c *dockertest.Container) {
		c.Created, c.StartedAt = now.Add(-time.Hour), now.Add(-time.Hour)
	}), dockertest.Container{ID: dockertest.ID("k"), Name: "k8s_x", State: "running",
		Labels: map[string]string{"io.kubernetes.pod.uid": "u"}, Created: now, StartedAt: now})
	fc := newFakeCentral(t)
	fc.intervalMS = 100
	fc.assignment = &agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{
		{Name: "web-1:container:shop-web", Kind: "container", Target: "shop/web", IntervalMS: 50, TimeoutMS: 1000},
		{Name: "web-1:docker-daemon", Kind: "container-runtime", Target: "docker", IntervalMS: 50, TimeoutMS: 1000},
	}}
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	fx.deps.DockerSocket, fx.deps.SocketTrust = eng.Socket, existsTrust
	startAgent(t, fx)
	require.Eventually(t, func() bool {
		rs := fc.results()
		return len(rs["web-1:container:shop-web"]) > 0 && len(rs["web-1:docker-daemon"]) > 0
	}, 10*time.Second, 20*time.Millisecond)
	pushes := fc.received()
	require.True(t, hasItem(pushes[0].Inventory, "container", "shop/web"), "the first push's inventory has the containers")
	require.Equal(t, map[string]int{agentproto.BuiltinContainerKubernetes: 1}, pushes[0].BuiltinCounts)
	r := fc.results()["web-1:container:shop-web"][0]
	require.Equal(t, check.StatusUp, r.Status)
	require.Equal(t, "container", r.Container.Kind)
	require.Contains(t, logs.String(), "central does not accept containers")
}

// TestContainersHealthOutputScrubbed: a health output that prints a local
// secret in a shape the redaction misses still reaches no result: the
// container checker scrubs every secret value the agent knows (the
// secrets file and UPTIGHT_SECRET_*).
func TestContainersHealthOutputScrubbed(t *testing.T) {
	h := newCtrHarness(t, ContainersAuto)
	h.eng.Add(composeCtr("a", "shop", "web", 1, func(c *dockertest.Container) {
		c.Health, c.HealthOutput = "unhealthy", "auth failed for key s3cr3tvalue; db said hunter2x"
	}))
	h.step(0)
	res := secretsRes(t, map[string]string{"api_key": "s3cr3tvalue"})
	t.Setenv("UPTIGHT_SECRET_DB", "hunter2x")
	o := &Observer{subs: []Subsystem{h.w}}
	c, err := BuildChecker(agentproto.CheckSpec{Name: "app-01:container:shop-web", Kind: "container", Target: "shop/web"},
		o, res, ProbeConfig{})
	require.NoError(t, err)
	r := c.Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status, r.Message)
	require.Equal(t, "auth failed for key [redacted]; db said [redacted]", r.Container.HealthOutput)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(b), "s3cr3tvalue")
	require.NotContains(t, string(b), "hunter2x")
}
