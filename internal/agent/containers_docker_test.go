package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// TestContainersRealDocker watches a real Docker Engine. It runs only when
// UPTIGHT_TEST_DOCKER_SOCKET names the engine's socket (the docker CLI is
// pointed at it too); UPTIGHT_TEST_DOCKER_IMAGE is an image already pulled
// that has sh and sleep (default debian:12; nothing is pulled). It starts
// a compose-labelled service of two replicas, an unhealthy container, a
// crash loop, a container the kernel kills for memory and Docker restarts,
// an exited one, a --rm one and a compose run one-off, all named
// uptight-it-<pid>-*, and removes them at the end.
func TestContainersRealDocker(t *testing.T) {
	sock := os.Getenv("UPTIGHT_TEST_DOCKER_SOCKET")
	if sock == "" {
		t.Skip("UPTIGHT_TEST_DOCKER_SOCKET is not set")
	}
	dockerCLI, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("no docker CLI")
	}
	image := os.Getenv("UPTIGHT_TEST_DOCKER_IMAGE")
	if image == "" {
		image = "debian:12"
	}
	captureLogs(t)
	enableContainers(t, 5*time.Second)
	prefix := fmt.Sprintf("uptight-it-%d", os.Getpid())
	project := prefix + "-shop"
	secret := fmt.Sprintf("it-secret-%d", os.Getpid())
	docker := func(args ...string) string {
		t.Helper()
		out, err := exec.Command(dockerCLI, append([]string{"--host", "unix://" + sock}, args...)...).CombinedOutput()
		require.NoError(t, err, "docker %v: %s", args, out)
		return strings.TrimSpace(string(out))
	}
	t.Cleanup(func() {
		ids, _ := exec.Command(dockerCLI, "--host", "unix://"+sock, "ps", "-aq", "--filter", "name="+prefix).Output()
		if f := strings.Fields(string(ids)); len(f) > 0 {
			exec.Command(dockerCLI, append([]string{"--host", "unix://" + sock, "rm", "-f"}, f...)...).Run()
		}
	})
	compose := func(service string, n int) []string {
		return []string{"--label", "com.docker.compose.project=" + project, "--label", "com.docker.compose.service=" + service,
			"--label", fmt.Sprintf("com.docker.compose.container-number=%d", n)}
	}
	runArgs := func(name string, extra ...string) []string {
		return append(append([]string{"run", "-d", "--pull", "never", "--name", prefix + "-" + name}, extra...), image)
	}
	for n := 1; n <= 2; n++ {
		docker(append(runArgs(fmt.Sprintf("web-%d", n), append(compose("web", n), "--restart", "unless-stopped",
			"-e", "DB_PASSWORD="+secret, "--label", "traefik.http.middlewares.a.basicauth.users=admin:"+secret,
			"--health-cmd", "true", "--health-interval", "1s")...), "sleep", "600")...)
	}
	docker(append(runArgs("sick", "--restart", "always", "--label", "uptight.name="+prefix+"/billing",
		"--health-cmd", "echo password="+secret+"; exit 1", "--health-interval", "1s", "--health-retries", "1"), "sleep", "600")...)
	docker(append(runArgs("loop", "--restart", "always"), "sh", "-c", "sleep 1; exit 1")...)
	docker(append(runArgs("oom", "--restart", "always", "--memory", "16m", "--memory-swap", "16m"),
		"sh", "-c", "sleep 4; tail /dev/zero")...)
	docker(append(runArgs("exit"), "sh", "-c", "exit 3")...)
	docker(append(runArgs("rm", "--rm"), "sleep", "600")...)
	docker(append(runArgs("oneoff", append(compose("web", 1), "--label", "com.docker.compose.oneoff=True")...), "sleep", "600")...)

	w := newContainerWatch(SubsystemEnv{
		Config: &Config{LongRunning: config.Duration{Duration: time.Second}, Containers: ContainersConfig{Enabled: ContainersAuto}},
		Deps:   Deps{Now: time.Now, DockerSocket: sock, SocketTrust: existsTrust},
	})
	ctx := context.Background()
	chk := func(kind, target string) check.Checker {
		c, ok := w.Checker(agentproto.CheckSpec{Kind: kind, Target: target})
		require.True(t, ok)
		return c
	}
	web, sick, exit, loop, oom := chk("container", project+"/web"), chk("container", prefix+"/billing"),
		chk("container", prefix+"-exit"), chk("container", prefix+"-loop"), chk("container", prefix+"-oom")
	var rWeb, rSick, rExit, rLoop, rOOM check.Result
	require.Eventually(t, func() bool {
		w.pass(ctx)
		rWeb, rSick, rExit, rLoop, rOOM = web.Run(ctx), sick.Run(ctx), exit.Run(ctx), loop.Run(ctx), oom.Run(ctx)
		return rWeb.Status == check.StatusUp && rWeb.Container.Health == "healthy" &&
			rSick.Status == check.StatusDown && rLoop.Container != nil && rLoop.Container.Runs >= loopWarn &&
			rOOM.Container != nil && rOOM.Container.OOMKilled
	}, 90*time.Second, 2500*time.Millisecond, "web %q sick %q loop %q oom %q", rWeb.Message, rSick.Message,
		rLoop.Message, rOOM.Message)

	require.Equal(t, 2, rWeb.Container.Total)
	require.Contains(t, rWeb.Message, "running 2/2 · healthy · "+image)
	require.Equal(t, "unhealthy", rSick.Container.Health)
	require.Equal(t, "password=[redacted]", rSick.Container.HealthOutput)
	require.Equal(t, check.StatusDown, rExit.Status)
	require.Contains(t, rExit.Message, "exited (code 3)")
	require.NotEqual(t, check.StatusUp, rLoop.Status, rLoop.Message)
	require.NotEqual(t, check.StatusUp, rOOM.Status, rOOM.Message)

	items := map[string]agentproto.InventoryItem{}
	for _, it := range w.Inventory() {
		items[it.Kind+"|"+it.Identity] = it
	}
	require.Contains(t, items, "container-runtime|docker")
	require.Equal(t, agentproto.ContainerStateRunning, items["container-runtime|docker"].State)
	require.Len(t, items["container|"+project+"/web"].Container.Replicas, 2)
	require.Equal(t, "unless-stopped", items["container|"+project+"/web"].Container.Replicas[0].RestartPolicy)
	require.NotContains(t, items, "container|"+prefix+"-rm")
	require.NotContains(t, items, "container|"+prefix+"-oneoff")
	var req agentproto.PushRequest
	w.Contribute(&req)
	require.GreaterOrEqual(t, req.BuiltinCounts[agentproto.BuiltinContainerAutoRemove], 1)
	require.GreaterOrEqual(t, req.BuiltinCounts[agentproto.BuiltinContainerOneOff], 1)

	out, err := json.Marshal([]any{w.Inventory(), req, rWeb, rSick, rExit, rLoop, rOOM})
	require.NoError(t, err)
	require.NotContains(t, string(out), secret)
	t.Log(w.Summary()[0])
}
