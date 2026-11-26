package discover_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agent/discover"
	"uptight.io/uptight/internal/agent/discover/dockertest"
	"uptight.io/uptight/internal/agentproto"
)

const testID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestEngineAllowlist(t *testing.T) {
	allowed := []string{
		"/_ping",
		"/version",
		"/v1.54/containers/json",
		"/v1.43/containers/json?all=1",
		"/v1.47/containers/" + testID + "/json",
		"/v1.54/events?filters=%7B%22event%22%3A%5B%22oom%22%5D%2C%22type%22%3A%5B%22container%22%5D%7D&since=1795729800&until=1795729860",
	}
	for _, p := range allowed {
		req, err := http.NewRequest(http.MethodGet, "http://docker"+p, nil)
		require.NoError(t, err)
		require.NoError(t, discover.EngineAllowed(req), p)
	}
	refused := []struct{ method, url string }{
		{http.MethodPost, "http://docker/v1.54/containers/create"},
		{http.MethodPost, "http://docker/v1.54/containers/" + testID + "/start"},
		{http.MethodPost, "http://docker/v1.54/containers/" + testID + "/exec"},
		{http.MethodPost, "http://docker/v1.54/exec/abc/start"},
		{http.MethodDelete, "http://docker/v1.54/containers/" + testID},
		{http.MethodPut, "http://docker/v1.54/containers/" + testID + "/archive"},
		{http.MethodHead, "http://docker/_ping"},
		{http.MethodPost, "http://docker/_ping"},
		{http.MethodGet, "http://docker/v1.54/containers/" + testID + "/logs"},
		{http.MethodGet, "http://docker/v1.54/containers/" + testID + "/logs?stdout=1"},
		{http.MethodGet, "http://docker/v1.54/containers/" + testID + "/attach/ws"},
		{http.MethodGet, "http://docker/v1.54/containers/" + testID + "/archive?path=/etc/shadow"},
		{http.MethodGet, "http://docker/v1.54/containers/" + testID + "/export"},
		{http.MethodGet, "http://docker/v1.54/containers/" + testID + "/stats"},
		{http.MethodGet, "http://docker/v1.54/containers/" + testID + "/top"},
		{http.MethodGet, "http://docker/v1.54/containers/web/json"}, // a name, not an ID
		{http.MethodGet, "http://docker/v1.54/containers/" + strings.ToUpper(testID) + "/json"},
		{http.MethodGet, "http://docker/v1.54/containers/json?all=1&filters=%7B%7D"},
		{http.MethodGet, "http://docker/v1.54/containers/json?size=1"},
		{http.MethodGet, "http://docker/v1.54/containers/../exec/x/json"},
		{http.MethodGet, "http://docker/v1.54/containers/%2e%2e/json"},
		{http.MethodGet, "http://docker/containers/json"}, // unversioned
		{http.MethodGet, "http://docker/v2.0/containers/json"},
		{http.MethodGet, "http://docker/v1.54/images/json"},
		{http.MethodGet, "http://docker/v1.54/info"},
		{http.MethodGet, "http://docker/v1.54/events"},
		// events: only the oom filter, between two times (never a stream
		// left open), nothing else
		{http.MethodGet, "http://docker/v1.54/events?filters=%7B%22event%22%3A%5B%22oom%22%5D%2C%22type%22%3A%5B%22container%22%5D%7D&since=1795729800"},
		{http.MethodGet, "http://docker/v1.54/events?filters=%7B%22event%22%3A%5B%22oom%22%5D%2C%22type%22%3A%5B%22container%22%5D%7D&since=1795729800&until=1795729860&x=1"},
		{http.MethodGet, "http://docker/v1.54/events?filters=%7B%22event%22%3A%5B%22exec_start%22%5D%7D&since=1&until=2"},
		{http.MethodGet, "http://docker/v1.54/events?filters=%7B%7D&since=1&until=2"},
		{http.MethodGet, "http://docker/v1.54/events?since=1&until=2"},
		{http.MethodGet, "http://docker/v1.54/events?until=2&since=1&filters=%7B%22event%22%3A%5B%22oom%22%5D%2C%22type%22%3A%5B%22container%22%5D%7D"},
		{http.MethodGet, "http://docker/v1.54/events?filters=%7B%22event%22%3A%5B%22oom%22%5D%2C%22type%22%3A%5B%22container%22%5D%7D&since=-1&until=2"},
		{http.MethodGet, "http://docker/events?filters=%7B%22event%22%3A%5B%22oom%22%5D%2C%22type%22%3A%5B%22container%22%5D%7D&since=1&until=2"},
		{http.MethodGet, "http://docker/v1.54/secrets"},
		{http.MethodGet, "http://docker/v1.54/system/df"},
		{http.MethodGet, "http://docker/_ping?x=1"},
		{http.MethodGet, "http://docker/version#frag"},
		{http.MethodGet, "http://other/_ping"},
		{http.MethodGet, "https://docker/_ping"},
		{http.MethodGet, "http://user:pw@docker/_ping"},
		{http.MethodGet, "tcp://127.0.0.1:2375/_ping"},
	}
	for _, r := range refused {
		req, err := http.NewRequest(r.method, r.url, nil)
		require.NoError(t, err)
		require.Error(t, discover.EngineAllowed(req), "%s %s", r.method, r.url)
	}
	withBody, err := http.NewRequest(http.MethodGet, "http://docker/_ping", strings.NewReader("x"))
	require.NoError(t, err)
	require.Error(t, discover.EngineAllowed(withBody))
}

// TestEngineAllowlistGuardsTheSocket sends refused requests through the
// client's own transport: none reaches the engine.
func TestEngineAllowlistGuardsTheSocket(t *testing.T) {
	eng := dockertest.New(t, "1.54", "29.5.2", nil)
	c, err := discover.NewEngineClient(eng.Socket, time.Second)
	require.NoError(t, err)
	for _, r := range []struct{ method, path string }{
		{http.MethodPost, "/v1.54/containers/" + testID + "/exec"},
		{http.MethodGet, "/v1.54/containers/" + testID + "/logs"},
		{http.MethodGet, "/v1.54/containers/" + testID + "/attach"},
		{http.MethodDelete, "/v1.54/containers/" + testID},
		{http.MethodGet, "/v1.54/images/json"},
	} {
		_, err := discover.EngineDo(c, r.method, r.path)
		require.ErrorContains(t, err, "refused", "%s %s", r.method, r.path)
	}
	require.Empty(t, eng.Requests(), "a refused request must never reach the engine")

	_, err = c.Inspect(context.Background(), "1.54", "../../exec")
	require.Error(t, err)
	_, err = c.List(context.Background(), "1.54/../../exec", true)
	require.Error(t, err)
	require.Empty(t, eng.Requests())

	_, err = c.Ping(context.Background())
	require.NoError(t, err)
	require.Equal(t, []string{"GET /_ping"}, eng.Requests())
}

func TestSocketPathOnlyUnix(t *testing.T) {
	for _, s := range []string{"tcp://127.0.0.1:2375", "npipe:////./pipe/docker_engine", "ssh://u@h", "http://h/x", "docker.sock", ""} {
		_, err := discover.SocketPath(s)
		require.Error(t, err, s)
		_, err = discover.NewEngineClient(s, time.Second)
		require.Error(t, err, s)
	}
	p, err := discover.SocketPath("unix:///var/run/docker.sock")
	require.NoError(t, err)
	require.Equal(t, "/var/run/docker.sock", p)
}

// TestEngineIgnoresDockerHost: DOCKER_HOST (and proxies) never redirect
// the client to TCP.
func TestEngineIgnoresDockerHost(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	var dialed atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dialed.Add(1)
			c.Close()
		}
	}()
	t.Setenv("DOCKER_HOST", "tcp://"+ln.Addr().String())
	t.Setenv("HTTP_PROXY", "http://"+ln.Addr().String())
	t.Setenv("http_proxy", "http://"+ln.Addr().String())
	eng := dockertest.New(t, "1.54", "29.5.2", nil)
	c, err := discover.NewEngineClient(eng.Socket, time.Second)
	require.NoError(t, err)
	api, err := c.Ping(context.Background())
	require.NoError(t, err)
	require.Equal(t, "1.54", api)

	missing, err := discover.NewEngineClient(filepath.Join(t.TempDir(), "none.sock"), time.Second)
	require.NoError(t, err)
	_, err = missing.Ping(context.Background())
	require.Error(t, err)
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, dialed.Load(), "nothing may dial DOCKER_HOST or a proxy")
}

// TestEngineFixtures decodes captured Docker 24, 27 and 29 answers.
func TestEngineFixtures(t *testing.T) {
	for _, v := range []struct{ dir, api, version string }{
		{"v24", "1.43", "24.0.9"}, {"v27", "1.47", "27.5.1"}, {"v29", "1.54", "29.5.2"},
	} {
		t.Run(v.dir, func(t *testing.T) {
			eng := dockertest.NewFixture(t, filepath.Join("testdata", "docker", v.dir))
			c, err := discover.NewEngineClient("unix://"+eng.Socket, time.Second)
			require.NoError(t, err)
			ctx := context.Background()
			api, err := c.Ping(ctx)
			require.NoError(t, err)
			require.Equal(t, v.api, api)
			ver, err := c.Version(ctx)
			require.NoError(t, err)
			require.Equal(t, v.version, ver.Version)
			require.Equal(t, v.api, ver.APIVersion)

			running, err := c.List(ctx, api, false)
			require.NoError(t, err)
			require.Len(t, running, 3)
			all, err := c.List(ctx, api, true)
			require.NoError(t, err)
			require.Len(t, all, 4)
			byName := map[string]discover.ContainerInspect{}
			health := map[string]string{}
			for _, s := range all {
				in, err := c.Inspect(ctx, api, s.ID)
				require.NoError(t, err)
				byName[in.ContainerName()] = in
				health[s.Name()] = s.HealthStatus()
				require.NotContains(t, s.Labels.Values, "traefik.http.middlewares.auth.basicauth.users")
			}
			require.Equal(t, map[string]string{"uptight-c1fx-web": "healthy", "uptight-c1fx-sick": "unhealthy",
				"uptight-c1fx-rm": "", "uptight-c1fx-exit": ""}, health)

			web := byName["uptight-c1fx-web"]
			require.Equal(t, "running", web.State.Status)
			require.True(t, web.State.Running)
			require.Equal(t, "healthy", web.State.HealthStatus())
			require.Equal(t, "debian:12", web.Config.Image)
			require.Equal(t, agentproto.RestartUnlessStopped, web.RestartPolicy())
			require.Equal(t, map[string]string{
				discover.LabelComposeProject: "shop", discover.LabelComposeService: "web", discover.LabelComposeNumber: "1",
				discover.LabelImageVersion: "1.4.2", discover.LabelImageRevision: "abc123",
			}, web.Config.Labels.Values, "only allowlisted labels are kept")
			require.Equal(t, "shop/web", discover.ContainerIdentity(web.ContainerName(), web.Config.Labels))
			require.False(t, web.State.StartedAt.IsZero())
			require.True(t, strings.HasSuffix(web.LogPath, "-json.log"))

			sick := byName["uptight-c1fx-sick"]
			require.Equal(t, "unhealthy", sick.State.HealthStatus())
			require.Equal(t, "failing-check", sick.State.HealthOutput())
			require.Equal(t, agentproto.RestartAlways, sick.RestartPolicy())
			require.Equal(t, "billing/api", discover.ContainerIdentity(sick.ContainerName(), sick.Config.Labels))

			rm := byName["uptight-c1fx-rm"]
			require.True(t, rm.HostConfig.AutoRemove)
			require.Equal(t, agentproto.BuiltinContainerAutoRemove, discover.BuiltinInspectReason(rm))

			exit := byName["uptight-c1fx-exit"]
			require.Equal(t, "exited", exit.State.Status)
			require.Equal(t, 3, exit.State.ExitCode)
			require.Equal(t, agentproto.RestartNo, exit.RestartPolicy())
			require.False(t, exit.State.FinishedAt.IsZero())
		})
	}
}

// TestEngineErrorsCarryNoBody: an error status or a malformed answer
// never puts the engine's bytes in an error.
func TestEngineErrorsCarryNoBody(t *testing.T) {
	eng := dockertest.New(t, "1.54", "29.5.2", nil)
	c, err := discover.NewEngineClient(eng.Socket, time.Second)
	require.NoError(t, err)
	ctx := context.Background()

	eng.Fail(http.StatusInternalServerError, `{"message":"DB_PASSWORD=hunter2 leaked"}`)
	_, err = c.List(ctx, "1.54", true)
	require.ErrorContains(t, err, "HTTP 500")
	require.NotContains(t, err.Error(), "hunter2")
	require.Contains(t, err.Error(), eng.Socket, "errors name the socket")

	eng.Fail(http.StatusOK, `[{"Id": "DB_PASSWORD=hunter2 not json`)
	_, err = c.List(ctx, "1.54", true)
	require.ErrorContains(t, err, "malformed JSON")
	require.NotContains(t, err.Error(), "hunter2")

	eng.Fail(0, "")
	_, err = c.Inspect(ctx, "1.54", testID)
	require.ErrorIs(t, err, discover.ErrNoSuchContainer)
}

func TestEngineBodyCap(t *testing.T) {
	eng := dockertest.New(t, "1.54", "29.5.2", nil)
	eng.Fail(http.StatusOK, "["+strings.Repeat(" ", 17<<20)+"]")
	c, err := discover.NewEngineClient(eng.Socket, 5*time.Second)
	require.NoError(t, err)
	_, err = c.List(context.Background(), "1.54", true)
	require.ErrorContains(t, err, "over 16 MiB")
}

func TestEngineUnreachable(t *testing.T) {
	ctx := context.Background()

	t.Run("hung", func(t *testing.T) {
		eng := dockertest.New(t, "1.54", "29.5.2", nil)
		eng.Hang(true)
		c, err := discover.NewEngineClient(eng.Socket, 200*time.Millisecond)
		require.NoError(t, err)
		start := time.Now()
		_, err = c.Ping(ctx)
		require.Error(t, err)
		require.Less(t, time.Since(start), 3*time.Second)
		require.Equal(t, "timeout", discover.DescribeEngineError(err))
	})
	t.Run("refused", func(t *testing.T) {
		eng := dockertest.New(t, "1.54", "29.5.2", nil)
		eng.Refuse()
		c, err := discover.NewEngineClient(eng.Socket, time.Second)
		require.NoError(t, err)
		_, err = c.Ping(ctx)
		require.Equal(t, "connection refused", discover.DescribeEngineError(err))
		require.Contains(t, err.Error(), eng.Socket)
	})
	t.Run("missing", func(t *testing.T) {
		c, err := discover.NewEngineClient(filepath.Join(t.TempDir(), "docker.sock"), time.Second)
		require.NoError(t, err)
		_, err = c.Ping(ctx)
		require.Equal(t, "socket not found", discover.DescribeEngineError(err))
	})
	t.Run("permission", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores the socket's mode")
		}
		eng := dockertest.New(t, "1.54", "29.5.2", nil)
		require.NoError(t, os.Chmod(eng.Socket, 0))
		c, err := discover.NewEngineClient(eng.Socket, time.Second)
		require.NoError(t, err)
		_, err = c.Ping(ctx)
		require.Equal(t, "permission denied", discover.DescribeEngineError(err))
	})
	t.Run("bad api version", func(t *testing.T) {
		eng := dockertest.New(t, "99", "29.5.2", nil)
		c, err := discover.NewEngineClient(eng.Socket, time.Second)
		require.NoError(t, err)
		_, err = c.Ping(ctx)
		require.ErrorContains(t, err, "Api-Version")
		var ee *discover.EngineError
		require.True(t, errors.As(err, &ee))
	})
}

func TestEngineOOMEvents(t *testing.T) {
	now := time.Unix(1795729800, 0)
	clock := now
	eng := dockertest.New(t, "1.54", "29.5.2", func() time.Time { return clock })
	c, err := discover.NewEngineClient(eng.Socket, time.Second)
	require.NoError(t, err)
	t.Cleanup(c.Close)
	ctx := context.Background()
	eng.OOM(testID)
	clock = now.Add(30 * time.Second)
	eng.OOM(dockertest.ID("other"))
	evs, err := c.OOMEvents(ctx, "1.54", now.Add(-time.Second), now.Add(10*time.Second))
	require.NoError(t, err)
	require.Equal(t, []discover.OOMEvent{{ID: testID, At: now}}, evs)
	evs, err = c.OOMEvents(ctx, "1.54", now.Add(time.Second), now.Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, evs, 1)
	require.Equal(t, dockertest.ID("other"), evs[0].ID)
	evs, err = c.OOMEvents(ctx, "1.54", now, now.Add(-time.Second))
	require.NoError(t, err)
	require.Empty(t, evs, "until before since asks nothing")
	_, err = c.OOMEvents(ctx, "9", now, now)
	require.Error(t, err)
	eng.Fail(http.StatusInternalServerError, `{"message":"secret body"}`)
	_, err = c.OOMEvents(ctx, "1.54", now, now)
	require.ErrorContains(t, err, "HTTP 500")
	require.NotContains(t, err.Error(), "secret body")
}
