package discover_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agent/discover"
	"uptight.io/uptight/internal/agentproto"
)

func labels(t *testing.T, kv map[string]string) discover.ContainerLabels {
	t.Helper()
	raw, err := json.Marshal(kv)
	require.NoError(t, err)
	var l discover.ContainerLabels
	require.NoError(t, json.Unmarshal(raw, &l))
	return l
}

func TestContainerLabelsAllowlist(t *testing.T) {
	l := labels(t, map[string]string{
		"com.docker.compose.project":                    "shop",
		"com.docker.compose.service":                    "web",
		"com.docker.compose.container-number":           "2",
		"com.docker.compose.config-hash":                "abc",
		"org.opencontainers.image.version":              "1.25.4",
		"org.opencontainers.image.revision":             "deadbeef",
		"org.opencontainers.image.source":               "https://github.com/x/y",
		"uptight.name":                                  "shop/frontend",
		"uptight.watch":                                 "true",
		"traefik.http.middlewares.auth.basicauth.users": "admin:$apr1$secret",
		"DB_PASSWORD":                                   "hunter2",
	})
	require.Equal(t, map[string]string{
		"com.docker.compose.project": "shop", "com.docker.compose.service": "web",
		"com.docker.compose.container-number": "2", "org.opencontainers.image.version": "1.25.4",
		"org.opencontainers.image.revision": "deadbeef", "uptight.name": "shop/frontend", "uptight.watch": "true",
	}, l.Values)
	raw, err := json.Marshal(l)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "hunter2")
	require.NotContains(t, string(raw), "apr1")

	var null discover.ContainerLabels
	require.NoError(t, json.Unmarshal([]byte("null"), &null))
	require.Empty(t, null.Values)
}

func TestContainerIdentity(t *testing.T) {
	for _, tc := range []struct {
		name   string
		labels map[string]string
		want   string
	}{
		{"web", nil, "web"},
		{"/web", nil, "web"},
		{"shop-web-1", map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web"}, "shop/web"},
		{"shop-web-1", map[string]string{"com.docker.compose.project": "shop"}, "shop-web-1"},
		{"shop-web-1", map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web",
			"uptight.name": "storefront"}, "storefront"},
		{"x", map[string]string{"uptight.name": "  a|b|c  "}, "abc"},
		{"x", map[string]string{"uptight.name": "   "}, "x"},
		{"we|b", nil, "web"},
		{"x", map[string]string{"com.docker.compose.project": "p|q", "com.docker.compose.service": "s"}, "pq/s"},
		{"x", map[string]string{"uptight.name": strings.Repeat("é", 200)}, strings.Repeat("é", 128)},
	} {
		got := discover.ContainerIdentity(tc.name, labels(t, tc.labels))
		require.Equal(t, tc.want, got, "%s %v", tc.name, tc.labels)
		require.NotContains(t, got, "|")
		require.LessOrEqual(t, len(got), agentproto.MaxContainerField)
	}
}

func TestBuiltinReason(t *testing.T) {
	const self = "1111111111111111111111111111111111111111111111111111111111111111"
	sum := func(name, image string, kv map[string]string) discover.ContainerSummary {
		return discover.ContainerSummary{ID: testID, Names: []string{"/" + name}, Image: image, Labels: labels(t, kv)}
	}
	for _, tc := range []struct {
		s    discover.ContainerSummary
		want string
	}{
		{sum("k8s_POD_x", "pause", map[string]string{"io.kubernetes.pod.name": "x"}), agentproto.BuiltinContainerKubernetes},
		{sum("web.1.abc", "nginx", map[string]string{"com.docker.swarm.task.id": "t", "com.docker.swarm.service.name": "web"}), agentproto.BuiltinContainerSwarm},
		{sum("shop-web-run-1a2b", "nginx", map[string]string{"com.docker.compose.project": "shop",
			"com.docker.compose.service": "web", "com.docker.compose.oneoff": "True"}), agentproto.BuiltinContainerOneOff},
		{sum("shop-web-1", "nginx", map[string]string{"com.docker.compose.project": "shop",
			"com.docker.compose.service": "web", "com.docker.compose.oneoff": "False"}), ""},
		{sum("runner-abc-project-1-concurrent-0", "alpine", map[string]string{"com.gitlab.gitlab-runner.job.id": "1"}), agentproto.BuiltinContainerCI},
		{sum("buildx_buildkit_builder0", "moby/buildkit:buildx-stable-1", nil), agentproto.BuiltinContainerCI},
		{sum("x", "moby/buildkit:v0.12", nil), agentproto.BuiltinContainerCI},
		{sum("reaper", "testcontainers/ryuk:0.14.0", map[string]string{"org.testcontainers": "true"}), agentproto.BuiltinContainerCI},
		{sum("pg", "postgres", map[string]string{"org.testcontainers.sessionId": "s"}), agentproto.BuiltinContainerCI},
		{sum("vsc-app", "mcr.microsoft.com/devcontainers/go", map[string]string{"devcontainer.local_folder": "/src"}), agentproto.BuiltinContainerDevcontainer},
		{sum("focused_turing", "alpine", nil), agentproto.BuiltinContainerGenerated},
		{sum("focused_turing3", "alpine", nil), agentproto.BuiltinContainerGenerated},
		{sum("focused_turing", "alpine", map[string]string{"uptight.watch": "true"}), ""},
		{sum("focused_turing", "alpine", map[string]string{"com.docker.compose.project": "p"}), ""},
		{sum("my_app", "alpine", nil), ""}, // "my" is not one of Docker's adjectives
		{sum("billing", "alpine", nil), ""},
		{discover.ContainerSummary{ID: self, Names: []string{"/uptight-agent"}}, agentproto.BuiltinContainerSelf},
	} {
		require.Equal(t, tc.want, discover.BuiltinReason(tc.s, self), "%v", tc.s.Names)
	}
}

func TestGeneratedName(t *testing.T) {
	require.True(t, discover.GeneratedName("admiring_hopper"))
	require.True(t, discover.GeneratedName("zen_wozniak7"))
	require.False(t, discover.GeneratedName("admiring-hopper"))
	require.False(t, discover.GeneratedName("nginx_proxy"))
	require.False(t, discover.GeneratedName("admiring_hopper_2"))
}

func TestCleanImageRef(t *testing.T) {
	for in, want := range map[string]string{
		"nginx:1.25.4":                           "nginx:1.25.4",
		"nginx@sha256:abcd":                      "nginx@sha256:abcd",
		"ghcr.io/acme/api:2.1@sha256:ef01":       "ghcr.io/acme/api:2.1@sha256:ef01",
		"user:secret@registry.example.com/x/y:1": "registry.example.com/x/y:1",
		"https://u:p@registry.example.com/x:1":   "registry.example.com/x:1",
		"  quay.io/x/y  ":                        "quay.io/x/y",
	} {
		require.Equal(t, want, discover.CleanImageRef(in), in)
	}
}

func TestRedactHealthOutput(t *testing.T) {
	for in, want := range map[string]string{
		"ok\n": "ok",
		"curl: (7) Failed to connect to localhost":     "curl: (7) Failed to connect to localhost",
		"GET http://admin:hunter2@db:5432/ failed":     "GET http://[redacted]@db:5432/ failed",
		"password=hunter2 user=x":                      "password=[redacted] user=x",
		`{"token": "abc.def.ghi", "ok": false}`:        `{"token": "[redacted]", "ok": false}`,
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.x": "Authorization: [redacted]",
		"API_KEY=sk_live_123 DB_PASSWORD=hunter2":      "API_KEY=[redacted] DB_PASSWORD=[redacted]",
		"password: 'my secret phrase' ok":              "password: '[redacted]' ok",
		`{"password": "a b c", "x": 1}`:                `{"password": "[redacted]", "x": 1}`,
		"a\x00b\x1b[31mc\r\nd":                         "a b [31mc d",
	} {
		got := discover.RedactHealthOutput(in)
		require.Equal(t, want, got, in)
	}
	long := discover.RedactHealthOutput(strings.Repeat("x", 5000))
	require.Len(t, long, 200)
	require.Equal(t, "", discover.RedactHealthOutput("\xff\xfe"))
}

func TestSelfContainerID(t *testing.T) {
	id := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	root := t.TempDir()
	self := filepath.Join(root, "self")
	require.NoError(t, os.MkdirAll(self, 0o755))

	// The host: another container's shm mount is not the agent's.
	require.NoError(t, os.WriteFile(filepath.Join(self, "mountinfo"), []byte(
		"30 1 0:26 / /var/lib/docker/containers/"+other+"/mounts/shm rw - tmpfs shm rw\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(self, "cgroup"), []byte("0::/system.slice/uptight-agent.service\n"), 0o644))
	require.Equal(t, "", discover.SelfContainerID(root))

	require.NoError(t, os.WriteFile(filepath.Join(self, "mountinfo"), []byte(
		"30 1 0:26 / /dev/shm rw - tmpfs shm rw\n"+
			"612 600 254:1 /var/lib/docker/containers/"+id+"/hostname /etc/hostname rw,relatime - ext4 /dev/vda1 rw\n"), 0o644))
	require.Equal(t, id, discover.SelfContainerID(root))

	require.NoError(t, os.WriteFile(filepath.Join(self, "mountinfo"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(self, "cgroup"), []byte("12:pids:/docker/"+id+"\n"), 0o644))
	require.Equal(t, id, discover.SelfContainerID(root))
	require.NoError(t, os.WriteFile(filepath.Join(self, "cgroup"), []byte("0::/system.slice/docker-"+id+".scope\n"), 0o644))
	require.Equal(t, id, discover.SelfContainerID(root))
	require.Equal(t, "", discover.SelfContainerID(""))
}

func TestSummaryHealthAndStart(t *testing.T) {
	s := discover.ContainerSummary{Status: "Up 2 hours (healthy)"}
	require.Equal(t, "healthy", s.HealthStatus())
	s.Status = "Up 3 seconds (health: starting)"
	require.Equal(t, "starting", s.HealthStatus())
	require.True(t, s.StartedWithin(10*time.Second))
	require.False(t, s.StartedWithin(2*time.Second))
	s.Status = "Up Less than a second"
	require.True(t, s.StartedWithin(time.Second))
	s.Status = "Up About a minute (unhealthy)"
	require.Equal(t, "unhealthy", s.HealthStatus())
	require.False(t, s.StartedWithin(time.Minute))
	// An engine with API 1.52+ says it in Health.
	require.NoError(t, json.Unmarshal([]byte(`{"Status":"Up 1 second","Health":{"Status":"unhealthy","FailingStreak":3}}`), &s))
	require.Equal(t, "unhealthy", s.HealthStatus())
	require.NoError(t, json.Unmarshal([]byte(`{"Status":"Up 1 second","Health":{"Status":"none"}}`), &s))
	require.Equal(t, "", s.HealthStatus())
}
