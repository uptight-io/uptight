package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
)

// The container state table, on containerTrack.eval directly.

var t0 = time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)

func rep(id, name string, mods ...func(*ctrView)) ctrView {
	v := ctrView{id: strings.Repeat(id, 64)[:64], name: name, image: "nginx:1.25.4", state: "running",
		created: t0.Add(-48 * time.Hour), startedAt: t0.Add(-48 * time.Hour), project: "shop", service: "web"}
	for _, m := range mods {
		m(&v)
	}
	return v
}

func healthy(v *ctrView)   { v.health = "healthy" }
func unhealthy(v *ctrView) { v.health, v.healthOutput = "unhealthy", "curl: (7) connection refused" }
func exited(code int) func(*ctrView) {
	return func(v *ctrView) { v.state, v.exitCode, v.finishedAt = "exited", code, t0.Add(-time.Minute) }
}
func restarts(n int) func(*ctrView) { return func(v *ctrView) { v.restartCount = n } }

// startedAgo: the container last started d before t0 (negative: after).
func startedAgo(d time.Duration) func(*ctrView) { return func(v *ctrView) { v.startedAt = t0.Add(-d) } }
func img(tag string) func(*ctrView)             { return func(v *ctrView) { v.image = "shop/web:" + tag } }
func restarting(n int) func(*ctrView) {
	return func(v *ctrView) {
		v.state, v.restartCount, v.exitCode, v.finishedAt = "restarting", n, 1, t0.Add(-time.Second)
	}
}

func TestContainerStateTable(t *testing.T) {
	type step struct {
		at      time.Duration
		reps    []ctrView
		removed check.Status // RemovedLevel (0: warning)
		want    check.Status
		msg     string // a substring of the message
	}
	for _, tc := range []struct {
		name  string
		steps []step
	}{
		{"healthy", []step{{0, []ctrView{rep("a", "shop-web-1", healthy)}, 0, check.StatusUp,
			"running 1/1 · healthy · nginx:1.25.4 · up 2d"}}},
		{"unhealthy single is down", []step{{0, []ctrView{rep("a", "w", unhealthy)}, 0, check.StatusDown, "unhealthy · running 1/1"}}},
		{"unhealthy every replica is down", []step{{0, []ctrView{rep("a", "w1", unhealthy), rep("b", "w2", unhealthy)}, 0,
			check.StatusDown, "unhealthy"}}},
		{"unhealthy one of three is a warning", []step{{0, []ctrView{rep("a", "w1", unhealthy), rep("b", "w2", healthy),
			rep("c", "w3", healthy)}, 0, check.StatusWarning, "unhealthy 1/3"}}},
		{"starting under 15m", []step{{0, []ctrView{rep("a", "w", func(v *ctrView) {
			v.health, v.startedAt = "starting", t0.Add(-10*time.Minute)
		})}, 0, check.StatusUp, "starting"}}},
		{"starting over 15m", []step{{0, []ctrView{rep("a", "w", func(v *ctrView) {
			v.health, v.startedAt = "starting", t0.Add(-20*time.Minute)
		})}, 0, check.StatusWarning, "health check starting for 20m"}}},
		{"2/3 running", []step{{0, []ctrView{rep("a", "w1"), rep("b", "w2"), rep("c", "w3", exited(1))}, 0,
			check.StatusWarning, "1 exited · running 2/3"}}},
		{"paused counts as not running", []step{{0, []ctrView{rep("a", "w1"), rep("b", "w2", func(v *ctrView) { v.state = "paused" })}, 0,
			check.StatusWarning, "1 paused · running 1/2"}}},
		{"none running is down", []step{{0, []ctrView{rep("a", "w1", exited(1)), rep("b", "w2", exited(2))}, 0,
			check.StatusDown, "exited (code"}}},
		{"oom exit not restarted is down", []step{{0, []ctrView{rep("a", "w", exited(137), func(v *ctrView) { v.oomKilled = true })}, 0,
			check.StatusDown, "exited (137, out of memory)"}}},
		{"paused alone is a warning", []step{{0, []ctrView{rep("a", "w", func(v *ctrView) { v.state = "paused" })}, 0,
			check.StatusWarning, "1 paused · running 0/1"}}},
		{"restarting is up to the crash loop", []step{
			{0, []ctrView{rep("a", "w", restarting(1))}, 0, check.StatusUp, "running 0/1 · 1 restarting"},
			{time.Minute, []ctrView{rep("a", "w", restarting(2))}, 0, check.StatusUp, "1 restarting"},
			{2 * time.Minute, []ctrView{rep("a", "w")}, 0, check.StatusUp, "running 1/1"},
			{3 * time.Minute, []ctrView{rep("a", "w", restarting(3))}, 0, check.StatusUp, ""},
			{4 * time.Minute, []ctrView{rep("a", "w", restarting(5))}, 0, check.StatusWarning, "crash loop: 4 restarts"},
			{5 * time.Minute, []ctrView{rep("a", "w", restarting(6))}, 0, check.StatusWarning, ""},
			{6 * time.Minute, []ctrView{rep("a", "w", restarting(7))}, 0, check.StatusWarning, ""},
			{7 * time.Minute, []ctrView{rep("a", "w", restarting(8))}, 0, check.StatusDown, "crash loop"},
		}},
		{"restarting beside running replicas", []step{{0, []ctrView{rep("a", "w1"), rep("b", "w2", restarting(1))}, 0,
			check.StatusUp, "running 1/2 · 1 restarting"}}},
		{"created never started is down", []step{{0, []ctrView{rep("a", "w", func(v *ctrView) { v.state = "created" })}, 0,
			check.StatusDown, "created, never started"}}},
		{"dead is down", []step{{0, []ctrView{rep("a", "w", func(v *ctrView) { v.state = "dead" })}, 0,
			check.StatusDown, "dead"}}},
		{"recreate is not a restart", []step{
			{0, []ctrView{rep("a", "w1"), rep("b", "w2")}, 0, check.StatusUp, "running 2/2"},
			{time.Minute, []ctrView{rep("c", "w1", func(v *ctrView) { v.image, v.created, v.startedAt = "nginx:1.25.5", t0, t0 }),
				rep("d", "w2", func(v *ctrView) { v.image, v.created, v.startedAt = "nginx:1.25.5", t0, t0 })}, 0,
				check.StatusUp, "recreated: nginx:1.25.4 -> nginx:1.25.5"},
			{2 * time.Minute, []ctrView{rep("c", "w1", func(v *ctrView) { v.image = "nginx:1.25.5" }),
				rep("d", "w2", func(v *ctrView) { v.image = "nginx:1.25.5" })}, 0, check.StatusUp, "running 2/2 · nginx:1.25.5"},
		}},
		{"a recreate loop counts", []step{
			{0, []ctrView{rep("a", "w")}, 0, check.StatusUp, ""},
			{time.Minute, []ctrView{rep("b", "w")}, 0, check.StatusUp, "recreated"},
			{2 * time.Minute, []ctrView{rep("c", "w")}, 0, check.StatusUp, "recreated"},
			{3 * time.Minute, []ctrView{rep("d", "w")}, 0, check.StatusWarning, "crash loop: 3 restarts in the last 10m"},
		}},
		{"restart count loop: 3 warns, 6 is down", []step{
			{0, []ctrView{rep("a", "w")}, 0, check.StatusUp, ""},
			{time.Minute, []ctrView{rep("a", "w", restarts(1))}, 0, check.StatusUp, ""},
			{2 * time.Minute, []ctrView{rep("a", "w", restarts(2))}, 0, check.StatusUp, ""},
			{3 * time.Minute, []ctrView{rep("a", "w", restarts(4))}, 0, check.StatusWarning, "crash loop: 4 restarts"},
			{4 * time.Minute, []ctrView{rep("a", "w", restarts(5))}, 0, check.StatusWarning, ""},
			{5 * time.Minute, []ctrView{rep("a", "w", restarts(6))}, 0, check.StatusWarning, ""},
			{6 * time.Minute, []ctrView{rep("a", "w", restarts(7))}, 0, check.StatusDown, "crash loop: 7 restarts"},
			// The loop ages out of the window.
			{17 * time.Minute, []ctrView{rep("a", "w", restarts(7))}, 0, check.StatusUp, ""},
		}},
		{"a deploy is one run", []step{
			{0, []ctrView{rep("a", "w1"), rep("b", "w2"), rep("c", "w3")}, 0, check.StatusUp, ""},
			{time.Minute, []ctrView{rep("d", "w1"), rep("e", "w2"), rep("f", "w3")}, 0, check.StatusUp, "recreated"},
			{2 * time.Minute, []ctrView{rep("g", "w1"), rep("h", "w2"), rep("i", "w3")}, 0, check.StatusUp, "recreated"},
		}},
		{"deploys of new images are quiet", []step{
			{0, []ctrView{rep("a", "w", img("v0"))}, 0, check.StatusUp, ""},
			{90 * time.Second, []ctrView{rep("b", "w", img("v1"))}, 0, check.StatusUp, "recreated: shop/web:v0 -> shop/web:v1"},
			{3 * time.Minute, []ctrView{rep("c", "w", img("v2"))}, 0, check.StatusUp, ""},
			{270 * time.Second, []ctrView{rep("d", "w", img("v3"))}, 0, check.StatusUp, ""},
			{6 * time.Minute, []ctrView{rep("e", "w", img("v4"))}, 0, check.StatusUp, ""},
			{450 * time.Second, []ctrView{rep("f", "w", img("v5"))}, 0, check.StatusUp, ""},
			{9 * time.Minute, []ctrView{rep("g", "w", img("v6"))}, 0, check.StatusUp, "recreated: shop/web:v5 -> shop/web:v6"},
		}},
		{"a deploy replacing a failed container counts", []step{
			{0, []ctrView{rep("a", "w", img("v0"))}, 0, check.StatusUp, ""},
			{time.Minute, []ctrView{rep("a", "w", img("v0"), exited(1))}, 0, check.StatusDown, "exited (code 1)"},
			{2 * time.Minute, []ctrView{rep("b", "w", img("v1"))}, 0, check.StatusUp, "recreated"},
			{3 * time.Minute, []ctrView{rep("b", "w", img("v1"), exited(1))}, 0, check.StatusDown, ""},
			{4 * time.Minute, []ctrView{rep("c", "w", img("v2"))}, 0, check.StatusUp, ""},
			{5 * time.Minute, []ctrView{rep("c", "w", img("v2"), exited(1))}, 0, check.StatusDown, ""},
			{6 * time.Minute, []ctrView{rep("d", "w", img("v3"))}, 0, check.StatusWarning, "crash loop: 3 restarts"},
		}},
		{"dockerd restart is not a restart", []step{
			{0, []ctrView{rep("a", "w1"), rep("b", "w2")}, 0, check.StatusUp, ""},
			// Same IDs; the daemon's restart is recorded as restartBase.
			{time.Minute, []ctrView{rep("a", "w1", restarts(1), func(v *ctrView) { v.restartBase, v.startedAt = 1, t0 }),
				rep("b", "w2", restarts(1), func(v *ctrView) { v.restartBase, v.startedAt = 1, t0 })}, 0, check.StatusUp, "up 1m"},
			{2 * time.Minute, []ctrView{rep("a", "w1", restarts(1), func(v *ctrView) { v.restartBase = 1 }),
				rep("b", "w2", restarts(1), func(v *ctrView) { v.restartBase = 1 })}, 0, check.StatusUp, ""},
		}},
		{"oom restarted is a warning for 10m", []step{
			{0, []ctrView{rep("a", "w")}, 0, check.StatusUp, ""},
			{time.Minute, []ctrView{rep("a", "w", restarts(1), func(v *ctrView) { v.oomAt = t0.Add(50 * time.Second) })}, 0,
				check.StatusWarning, "restarted after an out-of-memory kill"},
			{12 * time.Minute, []ctrView{rep("a", "w", restarts(1), func(v *ctrView) { v.oomAt = t0.Add(50 * time.Second) })}, 0,
				check.StatusUp, ""},
		}},
		// The agent starts (an upgrade, a reboot, the socket back) in the
		// middle of a crash loop it had reported: the runs before are not
		// known, so up is not reported until they would have aged out; the
		// loop counted again, or another problem, is reported at once.
		{"agent start mid crash loop holds up", []step{
			{0, []ctrView{rep("a", "w", restarts(7), startedAgo(30*time.Second))}, 0, statusSilent, ""},
			{time.Minute, []ctrView{rep("a", "w", restarts(8), startedAgo(0))}, 0, statusSilent, ""},
			{2 * time.Minute, []ctrView{rep("a", "w", restarts(9), startedAgo(-time.Minute))}, 0, statusSilent, ""},
			{3 * time.Minute, []ctrView{rep("a", "w", restarts(10), startedAgo(-2*time.Minute))}, 0,
				check.StatusWarning, "crash loop: 3 restarts"},
			{4 * time.Minute, []ctrView{rep("a", "w", restarting(11))}, 0, check.StatusWarning, ""},
			{5 * time.Minute, []ctrView{rep("a", "w", restarts(12), startedAgo(-4*time.Minute))}, 0, check.StatusWarning, ""},
			{6 * time.Minute, []ctrView{rep("a", "w", restarts(13), startedAgo(-5*time.Minute))}, 0,
				check.StatusDown, "crash loop: 6 restarts"},
		}},
		{"agent start after a loop ended reports up once it would have aged out", []step{
			{0, []ctrView{rep("a", "w", restarts(7), startedAgo(time.Minute))}, 0, statusSilent, ""},
			{8*time.Minute + 59*time.Second, []ctrView{rep("a", "w", restarts(7), startedAgo(time.Minute))}, 0, statusSilent, ""},
			{9 * time.Minute, []ctrView{rep("a", "w", restarts(7), startedAgo(time.Minute))}, 0, check.StatusUp, "running 1/1"},
		}},
		{"agent start: an old restart or a down container is reported at once", []step{
			{0, []ctrView{rep("a", "w1", restarts(7), startedAgo(11*time.Minute)),
				rep("b", "w2", restarts(2), startedAgo(time.Hour))}, 0, check.StatusUp, "running 2/2"},
		}},
		{"agent start: down is reported while unsure", []step{
			{0, []ctrView{rep("a", "w", restarts(3), startedAgo(time.Minute), exited(1))}, 0, check.StatusDown, "exited (code 1)"},
			{time.Minute, []ctrView{rep("a", "w", restarts(4), startedAgo(0))}, 0, statusSilent, ""},
		}},
		{"removed by default is a warning", []step{
			{0, []ctrView{rep("a", "w")}, 0, check.StatusUp, ""},
			{time.Minute, nil, 0, check.StatusWarning, "removed"},
		}},
		{"removed when chosen is down", []step{
			{0, []ctrView{rep("a", "w")}, check.StatusDown, check.StatusUp, ""},
			{time.Minute, nil, check.StatusDown, check.StatusDown, "removed"},
			// Back with a new container: a recreate.
			{2 * time.Minute, []ctrView{rep("b", "w")}, check.StatusDown, check.StatusUp, "recreated: nginx:1.25.4"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tr containerTrack
			for i, s := range tc.steps {
				removed := s.removed
				if removed == check.StatusUnknown {
					removed = check.StatusWarning
				}
				r := tr.eval(t0.Add(s.at), s.reps, removed)
				require.Equal(t, s.want, r.Status, "step %d: %s", i, r.Message)
				if s.want == statusSilent {
					continue
				}
				require.Contains(t, r.Message, s.msg, "step %d", i)
				require.NotNil(t, r.Container)
				require.Equal(t, "container", r.Container.Kind)
				require.NotContains(t, r.Message, "curl:", "health output never goes in the message")
			}
		})
	}
}

func TestContainerResultDetail(t *testing.T) {
	var tr containerTrack
	reps := []ctrView{
		rep("a", "shop-web-1", unhealthy, func(v *ctrView) { v.imageVersion, v.imageRevision = "1.25.4", "abc" }),
		rep("b", "shop-web-2", healthy, exited(3)),
	}
	r := tr.eval(t0, reps, check.StatusWarning)
	c := r.Container
	require.Equal(t, "nginx:1.25.4", c.Image)
	require.Equal(t, "1.25.4", c.ImageVersion)
	require.Equal(t, "shop", c.Project)
	require.Equal(t, "web", c.Service)
	require.Equal(t, 1, c.Running)
	require.Equal(t, 2, c.Total)
	require.Equal(t, "unhealthy", c.Health)
	require.Equal(t, "curl: (7) connection refused", c.HealthOutput)
	require.Equal(t, 600, c.RunsWindowS)
	require.Len(t, c.Replicas, 2)
	require.Equal(t, "shop-web-1", c.Replicas[0].Name)
	require.Len(t, c.Replicas[0].ID, 12)
	require.Nil(t, c.Replicas[0].ExitCode)
	require.Equal(t, 3, *c.Replicas[1].ExitCode)
	require.NotNil(t, c.Replicas[1].FinishedAt)
}

func TestShortAge(t *testing.T) {
	require.Equal(t, "45s", shortAge(45*time.Second))
	require.Equal(t, "12m", shortAge(12*time.Minute))
	require.Equal(t, "5h", shortAge(5*time.Hour+time.Minute))
	require.Equal(t, "2d", shortAge(50*time.Hour))
	require.Equal(t, "0s", shortAge(-time.Second))
}
