package discover

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover/proctest"
	"github.com/brandonmc21/uptight/internal/agentproto"
)

var boot = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func testFS(root string) ProcFS {
	return ProcFS{Root: root, ClockTicks: 100, BootTime: func() (time.Time, error) { return boot, nil }}
}

func byPID(ps []Process) map[int]Process {
	m := map[int]Process{}
	for _, p := range ps {
		m[p.PID] = p
	}
	return m
}

func TestProcStatParse(t *testing.T) {
	root := t.TempDir()
	proctest.WriteProc(t, root, 10, 1, "PM2 v5.3.1: God", "/usr/bin/node", "/home/deploy",
		"PM2 v5.3.1: God Daemon (/home/deploy/.pm2)\x00\x00\x00", 1000, 1001, 12345, 34816)
	proctest.WriteProc(t, root, 11, 7, "a) (b", "/usr/bin/x", "/", "x\x00", 0, 0, 200, 0)

	ps, err := testFS(root).List()
	require.NoError(t, err)
	m := byPID(ps)

	p := m[10]
	require.Equal(t, "PM2 v5.3.1: God", p.Comm)
	require.Equal(t, 1, p.PPID)
	require.True(t, p.HasTTY)
	require.Equal(t, boot.Add(12345*10*time.Millisecond), p.StartedAt)
	require.Equal(t, "PM2 v5.3.1: God Daemon (/home/deploy/.pm2)", p.Cmdline)
	require.Equal(t, 1000, p.UID)
	require.Equal(t, 1001, p.GID)
	require.Equal(t, "/usr/bin/node", p.Exe)
	require.Equal(t, "/home/deploy", p.Cwd)

	q := m[11]
	require.Equal(t, "a) (b", q.Comm)
	require.Equal(t, 7, q.PPID)
	require.False(t, q.HasTTY)
	require.Equal(t, boot.Add(2*time.Second), q.StartedAt)
	require.Equal(t, []string{"x"}, q.Args)
}

func TestJavaIdentity(t *testing.T) {
	cases := []struct {
		args []string
		want string
		ok   bool
	}{
		{[]string{"java", "-Xmx1g", "-jar", "/opt/billing/billing-svc.jar"}, "billing-svc.jar", true},
		{[]string{"java", "-jar", "/opt/billing/billing-svc-2.3.1.jar"}, "billing-svc.jar", true},
		{[]string{"java", "-jar", "app-1.0-SNAPSHOT.jar"}, "app.jar", true},
		{[]string{"java", "-jar", "log4j-tools.jar"}, "log4j-tools.jar", true},
		{[]string{"java", "-cp", "a.jar:b.jar", "com.example.Main", "arg"}, "com.example.Main", true},
		{[]string{"java", "-Dfoo=bar", "-m", "my.mod/my.pkg.Main"}, "my.mod/my.pkg.Main", true},
		{[]string{"java", "-version"}, "", false},
		// options that take a separate value (F7)
		{[]string{"java", "--add-opens", "java.base/java.lang=ALL-UNNAMED", "-jar", "orders.jar"}, "orders.jar", true},
		{[]string{"java", "--add-modules", "jdk.incubator.vector", "com.x.Main"}, "com.x.Main", true},
		{[]string{"java", "--add-opens=java.base/java.lang=ALL-UNNAMED", "-jar", "orders.jar"}, "orders.jar", true},
		{[]string{"java", "--add-exports", "a/b=c", "--add-reads", "a=b", "--limit-modules", "m", "--patch-module", "m=p",
			"--upgrade-module-path", "u", "--enable-native-access", "ALL-UNNAMED", "-p", "mods", "com.x.Main"}, "com.x.Main", true},
	}
	for _, c := range cases {
		got, ok := JavaIdentity(c.args)
		require.Equal(t, c.ok, ok, strings.Join(c.args, " "))
		require.Equal(t, c.want, got, strings.Join(c.args, " "))
	}
}

func TestNodeIdentity(t *testing.T) {
	cases := []struct {
		args []string
		cwd  string
		want string
		ok   bool
	}{
		{[]string{"node", "server.js"}, "/srv/app", "/srv/app/server.js", true},
		{[]string{"node", "--inspect", "dist/index.js"}, "/srv/app", "/srv/app/dist/index.js", true},
		{[]string{"node", "server.js"}, "/srv/app/releases/20261106120000", "/srv/app/current/server.js", true},
		{[]string{"node", "/srv/app/releases/v2/dist/index.js"}, "/", "/srv/app/current/dist/index.js", true},
		{[]string{"node", "-e", "1"}, "/", "", false},
		{[]string{"node"}, "/", "", false},
		// options that take a separate value (F7)
		{[]string{"node", "-r", "newrelic", "app.js"}, "/srv/a", "/srv/a/app.js", true},
		{[]string{"node", "--require=dd-trace/init", "/srv/b/server.js"}, "/", "/srv/b/server.js", true},
		{[]string{"node", "--require", "dd-trace/init", "--import", "x", "--loader", "l", "--experimental-loader", "l",
			"--env-file", ".env", "--title", "t", "--inspect-port", "9230", "-C", "dev", "--conditions", "c", "s.js"}, "/srv/c", "/srv/c/s.js", true},
	}
	for _, c := range cases {
		got, ok := NodeIdentity(Process{Args: c.args, Cwd: c.cwd})
		require.Equal(t, c.ok, ok, strings.Join(c.args, " "))
		require.Equal(t, c.want, got, strings.Join(c.args, " "))
	}
}

func TestScanFilters(t *testing.T) {
	root := t.TempDir()
	now := boot.Add(time.Hour)
	old := int64(100)                  // far older than 5 minutes
	young := int64(60*60*100 - 60*100) // 1 minute before now
	pw := filepath.Join(t.TempDir(), "passwd")
	require.NoError(t, os.WriteFile(pw, []byte("root:x:0:0::/root:/bin/sh\ndeploy:x:1000:1000::/home/deploy:/bin/sh\n"), 0o644))

	jar := func(name string) string { return "java\x00-jar\x00/opt/" + name + "\x00" }
	proctest.WriteProc(t, root, 1, 0, "systemd", "/sbin/init", "/", "init\x00", 0, 0, 1, 0)
	proctest.WriteProc(t, root, 2, 1, "cron", "/usr/sbin/cron", "/", "cron\x00", 0, 0, 1, 0)
	proctest.WriteProc(t, root, 3, 1, "pm2", "/usr/bin/node", "/", "PM2 God\x00", 1000, 1000, 1, 0)

	proctest.WriteProc(t, root, 100, 1, "java", "/usr/bin/java", "/", jar("young-1.0.jar"), 1000, 1000, young, 0)
	proctest.WriteProc(t, root, 101, 1, "java", "/usr/bin/java", "/", jar("tty.jar"), 1000, 1000, old, 34816)
	proctest.WriteProc(t, root, 102, 2, "java", "/usr/bin/java", "/", jar("cronjob.jar"), 1000, 1000, old, 0)
	proctest.WriteProc(t, root, 103, 3, "sh", "/bin/sh", "/", "sh\x00", 1000, 1000, old, 0)
	proctest.WriteProc(t, root, 104, 103, "node", "/usr/bin/node", "/srv/app", "node\x00app.js\x00", 1000, 1000, old, 0)
	proctest.WriteProc(t, root, 105, 1, "java", "/usr/bin/java", "/", jar("dup-1.2.jar"), 1000, 1000, old, 0)
	proctest.WriteProc(t, root, 106, 1, "java", "/usr/bin/java", "/", jar("dup-1.3.jar"), 1000, 1000, old, 0)
	proctest.WriteProc(t, root, 107, 1, "node", "/usr/bin/node", "/srv/web", "node\x00web.js\x00", 4242, 4242, old, 0)
	proctest.WriteProc(t, root, 108, 1, "bash", "/bin/bash", "/", "bash\x00", 0, 0, old, 0)
	// after an in-place runtime upgrade the exe and cwd links end in " (deleted)"
	proctest.WriteProc(t, root, 109, 1, "node", "/usr/bin/node (deleted)", "/srv/up (deleted)", "node\x00server.js\x00", 1000, 1000, old, 0)

	s := Scanner{FS: testFS(root), LongRunning: 5 * time.Minute, Now: func() time.Time { return now },
		PM2Daemons: map[int]bool{3: true}, PasswdPath: pw}
	items, procs, err := s.Scan()
	require.NoError(t, err)

	pids := func(k string) []int {
		var r []int
		for _, p := range procs[k] {
			r = append(r, p.PID)
		}
		return r
	}
	require.Equal(t, []int{100}, pids("java|young.jar"))
	require.Equal(t, []int{101}, pids("java|tty.jar"))
	require.Equal(t, []int{102}, pids("java|cronjob.jar"))
	require.ElementsMatch(t, []int{105, 106}, pids("java|dup.jar"))
	require.Equal(t, []int{107}, pids("node|/srv/web/web.js"))
	require.NotContains(t, procs, "node|/srv/app/app.js")
	require.Equal(t, []int{109}, pids("node|/srv/up/server.js"))
	require.Len(t, procs, 6)

	got := map[string]string{}
	users := map[string]string{}
	for _, it := range items {
		require.Equal(t, it.Identity, it.Display)
		require.Equal(t, "running", it.State)
		got[it.Kind+"|"+it.Identity] = it.Description
		users[it.Identity] = it.User
	}
	require.Equal(t, map[string]string{
		"java|dup.jar":           "pid 105 106",
		"node|/srv/web/web.js":   "pid 107",
		"node|/srv/up/server.js": "pid 109",
	}, got)
	require.Equal(t, "deploy", users["dup.jar"])
	require.Equal(t, "4242", users["/srv/web/web.js"])
}

func TestScanVanishingProcess(t *testing.T) {
	root := t.TempDir()
	proctest.WriteProc(t, root, 5, 1, "java", "/usr/bin/java", "/", "java\x00-jar\x00a.jar\x00", 0, 0, 1, 0)
	require.NoError(t, os.Remove(filepath.Join(root, "5", "cmdline")))
	proctest.WriteProc(t, root, 6, 1, "java", "/usr/bin/java", "/", "java\x00-jar\x00b.jar\x00", 0, 0, 1, 0)

	s := Scanner{FS: testFS(root), LongRunning: time.Minute, Now: func() time.Time { return boot.Add(time.Hour) }}
	_, procs, err := s.Scan()
	require.NoError(t, err)
	require.Len(t, procs, 1)
	require.Contains(t, procs, "java|b.jar")
}

// F16: children of cron and CI runners are not inventoried at any depth, and
// build-tool daemons are inventoried as ignored-builtin but never watched.
func TestScanCronCIAndBuildDaemons(t *testing.T) {
	root := t.TempDir()
	now := boot.Add(time.Hour)
	old := int64(100) // 10+ minutes before now
	jar := func(name string) string { return "java\x00-jar\x00/opt/" + name + "\x00" }
	w := func(pid, ppid int, comm, exe, cmdline string) {
		proctest.WriteProc(t, root, pid, ppid, comm, exe, "/", cmdline, 1000, 1000, old, 0)
	}
	w(1, 0, "systemd", "/sbin/init", "init\x00")
	// cron -> sh -> wrapper.sh -> java -jar job.jar
	w(2, 1, "cron", "/usr/sbin/cron", "cron\x00")
	w(20, 2, "sh", "/bin/sh", "sh\x00-c\x00wrapper.sh\x00")
	w(21, 20, "wrapper.sh", "/bin/bash", "bash\x00wrapper.sh\x00")
	w(22, 21, "java", "/usr/bin/java", jar("job.jar"))
	// Runner.Worker -> bash -> java
	w(30, 1, "Runner.Worker", "/opt/runner/bin/Runner.Worker", "Runner.Worker\x00")
	w(31, 30, "bash", "/bin/bash", "bash\x00")
	w(32, 31, "java", "/usr/bin/java", jar("ci-build.jar"))
	// a Jenkins agent's build
	w(40, 1, "java", "/usr/bin/java", jar("remoting.jar"))
	w(41, 40, "sh", "/bin/sh", "sh\x00")
	w(42, 41, "java", "/usr/bin/java", jar("integration-tests.jar"))
	// a Gradle daemon
	w(50, 1, "java", "/usr/bin/java", "java\x00-Xmx512m\x00-cp\x00/g/gradle-launcher.jar\x00org.gradle.launcher.daemon.bootstrap.GradleDaemon\x008.5\x00")
	// systemd -> java -jar app.jar
	w(60, 1, "java", "/usr/bin/java", jar("app.jar"))

	s := Scanner{FS: testFS(root), LongRunning: 5 * time.Minute, Now: func() time.Time { return now }}
	items, procs, err := s.Scan()
	require.NoError(t, err)

	states := map[string]string{}
	for _, it := range items {
		states[it.Kind+"|"+it.Identity] = it.State
	}
	require.Equal(t, map[string]string{
		"java|remoting.jar": "running",
		"java|org.gradle.launcher.daemon.bootstrap.GradleDaemon": agentproto.StateIgnoredBuiltin,
		"java|app.jar": "running",
	}, states)
	// cron and CI children stay visible to checkers; build daemons do not
	require.Contains(t, procs, "java|job.jar")
	require.Contains(t, procs, "java|ci-build.jar")
	require.Contains(t, procs, "java|integration-tests.jar")
	require.Contains(t, procs, "java|app.jar")
	require.NotContains(t, procs, "java|org.gradle.launcher.daemon.bootstrap.GradleDaemon")
}

func TestNodeOnWindows(t *testing.T) {
	require.True(t, nodeName("node.exe"))
	require.True(t, nodeName("NODE.EXE"))
	require.True(t, nodeName("node"))
	require.False(t, nodeName("node.js"))
	require.Equal(t, "node.exe", exeBase(`C:\Program Files\nodejs\node.exe`))

	id, ok := NodeIdentity(Process{Args: []string{`C:\Program Files\nodejs\node.exe`, `C:\apps\shop\server.js`}})
	require.True(t, ok)
	require.Equal(t, "C:/apps/shop/server.js", id)
	id, ok = NodeIdentity(Process{Args: []string{"node.exe", `dist\.\index.js`}, Cwd: `D:\svc\api`})
	require.True(t, ok)
	require.Equal(t, "D:/svc/api/dist/index.js", id)
	id, _ = NodeIdentity(Process{Args: []string{"node.exe", `\\fs01\apps\run.js`}})
	require.Equal(t, "//fs01/apps/run.js", id)
	id, _ = NodeIdentity(Process{Args: []string{"node", "app.js"}, Cwd: "/srv/app"})
	require.Equal(t, "/srv/app/app.js", id, "Linux paths are unchanged")
}
