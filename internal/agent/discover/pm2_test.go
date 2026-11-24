//go:build !windows

package discover

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/agent/discover/proctest"
	"github.com/brandonmc21/uptight/internal/agent/rootsafe"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/stretchr/testify/require"
)

func nvmLayout(t *testing.T) (home, bin string) {
	t.Helper()
	base := t.TempDir()
	home = filepath.Join(base, "home/deploy/.pm2")
	bin = filepath.Join(base, "home/deploy/.nvm/versions/node/v20/bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "pm2"), []byte("#!/bin/sh\n"), 0o755))
	return home, bin
}

func noPath(string) (string, error) { return "", errors.New("not found") }

// daemons returns the daemons FindPM2Daemons would query, without environ.
func daemons(procs []Process, lookPath func(string) (string, error)) []PM2Daemon {
	ds, _ := FindPM2Daemons(procs, nil, lookPath)
	return ds
}

func TestFindPM2Daemons(t *testing.T) {
	home, bin := nvmLayout(t)
	node := filepath.Join(bin, "node")
	cmdline := "PM2 v5.3.1: God Daemon (" + home + ")"

	ds := daemons([]Process{
		{PID: 10, Cmdline: cmdline, Exe: node, UID: 1000, GID: 1001},
		{PID: 11, Cmdline: "something else", Exe: node},
	}, noPath)
	require.Equal(t, []PM2Daemon{{PID: 10, UID: 1000, GID: 1001, Home: home, PM2Path: filepath.Join(bin, "pm2"), NodePath: node}}, ds)

	root := t.TempDir()
	proctest.WriteProc(t, root, 10, 1, "PM2 v5.3.1: Go", node, "", "PM2 v5.3.1: God Daemon ("+home+")\x00\x00\x00", 1000, 1001, 10, 0)
	procs, err := ProcFS{Root: root, BootTime: func() (time.Time, error) { return time.Unix(0, 0), nil }}.List()
	require.NoError(t, err)
	ds = daemons(procs, noPath)
	require.Len(t, ds, 1)
	require.Equal(t, home, ds[0].Home)
	require.Equal(t, 1001, ds[0].GID)
	require.Equal(t, node, ds[0].NodePath)
}

func TestFindPM2DaemonsFallsBackToLookPath(t *testing.T) {
	home := t.TempDir()
	node := filepath.Join(t.TempDir(), "node")
	ds := daemons([]Process{{PID: 1, Cmdline: "PM2 v5.3.1: God Daemon (" + home + ")", Exe: node, UID: 1000, GID: 1000}},
		func(string) (string, error) { return "/usr/bin/pm2", nil })
	require.Len(t, ds, 1)
	require.Equal(t, "/usr/bin/pm2", ds[0].PM2Path)
	require.Empty(t, daemons([]Process{{PID: 1, Cmdline: "PM2 v5.3.1: God Daemon (" + home + ")", Exe: node}}, noPath))
}

func TestPM2DaemonPIDs(t *testing.T) {
	home := t.TempDir()
	cmdline := "PM2 v5.3.1: God Daemon (" + home + ")"
	procs := []Process{
		{PID: 1, Cmdline: cmdline, Exe: filepath.Join(t.TempDir(), "node"), UID: 1000},
		{PID: 2, Cmdline: cmdline, UID: 0},
		{PID: 3, Cmdline: "node /srv/app/index.js"},
	}
	require.Empty(t, daemons(procs, noPath), "both daemons are skipped")
	require.Equal(t, map[int]bool{1: true, 2: true}, PM2DaemonPIDs(procs))
}

func TestPM2RootSafety(t *testing.T) {
	home, bin := nvmLayout(t)
	require.NoError(t, os.Chmod(bin, 0o777))
	t.Cleanup(func() { _ = os.Chmod(bin, 0o755) })
	ds := daemons([]Process{{PID: 5, UID: 0, GID: 0, Exe: filepath.Join(bin, "node"),
		Cmdline: "PM2 v5.3.1: God Daemon (" + home + ")"}}, noPath)
	require.Empty(t, ds)
}

const jlist = `[
 {"name":"worker","pm2_env":{"status":"online","restart_time":2}},
 {"name":"worker","pm2_env":{"status":"online","restart_time":1}},
 {"name":"worker","pm2_env":{"status":"online","restart_time":0}},
 {"name":"worker","pm2_env":{"status":"errored","restart_time":3}},
 {"name":"api","pm2_env":{"status":"online","restart_time":0}}
]
`

func TestPM2AppsParse(t *testing.T) {
	_, bin := nvmLayout(t)
	nodeBin := filepath.Join(t.TempDir(), "node/bin")
	home := proctest.PM2Home(t, 1)
	d := PM2Daemon{PID: 1, UID: 1000, GID: 1001, Home: home, PM2Path: filepath.Join(bin, "pm2"), NodePath: filepath.Join(nodeBin, "node")}
	r := &fakeRunner{out: []byte("In-memory PM2 is out-of-date\n" + jlist)}
	apps, err := PM2Apps(context.Background(), r, d)
	require.NoError(t, err)
	require.Equal(t, []PM2App{
		{Name: "api", Instances: 1, Online: 1, Statuses: []string{"online"}},
		{Name: "worker", Instances: 4, Online: 3, Restarts: 6, Statuses: []string{"errored", "online"}},
	}, apps)
	require.Equal(t, []Cmd{{
		Name: d.PM2Path, Args: []string{"jlist"}, UID: 1000, GID: 1001,
		Env: []string{"PM2_HOME=" + home, "HOME=" + filepath.Dir(home),
			fmt.Sprintf("PATH=%s:%s:/usr/local/bin:/usr/bin:/bin", nodeBin, bin)}, // node's directory first
	}}, r.cmds)
}

func TestPM2AppsErrors(t *testing.T) {
	d := PM2Daemon{PID: 9, PM2Path: "/x/pm2", NodePath: "/x/node", Home: proctest.PM2Home(t, 9)}
	_, err := PM2Apps(context.Background(), &fakeRunner{out: []byte("nothing")}, d)
	require.EqualError(t, err, "pm2 jlist: no JSON array in output")
}

func TestPM2Inventory(t *testing.T) {
	items := PM2Inventory([]PM2App{
		{Name: "worker", Instances: 4, Online: 3, Restarts: 6, User: "deploy"},
		{Name: "api", Instances: 1, Online: 1},
	})
	require.Equal(t, agentproto.InventoryItem{Kind: "pm2", Identity: "worker", Display: "worker", User: "deploy", State: "3/4 online", Description: "6 restarts"}, items[0])
	require.Equal(t, "online", items[1].State)
}

// F12: pm2 jlist runs only against a live daemon, never spawns one, and its
// JSON is taken from the last line that starts with "[".
func TestPM2AppsDaemonReady(t *testing.T) {
	daemon := func(home string) PM2Daemon {
		return PM2Daemon{PID: 4242, UID: 1000, GID: 1000, Home: home, PM2Path: "/x/pm2", NodePath: "/x/node"}
	}
	t.Run("no rpc.sock", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(home, "pm2.pid"), []byte("4242\n"), 0o644))
		r := &fakeRunner{out: []byte("[]")}
		_, err := PM2Apps(context.Background(), r, daemon(home))
		require.EqualError(t, err, "pm2 daemon 4242 not ready (rpc.sock/pm2.pid mismatch)")
		require.Empty(t, r.cmds, "the runner is not called")
	})
	t.Run("rpc.sock is not a socket", func(t *testing.T) {
		home := t.TempDir()
		require.NoError(t, os.WriteFile(filepath.Join(home, "rpc.sock"), nil, 0o644))
		require.NoError(t, os.WriteFile(filepath.Join(home, "pm2.pid"), []byte("4242\n"), 0o644))
		r := &fakeRunner{out: []byte("[]")}
		_, err := PM2Apps(context.Background(), r, daemon(home))
		require.ErrorContains(t, err, "not ready")
		require.Empty(t, r.cmds)
	})
	t.Run("pm2.pid names another process", func(t *testing.T) {
		home := proctest.PM2Home(t, 777)
		r := &fakeRunner{out: []byte("[]")}
		_, err := PM2Apps(context.Background(), r, daemon(home))
		require.ErrorContains(t, err, "not ready")
		require.Empty(t, r.cmds)
	})
	// NB-1: PM2_HOME is user-controlled; pm2.pid must never hang or flood
	// the root agent.
	for name, mk := range map[string]func(p string) error{
		"pm2.pid is a FIFO":             func(p string) error { return syscall.Mkfifo(p, 0o644) },
		"pm2.pid symlinks to /dev/zero": func(p string) error { return os.Symlink("/dev/zero", p) },
		"pm2.pid is huge": func(p string) error {
			return os.WriteFile(p, []byte(strings.Repeat("9", 1<<20)), 0o644)
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := proctest.PM2Home(t, 4242)
			p := filepath.Join(home, "pm2.pid")
			require.NoError(t, os.Remove(p))
			require.NoError(t, mk(p))
			r := &fakeRunner{out: []byte("[]")}
			done := make(chan error, 1)
			go func() { _, err := PM2Apps(context.Background(), r, daemon(home)); done <- err }()
			select {
			case err := <-done:
				require.ErrorContains(t, err, "not ready")
			case <-time.After(5 * time.Second):
				t.Fatal("PM2Apps blocked on pm2.pid")
			}
			require.Empty(t, r.cmds)
		})
	}
	t.Run("jlist spawned a daemon", func(t *testing.T) {
		r := &fakeRunner{out: []byte("[PM2] Spawning PM2 daemon with pm2_home=/x\n[PM2] PM2 Successfully daemonized\n[]")}
		_, err := PM2Apps(context.Background(), r, daemon(proctest.PM2Home(t, 4242)))
		require.EqualError(t, err, "pm2 jlist spawned a new daemon")
	})
	t.Run("warning lines before the JSON", func(t *testing.T) {
		r := &fakeRunner{out: []byte("[PM2][WARN] Current process list is not synchronized\n" +
			`[{"name":"a","pm2_env":{"status":"online","restart_time":1}}]` + "\n")}
		apps, err := PM2Apps(context.Background(), r, daemon(proctest.PM2Home(t, 4242)))
		require.NoError(t, err)
		require.Equal(t, []PM2App{{Name: "a", Instances: 1, Online: 1, Restarts: 1, Statuses: []string{"online"}}}, apps)
	})
}

// rootLayout is an nvm-style install whose pm2 beside node is a symlink into
// the pm2 package, as npm installs it.
func rootLayout(t *testing.T) (home, bin, pkg string) {
	t.Helper()
	base := t.TempDir()
	home = filepath.Join(base, "root/.pm2")
	bin = filepath.Join(base, "nvm/versions/node/v20/bin")
	pkg = filepath.Join(base, "nvm/versions/node/v20/lib/node_modules/pm2")
	require.NoError(t, os.MkdirAll(home, 0o755))
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(pkg, "bin"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "node"), []byte("node"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(pkg, "bin", "pm2"), []byte("#!/usr/bin/env node\n"), 0o755))
	require.NoError(t, os.Symlink("../lib/node_modules/pm2/bin/pm2", filepath.Join(bin, "pm2")))
	return home, bin, pkg
}

// asRootOwned makes every file look root-owned for the test, so only the
// mode check decides.
func asRootOwned(t *testing.T) {
	t.Helper()
	old := rootsafe.StatOwner
	rootsafe.StatOwner = func(os.FileInfo) (uint32, bool) { return 0, true }
	t.Cleanup(func() { rootsafe.StatOwner = old })
}

// F14: a root pm2 daemon is used only when every path on its execution path
// is root-owned and not group- or world-writable.
func TestPM2RootSafetyModes(t *testing.T) {
	find := func(home, bin string) []PM2Daemon {
		return daemons([]Process{{PID: 5, UID: 0, GID: 0, Exe: filepath.Join(bin, "node"),
			Cmdline: "PM2 v5.3.1: God Daemon (" + home + ")"}}, noPath)
	}
	t.Run("0755 everywhere is accepted", func(t *testing.T) {
		asRootOwned(t)
		home, bin, _ := rootLayout(t)
		require.Len(t, find(home, bin), 1)
	})
	t.Run("a 0775 directory is rejected", func(t *testing.T) {
		asRootOwned(t)
		home, bin, _ := rootLayout(t)
		require.NoError(t, os.Chmod(bin, 0o775))
		require.Empty(t, find(home, bin))
	})
	t.Run("a group-writable pm2 package is rejected", func(t *testing.T) {
		asRootOwned(t)
		home, bin, pkg := rootLayout(t)
		require.NoError(t, os.Chmod(pkg, 0o775))
		require.Empty(t, find(home, bin))
	})
	t.Run("a group-writable pm2 script is rejected", func(t *testing.T) {
		asRootOwned(t)
		home, bin, pkg := rootLayout(t)
		require.NoError(t, os.Chmod(filepath.Join(pkg, "bin", "pm2"), 0o775))
		require.Empty(t, find(home, bin))
	})
	t.Run("a group-writable PM2_HOME is rejected", func(t *testing.T) {
		asRootOwned(t)
		home, bin, _ := rootLayout(t)
		require.NoError(t, os.Chmod(home, 0o775))
		require.Empty(t, find(home, bin))
	})
	t.Run("not root-owned is rejected", func(t *testing.T) {
		home, bin, _ := rootLayout(t)
		old := rootsafe.StatOwner
		rootsafe.StatOwner = func(os.FileInfo) (uint32, bool) { return 1000, true }
		t.Cleanup(func() { rootsafe.StatOwner = old })
		require.Empty(t, find(home, bin))
	})
}

// F14: a daemon whose exe cannot be read is skipped, so pm2 never runs with
// PATH ".".
func TestPM2DaemonWithoutExeSkipped(t *testing.T) {
	home, _ := nvmLayout(t)
	require.Empty(t, daemons([]Process{{PID: 1, UID: 1000, GID: 1000,
		Cmdline: "PM2 v5.3.1: God Daemon (" + home + ")"}},
		func(string) (string, error) { return "/usr/bin/pm2", nil }))
}

// F13: a God Daemon whose title was cut short by a long PM2_HOME is still a
// pm2 daemon: its node children are excluded from the scan.
func TestPM2TruncatedCmdlineChildrenExcluded(t *testing.T) {
	root := t.TempDir()
	proctest.WriteProc(t, root, 1, 0, "systemd", "/sbin/init", "/", "init\x00", 0, 0, 1, 0)
	proctest.WriteProc(t, root, 10, 1, "PM2 v5.4.3: God", "/usr/bin/node", "/", "PM2 v5.4.3: God Daemon (/srv/applications/billing-\x00", 1000, 1000, 1, 0)
	proctest.WriteProc(t, root, 11, 10, "node", "/usr/bin/node", "/srv/applications/billing-svc", "node\x00/srv/applications/billing-svc/index.js\x00", 1000, 1000, 1, 0)
	fs := ProcFS{Root: root, ClockTicks: 100, BootTime: func() (time.Time, error) { return time.Unix(0, 0), nil }}
	all, err := fs.List()
	require.NoError(t, err)
	require.Equal(t, map[int]bool{10: true}, PM2DaemonPIDs(all))
	_, procs, err := Scanner{FS: fs, LongRunning: time.Minute, PM2Daemons: PM2DaemonPIDs(all),
		Now: func() time.Time { return time.Unix(0, 0).Add(time.Hour) }}.Scan()
	require.NoError(t, err)
	require.NotContains(t, procs, "node|/srv/applications/billing-svc/index.js")
}

// F13: when the title is truncated, PM2_HOME comes from the daemon's
// environment, then from $HOME/.pm2; without either the daemon is skipped.
func TestFindPM2DaemonsHomeFromEnviron(t *testing.T) {
	_, bin := nvmLayout(t)
	node := filepath.Join(bin, "node")
	root := t.TempDir()
	const cut = "PM2 v5.4.3: God Daemon (/srv/applications/billing-"
	proctest.WriteProc(t, root, 10, 1, "PM2 v5.4.3: God", node, "/", cut+"\x00", 1000, 1000, 1, 0)
	proctest.WriteEnviron(t, root, 10, "PATH=/usr/bin", "PM2_HOME=/srv/applications/billing-svc/.pm2")
	proctest.WriteProc(t, root, 20, 1, "PM2 v5.4.3: God", node, "/", cut+"\x00", 1001, 1001, 1, 0)
	proctest.WriteEnviron(t, root, 20, "HOME=/home/billing")
	proctest.WriteProc(t, root, 30, 1, "PM2 v5.4.3: God", node, "/", cut+"\x00", 1002, 1002, 1, 0)
	proctest.WriteEnviron(t, root, 30, "PATH=/usr/bin")
	fs := ProcFS{Root: root, ClockTicks: 100, BootTime: func() (time.Time, error) { return time.Unix(0, 0), nil }}
	all, err := fs.List()
	require.NoError(t, err)

	ds, skipped := FindPM2Daemons(all, fs.Environ, noPath)
	homes := map[int]string{}
	for _, d := range ds {
		homes[d.PID] = d.Home
	}
	require.Equal(t, map[int]string{10: "/srv/applications/billing-svc/.pm2", 20: "/home/billing/.pm2"}, homes)
	require.Len(t, skipped, 1)
	require.Equal(t, 30, skipped[0].PID)
	require.Contains(t, skipped[0].Reason, "PM2_HOME")
}
