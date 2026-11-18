// Package proctest builds fake /proc trees for tests. It is imported only by
// tests.
package proctest

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// WriteProc writes <root>/<pid>/{stat,cmdline,status} and, when exe or cwd are
// non-empty, the exe and cwd symlinks. cmdline is written verbatim (NUL
// separated, possibly NUL padded).
func WriteProc(t testing.TB, root string, pid, ppid int, comm, exe, cwd, cmdline string, uid, gid int, startTicks int64, tty int) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Fields after the closing paren: state ppid pgrp session tty_nr ... with
	// starttime at index 19.
	fields := make([]string, 20)
	for i := range fields {
		fields[i] = "0"
	}
	fields[0] = "S"
	fields[1] = fmt.Sprint(ppid)
	fields[4] = fmt.Sprint(tty)
	fields[19] = fmt.Sprint(startTicks)
	stat := fmt.Sprintf("%d (%s) %s\n", pid, comm, strings.Join(fields, " "))
	status := fmt.Sprintf("Name:\t%s\nUid:\t%d\t0\t0\t0\nGid:\t%d\t0\t0\t0\n", comm, uid, gid)
	for name, content := range map[string]string{"stat": stat, "cmdline": cmdline, "status": status} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range map[string]string{"exe": exe, "cwd": cwd} {
		if target == "" {
			continue
		}
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

// PM2Home creates a PM2_HOME for the daemon with the given PID: an rpc.sock
// socket and a pm2.pid naming pid. The directory is short-named so the
// socket path stays within the unix socket length limit.
func PM2Home(t testing.TB, pid int) string {
	t.Helper()
	base, err := os.MkdirTemp("", "pm2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	home := filepath.Join(base, ".pm2")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(home, "rpc.sock"))
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
	if err := os.WriteFile(filepath.Join(home, "pm2.pid"), []byte(fmt.Sprintf("%d\n", pid)), 0o644); err != nil {
		t.Fatal(err)
	}
	return home
}

// WriteEnviron writes <root>/<pid>/environ from "KEY=value" pairs.
func WriteEnviron(t testing.TB, root string, pid int, kv ...string) {
	t.Helper()
	dir := filepath.Join(root, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data := strings.Join(kv, "\x00") + "\x00"
	if err := os.WriteFile(filepath.Join(dir, "environ"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}
