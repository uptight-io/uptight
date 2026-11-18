package discover

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeRunner struct {
	out  []byte
	err  error
	cmds []Cmd
}

func (f *fakeRunner) Run(_ context.Context, cmd Cmd) ([]byte, error) {
	f.cmds = append(f.cmds, cmd)
	return f.out, f.err
}

func TestExecRunnerRefusesOtherCommands(t *testing.T) {
	_, err := ExecRunner{}.Run(context.Background(), Cmd{Name: "/bin/sh", UID: -1, GID: -1})
	require.EqualError(t, err, `refusing to run "/bin/sh"`)
}

func TestExecRunnerRefusesHalfCredential(t *testing.T) {
	_, err := ExecRunner{}.Run(context.Background(), Cmd{Name: "systemctl", UID: 1000, GID: -1})
	require.ErrorContains(t, err, "uid and gid must both be set")
}

// F14: ExecRunner pins argument shapes and never passes the agent's
// environment to children.
func TestExecRunnerPinsArguments(t *testing.T) {
	for _, cmd := range []Cmd{
		{Name: "/usr/bin/pm2", Args: []string{"start", "x"}, UID: -1, GID: -1},
		{Name: "/usr/bin/pm2", Args: nil, UID: -1, GID: -1},
		{Name: "systemctl", Args: []string{"stop", "x"}, UID: -1, GID: -1},
		{Name: "systemctl", Args: []string{"list-units", "x.service"}, UID: -1, GID: -1},
		{Name: "systemctl", Args: []string{"show", "x.service"}, UID: -1, GID: -1},
		{Name: "systemctl", Args: []string{"show", "--", "--force"}, UID: -1, GID: -1},
		{Name: "systemctl", Args: []string{"show", "--", "a.service", "-H"}, UID: -1, GID: -1},
		{Name: "systemctl", Args: []string{"show", "x", "--", "a.service"}, UID: -1, GID: -1},
		{Name: "nix-store", Args: []string{"--query", "--requisites", "/etc"}, UID: -1, GID: -1},
		{Name: "nix-store", Args: []string{"--delete", "/nix/store/x"}, UID: -1, GID: -1},
		{Name: "nix-store", Args: append(append([]string(nil), NixStoreCmd.Args...), "extra"), UID: -1, GID: -1},
		{Name: "/usr/bin/nix-store", Args: NixStoreCmd.Args, UID: -1, GID: -1},
		{Name: "/usr/bin/pm2", Args: NixStoreCmd.Args, UID: -1, GID: -1},
	} {
		_, err := ExecRunner{}.Run(context.Background(), cmd)
		require.ErrorContains(t, err, "refusing to run", "%s %v", cmd.Name, cmd.Args)
	}
}

func TestExecRunnerEnvironment(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_DB", "hunter2")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "tok")
	old := systemctlPath
	systemctlPath = func() (string, error) { return "/usr/bin/systemctl", nil }
	t.Cleanup(func() { systemctlPath = old })

	c, err := ExecRunner{}.command(context.Background(), Cmd{Name: "systemctl", UID: -1, GID: -1,
		Args: []string{"show", "--property=Id", "--no-pager", "--", "a.service"}})
	require.NoError(t, err)
	require.Equal(t, "/usr/bin/systemctl", c.Path)
	require.Equal(t, []string{"PATH=/usr/bin:/bin", "LANG=C"}, c.Env)

	c, err = ExecRunner{}.command(context.Background(), Cmd{Name: "systemctl", UID: -1, GID: -1,
		Args: []string{"list-units", "--type=service", "--all"}})
	require.NoError(t, err)
	require.Equal(t, []string{"PATH=/usr/bin:/bin", "LANG=C"}, c.Env)

	c, err = ExecRunner{}.command(context.Background(), Cmd{Name: "/opt/n/bin/pm2", Args: []string{"jlist"}, UID: -1, GID: -1})
	require.NoError(t, err)
	require.NotNil(t, c.Env, "a nil Env would inherit the agent's environment")
	require.Empty(t, c.Env)
	for _, e := range c.Env {
		require.False(t, strings.HasPrefix(e, "UPTIGHT_"), e)
	}
}

// F8: a failing command's error carries the first line of its stderr.
func TestExecRunnerReportsStderr(t *testing.T) {
	pm2 := filepath.Join(t.TempDir(), "pm2")
	require.NoError(t, os.WriteFile(pm2, []byte("#!/bin/sh\necho 'boom: daemon unreachable' >&2\necho second >&2\nexit 3\n"), 0o755))
	_, err := ExecRunner{}.Run(context.Background(), Cmd{Name: pm2, Args: []string{"jlist"}, UID: -1, GID: -1})
	require.EqualError(t, err, "pm2: exit status 3: boom: daemon unreachable")
	require.Equal(t, strings.Repeat("x", 200), firstLine("\n"+strings.Repeat("x", 300)+"\nnext", 200))
}

// A child that exits while a background process still holds its stdout must
// not hang Run: the observe loop is single-threaded and a stuck Run blinds
// every local check.
func TestExecRunnerDoesNotWaitForPipeHolders(t *testing.T) {
	oldDelay := waitDelay
	waitDelay = 200 * time.Millisecond
	t.Cleanup(func() { waitDelay = oldDelay })
	pm2 := filepath.Join(t.TempDir(), "pm2")
	require.NoError(t, os.WriteFile(pm2, []byte("#!/bin/sh\necho '[]'\nsleep 20 &\nexit 0\n"), 0o755))
	start := time.Now()
	out, err := ExecRunner{}.Run(context.Background(), Cmd{Name: pm2, Args: []string{"jlist"}, UID: -1, GID: -1})
	require.NoError(t, err, "the child itself exited 0")
	require.Equal(t, "[]\n", string(out))
	require.Less(t, time.Since(start), 5*time.Second)
}

// Output is held in memory by a root process, so it is capped.
func TestExecRunnerCapsOutput(t *testing.T) {
	oldMax := maxOutput
	maxOutput = 1024
	t.Cleanup(func() { maxOutput = oldMax })
	pm2 := filepath.Join(t.TempDir(), "pm2")
	require.NoError(t, os.WriteFile(pm2, []byte("#!/bin/sh\nhead -c 4096 /dev/zero\n"), 0o755))
	out, err := ExecRunner{}.Run(context.Background(), Cmd{Name: pm2, Args: []string{"jlist"}, UID: -1, GID: -1})
	require.ErrorContains(t, err, "output exceeds 1024 bytes")
	require.LessOrEqual(t, len(out), 1024)
}

func TestExecRunnerNixStore(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_X", "hunter2")
	dir := t.TempDir()
	bin := filepath.Join(dir, "nix-store")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755))
	old := nixStorePaths
	t.Cleanup(func() { nixStorePaths = old })

	nixStorePaths = []string{filepath.Join(dir, "missing", "nix-store"), bin}
	c, err := ExecRunner{}.command(context.Background(), NixStoreCmd)
	require.NoError(t, err)
	require.Equal(t, bin, c.Path)
	require.Equal(t, append([]string{bin}, NixStoreCmd.Args...), c.Args)
	require.Equal(t, []string{"PATH=/run/current-system/sw/bin:/usr/bin:/bin", "LANG=C"}, c.Env)

	// The caller's Env is ignored.
	cmd := NixStoreCmd
	cmd.Env = []string{"UPTIGHT_SECRET_X=hunter2"}
	c, err = ExecRunner{}.command(context.Background(), cmd)
	require.NoError(t, err)
	require.Equal(t, []string{"PATH=/run/current-system/sw/bin:/usr/bin:/bin", "LANG=C"}, c.Env)

	nixStorePaths = []string{filepath.Join(dir, "missing", "nix-store")}
	_, err = ExecRunner{}.command(context.Background(), NixStoreCmd)
	require.ErrorContains(t, err, "nix-store: not found")
	_, err = ExecRunner{}.Run(context.Background(), NixStoreCmd)
	require.ErrorContains(t, err, "nix-store: not found")
}

func TestExecRunnerTimeout(t *testing.T) {
	require.Equal(t, 15*time.Second, runTimeout(Cmd{Name: "systemctl"}))
	require.Equal(t, 60*time.Second, runTimeout(NixStoreCmd))
}
