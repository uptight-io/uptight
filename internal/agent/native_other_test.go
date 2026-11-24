//go:build !linux

package agent

import (
	"os"
	"runtime"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agentproto"
)

func TestNativeMountsAndDisks(t *testing.T) {
	ms, native, err := nativeMounts()
	require.True(t, native)
	require.NoError(t, err)
	root := "/"
	switch runtime.GOOS {
	case "windows":
		root = `C:\`
	case "darwin":
		root = "/System/Volumes/Data"
	}
	i := slices.IndexFunc(ms, func(m discover.Mount) bool { return m.MountPoint == root })
	require.GreaterOrEqual(t, i, 0, "the root filesystem is listed: %+v", ms)
	require.NotEmpty(t, ms[i].FSType)

	// readMounts uses the OS for the real mount table only.
	got, err := readMounts(defaultMountInfo)
	require.NoError(t, err)
	require.Equal(t, len(ms), len(got))

	disks := discover.SelectDisks(ms, func(p string) bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() }, nil)
	require.NotEmpty(t, disks, "at least one watchable disk")
	for _, d := range disks {
		st, err := Statfs(d.MountPoint)
		require.NoError(t, err, d.MountPoint)
		r := diskResult(d, st, agentproto.DefaultDiskSpec)
		require.NotNil(t, r.Disk, r.Message)
		require.Contains(t, r.Message, "% used")
	}
}

func TestNativeMountWanted(t *testing.T) {
	require.False(t, nativeMountWanted("darwin", "/"), "the sealed system snapshot")
	require.True(t, nativeMountWanted("freebsd", "/"))
	require.True(t, nativeMountWanted("darwin", "/System/Volumes/Data"))
	require.False(t, nativeMountWanted("darwin", "/System/Volumes/VM"))
	require.True(t, nativeMountWanted("darwin", "/Volumes/Backup"))
	require.True(t, nativeMountWanted("windows", `D:\`))
}

func TestNativeFactsAndIdentity(t *testing.T) {
	f := HostFacts(FactSource{Root: "/", Uname: KernelRelease, Arch: runtime.GOARCH})
	require.Equal(t, osIDs[runtime.GOOS], f["os"])
	require.NotEmpty(t, f["os_name"])
	require.NotEmpty(t, f["kernel"])
	require.Equal(t, runtime.GOARCH, f["arch"])

	id, ok := nativeMachineID()
	require.True(t, ok)
	require.NotEmpty(t, id)
	dir := t.TempDir()
	a, err := AgentID(defaultMachineID, dir)
	require.NoError(t, err)
	b, err := AgentID(defaultMachineID, t.TempDir())
	require.NoError(t, err)
	require.Equal(t, a, b, "stable across state directories: it comes from the machine")
	require.Len(t, a, 32)
	_, err = os.Stat(dir + "/agent-id")
	require.ErrorIs(t, err, os.ErrNotExist, "no random id saved")
}

func TestNativeProcesses(t *testing.T) {
	ps, err := discover.ProcFS{Root: "/proc"}.List()
	require.NoError(t, err)
	i := slices.IndexFunc(ps, func(p discover.Process) bool { return p.PID == os.Getpid() })
	require.GreaterOrEqual(t, i, 0, "this test process is listed")
	me := ps[i]
	require.Equal(t, os.Getppid(), me.PPID)
	require.NotEmpty(t, me.Comm)
	require.NotEmpty(t, me.Args)
	require.False(t, me.StartedAt.IsZero())
}
