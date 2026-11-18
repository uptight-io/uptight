package hostres

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDetectHostV2(t *testing.T) {
	root := fixture(t, "host")
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, false))
	// In a container marker's presence the agent's own service cgroup is
	// still never chosen: it has no cpu.stat, and the root has neither
	// memory.max nor cpu.max.
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, true))
}

func TestDetectHostV2RootCgroupPath(t *testing.T) {
	// A process in the host's root cgroup ("0::/") is the host itself.
	root := copyTree(t, "host")
	writeFiles(t, root, map[string]string{"proc/self/cgroup": "0::/\n"})
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, true))
}

func TestDetectCgroup2Namespace(t *testing.T) {
	root := fixture(t, "cgroup2")
	cg := root + "/sys/fs/cgroup"
	want := Mode{Kind: ModeCgroup2, Root: root, CPUDir: cg, MemDir: cg, CPUSetDir: cg}
	require.Equal(t, want, Detect(root, true))

	// LXC: no marker file, and no container flag.
	lxc := copyTree(t, "cgroup2")
	require.NoError(t, os.Remove(filepath.Join(lxc, ".dockerenv")))
	cg = lxc + "/sys/fs/cgroup"
	require.Equal(t, Mode{Kind: ModeCgroup2, Root: lxc, CPUDir: cg, MemDir: cg, CPUSetDir: cg}, Detect(lxc, false))
}

func TestDetectCgroup2HostNamespace(t *testing.T) {
	files := map[string]string{
		"sys/fs/cgroup/cgroup.controllers":                           "cpuset cpu io memory pids\n",
		"sys/fs/cgroup/cpu.stat":                                     "usage_usec 1\n",
		"proc/self/cgroup":                                           "0::/system.slice/docker-abc.scope\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/cpu.stat":       "usage_usec 1\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/memory.current": "1\n",
		"sys/fs/cgroup/system.slice/docker-abc.scope/memory.max":     "max\n",
	}
	root := tree(t, files)
	dir := root + "/sys/fs/cgroup/system.slice/docker-abc.scope"
	require.Equal(t, Mode{Kind: ModeCgroup2, Root: root, CPUDir: dir, MemDir: dir, CPUSetDir: dir}, Detect(root, true))
	require.Equal(t, Mode{Kind: ModeHost, Root: root, HostsContainers: true}, Detect(root, false))

	files["proc/self/cgroup"] = "0::/../../x\n"
	root = tree(t, files)
	require.Equal(t, Mode{Kind: ModeHost, Root: root, HostsContainers: true}, Detect(root, true))

	// A path that does not exist under the cgroup root.
	files["proc/self/cgroup"] = "0::/system.slice/missing.scope\n"
	root = tree(t, files)
	require.Equal(t, ModeHost, Detect(root, true).Kind)
}

func TestDetectHostsContainers(t *testing.T) {
	for _, dir := range []string{"kubepods.slice", "kubepods", "lxc", "lxc.payload.web", "docker", "machine.slice"} {
		root := copyTree(t, "host")
		writeFiles(t, root, map[string]string{"sys/fs/cgroup/" + dir + "/": ""})
		require.Equal(t, Mode{Kind: ModeHost, Root: root, HostsContainers: true}, Detect(root, false), dir)
	}
	for _, scope := range []string{"docker-1.scope", "crio-2.scope", "libpod-3.scope"} {
		root := copyTree(t, "host")
		writeFiles(t, root, map[string]string{"sys/fs/cgroup/system.slice/" + scope + "/": ""})
		require.Equal(t, Mode{Kind: ModeHost, Root: root, HostsContainers: true}, Detect(root, false), scope)
	}
	// cgroup v1: the memory hierarchy lists the container parent.
	root := copyTree(t, "bionic")
	writeFiles(t, root, map[string]string{"sys/fs/cgroup/memory/docker/": ""})
	require.Equal(t, Mode{Kind: ModeHost, Root: root, HostsContainers: true}, Detect(root, false))

	root = fixture(t, "host")
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, false))
}

func TestDetectProxmoxNS(t *testing.T) {
	root := tree(t, map[string]string{
		"sys/fs/cgroup/cgroup.controllers": "cpuset cpu io memory pids\n",
		"sys/fs/cgroup/memory.max":         "max\n",
		"sys/fs/cgroup/cpu.max":            "max 100000\n",
		"sys/fs/cgroup/cpu.stat":           "usage_usec 1\n",
	})
	cg := root + "/sys/fs/cgroup"
	require.Equal(t, Mode{Kind: ModeCgroup2, Root: root, CPUDir: cg, MemDir: cg, CPUSetDir: cg}, Detect(root, true))
}

func TestDetectCgroup1(t *testing.T) {
	root := fixture(t, "cgroup1")
	want := Mode{
		Kind:      ModeCgroup1,
		Root:      root,
		CPUDir:    root + "/sys/fs/cgroup/cpu,cpuacct",
		MemDir:    root + "/sys/fs/cgroup/memory",
		CPUSetDir: root + "/sys/fs/cgroup/cpuset",
	}
	require.Equal(t, want, Detect(root, true))
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, false))

	renamed := copyTree(t, "cgroup1")
	require.NoError(t, os.Rename(filepath.Join(renamed, "sys/fs/cgroup/cpu,cpuacct"), filepath.Join(renamed, "sys/fs/cgroup/cpuacct")))
	m := Detect(renamed, true)
	require.Equal(t, ModeCgroup1, m.Kind)
	require.Equal(t, renamed+"/sys/fs/cgroup/cpuacct", m.CPUDir)

	noCpuset := copyTree(t, "cgroup1")
	require.NoError(t, os.Remove(filepath.Join(noCpuset, "sys/fs/cgroup/cpuset/cpuset.cpus")))
	m = Detect(noCpuset, true)
	require.Equal(t, ModeCgroup1, m.Kind)
	require.Equal(t, "", m.CPUSetDir)

	noMem := copyTree(t, "cgroup1")
	require.NoError(t, os.RemoveAll(filepath.Join(noMem, "sys/fs/cgroup/memory")))
	require.Equal(t, Mode{Kind: ModeHost, Root: noMem}, Detect(noMem, true))

	// A Kubernetes pod on a v1 node has no marker file.
	pod := copyTree(t, "cgroup1")
	require.NoError(t, os.Remove(filepath.Join(pod, ".dockerenv")))
	writeFiles(t, pod, map[string]string{"proc/self/cgroup": "4:memory:/kubepods/burstable/pod1/abc\n"})
	want.Root, want.CPUDir, want.MemDir, want.CPUSetDir = pod, pod+"/sys/fs/cgroup/cpu,cpuacct", pod+"/sys/fs/cgroup/memory", pod+"/sys/fs/cgroup/cpuset"
	require.Equal(t, want, Detect(pod, false))
}

func TestDetectBionicHost(t *testing.T) {
	root := fixture(t, "bionic")
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, false))
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, true))
}

func TestDetectEmptyRoot(t *testing.T) {
	root := t.TempDir()
	require.Equal(t, Mode{Kind: ModeHost, Root: root}, Detect(root, true))
}
