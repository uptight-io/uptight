// Package hostres measures how hot the box the agent runs on is: CPU busy
// %, memory used % with OOM kills, and the busiest disk's busy %, plus the
// kernel's pressure (PSI) figures where it has them. The box can be a VM,
// bare metal or a container; in a container the container's own cgroup is
// measured.
//
// The package only reads files under a root (/proc, /sys/fs/cgroup); it
// runs no command and writes nothing. Samples are cumulative counters and
// gauges kept in memory (Ring); Evaluate turns a window of samples into a
// check result.
package hostres

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	ModeHost    = "host"
	ModeCgroup2 = "cgroup v2"
	ModeCgroup1 = "cgroup v1"
)

const (
	// MinWindow and MaxWindow bound a check's averaging window.
	MinWindow = time.Minute
	MaxWindow = 30 * time.Minute
	// MinGap is the shortest gap between two kept samples.
	MinGap = 2 * time.Second
	// MaxSamples is a safety bound on the samples a Ring keeps.
	MaxSamples = 1024
	// MaxDevices is the most whole disks kept per sample.
	MaxDevices = 256
)

// Mode says where measurements are read. Dirs are absolute paths under Root.
type Mode struct {
	Kind            string // ModeHost, ModeCgroup2 or ModeCgroup1
	Root            string // the filesystem root /proc is read under
	CPUDir          string // cgroup: cpu.stat/cpu.max (v2) or cpuacct.usage/cpu.cfs_* (v1)
	MemDir          string // cgroup: memory.* files
	CPUSetDir       string // cgroup: the cpuset file's directory; "" when none
	HostsContainers bool   // host mode: the box runs containers; OOM wording only
}

// SameSource reports whether m and n read the same files: every field but
// HostsContainers, which only words OOM messages and flips whenever a
// container starts or stops on the box (a docker-*.scope comes or goes).
func (m Mode) SameSource(n Mode) bool {
	m.HostsContainers, n.HostsContainers = false, false
	return m == n
}

// Source is the inventory description of the mode: "host",
// "container (cgroup v2)" or "container (cgroup v1)".
func (m Mode) Source() string {
	if m.Kind == ModeHost || m.Kind == "" {
		return ModeHost
	}
	return "container (" + m.Kind + ")"
}

// Detect picks where measurements are read. container is the agent's
// container marker test. It never errors: anything it cannot tell is host.
//
//   - cgroup v2 whose root has memory.max or cpu.max: the agent sees a
//     cgroup namespace rooted below the host's root cgroup (Docker or
//     Kubernetes with a private cgroupns, LXC/LXD, Proxmox). That root is
//     measured, never the agent's own service cgroup inside it.
//   - cgroup v2 in a container sharing the host's cgroupns: the cgroup named
//     by /proc/self/cgroup, when it lies under the cgroup root and has
//     cpu.stat.
//   - cgroup v1 in a container (or a process whose v1 cgroup path names a
//     container runtime): the cpuacct and memory hierarchies, which the
//     runtime bind-mounts as the container's own.
//   - Otherwise the host's /proc.
func Detect(root string, container bool) Mode {
	cg := filepath.Join(root, "sys", "fs", "cgroup")
	if exists(filepath.Join(cg, "cgroup.controllers")) {
		if exists(filepath.Join(cg, "memory.max")) || exists(filepath.Join(cg, "cpu.max")) {
			return Mode{Kind: ModeCgroup2, Root: root, CPUDir: cg, MemDir: cg, CPUSetDir: cg}
		}
		if container {
			if dir, ok := selfCgroupV2(root, cg); ok && exists(filepath.Join(dir, "cpu.stat")) {
				return Mode{Kind: ModeCgroup2, Root: root, CPUDir: dir, MemDir: dir, CPUSetDir: dir}
			}
		}
		return hostMode(root)
	}
	if !container {
		container = v1ContainerPath(root)
	}
	if container {
		var cpuDir string
		for _, name := range []string{"cpu,cpuacct", "cpuacct,cpu", "cpuacct"} {
			if d := filepath.Join(cg, name); exists(filepath.Join(d, "cpuacct.usage")) {
				cpuDir = d
				break
			}
		}
		memDir := filepath.Join(cg, "memory")
		if cpuDir != "" && exists(filepath.Join(memDir, "memory.usage_in_bytes")) {
			m := Mode{Kind: ModeCgroup1, Root: root, CPUDir: cpuDir, MemDir: memDir}
			if d := filepath.Join(cg, "cpuset"); exists(filepath.Join(d, "cpuset.cpus")) {
				m.CPUSetDir = d
			}
			return m
		}
	}
	return hostMode(root)
}

// hostMode is host mode, noting whether the box runs containers: their OOM
// kills and stalls show in the host's counters too.
func hostMode(root string) Mode {
	return Mode{Kind: ModeHost, Root: root, HostsContainers: hostsContainers(root)}
}

// hostsContainers lists the cgroup roots (names only) for a container
// runtime's parent cgroup: kubepods*, docker, machine.slice or lxc* at the
// v2 root or in the v1 memory hierarchy, or a docker/crio/libpod scope
// under system.slice (the systemd cgroup driver).
func hostsContainers(root string) bool {
	cg := filepath.Join(root, "sys", "fs", "cgroup")
	for _, dir := range []string{cg, filepath.Join(cg, "memory")} {
		for _, n := range dirNames(dir) {
			if strings.HasPrefix(n, "kubepods") || n == "docker" || n == "machine.slice" || strings.HasPrefix(n, "lxc") {
				return true
			}
		}
	}
	for _, dir := range []string{filepath.Join(cg, "system.slice"), filepath.Join(cg, "memory", "system.slice")} {
		for _, n := range dirNames(dir) {
			if !strings.HasSuffix(n, ".scope") {
				continue
			}
			if strings.HasPrefix(n, "docker-") || strings.HasPrefix(n, "crio-") || strings.HasPrefix(n, "libpod-") {
				return true
			}
		}
	}
	return false
}

// dirNames lists the names in dir; nil when it cannot be read.
func dirNames(dir string) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(-1)
	return names
}

// selfCgroupV2 is the directory of this process's v2 cgroup under cg, from
// the "0::<path>" line of /proc/self/cgroup. It refuses a path with a ".."
// element (a process outside its cgroupns root) and the cgroup root itself
// (the host's root cgroup, which host mode measures).
func selfCgroupV2(root, cg string) (string, bool) {
	b, err := readCapped(filepath.Join(root, "proc", "self", "cgroup"), smallCap)
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(b), "\n") {
		path, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		path = strings.TrimSpace(path)
		for _, el := range strings.Split(path, "/") {
			if el == ".." {
				return "", false
			}
		}
		dir := filepath.Join(cg, filepath.Clean("/"+path))
		if dir == cg || !strings.HasPrefix(dir, cg+string(filepath.Separator)) {
			return "", false
		}
		return dir, true
	}
	return "", false
}

// v1ContainerPath reports whether a /proc/self/cgroup line's path names a
// container runtime: a Kubernetes pod on a v1 node has no other marker.
func v1ContainerPath(root string) bool {
	b, err := readCapped(filepath.Join(root, "proc", "self", "cgroup"), smallCap)
	if err != nil {
		return false
	}
	for _, line := range bytes.Split(b, []byte("\n")) {
		parts := strings.SplitN(string(line), ":", 3)
		if len(parts) != 3 {
			continue
		}
		p := parts[2]
		if strings.Contains(p, "/kubepods") || strings.Contains(p, "/docker/") || strings.Contains(p, "/containerd") || strings.Contains(p, "crio-") {
			return true
		}
	}
	return false
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
