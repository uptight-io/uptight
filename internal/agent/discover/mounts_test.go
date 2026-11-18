package discover

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/stretchr/testify/require"
)

func points(ms []Mount) []string {
	out := make([]string, 0, len(ms))
	for _, m := range ms {
		out = append(out, m.MountPoint)
	}
	return out
}

func fixtureMounts(t *testing.T, name string) []Mount {
	t.Helper()
	ms, err := ReadMountInfo(filepath.Join("testdata", "mountinfo", name))
	require.NoError(t, err)
	return ms
}

func parseLines(t *testing.T, lines ...string) []Mount {
	t.Helper()
	ms, err := ParseMountInfo(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	require.NoError(t, err)
	require.Len(t, ms, len(lines))
	return ms
}

func findMount(t *testing.T, ms []Mount, mountPoint string) Mount {
	t.Helper()
	for _, m := range ms {
		if m.MountPoint == mountPoint {
			return m
		}
	}
	t.Fatalf("no mount at %q", mountPoint)
	return Mount{}
}

func findMountID(t *testing.T, ms []Mount, id int) Mount {
	t.Helper()
	for _, m := range ms {
		if m.ID == id {
			return m
		}
	}
	t.Fatalf("no mount with ID %d", id)
	return Mount{}
}

func allDirs(string) bool { return true }

// recordingIsDir answers true for every path not in notDirs and records
// every path it was asked about.
type recordingIsDir struct {
	notDirs map[string]bool
	calls   []string
}

func (r *recordingIsDir) isDir(p string) bool {
	r.calls = append(r.calls, p)
	return !r.notDirs[p]
}

func TestParseMountInfoFields(t *testing.T) {
	host := fixtureMounts(t, "host.txt")
	require.Len(t, host, 16)

	require.Equal(t, Mount{
		ID: 58, ParentID: 28, Dev: "253:2", Root: "/", MountPoint: "/mnt/My Data",
		FSType: "ext4", Source: "/dev/mapper/vg0-data",
	}, findMount(t, host, "/mnt/My Data"))

	require.True(t, findMount(t, host, "/media/cdrom").SuperRO)
	require.Equal(t, "vfat", findMount(t, host, "/boot/efi").FSType)

	ps := fixtureMounts(t, "protectsystem.txt")
	require.False(t, findMountID(t, ps, 72).SuperRO, "per-mount ro must not count")

	docker := fixtureMounts(t, "docker.txt")
	require.Equal(t, "/var/lib/docker/containers/abc/resolv.conf", findMountID(t, docker, 610).Root)

	ms, err := ParseMountInfo(strings.NewReader("garbage\n1 2 3:4 / /x rw shared:1 ext4 /dev/a rw\n"))
	require.NoError(t, err)
	require.Empty(t, ms)
}

func TestParseMountInfoSkipsMalformed(t *testing.T) {
	ms, err := ParseMountInfo(strings.NewReader(strings.Join([]string{
		"x 2 8:1 / /a rw - ext4 /dev/a rw",                    // bad ID
		"1 y 8:1 / /a rw - ext4 /dev/a rw",                    // bad ParentID
		"1 2 8-1 / /a rw - ext4 /dev/a rw",                    // bad dev
		"1 2 8:x / /a rw - ext4 /dev/a rw",                    // bad dev minor
		"1 2 8:1 / /a - rw ext4 /dev/a rw x",                  // separator before index 6
		"1 2 8:1 / /a rw shared:1 shared:2 - ext4 /dev/a",     // no super options
		"1 2 8:1 / /ok rw shared:1 master:2 - ext4 /dev/a rw", // two optional fields
	}, "\n")))
	require.NoError(t, err)
	require.Equal(t, []string{"/ok"}, points(ms))
}

func TestParseMountInfoUnescapes(t *testing.T) {
	ms := parseLines(t, `1 0 8:1 /r\040oot /a\040b\011c\134d rw - ext4 /dev/my\040disk rw`)
	require.Equal(t, "/a b\tc\\d", ms[0].MountPoint)
	require.Equal(t, "/r oot", ms[0].Root)
	require.Equal(t, "/dev/my disk", ms[0].Source)
}

func TestReadMountInfoMissing(t *testing.T) {
	_, err := ReadMountInfo(filepath.Join(t.TempDir(), "nope"))
	require.Error(t, err)
	require.True(t, errors.Is(err, os.ErrNotExist), "got %v", err)
}

func TestSelectDisksHost(t *testing.T) {
	got := SelectDisks(fixtureMounts(t, "host.txt"), allDirs, nil)
	require.Equal(t, []string{"/", "/boot", "/boot/efi", "/mnt/My Data", "/var"}, points(got))
	require.Equal(t, "/", findMount(t, got, "/var").Root)
	for _, m := range got {
		require.NotContains(t, []string{"nfs4", "squashfs", "iso9660", "tmpfs", "fuse.sshfs"}, m.FSType)
	}
}

func TestSelectDisksDockerContainer(t *testing.T) {
	rec := &recordingIsDir{notDirs: map[string]bool{
		"/etc/hosts": true, "/etc/hostname": true, "/etc/resolv.conf": true,
	}}
	got := SelectDisks(fixtureMounts(t, "docker.txt"), rec.isDir, nil)
	require.Equal(t, []Mount{{
		ID: 613, ParentID: 600, Dev: "259:3", Root: "/srv/data", MountPoint: "/data",
		FSType: "ext4", Source: "/dev/nvme0n1p3",
	}}, got)
	require.NotContains(t, rec.calls, "/")
	require.NotContains(t, rec.calls, "/dev/shm")
}

func TestSelectDisksBtrfsSubvolumes(t *testing.T) {
	got := SelectDisks(fixtureMounts(t, "btrfs.txt"), allDirs, nil)
	require.Equal(t, []string{"/", "/boot/efi", "/data"}, points(got))
	root := findMount(t, got, "/")
	require.Equal(t, "/@", root.Root)
	require.Equal(t, "0:31", root.Dev)
}

func TestSelectDisksKubernetesNode(t *testing.T) {
	ms := fixtureMounts(t, "k8s.txt")
	var b strings.Builder
	id := 1000
	for i := range 3000 {
		fmt.Fprintf(&b, "%d 31 0:%d / /run/containerd/io.containerd.runtime.v2.task/k8s.io/c%d/rootfs rw,relatime - overlay overlay rw,lowerdir=/l\n", id, 1000+i, i)
		id++
	}
	for i := range 2000 {
		fmt.Fprintf(&b, "%d 25 0:%d / /var/lib/kubelet/pods/p%d/volumes/kubernetes.io~secret/s rw,relatime - tmpfs tmpfs rw\n", id, 5000+i, i)
		id++
	}
	for i := range 200 {
		fmt.Fprintf(&b, "%d 25 259:4%d / /var/lib/kubelet/pods/q%d/volumes/kubernetes.io~csi/pvc-%d/mount rw,relatime - ext4 /dev/nvme9n%d rw\n", id, i%10, i, i, i)
		id++
	}
	extra, err := ParseMountInfo(strings.NewReader(b.String()))
	require.NoError(t, err)
	require.Len(t, extra, 5200)
	ms = append(ms, extra...)

	calls := 0
	got := SelectDisks(ms, func(string) bool { calls++; return true }, nil)
	require.Equal(t, []string{"/", "/var/lib/containerd"}, points(got))
	require.Equal(t, 2, calls)
}

func TestSelectDisksStackedMountPoint(t *testing.T) {
	cases := []struct {
		name        string
		lines       []string
		dev, fsType string
	}{
		{
			name: "no parent relation, last line wins",
			lines: []string{
				"1 0 8:1 / /data rw - ext4 /dev/sda1 rw",
				"2 0 8:17 / /data rw - xfs /dev/sdb1 rw",
			},
			dev: "8:17", fsType: "xfs",
		},
		{
			name: "covering line last",
			lines: []string{
				"5 0 8:17 / /data rw - xfs /dev/sdb1 rw",
				"9 5 8:1 / /data rw - ext4 /dev/sda1 rw",
			},
			dev: "8:1", fsType: "ext4",
		},
		{
			name: "covering line first",
			lines: []string{
				"12 9 8:17 / /data rw - xfs /dev/sdb1 rw",
				"9 0 8:1 / /data rw - ext4 /dev/sda1 rw",
			},
			dev: "8:17", fsType: "xfs",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := SelectDisks(parseLines(t, tc.lines...), allDirs, nil)
			require.Len(t, got, 1)
			require.Equal(t, "/data", got[0].MountPoint)
			require.Equal(t, tc.dev, got[0].Dev)
			require.Equal(t, tc.fsType, got[0].FSType)
		})
	}
}

func TestSelectDisksProtectSystem(t *testing.T) {
	host := SelectDisks(fixtureMounts(t, "host.txt"), allDirs, nil)
	ps := SelectDisks(fixtureMounts(t, "protectsystem.txt"), allDirs, nil)
	require.Equal(t, points(host), points(ps))
	for i := range host {
		require.Equal(t, host[i].Dev, ps[i].Dev, host[i].MountPoint)
		require.Equal(t, host[i].Root, ps[i].Root, host[i].MountPoint)
		require.Equal(t, host[i].FSType, ps[i].FSType, host[i].MountPoint)
	}
	require.Equal(t, "259:2", findMount(t, ps, "/boot").Dev)
}

func TestSelectDisksAutomount(t *testing.T) {
	root := "25 1 8:1 / / rw - ext4 /dev/sda1 rw"
	autofs := "30 25 0:40 / /boot/efi rw - autofs systemd-1 rw,fd=50"
	vfat := "31 30 259:1 / /boot/efi rw - vfat /dev/nvme0n1p1 rw"
	for name, lines := range map[string][]string{
		"mounted":     {root, autofs, vfat},
		"autofs only": {root, autofs},
	} {
		t.Run(name, func(t *testing.T) {
			rec := &recordingIsDir{}
			got := SelectDisks(parseLines(t, lines...), rec.isDir, nil)
			require.Equal(t, []string{"/"}, points(got))
			require.NotContains(t, rec.calls, "/boot/efi")
		})
	}
}

func TestStacksAutomount(t *testing.T) {
	st := Stacks(parseLines(t,
		"25 1 8:1 / / rw - ext4 /dev/sda1 rw",
		"30 25 0:40 / /boot/efi rw - autofs systemd-1 rw,fd=50",
		"31 30 259:1 / /boot/efi rw - vfat /dev/nvme0n1p1 rw",
	))
	require.Len(t, st, 2)
	require.True(t, st["/boot/efi"].Automount)
	require.True(t, st["/boot/efi"].Visible)
	require.Equal(t, "vfat", st["/boot/efi"].Top.FSType)
	require.False(t, st["/"].Automount)
}

func TestStacksOverMountedParent(t *testing.T) {
	// /dev/sdb1 at /mnt/a/data, then /dev/sdc1 mounted over /mnt/a: the
	// first mount is unreachable, and statfs("/mnt/a/data") would measure
	// /dev/sdc1.
	ms := parseLines(t,
		"25 1 8:1 / / rw - ext4 /dev/sda1 rw",
		"30 25 8:17 / /mnt/a/data rw - ext4 /dev/sdb1 rw",
		"31 25 8:33 / /mnt/a rw - ext4 /dev/sdc1 rw",
	)
	st := Stacks(ms)
	require.True(t, st["/"].Visible)
	require.True(t, st["/mnt/a"].Visible)
	require.False(t, st["/mnt/a/data"].Visible)
	require.Equal(t, "8:17", st["/mnt/a/data"].Top.Dev)
	require.Equal(t, []string{"/", "/mnt/a"}, points(SelectDisks(ms, allDirs, nil)))

	// Mounted the other way round, both are visible.
	ms = parseLines(t,
		"25 1 8:1 / / rw - ext4 /dev/sda1 rw",
		"31 25 8:33 / /mnt/a rw - ext4 /dev/sdc1 rw",
		"32 31 8:17 / /mnt/a/data rw - ext4 /dev/sdb1 rw",
	)
	require.True(t, Stacks(ms)["/mnt/a/data"].Visible)
	require.Equal(t, []string{"/", "/mnt/a", "/mnt/a/data"}, points(SelectDisks(ms, allDirs, nil)))
}

func TestSelectDisksZFS(t *testing.T) {
	rec := &recordingIsDir{}
	got := SelectDisks(fixtureMounts(t, "zfs.txt"), rec.isDir, nil)
	require.Equal(t, []string{"/", "/boot", "/data", "/root"}, points(got))
	require.NotContains(t, rec.calls, "/data/.zfs/snapshot/daily-1")

	ms := append(fixtureMounts(t, "zfs.txt"), parseLines(t, "70 25 0:70 / /mnt/snap rw - zfs tank/data@manual rw")...)
	require.Equal(t, []string{"/", "/boot", "/data", "/root"}, points(SelectDisks(ms, allDirs, nil)))
}

func TestSelectDisksReadOnly(t *testing.T) {
	root := "25 1 8:1 / / rw - ext4 /dev/sda1 rw"
	got := SelectDisks(parseLines(t, root, "80 25 8:33 / /archive ro,relatime - ext4 /dev/sdc1 ro"), allDirs, nil)
	require.Equal(t, []string{"/"}, points(got))

	got = SelectDisks(parseLines(t, root, "80 25 8:33 / /archive ro,relatime - ext4 /dev/sdc1 rw"), allDirs, nil)
	require.Equal(t, []string{"/", "/archive"}, points(got))
}

func TestSelectDisksRelocatedRuntimes(t *testing.T) {
	paths := []string{
		"/data/docker",
		"/data/docker/zfs/graph/abc",
		"/data/docker/devicemapper/mnt/abc",
		"/data/docker/btrfs/subvolumes/abc",
		"/data/kubelet/pods/u1/volumes/kubernetes.io~csi/pv1/mount",
		"/data/kubelet/plugins/kubernetes.io/csi/x/globalmount",
		"/var/snap/microk8s/common/var/lib/kubelet/pods/u2/volumes/kubernetes.io~csi/pv2/mount",
		"/var/lib/k0s/kubelet/pods/u3/x",
		"/data/k8s/plugins/kubernetes.io/csi/ebs.csi.aws.com/abc/globalmount",
		"/data/k8s/pods/u5/volumes/kubernetes.io~csi/pv5/mount",
		"/var/lib/lxd/storage-pools/default/containers/c1",
		"/var/lib/incus/storage-pools/p/containers/c2",
		"/var/snap/lxd/common/lxd/storage-pools/p/containers/c3",
		"/host",
		"/host/var/lib/kubelet/pods/u4/volumes/kubernetes.io~csi/pv4/mount",
		"/host/var/lib/docker/overlay2/x",
	}
	fsTypes := []string{"ext4", "xfs", "zfs"}
	lines := []string{"25 1 8:1 / / rw - ext4 /dev/sda1 rw"}
	for i, p := range paths {
		lines = append(lines, fmt.Sprintf("%d 25 9:%d / %s rw - %s /dev/x%d rw", 100+i, i, p, fsTypes[i%3], i))
	}
	got := SelectDisks(parseLines(t, lines...), allDirs, nil)
	require.Equal(t, []string{"/", "/data/docker", "/host"}, points(got))
}

func TestSelectDisksPrefersAssigned(t *testing.T) {
	ms := append(fixtureMounts(t, "btrfs.txt"),
		parseLines(t, "70 28 0:31 / /mnt/btr_pool rw,relatime - btrfs /dev/nvme0n1p2 rw,subvolid=5,subvol=/")...)

	pick := func(got []Mount) string {
		for _, m := range got {
			if m.Dev == "0:31" {
				return m.MountPoint
			}
		}
		return ""
	}
	got := SelectDisks(ms, allDirs, nil)
	require.Equal(t, "/mnt/btr_pool", pick(got))
	require.Len(t, got, 3)

	got = SelectDisks(ms, allDirs, func(p string) bool { return p == "/" })
	require.Equal(t, "/", pick(got))
	require.Equal(t, []string{"/", "/boot/efi", "/data"}, points(got))
}

func TestSelectDisksShortestTieBreak(t *testing.T) {
	got := SelectDisks(parseLines(t,
		"1 0 8:1 / /srv/b rw - ext4 /dev/sda1 rw",
		"2 0 8:1 / /srv/a rw - ext4 /dev/sda1 rw",
		"3 0 8:1 / /srv/long rw - ext4 /dev/sda1 rw",
	), allDirs, nil)
	require.Equal(t, []string{"/srv/a"}, points(got))
}

func TestSelectDisksSkipsBadPaths(t *testing.T) {
	got := SelectDisks(parseLines(t,
		"1 0 8:1 / /mnt/a|b rw - ext4 /dev/sda1 rw",
		"2 0 8:2 / /"+strings.Repeat("x", 1024)+" rw - ext4 /dev/sda2 rw",
		"3 0 8:3 / data rw - ext4 /dev/sda3 rw",
	), allDirs, nil)
	require.Empty(t, got)
}

func TestDiskInventory(t *testing.T) {
	got := DiskInventory([]Mount{{Dev: "253:1", Root: "/", MountPoint: "/var", FSType: "xfs", Source: "/dev/mapper/vg0-var"}})
	require.Equal(t, []agentproto.InventoryItem{{
		Kind: "disk", Identity: "/var", Display: "/var", State: "mounted",
		Description: "xfs on /dev/mapper/vg0-var",
	}}, got)
}
