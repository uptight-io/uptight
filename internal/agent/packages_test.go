package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agentproto"
)

const (
	dpkgFixture = "discover/testdata/dpkg/status"
	nixFixture  = "discover/testdata/nix/requisites.txt"
)

// ubuntuRoot is a host root with Ubuntu 22.04's os-release, the dpkg
// fixture as its status file, and kernel 5.15.0-1050-aws.
func ubuntuRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	status, err := os.ReadFile(dpkgFixture)
	require.NoError(t, err)
	writeRootFile(t, root, "etc/os-release", "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n")
	writeRootFile(t, root, "var/lib/dpkg/status", string(status))
	writeRootFile(t, root, "proc/sys/kernel/osrelease", "5.15.0-1050-aws\n")
	return root
}

// pkgRunner answers every command with out and err and records the commands.
type pkgRunner struct {
	mu   sync.Mutex
	out  []byte
	err  error
	cmds []discover.Cmd
}

func (r *pkgRunner) Run(_ context.Context, cmd discover.Cmd) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cmds = append(r.cmds, cmd)
	return r.out, r.err
}

// mustCollect is CollectPackages with no read error.
func mustCollect(t *testing.T, src PackageSource) agentproto.PackageReport {
	t.Helper()
	r, err := CollectPackages(context.Background(), src)
	require.NoError(t, err)
	return r
}

// collectErr is CollectPackages with a read error, which the report's
// Unsupported also carries.
func collectErr(t *testing.T, src PackageSource) agentproto.PackageReport {
	t.Helper()
	r, err := CollectPackages(context.Background(), src)
	require.Error(t, err)
	require.Equal(t, cut(err.Error(), maxUnsupported), r.Unsupported)
	return r
}

func TestCollectPackagesUbuntu(t *testing.T) {
	r := &pkgRunner{err: errors.New("no commands on ubuntu")}
	rep := mustCollect(t, PackageSource{Root: ubuntuRoot(t), Runner: r})
	require.Equal(t, "dpkg", rep.Format)
	require.Equal(t, "ubuntu", rep.OS)
	require.Equal(t, "22.04", rep.Release)
	require.Equal(t, "jammy", rep.Codename)
	require.Equal(t, "5.15.0-1050-aws", rep.Kernel)
	require.Empty(t, rep.Unsupported)
	require.False(t, rep.Truncated)
	require.Len(t, rep.Packages, 10)
	require.Empty(t, r.cmds, "dpkg hosts run no command")

	// Debian derivatives are read through ID_LIKE.
	root := ubuntuRoot(t)
	writeRootFile(t, root, "etc/os-release", "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"21.3\"\n")
	rep = mustCollect(t, PackageSource{Root: root, Runner: r})
	require.Equal(t, "dpkg", rep.Format)
	require.Equal(t, "linuxmint", rep.OS)
	require.Len(t, rep.Packages, 10)
}

func TestCollectPackagesNixOS(t *testing.T) {
	out, err := os.ReadFile(nixFixture)
	require.NoError(t, err)
	root := t.TempDir()
	writeRootFile(t, root, "etc/os-release", "ID=nixos\nVERSION_ID=\"24.05\"\nVERSION_CODENAME=uakari\n")
	writeRootFile(t, root, "proc/sys/kernel/osrelease", "6.6.30\n")

	r := &pkgRunner{out: out}
	rep := mustCollect(t, PackageSource{Root: root, Runner: r})
	require.Equal(t, "nix", rep.Format)
	require.Equal(t, "nixos", rep.OS)
	require.Equal(t, "24.05", rep.Release)
	require.Equal(t, "6.6.30", rep.Kernel)
	require.Empty(t, rep.Unsupported)
	require.Len(t, rep.Packages, 10)
	require.Equal(t, []discover.Cmd{discover.NixStoreCmd}, r.cmds)

	r = &pkgRunner{err: errors.New("boom")}
	rep = collectErr(t, PackageSource{Root: root, Runner: r})
	require.Equal(t, "nix-store: boom", rep.Unsupported)
	require.Empty(t, rep.Packages)
	require.Equal(t, "nixos", rep.OS)

	r = &pkgRunner{err: errors.New("nix-store: exit status 1")}
	rep = collectErr(t, PackageSource{Root: root, Runner: r})
	require.Equal(t, "nix-store: exit status 1", rep.Unsupported, "no double prefix")

	r = &pkgRunner{err: errors.New(strings.Repeat("x", 500))}
	rep = collectErr(t, PackageSource{Root: root, Runner: r})
	require.Len(t, rep.Unsupported, 200)
	require.True(t, strings.HasPrefix(rep.Unsupported, "nix-store: x"))
}

func TestCollectPackagesStatusCap(t *testing.T) {
	root := ubuntuRoot(t)
	fi, err := os.Stat(filepath.Join(root, "var/lib/dpkg/status"))
	require.NoError(t, err)
	old := maxDpkgStatusBytes
	maxDpkgStatusBytes = fi.Size() - 10
	t.Cleanup(func() { maxDpkgStatusBytes = old })

	rep := mustCollect(t, PackageSource{Root: root, Runner: &pkgRunner{}})
	require.True(t, rep.Truncated)
	require.Len(t, rep.Packages, 9)
	for _, p := range rep.Packages {
		require.NotEqual(t, "bash", p.Name, "the partial last stanza is not reported")
	}

	maxDpkgStatusBytes = fi.Size()
	rep = mustCollect(t, PackageSource{Root: root, Runner: &pkgRunner{}})
	require.False(t, rep.Truncated, "a file of exactly the cap is whole")
	require.Len(t, rep.Packages, 10)
}

func TestCollectPackagesUnsupported(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "etc/os-release", "ID=fedora\nVERSION_ID=40\n")
	rep := mustCollect(t, PackageSource{Root: root, Runner: &pkgRunner{}})
	require.Equal(t, "packages are collected on Ubuntu, Debian and NixOS only (os: fedora)", rep.Unsupported)
	require.Empty(t, rep.Packages)

	root = t.TempDir()
	writeRootFile(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04\"\n")
	rep = mustCollect(t, PackageSource{Root: root, Runner: &pkgRunner{}})
	require.Equal(t, "no dpkg status at /var/lib/dpkg/status", rep.Unsupported)
	require.Equal(t, "ubuntu", rep.OS)

	rep = mustCollect(t, PackageSource{Root: t.TempDir(), Runner: &pkgRunner{}})
	require.Equal(t, "packages are collected on Ubuntu, Debian and NixOS only (os: unknown)", rep.Unsupported)
}

func TestCapPackages(t *testing.T) {
	r := agentproto.PackageReport{Format: "dpkg", OS: "ubuntu", Release: "22.04", Kernel: "k"}
	for i := range 30000 {
		r.Packages = append(r.Packages, agentproto.Package{Name: fmt.Sprintf("%05d%s", i, strings.Repeat("n", 195)), Version: "1.0"})
	}
	in := append([]agentproto.Package(nil), r.Packages...)
	capPackages(&r, maxPackagesBytes)
	b, err := json.Marshal(r)
	require.NoError(t, err)
	require.LessOrEqual(t, len(b), maxPackagesBytes)
	require.Greater(t, len(b), maxPackagesBytes-1024, "the cap is filled")
	require.True(t, r.Truncated)
	require.Less(t, len(r.Packages), len(in))
	require.Equal(t, in[:len(r.Packages)], r.Packages)

	small := agentproto.PackageReport{Packages: in[:3]}
	capPackages(&small, maxPackagesBytes)
	require.False(t, small.Truncated)
	require.Len(t, small.Packages, 3)
}

func TestRefreshPackagesDisabled(t *testing.T) {
	a := newPushAgent(t, func(w http.ResponseWriter, r *http.Request) {})
	a.deps.PackagesRoot = ubuntuRoot(t)
	a.cfg.ReportPackages = new(false)
	a.refreshPackages(context.Background())
	require.NotNil(t, a.pkgs)
	require.Equal(t, "report_packages is false in agent.yaml", a.pkgs.Unsupported)
	require.Empty(t, a.pkgs.Packages)
	require.Equal(t, agentproto.PackagesHash(*a.pkgs), a.pkgHash)
}

func TestRefreshPackagesHashAfterCap(t *testing.T) {
	c := &pkgCentral{t: t}
	a := newPushAgent(t, c.handle)
	root := ubuntuRoot(t)
	var b strings.Builder
	for i := range 20000 {
		fmt.Fprintf(&b, "Package: %05d%s\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n\n", i, strings.Repeat("p", 200))
	}
	writeRootFile(t, root, "var/lib/dpkg/status", b.String())
	a.deps.PackagesRoot = root
	a.refreshPackages(context.Background())
	require.True(t, a.pkgs.Truncated)

	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	got := c.got()
	require.Len(t, got, 1)
	require.NotNil(t, got[0].Packages)
	require.True(t, got[0].Packages.Truncated)
	require.Equal(t, a.pkgHash, got[0].PackagesHash)
	require.Equal(t, a.pkgHash, agentproto.PackagesHash(*got[0].Packages), "the hash covers exactly what was sent")
}

func TestCollectPackagesDpkgReadError(t *testing.T) {
	root := ubuntuRoot(t)
	status := filepath.Join(root, "var/lib/dpkg/status")
	require.NoError(t, os.Remove(status))
	require.NoError(t, os.Mkdir(status, 0o755)) // reading a directory fails
	rep := collectErr(t, PackageSource{Root: root, Runner: &pkgRunner{}})
	require.True(t, strings.HasPrefix(rep.Unsupported, "dpkg status: "), rep.Unsupported)
	require.Empty(t, rep.Packages)
}

// A failed read after a good one keeps the good report: same hash, same
// packages, nothing new sent. Before any good read the failure is reported.
func TestRefreshPackagesKeepsLastGoodOnFailure(t *testing.T) {
	logs := captureLogs(t)
	out, err := os.ReadFile(nixFixture)
	require.NoError(t, err)
	root := t.TempDir()
	writeRootFile(t, root, "etc/os-release", "ID=nixos\nVERSION_ID=\"24.05\"\n")
	writeRootFile(t, root, "proc/sys/kernel/osrelease", "6.6.30\n")

	c := &pkgCentral{t: t}
	a := newPushAgent(t, c.handle)
	runner := &pkgRunner{err: errors.New("signal: killed")}
	a.deps.PackagesRoot = root
	a.deps.Runner = runner

	a.refreshPackages(context.Background())
	require.NotNil(t, a.pkgs)
	require.Equal(t, "nix-store: signal: killed", a.pkgs.Unsupported, "no good report yet: the failure is reported")

	runner.mu.Lock()
	runner.out, runner.err = out, nil
	runner.mu.Unlock()
	a.refreshPackages(context.Background())
	require.Empty(t, a.pkgs.Unsupported)
	good := *a.pkgs
	h := a.pkgHash
	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	require.NotNil(t, c.last().Packages)

	runner.mu.Lock()
	runner.out, runner.err = nil, errors.New("signal: killed")
	runner.mu.Unlock()
	a.refreshPackages(context.Background())
	require.Equal(t, h, a.pkgHash)
	require.Equal(t, good, *a.pkgs)
	require.Contains(t, logs.String(), "keeping the previous list")

	a.pushCycle(context.Background(), &st)
	p := c.last()
	require.Equal(t, h, p.PackagesHash)
	require.Nil(t, p.Packages, "the kept report was acked; nothing new is sent")
}
