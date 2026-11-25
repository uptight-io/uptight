package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agentproto"
)

const (
	defaultPackagesInterval = time.Hour
	minPackagesInterval     = 10 * time.Minute
	// maxPackagesBytes caps the JSON of the package report a push carries
	// (central's body limit leaves 3 MiB for it).
	maxPackagesBytes = 3 << 20
	// pkgTooLargeRetry is how long a package report central refused as too
	// large is held back while it does not change.
	pkgTooLargeRetry = 6 * time.Hour
	maxKernelBytes   = 256
	maxUnsupported   = 200
)

// maxDpkgStatusBytes caps how much of the dpkg status file is read (a
// 5,000-package host's is 10-20 MB). Tests lower it.
var maxDpkgStatusBytes int64 = 256 << 20

// PackageSource is where installed packages are read: the filesystem root
// (os-release, the dpkg status file and the running kernel are read under
// it) and the runner nix-store runs through.
type PackageSource struct {
	Root   string
	Runner discover.Runner
}

// CollectPackages reads the host's installed OS packages: the dpkg status
// file on Ubuntu, Debian and their derivatives, the system closure
// (discover.NixStoreCmd) on NixOS. Any other OS, or a missing dpkg status
// file, gives a report with Unsupported set, no packages and a nil error. A
// failed read (nix-store failing or timing out, a dpkg status read or parse
// error) gives the same kind of report plus a non-nil error, so a caller
// holding an earlier good report can keep it: a transient failure is not a
// host that stopped being scanned.
func CollectPackages(ctx context.Context, src PackageSource) (agentproto.PackageReport, error) {
	osr := readOSRelease(src.Root)
	r := agentproto.PackageReport{
		OS: osr["ID"], Release: osr["VERSION_ID"], Codename: osr["VERSION_CODENAME"],
		Kernel:   readKernel(src.Root),
		Packages: []agentproto.Package{},
	}
	if osr == nil && src.Root == "/" {
		// macOS, Windows and the BSDs: name the OS in the report.
		if nf := nativeOSFacts(); nf != nil {
			r.OS, r.Release = nf["os"], nf["os_version"]
		}
	}
	var readErr error
	switch {
	case r.OS == "ubuntu" || r.OS == "debian" || slices.Contains(strings.Fields(osr["ID_LIKE"]), "debian"):
		pkgs, truncated, err := readDpkgStatus(filepath.Join(src.Root, "var", "lib", "dpkg", "status"))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			r.Unsupported = "no dpkg status at /var/lib/dpkg/status"
		case err != nil:
			readErr = fmt.Errorf("dpkg status: %w", err)
			r.Unsupported = cut(readErr.Error(), maxUnsupported)
		default:
			r.Format, r.Truncated, r.Packages = "dpkg", truncated, pkgs
		}
	case r.OS == "nixos":
		out, err := src.Runner.Run(ctx, discover.NixStoreCmd)
		if err == nil {
			var pkgs []agentproto.Package
			var truncated bool
			pkgs, truncated, err = discover.ParseNixStorePaths(bytes.NewReader(out))
			if err == nil {
				r.Format, r.Truncated, r.Packages = "nix", truncated, pkgs
			}
		}
		if err != nil {
			msg := err.Error()
			if !strings.HasPrefix(msg, "nix-store: ") {
				msg = "nix-store: " + msg
			}
			r.Unsupported = cut(msg, maxUnsupported)
			readErr = errors.New(msg)
		}
	default:
		id := r.OS
		if id == "" {
			id = "unknown"
		}
		r.Unsupported = fmt.Sprintf("packages are collected on Ubuntu, Debian and NixOS only (os: %s)", id)
	}
	if r.Packages == nil {
		r.Packages = []agentproto.Package{}
	}
	return r, readErr
}

// readKernel is root/proc/sys/kernel/osrelease, trimmed; "" when unreadable.
func readKernel(root string) string {
	s, err := readCapped(filepath.Join(root, "proc", "sys", "kernel", "osrelease"), maxKernelBytes)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// readDpkgStatus parses the dpkg status file at path, reading at most
// maxDpkgStatusBytes. A file over the cap is parsed up to its last whole
// stanza and reported truncated.
func readDpkgStatus(path string) ([]agentproto.Package, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	sr := &stanzaCapReader{r: io.LimitReader(f, maxDpkgStatusBytes+1), max: maxDpkgStatusBytes}
	pkgs, truncated, err := discover.ParseDpkgStatus(sr)
	return pkgs, truncated || sr.capped, err
}

// stanzaCapReader passes r through up to the last stanza boundary (a blank
// line) it has seen. When r yields more than max bytes, the bytes after the
// last boundary are dropped and capped is set, so a cut-off stanza is never
// parsed. Otherwise the tail is passed through at EOF.
type stanzaCapReader struct {
	r       io.Reader
	max     int64
	n       int64
	pending []byte // read, not yet released: after the last boundary
	out     []byte // released, not yet returned
	buf     []byte
	eof     bool
	capped  bool
}

func (s *stanzaCapReader) Read(p []byte) (int, error) {
	for len(s.out) == 0 {
		if s.eof {
			return 0, io.EOF
		}
		if s.buf == nil {
			s.buf = make([]byte, 64<<10)
		}
		k, err := s.r.Read(s.buf)
		s.n += int64(k)
		from := max(len(s.pending)-1, 0) // a boundary may straddle reads
		s.pending = append(s.pending, s.buf[:k]...)
		if i := bytes.LastIndex(s.pending[from:], []byte("\n\n")); i >= 0 {
			end := from + i + 2
			s.out = append(s.out, s.pending[:end]...)
			s.pending = append([]byte(nil), s.pending[end:]...)
		}
		if errors.Is(err, io.EOF) {
			s.eof = true
			if s.n > s.max {
				s.capped = true
			} else {
				s.out = append(s.out, s.pending...)
			}
			s.pending = nil
		} else if err != nil {
			return 0, err
		}
	}
	k := copy(p, s.out)
	s.out = s.out[k:]
	return k, nil
}

// cut returns s cut to at most n bytes.
func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// capPackages drops packages from the end of r.Packages until the report's
// JSON is at most limit bytes, and sets Truncated when it drops any.
func capPackages(r *agentproto.PackageReport, limit int) {
	if b, err := json.Marshal(r); err == nil && len(b) <= limit {
		return
	}
	r.Truncated = true
	head := *r
	head.Packages = []agentproto.Package{}
	b, _ := json.Marshal(head)
	total := len(b)
	for i, p := range r.Packages {
		pb, _ := json.Marshal(p)
		add := len(pb)
		if i > 0 {
			add++ // the comma
		}
		if total+add > limit {
			r.Packages = r.Packages[:i]
			return
		}
		total += add
	}
}

// packageReport is this host's report: collected, or not reported because
// report_packages is false; capped to maxPackagesBytes. The error is
// CollectPackages' transient read error.
func packageReport(ctx context.Context, cfg *Config, deps Deps) (agentproto.PackageReport, error) {
	var r agentproto.PackageReport
	var err error
	if cfg.ReportPackages != nil && !*cfg.ReportPackages {
		r = agentproto.PackageReport{Unsupported: "report_packages is false in agent.yaml", Packages: []agentproto.Package{}}
	} else {
		r, err = CollectPackages(ctx, PackageSource{Root: deps.PackagesRoot, Runner: deps.Runner})
	}
	capPackages(&r, maxPackagesBytes)
	return r, err
}

// refreshPackages re-reads the installed packages. The hash is taken after
// capPackages, so it covers exactly what a push sends. With no
// Deps.PackagesRoot it does nothing: no packages and no packages_hash. A
// failed read keeps the last good report (central would otherwise resolve
// every match of the host and reopen them on the next good read); with no
// good report yet, the failure is reported as Unsupported.
func (a *Agent) refreshPackages(ctx context.Context) {
	if a.deps.PackagesRoot == "" {
		return
	}
	r, err := packageReport(ctx, a.cfg, a.deps)
	h := agentproto.PackagesHash(r)
	a.mu.Lock()
	if err != nil && a.pkgs != nil && a.pkgs.Unsupported == "" {
		a.mu.Unlock()
		slog.Warn("installed packages not read; keeping the previous list", "error", err)
		return
	}
	changed := h != a.pkgHash
	a.pkgs, a.pkgHash = &r, h
	a.mu.Unlock()
	if changed {
		slog.Info("installed packages read", "packages", len(r.Packages), "format", r.Format,
			"truncated", r.Truncated, "unsupported", r.Unsupported, "packages_hash", h)
	}
}

// packagesLoop reads the installed packages at start and every
// packages_interval. It runs on its own: nix-store may take up to a minute,
// which must not stall the observe loop.
func (a *Agent) packagesLoop(ctx context.Context) {
	if a.deps.PackagesRoot == "" {
		return
	}
	a.refreshPackages(ctx)
	t := time.NewTicker(positive(a.cfg.PackagesInterval.Duration, defaultPackagesInterval))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.refreshPackages(ctx)
		case <-a.pkgNow: // a remediation finished (remediate.go)
			a.refreshPackages(ctx)
		}
	}
}
