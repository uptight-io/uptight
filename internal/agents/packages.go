package agents

import (
	"context"
	"fmt"
	"slices"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/store"
)

// vulnSince is the first uptight-agent release that reports its installed
// OS packages. It must equal the release VERSION this feature ships in
// (0.9.0).
const vulnSince = "0.9.0"

// maxPackageReportText caps the report's scalar text fields (os, release,
// codename, kernel, the unsupported reason).
const maxPackageReportText = 256

// supportsPackages reports whether an agent of version reports packages. A
// version that is not a release (a dev build) counts as current, like
// reportsFacts.
func supportsPackages(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	since, _ := parseVersion(vulnSince)
	return slices.Compare(v[:], since[:]) >= 0
}

// sanitizePackages returns r with every string passed through
// check.CleanText, the scalar fields cut to their limit, packages with an
// empty or over-long field dropped (each named in the returned messages),
// and at most agentproto.MaxPackages packages (Truncated is set when more
// were sent).
func sanitizePackages(r agentproto.PackageReport) (agentproto.PackageReport, []string) {
	out := agentproto.PackageReport{
		Format:      truncate(check.CleanText(r.Format), 16),
		OS:          truncate(check.CleanText(r.OS), maxPackageReportText),
		Release:     truncate(check.CleanText(r.Release), maxPackageReportText),
		Codename:    truncate(check.CleanText(r.Codename), maxPackageReportText),
		Kernel:      truncate(check.CleanText(r.Kernel), maxPackageReportText),
		Unsupported: truncate(check.CleanText(r.Unsupported), maxPackageReportText),
		Truncated:   r.Truncated,
		Packages:    make([]agentproto.Package, 0, min(len(r.Packages), agentproto.MaxPackages)),
	}
	var dropped []string
	for _, p := range r.Packages {
		if len(out.Packages) == agentproto.MaxPackages {
			out.Truncated = true
			dropped = append(dropped, fmt.Sprintf("%d packages over the limit of %d",
				len(r.Packages)-agentproto.MaxPackages, agentproto.MaxPackages))
			break
		}
		switch {
		case p.Name == "" || p.Version == "":
			dropped = append(dropped, fmt.Sprintf("package %q: empty name or version", truncate(p.Name, 64)))
			continue
		case len(p.Name) > agentproto.MaxPackageField, len(p.Version) > agentproto.MaxPackageField,
			len(p.Source) > agentproto.MaxPackageField, len(p.SourceVersion) > agentproto.MaxPackageField:
			dropped = append(dropped, fmt.Sprintf("package %q: field longer than %d bytes",
				truncate(p.Name, 64), agentproto.MaxPackageField))
			continue
		case len(p.Arch) > agentproto.MaxPackageArch:
			dropped = append(dropped, fmt.Sprintf("package %q: arch longer than %d bytes",
				truncate(p.Name, 64), agentproto.MaxPackageArch))
			continue
		}
		out.Packages = append(out.Packages, agentproto.Package{
			Name: check.CleanText(p.Name), Version: check.CleanText(p.Version), Arch: check.CleanText(p.Arch),
			Source: check.CleanText(p.Source), SourceVersion: check.CleanText(p.SourceVersion),
		})
	}
	return out, dropped
}

// SetPackagesHook sets the function Push calls, after the agent's lock is
// released, when an agent's stored package report changed (stored,
// replaced or deleted). It must not block.
func (m *Manager) SetPackagesHook(f func(agentID string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pkgHook = f
}

func (m *Manager) packagesHook() func(string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pkgHook
}

// pushPackages is Push step 3b: it stores a changed package report, asks
// for one whose hash central does not hold, and deletes the report of an
// agent downgraded below vulnSince. It returns whether the stored report
// changed (the hook must run).
func (m *Manager) pushPackages(ctx context.Context, a *store.Agent, req agentproto.PushRequest,
	resp *agentproto.PushResponse) (bool, error) {
	if !supportsPackages(a.Version) {
		if a.PackagesHash == "" {
			return false, nil
		}
		if err := m.st.DeleteAgentPackages(ctx, a.ID); err != nil {
			return false, fmt.Errorf("delete packages: %w", err)
		}
		a.PackagesHash = ""
		return true, nil
	}
	if req.Packages != nil {
		// The hash covers what the agent sent, so its next hash matches.
		h := agentproto.PackagesHash(*req.Packages)
		if h == a.PackagesHash {
			return false, nil // a resend after an agent restart: nothing to do
		}
		r, dropped := sanitizePackages(*req.Packages)
		m.warnDropped(a.ID, "packages", dropped)
		if err := m.st.SetAgentPackages(ctx, a.ID, r, h, m.now()); err != nil {
			return false, fmt.Errorf("set packages: %w", err)
		}
		a.PackagesHash = h
		return true, nil
	}
	if req.PackagesHash != "" && req.PackagesHash != a.PackagesHash {
		resp.NeedPackages = true
	}
	return false, nil
}
