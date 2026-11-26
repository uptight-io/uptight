package server

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/debversion"
	"uptight.io/uptight/internal/store"
)

// The package inventory: the installed OS packages the agents report
// (uptight-agent 0.9.0+ on Ubuntu, Debian and their derivatives through
// dpkg, and on NixOS through the system closure; report_packages: false in
// agent.yaml turns it off). It is part of every edition: the Pro edition
// matches the same reports against vulnerability feeds.
//
//   - GET /api/v1/packages searches the fleet by package name: per name, on
//     how many servers it is installed and its versions (newest first) with
//     their server counts, and for one exact name the servers that have it.
//   - GET /api/v1/servers/{id}/packages lists one server's packages, with
//     what its report says (format, OS, when central stored it).
//
// Both read agent_package_items (one row per package and server, indexed by
// server and by name), never the reports' jsonb. The search covers the live
// (enrolled, not retired, not revoked) agents; a revoked agent's page says
// it is revoked and lists nothing, a retired one has no page.
//
// The rows of a report central stored before migration 00016 (or that an
// older central stored during a rolling upgrade) are rebuilt in the
// background (packageItemsLoop), never by a read: until then the search
// counts such a server in coverage.building and misses its packages, and
// its own page rebuilds its rows (one agent, quick) before it answers.

const (
	// packagesPerPage is the default page size of GET /api/v1/packages
	// (names) and serverPackagesPerPage of GET
	// /api/v1/servers/{id}/packages (packages); maxPerPage caps both.
	packagesPerPage       = 50
	serverPackagesPerPage = 100
	// maxPackageFilter caps q, name, host and version, in bytes (the
	// longest name or version an agent may report).
	maxPackageFilter = agentproto.MaxPackageField
	// maxListVersions caps the versions listed per name in the search;
	// version_count says how many there are.
	maxListVersions = 10
	// maxExactVersions and maxExactRows cap the versions and the server
	// rows of the exact name.
	maxExactVersions = 200
	maxExactRows     = 500
	// maxUnsupportedReasons caps PackageCoverage.Unsupported.
	maxUnsupportedReasons = 10
)

// errInvalidPackageFilter answers a filter longer than maxPackageFilter.
var errInvalidPackageFilter = errors.New("invalid filter: q, name, host and version are at most 256 bytes")

// PackagesQuery is a parsed GET /api/v1/packages query.
type PackagesQuery struct {
	// Q is matched case-insensitively as a substring of the package name;
	// "" lists every name. When Name is set and Q is not, Q is Name.
	Q string
	// Name is an exact package name (case-sensitive): the response's
	// Exact lists its versions and the servers that have it. Without it,
	// a name equal to Q is the exact one.
	Name string
	// Host keeps the servers whose display host starts with it
	// (case-insensitive) or whose id is it.
	Host string
	// Version keeps only that version in Exact's rows.
	Version       string
	Page, PerPage int
}

// parsePackagesQuery reads q, name, host, version, page and per_page.
func parsePackagesQuery(v url.Values) (PackagesQuery, error) {
	q := PackagesQuery{Q: strings.TrimSpace(v.Get("q")), Name: strings.TrimSpace(v.Get("name")),
		Host: strings.TrimSpace(v.Get("host")), Version: strings.TrimSpace(v.Get("version"))}
	for _, s := range []string{q.Q, q.Name, q.Host, q.Version} {
		if len(s) > maxPackageFilter {
			return PackagesQuery{}, errInvalidPackageFilter
		}
	}
	if q.Q == "" {
		q.Q = q.Name
	}
	var err error
	if q.Page, err = positiveInt(v.Get("page"), 1, maxPage, errInvalidPage); err != nil {
		return PackagesQuery{}, err
	}
	if q.PerPage, err = positiveInt(v.Get("per_page"), packagesPerPage, maxPerPage, errInvalidPerPage); err != nil {
		return PackagesQuery{}, err
	}
	return q, nil
}

// PackageVersion is one version of a package and on how many servers it
// is installed.
type PackageVersion struct {
	Version string `json:"version"`
	Servers int    `json:"servers"`
}

// PackageRow is one package name of GET /api/v1/packages.
type PackageRow struct {
	Name string `json:"name"`
	// Servers is how many servers have it (in any version or arch).
	Servers int `json:"servers"`
	// VersionCount is how many distinct versions are installed; Versions
	// lists the newest maxListVersions of them with their server counts.
	VersionCount int              `json:"version_count"`
	Versions     []PackageVersion `json:"versions"`
}

// PackageServer is one server that has the exact package: one row per
// installed version and arch.
type PackageServer struct {
	ServerID string `json:"server_id"`
	Host     string `json:"host"`
	Version  string `json:"version"`
	Arch     string `json:"arch"`
	// Source and SourceVersion are the dpkg source package and its
	// version, "" when they equal the name and version (and always on
	// NixOS).
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
	// Format is how the server reports packages (dpkg or nix) and
	// ReportedAt when central stored its current package list.
	Format     string     `json:"format"`
	ReportedAt *time.Time `json:"reported_at"`
}

// PackageExact is the exact package of GET /api/v1/packages: every
// version (newest first, at most maxExactVersions) and the servers that
// have it (by host, at most maxExactRows rows: the first by host, then
// version and arch; Truncated when there are more, RowsTotal counts them).
type PackageExact struct {
	Name      string           `json:"name"`
	Servers   int              `json:"servers"`
	Versions  []PackageVersion `json:"versions"`
	Rows      []PackageServer  `json:"rows"`
	RowsTotal int              `json:"rows_total"`
	Truncated bool             `json:"truncated"`
}

// PackageReason is one reason servers report no packages, with how many.
type PackageReason struct {
	Reason  string `json:"reason"`
	Servers int    `json:"servers"`
}

// PackageCoverage says which of the servers searched report packages.
type PackageCoverage struct {
	// Servers counts the live agents' servers the host filter keeps.
	Servers int `json:"servers"`
	// Reporting have a package list; Unsupported sent a report without
	// one (macOS, Windows, FreeBSD, an OS without dpkg or nix, or
	// report_packages: false), most common reason first; NoReport sent
	// none yet (uptight-agent before 0.9.0, or a first report on its
	// way).
	Reporting   int             `json:"reporting"`
	Unsupported []PackageReason `json:"unsupported"`
	NoReport    int             `json:"no_report"`
	// Truncated counts the servers whose list was cut to the limit of
	// 20,000 packages.
	Truncated int `json:"truncated"`
	// Building counts the reporting servers whose list central is still
	// indexing (after an upgrade): their packages are missing from the
	// search until it is done.
	Building int `json:"building"`
}

// PackagesView is the GET /api/v1/packages response.
type PackagesView struct {
	Q       string `json:"q"`
	Host    string `json:"host"`
	Page    int    `json:"page"`
	PerPage int    `json:"per_page"`
	// Matched counts the package names that match q, which the pages
	// split.
	Matched  int             `json:"matched"`
	Coverage PackageCoverage `json:"coverage"`
	Packages []PackageRow    `json:"packages"`
	// Exact is the package named name (or, without name, the one named
	// q exactly); null when there is none on the servers searched.
	Exact *PackageExact `json:"exact"`
}

// pkgServer is one server whose packages the inventory reads.
type pkgServer struct {
	ID, Host string
}

// packageScope is the live agents' servers that pass host (a
// case-insensitive display host prefix, or the exact id; "" keeps all),
// sorted by host then id. Revoked agents are left out: they no longer
// report.
func packageScope(list []agents.AgentStatus, host string) []pkgServer {
	lh := strings.ToLower(host)
	out := []pkgServer{}
	for _, a := range list {
		if a.RevokedAt != nil {
			continue
		}
		if lh != "" && a.ID != host && !strings.HasPrefix(strings.ToLower(a.DisplayHost), lh) {
			continue
		}
		out = append(out, pkgServer{ID: a.ID, Host: a.DisplayHost})
	}
	slices.SortFunc(out, func(a, b pkgServer) int {
		return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.ID, b.ID))
	})
	return out
}

// compareVersionsDesc orders versions newest first, the way dpkg
// compares them (NixOS versions compare sensibly the same way), equal
// ones by their text.
func compareVersionsDesc(a, b string) int {
	return cmp.Or(debversion.Compare(b, a), strings.Compare(a, b))
}

// versionSpread is counts as PackageVersions, newest first, at most max.
func versionSpread(counts []store.PackageVersionCount, max int) []PackageVersion {
	out := make([]PackageVersion, 0, len(counts))
	for _, c := range counts {
		out = append(out, PackageVersion{Version: c.Version, Servers: c.Servers})
	}
	slices.SortFunc(out, func(a, b PackageVersion) int { return compareVersionsDesc(a.Version, b.Version) })
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// packageCoverage counts scope by what its servers' reports say; infos
// are the reports of scope's servers that have one.
func packageCoverage(scope []pkgServer, infos []store.PackageReportInfo) PackageCoverage {
	c := PackageCoverage{Servers: len(scope), Unsupported: []PackageReason{}}
	reasons := map[string]int{}
	for _, in := range infos {
		switch {
		case in.Format != "":
			c.Reporting++
			if in.Truncated {
				c.Truncated++
			}
			if !in.Indexed {
				c.Building++
			}
		default:
			r := in.Unsupported
			if r == "" {
				r = "no package list"
			}
			reasons[r]++
		}
	}
	c.NoReport = max(0, len(scope)-len(infos))
	for r, n := range reasons {
		c.Unsupported = append(c.Unsupported, PackageReason{Reason: r, Servers: n})
	}
	slices.SortFunc(c.Unsupported, func(a, b PackageReason) int {
		return cmp.Or(cmp.Compare(b.Servers, a.Servers), strings.Compare(a.Reason, b.Reason))
	})
	if len(c.Unsupported) > maxUnsupportedReasons {
		c.Unsupported = c.Unsupported[:maxUnsupportedReasons]
	}
	return c
}

// buildPackageRows is names with their version spread from counts.
func buildPackageRows(names []store.PackageNameCount, counts []store.PackageVersionCount) []PackageRow {
	by := map[string][]store.PackageVersionCount{}
	for _, c := range counts {
		by[c.Name] = append(by[c.Name], c)
	}
	out := make([]PackageRow, 0, len(names))
	for _, n := range names {
		out = append(out, PackageRow{Name: n.Name, Servers: n.Servers, VersionCount: n.Versions,
			Versions: versionSpread(by[n.Name], maxListVersions)})
	}
	return out
}

// buildExactRows turns items into rows by host, server id, version
// (newest first) and arch; hosts names each server and infos its report.
func buildExactRows(items []store.PackageItem, hosts map[string]string, infos map[string]store.PackageReportInfo) []PackageServer {
	out := make([]PackageServer, 0, len(items))
	for _, it := range items {
		row := PackageServer{ServerID: it.AgentID, Host: hosts[it.AgentID], Version: it.Version, Arch: it.Arch,
			Source: it.Source, SourceVersion: it.SourceVersion}
		if in, ok := infos[it.AgentID]; ok {
			at := in.UpdatedAt
			row.Format, row.ReportedAt = in.Format, &at
		}
		out = append(out, row)
	}
	slices.SortFunc(out, func(a, b PackageServer) int {
		return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.ServerID, b.ServerID),
			compareVersionsDesc(a.Version, b.Version), strings.Compare(a.Arch, b.Arch))
	})
	return out
}

func (s *Server) packageRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/packages", s.handlePackages)
	api.HandleFunc("GET /api/v1/servers/{id}/packages", s.handleServerPackages)
}

// packageItemsEvery is how often packageItemsLoop looks for stale package
// rows without being kicked: a report an older central stored during a
// rolling upgrade.
const packageItemsEvery = 5 * time.Minute

// packageItemsSync wakes packageItemsLoop. Its zero value is ready.
type packageItemsSync struct {
	once sync.Once
	c    chan struct{}
}

func (p *packageItemsSync) ch() chan struct{} {
	p.once.Do(func() { p.c = make(chan struct{}, 1) })
	return p.c
}

// kick asks packageItemsLoop to run soon; it never blocks.
func (p *packageItemsSync) kick() {
	select {
	case p.ch() <- struct{}{}:
	default:
	}
}

// packageItemsLoop rebuilds the stale package rows of the live agents in
// the background (every node runs it; they share the work): at startup,
// which after the upgrade to migration 00016 is every report, when a read
// finds a stale report, and every packageItemsEvery.
func (s *Server) packageItemsLoop(ctx context.Context) {
	t := time.NewTicker(packageItemsEvery)
	defer t.Stop()
	for {
		start := time.Now()
		if n, err := s.st.SyncPackageItems(ctx); err != nil {
			if ctx.Err() == nil {
				slog.Warn("package inventory: rebuild package rows", "error", err, "agents", n)
			}
		} else if n > 0 {
			slog.Info("package inventory: rebuilt package rows", "agents", n,
				"took", time.Since(start).Round(time.Millisecond))
		}
		select {
		case <-ctx.Done():
			return
		case <-s.pkgItems.ch():
		case <-t.C:
		}
	}
}

func (s *Server) handlePackages(w http.ResponseWriter, r *http.Request) {
	q, err := parsePackagesQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	list, err := s.manager.Agents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	view, err := s.packagesView(r.Context(), q, packageScope(list, q.Host))
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// packagesView answers q over the servers of scope.
func (s *Server) packagesView(ctx context.Context, q PackagesQuery, scope []pkgServer) (PackagesView, error) {
	view := PackagesView{Q: q.Q, Host: q.Host, Page: q.Page, PerPage: q.PerPage, Packages: []PackageRow{}}
	ids := make([]string, len(scope))
	hosts := make(map[string]string, len(scope))
	for i, sv := range scope {
		ids[i], hosts[sv.ID] = sv.ID, sv.Host
	}
	infoList, err := s.st.PackageReportInfos(ctx, ids)
	if err != nil {
		return PackagesView{}, err
	}
	view.Coverage = packageCoverage(scope, infoList)
	if slices.ContainsFunc(infoList, func(in store.PackageReportInfo) bool { return !in.Indexed }) {
		s.pkgItems.kick()
	}
	exact := cmp.Or(q.Name, q.Q)
	names, total, err := s.st.SearchPackageNames(ctx, ids, q.Q, exact, q.PerPage, (q.Page-1)*q.PerPage)
	if err != nil {
		return PackagesView{}, err
	}
	view.Matched = total
	pageNames := make([]string, len(names))
	for i, n := range names {
		pageNames[i] = n.Name
	}
	counts, err := s.st.PackageVersionCounts(ctx, ids, pageNames)
	if err != nil {
		return PackagesView{}, err
	}
	view.Packages = buildPackageRows(names, counts)
	if exact == "" {
		return view, nil
	}
	// The exact name is on the page when it is page 1; look it up anyway,
	// so any page (and a name that sorts off the page) has it.
	exactCounts, err := s.st.PackageVersionCounts(ctx, ids, []string{exact})
	if err != nil || len(exactCounts) == 0 {
		return view, err
	}
	// ids are in scope's host order: a truncated list keeps the first hosts.
	items, rowsTotal, servers, err := s.st.PackageInstalls(ctx, ids, exact, q.Version, maxExactRows)
	if err != nil {
		return PackagesView{}, err
	}
	infos := make(map[string]store.PackageReportInfo, len(infoList))
	for _, in := range infoList {
		infos[in.AgentID] = in
	}
	view.Exact = &PackageExact{Name: exact, Servers: servers, Versions: versionSpread(exactCounts, maxExactVersions),
		Rows: buildExactRows(items, hosts, infos), RowsTotal: rowsTotal, Truncated: rowsTotal > len(items)}
	return view, nil
}

// ServerPackage is one package of GET /api/v1/servers/{id}/packages.
type ServerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	// Source and SourceVersion are the dpkg source package and its
	// version, "" when they equal the name and version (and always on
	// NixOS).
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
}

// ServerPackagesView is the GET /api/v1/servers/{id}/packages response.
type ServerPackagesView struct {
	ServerID string `json:"server_id"`
	Host     string `json:"host"`
	// AgentVersion is the server's uptight-agent version; "" for a
	// server a data source reports, which never reports packages.
	AgentVersion string `json:"agent_version"`
	// Revoked is true when the server's agent is revoked: central no
	// longer takes its pushes, and lists none of its packages (the fleet
	// search leaves it out too) until its key is reset and it enrolls
	// again.
	Revoked bool `json:"revoked"`
	// Reported is true when central holds a package report of the
	// server. Without one the fields below are empty.
	Reported bool `json:"reported"`
	// Format is dpkg or nix, "" when the report has no package list and
	// Unsupported says why (not Ubuntu, Debian or NixOS; no dpkg status;
	// report_packages: false).
	Format      string `json:"format"`
	OS          string `json:"os"`
	Release     string `json:"release"`
	Codename    string `json:"codename"`
	Kernel      string `json:"kernel"`
	Unsupported string `json:"unsupported"`
	// Truncated is true when the agent cut its list to 20,000 packages.
	Truncated bool `json:"truncated"`
	// Count is how many packages the report holds; ReportedAt is when
	// central stored it. The agent sends its list again only when it
	// changes, and the hash it sends on every push tells central the
	// stored list is still current.
	Count      int        `json:"count"`
	ReportedAt *time.Time `json:"reported_at"`
	// Q filters the packages: a case-insensitive substring of the name,
	// version or source package. Matched counts those it keeps, which
	// the pages split.
	Q        string          `json:"q"`
	Page     int             `json:"page"`
	PerPage  int             `json:"per_page"`
	Matched  int             `json:"matched"`
	Packages []ServerPackage `json:"packages"`
}

// parseServerPackagesQuery reads q, page and per_page.
func parseServerPackagesQuery(v url.Values) (q string, page, perPage int, err error) {
	q = strings.TrimSpace(v.Get("q"))
	if len(q) > maxPackageFilter {
		return "", 0, 0, errors.New("invalid filter: q is at most 256 bytes")
	}
	if page, err = positiveInt(v.Get("page"), 1, maxPage, errInvalidPage); err != nil {
		return "", 0, 0, err
	}
	if perPage, err = positiveInt(v.Get("per_page"), serverPackagesPerPage, maxPerPage, errInvalidPerPage); err != nil {
		return "", 0, 0, err
	}
	return q, page, perPage, nil
}

func (s *Server) handleServerPackages(w http.ResponseWriter, r *http.Request) {
	q, page, perPage, err := parseServerPackagesQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	id := r.PathValue("id")
	view := ServerPackagesView{ServerID: id, Q: q, Page: page, PerPage: perPage, Packages: []ServerPackage{}}
	list, err := s.manager.Agents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	i := slices.IndexFunc(list, func(a agents.AgentStatus) bool { return a.ID == id })
	if i < 0 {
		// A host a data source reports is a server with no packages.
		if h, ok := findServer(s.sourceServerHosts(time.Now()), id); ok {
			view.Host = h.row.DisplayHost
			writeJSON(w, http.StatusOK, view)
			return
		}
		writeJSON(w, http.StatusNotFound, errorBody(errServerNotFound.Error()))
		return
	}
	view.Host, view.AgentVersion = list[i].DisplayHost, list[i].Version
	if list[i].RevokedAt != nil {
		view.Revoked = true
		writeJSON(w, http.StatusOK, view)
		return
	}
	infos, err := s.st.PackageReportInfos(r.Context(), []string{id})
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if len(infos) == 1 && !infos[0].Indexed {
		// Rows still stale after an upgrade: this agent's alone, now (the
		// background rebuild does the others).
		if _, err := s.st.SyncAgentPackageItems(r.Context(), id); err != nil {
			slog.Warn("package inventory: rebuild package rows", "agent", id, "error", err)
		}
	}
	if len(infos) == 1 {
		in := infos[0]
		at := in.UpdatedAt
		view.Reported, view.Format, view.OS, view.Release, view.Codename = true, in.Format, in.OS, in.Release, in.Codename
		view.Kernel, view.Unsupported, view.Truncated, view.Count, view.ReportedAt = in.Kernel, in.Unsupported, in.Truncated, in.Count, &at
		items, matched, err := s.st.AgentPackageItems(r.Context(), id, q, perPage, (page-1)*perPage)
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		view.Matched = matched
		for _, it := range items {
			view.Packages = append(view.Packages, ServerPackage{Name: it.Name, Version: it.Version, Arch: it.Arch,
				Source: it.Source, SourceVersion: it.SourceVersion})
		}
	}
	writeJSON(w, http.StatusOK, view)
}
