package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/kinds"
	"uptight.io/uptight/internal/store"
)

const (
	// groupsPerPage and rowsPerPage are the default page sizes of the
	// grouped views and of the all view.
	groupsPerPage = 50
	rowsPerPage   = 100
	maxPerPage    = 200
	// maxPage caps ?page=; past the last page a page is just empty.
	maxPage = 1_000_000
	// maxGroupRows caps the rows an expanded group ships.
	maxGroupRows = 100
	// waitingSample is how many waiting systemd identities a summary names.
	waitingSample = 3
)

// DashboardQuery is a parsed GET /api/v1/dashboard query.
type DashboardQuery struct {
	View, Sort      string
	Types, Statuses []string
	// Tags is a selector: AND across keys, OR within a key.
	Tags          map[string][]string
	Q             string
	Page, PerPage int
	Expand        []string
	// Collapse lists group keys the viewer hid: collapsed even with
	// problems, unless also in Expand.
	Collapse []string
}

var (
	errInvalidView    = errors.New("invalid view")
	errInvalidSort    = errors.New("invalid sort")
	errInvalidPage    = errors.New("invalid page")
	errInvalidPerPage = errors.New("invalid per_page")
	errInvalidStatus  = errors.New("invalid status")
	// errCriticalStatus answers status=critical: critical is a label, not a
	// status. It starts like errInvalidStatus for clients matching that.
	errCriticalStatus = errors.New(`invalid status "critical": use down (disk, cpu, memory and io checks show down as critical)`)
	errInvalidTag     = errors.New("invalid tag")
)

// commaList splits a comma-separated parameter, trimming and dropping empty
// items; nil when none remain.
func commaList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parseStatuses reads a comma list of check statuses.
func parseStatuses(v string) ([]string, error) {
	list := commaList(v)
	for _, s := range list {
		if _, err := check.ParseStatus(s); err != nil {
			if s == alert.LabelCritical {
				return nil, errCriticalStatus
			}
			return nil, errInvalidStatus
		}
	}
	return list, nil
}

// positiveInt parses v as an integer in 1..max, def when v is empty.
func positiveInt(v string, def, max int, bad error) (int, error) {
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, bad
	}
	return n, nil
}

var (
	// dashboardViews are the values of ?view=: by server, by service, by
	// check type, or one flat list.
	dashboardViews = []string{"server", "service", "type", "all"}
	// dashboardSorts are the values of ?sort=. problems, name, type and
	// change order groups and rows; groupSorts order groups only (their
	// rows, and the rows of view=all, sort as problems).
	dashboardSorts = append([]string{"problems", "name", "type", "change"}, groupSorts...)
	// groupSorts order groups by their counts: issues (down, warning and
	// unknown rows), critical (down rows), warning (warning rows) and hosts
	// (HostsAffected, meant for view=type).
	groupSorts = []string{"issues", "critical", "warning", "hosts"}
)

// parseDashboardQuery reads view, sort, type, status, tag, q, page, per_page
// expand and collapse.
func parseDashboardQuery(v url.Values) (DashboardQuery, error) {
	q := DashboardQuery{View: v.Get("view"), Sort: v.Get("sort"), Types: commaList(v.Get("type")),
		Q: strings.TrimSpace(v.Get("q")), Expand: v["expand"], Collapse: v["collapse"]}
	if q.View == "" {
		q.View = "server"
	}
	if !slices.Contains(dashboardViews, q.View) {
		return DashboardQuery{}, errInvalidView
	}
	if q.Sort == "" {
		q.Sort = "problems"
	}
	if !slices.Contains(dashboardSorts, q.Sort) {
		return DashboardQuery{}, errInvalidSort
	}
	var err error
	if q.Statuses, err = parseStatuses(v.Get("status")); err != nil {
		return DashboardQuery{}, err
	}
	for _, t := range v["tag"] {
		k, val, ok := strings.Cut(t, ":")
		if !ok || k == "" || val == "" {
			return DashboardQuery{}, errInvalidTag
		}
		if q.Tags == nil {
			q.Tags = map[string][]string{}
		}
		q.Tags[k] = append(q.Tags[k], val)
	}
	if q.Page, err = positiveInt(v.Get("page"), 1, maxPage, errInvalidPage); err != nil {
		return DashboardQuery{}, err
	}
	def := groupsPerPage
	if q.View == "all" {
		def = rowsPerPage
	}
	if q.PerPage, err = positiveInt(v.Get("per_page"), def, maxPerPage, errInvalidPerPage); err != nil {
		return DashboardQuery{}, err
	}
	return q, nil
}

// GroupAgent is the agent of a server group.
type GroupAgent struct {
	ID          string     `json:"id"`
	DisplayHost string     `json:"display_host"`
	LastSeenAt  *time.Time `json:"last_seen_at"`
	Silent      bool       `json:"silent"`
	// Facts are the host fact keys (agentproto.FactKeys) of the agent's
	// effective tags; never nil.
	Facts map[string]string `json:"facts"`
}

// StatusCounts counts a group's rows by status.
type StatusCounts struct {
	Total   int `json:"total"`
	Up      int `json:"up"`
	Warning int `json:"warning"`
	Down    int `json:"down"`
	Unknown int `json:"unknown"`
	// Critical counts the Down rows whose label is critical (resource
	// checks). Down still counts them.
	Critical int `json:"critical"`
}

// issues is the number of problem rows of c: down, warning and unknown.
func (c StatusCounts) issues() int { return c.Down + c.Warning + c.Unknown }

// DashboardGroup is one group of dashboard rows. Key is agent:<id>,
// host:<host> (a data source's host),
// external, service:<name>, ungrouped, type:<check type> or all; Title is
// for display only.
type DashboardGroup struct {
	Key    string `json:"key"`
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Status string `json:"status"` // up|warning|down|unknown; a service: up|degraded|down|unknown
	// StatusLabel is groupStatusLabel of the group: "critical" when a
	// non-service group is down only through disk, cpu, memory or io checks.
	StatusLabel string       `json:"status_label"`
	Agent       *GroupAgent  `json:"agent"`
	Counts      StatusCounts `json:"counts"`
	// HostsAffected is hostsAffected of the group's rows: how many servers
	// have a check of the group that is not up. It matters most on
	// view=type ("disk is down on 4 servers").
	HostsAffected int  `json:"hosts_affected"`
	Collapsed     bool `json:"collapsed"`
	// Hidden is true when the group is collapsed because the query's
	// collapse list named it.
	Hidden    bool          `json:"hidden"`
	RowsTotal int           `json:"rows_total"`
	Rows      []CheckStatus `json:"rows"`
}

// WaitingSummary counts the distinct systemd identities waiting for a
// decision; Sample is the first few, sorted.
type WaitingSummary struct {
	Count  int      `json:"count"`
	Sample []string `json:"sample"`
}

// DashboardView is the GET /api/v1/dashboard response.
type DashboardView struct {
	View           string           `json:"view"`
	Sort           string           `json:"sort"`
	Page           int              `json:"page"`
	PerPage        int              `json:"per_page"`
	TotalGroups    int              `json:"total_groups"`
	TotalChecks    int              `json:"total_checks"`
	MatchedChecks  int              `json:"matched_checks"`
	Groups         []DashboardGroup `json:"groups"`
	WaitingSystemd WaitingSummary   `json:"waiting_systemd"`
	// TypeCounts is typeCounts of every row, whatever the view, filters or
	// page: the issues per check type across the fleet. Never nil.
	TypeCounts []TypeCount `json:"type_counts"`
	// ByType is typeProblems of TypeCounts: the check types with a down or
	// warning check, across every row. Never nil.
	ByType []TypeProblems `json:"by_type"`
}

// TypeProblems is one check type with problems: how many of its checks are
// down (critical ones included) and how many warning. It is an entry of
// DashboardView.ByType and SummaryView.ByType.
type TypeProblems struct {
	Type    string `json:"type"`
	Title   string `json:"title"` // typeTitle(Type)
	Down    int    `json:"down"`
	Warning int    `json:"warning"`
}

// typeProblems keeps the types of counts (typeCounts) with a down or
// warning check, most down first, then most warning, then by title and
// type. Unknown checks are not problems here. Never nil.
func typeProblems(counts []TypeCount) []TypeProblems {
	out := []TypeProblems{}
	for _, tc := range counts {
		if tc.Counts.Down+tc.Counts.Warning > 0 {
			out = append(out, TypeProblems{Type: tc.Type, Title: tc.Title, Down: tc.Counts.Down, Warning: tc.Counts.Warning})
		}
	}
	slices.SortFunc(out, func(a, b TypeProblems) int {
		if d := b.Down - a.Down; d != 0 {
			return d
		}
		if d := b.Warning - a.Warning; d != 0 {
			return d
		}
		if c := strings.Compare(a.Title, b.Title); c != 0 {
			return c
		}
		return strings.Compare(a.Type, b.Type)
	})
	return out
}

// TypeCount is one check type's entry of DashboardView.TypeCounts.
type TypeCount struct {
	Type  string `json:"type"`
	Title string `json:"title"` // typeTitle(Type)
	// Counts counts every row of the type by status.
	Counts StatusCounts `json:"counts"`
	// HostsAffected is hostsAffected of the type's rows.
	HostsAffected int `json:"hosts_affected"`
}

// typeTitles are the display titles of the well-known check types; any
// other type is titled by itself (typeTitle).
var typeTitles = map[string]string{
	"disk":      "Disk",
	"cpu":       "CPU",
	"memory":    "Memory",
	"io":        "IO",
	"http":      "HTTP",
	"http-flow": "HTTP flow",
	"tcp":       "TCP",
	"ping":      "Ping",
	"cert":      "Certificate",
	"dns":       "DNS",
	"pm2":       "PM2",
	"java":      "Java",
	"node":      "Node",
	"systemd":   "systemd",
	"agent":     "Agent heartbeat",
}

// typeTitle is the display title of check type t: a friendly name for the
// well-known types ("Disk", "CPU") and for a kind with a title in the
// kinds registry ("Container"), "No type" for an empty type, else t.
func typeTitle(t string) string {
	if title, ok := typeTitles[t]; ok {
		return title
	}
	if t == "" {
		return "No type"
	}
	return kinds.Title(t)
}

// hostsAffected counts the distinct servers of the rows that are not up: a
// row's AgentID, or its Host when it has no agent. Rows with neither (an
// outside check with no host) count no server.
func hostsAffected(rows []CheckStatus) int {
	seen := map[string]bool{}
	for _, r := range rows {
		if r.Status == check.StatusUp {
			continue
		}
		// The prefixes keep an agent id and a host name that are equal
		// strings apart.
		switch {
		case r.AgentID != "":
			seen["a:"+r.AgentID] = true
		case r.Host != "":
			seen["h:"+r.Host] = true
		}
	}
	return len(seen)
}

// typeCounts groups rows by check type: one TypeCount per type, most
// issues first (StatusCounts.issues desc, then down desc, then title and
// type). Never nil.
func typeCounts(rows []CheckStatus) []TypeCount {
	byType := map[string][]CheckStatus{}
	for _, r := range rows {
		byType[r.Type] = append(byType[r.Type], r)
	}
	out := make([]TypeCount, 0, len(byType))
	for t, rs := range byType {
		out = append(out, TypeCount{Type: t, Title: typeTitle(t), Counts: countStatuses(rs), HostsAffected: hostsAffected(rs)})
	}
	slices.SortFunc(out, func(a, b TypeCount) int {
		if c := compareCounts("issues", a.Counts, b.Counts, a.HostsAffected, b.HostsAffected); c != 0 {
			return c
		}
		if c := strings.Compare(a.Title, b.Title); c != 0 {
			return c
		}
		return strings.Compare(a.Type, b.Type)
	})
	return out
}

// compareCounts orders two groups for one of groupSorts, the larger first:
// issues (issues, then down), critical (down), warning (warning) or hosts
// (hosts affected, then issues). It is 0 for any other sort, or a tie.
func compareCounts(sort string, a, b StatusCounts, aHosts, bHosts int) int {
	switch sort {
	case "issues":
		if d := b.issues() - a.issues(); d != 0 {
			return d
		}
		return b.Down - a.Down
	case "critical":
		return b.Down - a.Down
	case "warning":
		return b.Warning - a.Warning
	case "hosts":
		if d := bHosts - aHosts; d != 0 {
			return d
		}
		return b.issues() - a.issues()
	}
	return 0
}

// ServiceMeta is a configured service as the dashboard groups by it.
type ServiceMeta struct {
	Name, Display string
	Rollup        func([]agents.MemberStatus) agents.ServiceStatus
}

// rowFilter selects rows. Empty lists match everything; lq is lower case.
type rowFilter struct {
	owners, sources, types, envs, statuses []string
	agent                                  string
	tags                                   map[string][]string
	lq                                     string
}

func (f rowFilter) match(r CheckStatus) bool {
	in := func(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }
	if !in(f.owners, r.Owner) || !in(f.sources, r.Source) || !in(f.types, r.Type) || !in(f.envs, r.Env) ||
		!in(f.statuses, r.Status.String()) || (f.agent != "" && r.AgentID != f.agent) {
		return false
	}
	for k, vals := range f.tags {
		v, ok := r.Tags[k]
		if !ok || !slices.Contains(vals, v) {
			return false
		}
	}
	return f.lq == "" || containsFold(r.Name, f.lq) || containsFold(r.Host, f.lq) || containsFold(r.Message, f.lq)
}

// rowRank is a row's problem rank: down 3, warning 2, unknown 1, up 0.
func rowRank(s check.Status) int {
	switch s {
	case check.StatusDown:
		return 3
	case check.StatusWarning:
		return 2
	case check.StatusUnknown:
		return 1
	}
	return 0
}

// groupRank is a group status's problem rank; degraded ranks as warning.
func groupRank(s string) int {
	switch s {
	case "down":
		return 3
	case "warning", "degraded":
		return 2
	case "unknown":
		return 1
	}
	return 0
}

func sinceOf(r CheckStatus) time.Time {
	if r.Since == nil {
		return time.Time{}
	}
	return *r.Since
}

// sortRows orders rows for sort: problems (rank desc, since desc, name), name,
// type (type, name) or change (since desc, name). The group sorts
// (groupSorts) order rows as problems.
func sortRows(rows []CheckStatus, sort string) {
	if slices.Contains(groupSorts, sort) {
		sort = "problems"
	}
	slices.SortFunc(rows, func(a, b CheckStatus) int {
		switch sort {
		case "problems":
			if d := rowRank(b.Status) - rowRank(a.Status); d != 0 {
				return d
			}
			if c := sinceOf(b).Compare(sinceOf(a)); c != 0 {
				return c
			}
		case "type":
			if c := strings.Compare(a.Type, b.Type); c != 0 {
				return c
			}
		case "change":
			if c := sinceOf(b).Compare(sinceOf(a)); c != 0 {
				return c
			}
		}
		return strings.Compare(a.Name, b.Name)
	})
}

// worstStatus is the worst status of rows, unknown when there are none.
func worstStatus(rows []CheckStatus) string {
	if len(rows) == 0 {
		return check.StatusUnknown.String()
	}
	worst := rows[0].Status
	for _, r := range rows[1:] {
		if rowRank(r.Status) > rowRank(worst) {
			worst = r.Status
		}
	}
	return worst.String()
}

func countStatuses(rows []CheckStatus) StatusCounts {
	c := StatusCounts{Total: len(rows)}
	for _, r := range rows {
		switch r.Status {
		case check.StatusUp:
			c.Up++
		case check.StatusWarning:
			c.Warning++
		case check.StatusDown:
			c.Down++
			if alert.LevelLabel(r.Type, r.Status) == alert.LabelCritical {
				c.Critical++
			}
		default:
			c.Unknown++
		}
	}
	return c
}

// groupStatusLabel is a group's status label: "critical" when the group
// is not a service group, its status is "down" and every down row is
// critical (c.Down > 0 && c.Critical == c.Down); else status.
func groupStatusLabel(kind, status string, c StatusCounts) string {
	if kind != "service" && status == check.StatusDown.String() && c.Down > 0 && c.Critical == c.Down {
		return alert.LabelCritical
	}
	return status
}

// rollupStatus is meta's status from every member row.
func rollupStatus(meta ServiceMeta, rows []CheckStatus) string {
	ms := make([]agents.MemberStatus, len(rows))
	for i, r := range rows {
		ms[i] = agents.MemberStatus{Check: r.Name, Status: r.Status}
	}
	return meta.Rollup(ms).Status
}

// pageOf returns page (1-based) of s with per items a page, never nil.
func pageOf[T any](s []T, page, per int) []T {
	// Compare page counts before multiplying, so a huge page cannot overflow.
	if page < 1 || per < 1 || page-1 >= (len(s)+per-1)/per {
		return []T{}
	}
	from := (page - 1) * per
	return s[from:min(from+per, len(s))]
}

// dashGroup is a group being built: every row and the matching rows, and
// for a configured service its meta.
type dashGroup struct {
	DashboardGroup
	all, match []CheckStatus
	newest     time.Time
	meta       *ServiceMeta
}

// buildDashboard groups, filters, sorts and pages rows. It is pure: agents
// maps agent ids to their group headers and services lists the configured
// services. A group's status, counts, hosts affected and rank come from all
// its rows; the filters only choose the rows shipped and counted in
// RowsTotal. TypeCounts and ByType always cover every row.
func buildDashboard(rows []CheckStatus, agents map[string]GroupAgent, services []ServiceMeta, q DashboardQuery) DashboardView {
	view := DashboardView{View: q.View, Sort: q.Sort, Page: q.Page, PerPage: q.PerPage, TotalChecks: len(rows),
		Groups: []DashboardGroup{}, WaitingSystemd: WaitingSummary{Sample: []string{}}, TypeCounts: typeCounts(rows)}
	view.ByType = typeProblems(view.TypeCounts)
	f := rowFilter{types: q.Types, statuses: q.Statuses, tags: q.Tags, lq: strings.ToLower(q.Q)}
	filtered := len(q.Types) > 0 || len(q.Statuses) > 0 || len(q.Tags) > 0 || q.Q != ""
	var matched []CheckStatus
	for _, r := range rows {
		if f.match(r) {
			matched = append(matched, r)
		}
	}
	view.MatchedChecks = len(matched)

	if q.View == "all" {
		status, counts := worstStatus(rows), countStatuses(rows)
		g := DashboardGroup{Key: "all", Kind: "all", Title: "All checks", Status: status,
			StatusLabel: groupStatusLabel("all", status, counts), Counts: counts, HostsAffected: hostsAffected(rows),
			RowsTotal: len(matched)}
		sortRows(matched, q.Sort) // matched is this call's own slice
		g.Rows = pageOf(matched, q.Page, q.PerPage)
		view.TotalGroups = 1
		view.Groups = []DashboardGroup{g}
		return view
	}

	byKey := map[string]*dashGroup{}
	var groups []*dashGroup
	add := func(key, kind, title string, ga *GroupAgent) *dashGroup {
		g, ok := byKey[key]
		if !ok {
			g = &dashGroup{DashboardGroup: DashboardGroup{Key: key, Kind: kind, Title: title, Agent: ga}}
			byKey[key] = g
			groups = append(groups, g)
		}
		return g
	}
	if q.View == "service" {
		for _, m := range services {
			title := m.Display
			if title == "" {
				title = m.Name
			}
			add("service:"+m.Name, "service", title, nil).meta = &m
		}
	}
	for _, r := range rows {
		var targets []*dashGroup
		switch {
		case q.View == "type":
			targets = append(targets, add("type:"+r.Type, "type", typeTitle(r.Type), nil))
		case q.View == "service" && len(r.Services) == 0:
			targets = append(targets, add("ungrouped", "ungrouped", "Ungrouped", nil))
		case q.View == "service":
			for _, svc := range r.Services {
				targets = append(targets, add("service:"+svc, "service", svc, nil))
			}
		case r.AgentID == "" && r.Source == sourceCheckSource && r.Host != "":
			// A host a data source reports is a server of its own.
			targets = append(targets, add(sourceHostKey(r.Host), "host", r.Host, nil))
		case r.AgentID == "":
			targets = append(targets, add("external", "external", "External checks", nil))
		default:
			ga, ok := agents[r.AgentID]
			if !ok {
				ga = GroupAgent{ID: r.AgentID, Facts: map[string]string{}}
			}
			title := ga.DisplayHost
			if title == "" {
				title = r.AgentID
			}
			targets = append(targets, add("agent:"+r.AgentID, "agent", title, &ga))
		}
		ok := f.match(r)
		for _, g := range targets {
			g.all = append(g.all, r)
			if ok {
				g.match = append(g.match, r)
			}
			if s := sinceOf(r); s.After(g.newest) {
				g.newest = s
			}
		}
	}

	kept := groups[:0]
	for _, g := range groups {
		if filtered && len(g.match) == 0 {
			continue
		}
		if g.meta != nil && g.meta.Rollup != nil {
			g.Status = rollupStatus(*g.meta, g.all)
		} else {
			g.Status = worstStatus(g.all)
		}
		g.Counts = countStatuses(g.all)
		g.HostsAffected = hostsAffected(g.all)
		g.StatusLabel = groupStatusLabel(g.Kind, g.Status, g.Counts)
		g.RowsTotal = len(g.match)
		kept = append(kept, g)
	}
	slices.SortFunc(kept, func(a, b *dashGroup) int {
		if c := compareCounts(q.Sort, a.Counts, b.Counts, a.HostsAffected, b.HostsAffected); c != 0 {
			return c
		}
		switch q.Sort {
		case "problems":
			if d := groupRank(b.Status) - groupRank(a.Status); d != 0 {
				return d
			}
		case "change":
			if c := b.newest.Compare(a.newest); c != 0 {
				return c
			}
		}
		if c := strings.Compare(a.Title, b.Title); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	view.TotalGroups = len(kept)

	for _, g := range pageOf(kept, q.Page, q.PerPage) {
		expanded := slices.Contains(q.Expand, g.Key)
		allUp := !slices.ContainsFunc(g.match, func(r CheckStatus) bool { return r.Status != check.StatusUp })
		// A hidden group stays collapsed even with problems or a filter;
		// expand wins so "Show checks" still works on it.
		g.Hidden = !expanded && slices.Contains(q.Collapse, g.Key)
		g.Collapsed = !expanded && (g.Hidden ||
			g.Key == "ungrouped" || (allUp && q.Q == "" && len(q.Statuses) == 0))
		g.Rows = []CheckStatus{}
		if !g.Collapsed {
			rs := slices.Clone(g.match)
			if len(rs) > maxGroupRows {
				sortRows(rs, "problems")
				rs = rs[:maxGroupRows]
			}
			sortRows(rs, q.Sort)
			g.Rows = rs
		}
		view.Groups = append(view.Groups, g.DashboardGroup)
	}
	return view
}

// historyString renders the 24 hours ending with now's hour, oldest first:
// o up, w warning, d down, - no data or unknown.
func historyString(buckets []store.Bucket, now time.Time) string {
	b := []byte(strings.Repeat("-", 24))
	hour := now.UTC().Truncate(time.Hour)
	for _, bk := range buckets {
		d := hour.Sub(bk.Start.UTC())
		if d < 0 {
			continue
		}
		i := 23 - int(d/time.Hour)
		if i < 0 {
			continue
		}
		switch bk.Worst() {
		case check.StatusUp:
			b[i] = 'o'
		case check.StatusWarning:
			b[i] = 'w'
		case check.StatusDown:
			b[i] = 'd'
		}
	}
	return string(b)
}

func (s *Server) dashboardRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/dashboard", s.handleDashboard)
	api.HandleFunc("GET /api/v1/summary", s.handleSummary)
}

// serviceMetas returns the configured services of the live runtime.
func (s *Server) serviceMetas() []ServiceMeta {
	rt := s.runtime()
	if rt == nil {
		return nil
	}
	out := make([]ServiceMeta, 0, len(rt.Config.Services))
	for _, svc := range rt.Config.Services {
		name := svc.Name
		out = append(out, ServiceMeta{Name: name, Display: svc.Display,
			Rollup: func(ms []agents.MemberStatus) agents.ServiceStatus { return rt.Services.Rollup(name, ms) }})
	}
	return out
}

// fillHistory fills History24h of the view's rows from the first
// store.MaxHistoryIDs distinct check ids in page order. Later rows keep it
// empty.
func (s *Server) fillHistory(ctx context.Context, view *DashboardView, now time.Time) error {
	picked := map[int64]bool{}
	var ids []int64
collect:
	for _, g := range view.Groups {
		for _, row := range g.Rows {
			if picked[row.ID] {
				continue
			}
			if len(ids) == store.MaxHistoryIDs {
				break collect
			}
			picked[row.ID] = true
			ids = append(ids, row.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	bars, err := s.st.HistoryBars(ctx, ids, now)
	if err != nil {
		return err
	}
	for gi := range view.Groups {
		rows := view.Groups[gi].Rows
		for ri := range rows {
			if picked[rows[ri].ID] {
				rows[ri].History24h = historyString(bars[rows[ri].ID], now)
			}
		}
	}
	return nil
}

// waitingSystemd summarizes the distinct systemd identities waiting on any
// agent.
func waitingSystemd(outs map[string]agents.Output) WaitingSummary {
	seen := map[string]bool{}
	ids := []string{}
	for _, out := range outs {
		for _, it := range out.Waiting {
			if it.Kind == "systemd" && !seen[it.Identity] {
				seen[it.Identity] = true
				ids = append(ids, it.Identity)
			}
		}
	}
	slices.Sort(ids)
	return WaitingSummary{Count: len(ids), Sample: ids[:min(waitingSample, len(ids))]}
}

// effectiveTags returns a's computed tags from outs, or its BaseTags while
// it has no computed Output yet.
func (s *Server) effectiveTags(outs map[string]agents.Output, a store.Agent) map[string]string {
	if out, ok := outs[a.ID]; ok {
		return out.Tags
	}
	return s.manager.BaseTags(a)
}

// factsOf returns the host fact keys (agentproto.FactKeys) of tags, never nil.
func factsOf(tags map[string]string) map[string]string {
	out := map[string]string{}
	for _, k := range agentproto.FactKeys {
		if v, ok := tags[k]; ok {
			out[k] = v
		}
	}
	return out
}

// agentHeaders returns every agent's group header and silence.
func (s *Server) agentHeaders(r *http.Request) (map[string]GroupAgent, map[string]bool, error) {
	list, err := s.manager.Agents(r.Context())
	if err != nil {
		return nil, nil, err
	}
	outs := s.manager.Outputs()
	headers := make(map[string]GroupAgent, len(list))
	silent := make(map[string]bool, len(list))
	for _, a := range list {
		headers[a.ID] = GroupAgent{ID: a.ID, DisplayHost: a.DisplayHost, LastSeenAt: a.LastSeenAt, Silent: a.Silent,
			Facts: factsOf(s.effectiveTags(outs, a.Agent))}
		silent[a.ID] = a.Silent
	}
	return headers, silent, nil
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	q, err := parseDashboardQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	now := time.Now()
	headers, silent, err := s.agentHeaders(r)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	open, err := s.st.OpenIncidents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	_, rows := s.liveRows(silent, open, now)
	view := buildDashboard(withoutVulnChecks(rows), headers, s.serviceMetas(), q)
	if err := s.fillHistory(r.Context(), &view, now); err != nil {
		writeAdminError(w, r, err)
		return
	}
	view.WaitingSystemd = waitingSystemd(s.manager.Outputs())
	writeJSON(w, http.StatusOK, view)
}

// withoutVulnChecks returns rows without the vulnerability alert checks,
// which the dashboard and the summary counts leave out (Judgment call o).
func withoutVulnChecks(rows []CheckStatus) []CheckStatus {
	return slices.DeleteFunc(slices.Clone(rows), func(r CheckStatus) bool { return r.Source == vulnSource })
}

// SummaryView is the GET /api/v1/summary response.
type SummaryView struct {
	Up                 int  `json:"up"`
	Down               int  `json:"down"`
	Warning            int  `json:"warning"`
	Unknown            int  `json:"unknown"`
	Muted              int  `json:"muted"`
	Flapping           int  `json:"flapping"`
	Waiting            int  `json:"waiting"`
	AgentsTotal        int  `json:"agents_total"`
	AgentsSilent       int  `json:"agents_silent"`
	OpenIncidents      int  `json:"open_incidents"`
	FailedDeliveries   int  `json:"failed_deliveries"`
	RetryingDeliveries int  `json:"retrying_deliveries"`
	ConfigOK           bool `json:"config_ok"`
	// DeliveryChannels names the channels with failed or retrying
	// deliveries, sorted. A channel since removed from the config is still
	// named: its lost notifications are real.
	DeliveryChannels []string `json:"delivery_channels"`
	// Vulnerabilities is the Security badge: the number of actionable CVEs,
	// read from the leader's cached counts (no query).
	Vulnerabilities *SummaryVulns `json:"vulnerabilities"`
	// ByType is typeProblems of the counted checks: the check types with a
	// down or warning check, as on the dashboard. Never nil.
	ByType []TypeProblems `json:"by_type"`
	// Edition is GET /api/v1/edition: the running edition, its licence
	// notice and, under a host limit, the host count against it.
	Edition EditionView `json:"edition"`
}

// SummaryVulns is SummaryView.Vulnerabilities. Pending is true until the
// leader's first evaluation of its term.
type SummaryVulns struct {
	Enabled    bool `json:"enabled"`
	Pending    bool `json:"pending"`
	Actionable int  `json:"actionable"`
}

func (s *Server) handleSummary(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	headers, silent, err := s.agentHeaders(r)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	open, err := s.st.OpenIncidents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	health, err := s.st.ChannelHealth(r.Context(), now)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	sum := SummaryView{AgentsTotal: len(headers), OpenIncidents: len(open), ConfigOK: true, DeliveryChannels: []string{},
		Vulnerabilities: s.summaryVulns(), Edition: s.editionView(r.Context(), now)}
	for _, quiet := range silent {
		if quiet {
			sum.AgentsSilent++
		}
	}
	_, rows := s.liveRows(silent, open, now)
	counted := withoutVulnChecks(rows)
	sum.ByType = typeProblems(typeCounts(counted))
	for _, row := range counted {
		switch row.Status {
		case check.StatusUp:
			sum.Up++
		case check.StatusWarning:
			sum.Warning++
		case check.StatusDown:
			sum.Down++
		default:
			sum.Unknown++
		}
		if row.Muted {
			sum.Muted++
		}
		if row.Flapping {
			sum.Flapping++
		}
		if row.Name == configCheck && row.Status == check.StatusDown {
			sum.ConfigOK = false
		}
	}
	waiting := map[[2]string]bool{}
	for _, out := range s.manager.Outputs() {
		for _, it := range out.Waiting {
			waiting[[2]string{it.Kind, it.Identity}] = true
		}
	}
	sum.Waiting = len(waiting)
	for name, h := range health {
		sum.FailedDeliveries += h.Failed24h
		sum.RetryingDeliveries += h.Retrying
		if h.Failed24h > 0 || h.Retrying > 0 {
			sum.DeliveryChannels = append(sum.DeliveryChannels, name)
		}
	}
	slices.Sort(sum.DeliveryChannels)
	writeJSON(w, http.StatusOK, sum)
}
