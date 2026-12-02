package server

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/forecast"
)

// The disks inventory: GET /api/v1/inventory/disks lists every live disk
// check across the fleet, one row per check, with its latest measurement,
// its effective thresholds and where those thresholds come from.
//
// Two kinds of check are disks: an agent's disk checks (a discovered disk,
// or an agent_checks entry of kind disk) and the disk checks a host data
// source feeds (owner "source", Kind "disk", Target the mount). Each row
// names the server it belongs to with the id GET /api/v1/servers uses: the
// agent id, or source-<host> for a data source's host.
//
// collectDisks gathers the rows from plain inputs; parseDisksQuery,
// buildDisks, sortDisks and countDisks are pure.

const (
	// disksPerPage is the default page size of GET /api/v1/inventory/disks;
	// maxPerPage caps it.
	disksPerPage = 50
)

// diskSorts are the orders GET /api/v1/inventory/disks accepts; the first
// is the default.
var diskSorts = []string{"used", "fill", "free", "host", "mount"}

// DisksQuery is a parsed GET /api/v1/inventory/disks query.
type DisksQuery struct {
	// Sort is used (fullest first), fill (soonest to reach critical
	// first), free (least free bytes first), host or mount.
	Sort string
	// Statuses keeps the disks whose status is one of them; empty keeps
	// every disk.
	Statuses []string
	// Q is matched case-insensitively against the host and the mount.
	Q             string
	Page, PerPage int
}

// parseDisksQuery reads sort, status, q, page and per_page, with the
// rules of GET /api/v1/servers: status is a comma list of up, warning,
// down and unknown (critical is a label: use down).
func parseDisksQuery(v url.Values) (DisksQuery, error) {
	q := DisksQuery{Sort: v.Get("sort"), Q: strings.TrimSpace(v.Get("q"))}
	if q.Sort == "" {
		q.Sort = diskSorts[0]
	}
	if !slices.Contains(diskSorts, q.Sort) {
		return DisksQuery{}, errInvalidSort
	}
	var err error
	if q.Statuses, err = parseStatuses(v.Get("status")); err != nil {
		return DisksQuery{}, err
	}
	if q.Page, err = positiveInt(v.Get("page"), 1, maxPage, errInvalidPage); err != nil {
		return DisksQuery{}, err
	}
	if q.PerPage, err = positiveInt(v.Get("per_page"), disksPerPage, maxPerPage, errInvalidPerPage); err != nil {
		return DisksQuery{}, err
	}
	return q, nil
}

// DiskThresholds are a disk check's effective thresholds, in percent used:
// warning at WarnPct, down (critical) at CritPct, and the same for inodes.
type DiskThresholds struct {
	WarnPct      int `json:"warn_pct"`
	CritPct      int `json:"crit_pct"`
	InodeWarnPct int `json:"inode_warn_pct"`
	InodeCritPct int `json:"inode_crit_pct"`
}

// DiskRow is one disk of GET /api/v1/inventory/disks.
type DiskRow struct {
	// Check is the check name (GET /api/v1/checks/{name}).
	Check string `json:"check"`
	// Host is the server's display host and ServerID its id in GET
	// /api/v1/servers/{id}: the agent id, or source-<host>.
	Host     string `json:"host"`
	ServerID string `json:"server_id"`
	// Source is "agent" for an agent's disk, "<type>:<name>" for a data
	// source's (push:telegraf), as on the server's row.
	Source string `json:"source"`
	// Mount is the mount point; FSType and Device are "" until a
	// measurement reports them (a data source may never).
	Mount  string `json:"mount"`
	FSType string `json:"fstype"`
	Device string `json:"device"`
	// Status is the check's status and StatusLabel its label (critical
	// for a down disk); Message its last message.
	Status      string `json:"status"`
	StatusLabel string `json:"status_label"`
	Message     string `json:"message"`
	// LastResultAt is the time of the check's last result; null before
	// the first.
	LastResultAt *time.Time `json:"last_result_at"`
	// UsedPct and InodesUsedPct are the latest measurement's; null without
	// one (or, for inodes, when the disk does not report them).
	UsedPct       *int `json:"used_pct"`
	InodesUsedPct *int `json:"inodes_used_pct"`
	// SizeBytes, UsedBytes and AvailBytes are the latest measurement's;
	// null without one, or when it carried no sizes (a data source that
	// reports only percentages).
	SizeBytes  *uint64 `json:"size_bytes"`
	UsedBytes  *uint64 `json:"used_bytes"`
	AvailBytes *uint64 `json:"avail_bytes"`
	// Thresholds are the effective thresholds; null before an agent's
	// first computed assignment, or for a data source no longer in the
	// config.
	Thresholds *DiskThresholds `json:"thresholds"`
	// ThresholdSource is where the thresholds come from: the most specific
	// config level that sets at least one of them (lower levels fill the
	// rest). default: built-in values or discovery.disk; discovery_rule:
	// the watch rule of a discovered disk; agent_check: its agent_checks
	// entry; data_source: the data source's disk block.
	ThresholdSource string `json:"threshold_source"`
	// ThresholdName names that level: the rule, agent check or data
	// source; for default, "discovery.disk" when that block sets a
	// threshold, else "" (built-in values).
	ThresholdName string `json:"threshold_name"`
	// ThresholdFile is the config file of the rule, agent check or data
	// source ("ui" for one made in the web UI); "" for default.
	ThresholdFile string `json:"threshold_file"`
	// Forecast is the disk's fill-time forecast (forecast.Disk); null until
	// central's first forecast after it starts (within a minute).
	Forecast *forecast.Disk `json:"forecast"`
}

// DisksView is the GET /api/v1/inventory/disks response.
type DisksView struct {
	Sort    string `json:"sort"`
	Page    int    `json:"page"`
	PerPage int    `json:"per_page"`
	// Total counts every disk; Matched those the status and q filters
	// keep, which the pages split.
	Total   int `json:"total"`
	Matched int `json:"matched"`
	// Statuses counts every disk (filters ignored) by status: Total is the
	// disk count and Critical the down disks (every down disk reads
	// critical).
	Statuses StatusCounts `json:"statuses"`
	Disks    []DiskRow    `json:"disks"`
}

// diskSources are the inputs collectDisks reads beside the live checks.
type diskSources struct {
	// cfg is the live raw config (nil: none loaded yet).
	cfg *config.Config
	// outputs are the agents' last computed Outputs, by agent id.
	outputs map[string]agents.Output
	// sources are the live data sources by name and set their checks.
	sources map[string]config.Source
	set     *sourceCheckSet
	// latest returns a check's latest disk measurement.
	latest func(name string) (check.DiskInfo, bool)
	// forecast returns a check's fill-time forecast; nil: none.
	forecast func(name string) (forecast.Disk, bool)
}

// isDiskCheck reports whether lc is a disk of an agent or of a data
// source.
func isDiskCheck(lc LiveCheck) bool {
	if lc.Check.Type != "disk" {
		return false
	}
	return lc.AgentID != "" || (lc.Source == sourceCheckSource && lc.Kind == "disk")
}

// outputDef is check name's definition in out.
func outputDef(out agents.Output, name string) (agents.CheckDef, bool) {
	i := slices.IndexFunc(out.Checks, func(c agents.CheckDef) bool { return c.Name == name })
	if i < 0 {
		return agents.CheckDef{}, false
	}
	return out.Checks[i], true
}

// thresholdsOf is the API form of a protocol disk spec; nil for nil.
func thresholdsOf(spec *agentproto.DiskSpec) *DiskThresholds {
	if spec == nil {
		return nil
	}
	return &DiskThresholds{WarnPct: spec.WarnPct, CritPct: spec.CritPct,
		InodeWarnPct: spec.InodeWarnPct, InodeCritPct: spec.InodeCritPct}
}

// withMeasurement fills r's measurement fields from d. Sizes are left
// null when d carries none (SizeBytes 0).
func withMeasurement(r DiskRow, d check.DiskInfo) DiskRow {
	used := d.UsedPct
	r.UsedPct = &used
	if d.InodesUsedPct != nil {
		ino := *d.InodesUsedPct
		r.InodesUsedPct = &ino
	}
	if d.SizeBytes > 0 {
		size, usedB, avail := d.SizeBytes, d.UsedBytes, d.AvailBytes
		r.SizeBytes, r.UsedBytes, r.AvailBytes = &size, &usedB, &avail
	}
	if r.Mount == "" {
		r.Mount = d.Mount
	}
	r.FSType, r.Device = d.FSType, d.Device
	return r
}

// agentDisk fills r's mount, thresholds and their origin for an agent's
// disk check lc from its agent's Output (none yet: no thresholds, origin
// default).
func agentDisk(r DiskRow, lc LiveCheck, in diskSources) DiskRow {
	r.ServerID, r.Source, r.Mount = lc.AgentID, serverSourceAgent, lc.Identity
	o := agents.DefaultDiskOrigin(in.cfg)
	if out, ok := in.outputs[lc.AgentID]; ok {
		if def, ok := outputDef(out, lc.Name); ok {
			if r.Mount == "" {
				r.Mount = def.Identity // an agent check's target
			}
			r.Thresholds = thresholdsOf(def.Spec.Disk)
			o = agents.DiskThresholdOrigin(in.cfg, out, def)
		}
	}
	r.ThresholdSource, r.ThresholdName, r.ThresholdFile = o.Source, o.Name, o.File
	return r
}

// sourceDisk fills r's server, source, mount, thresholds and their origin
// for a data source's disk check lc. The thresholds are the source's over
// discovery.disk, as hostsource.Evaluate applies them.
func sourceDisk(r DiskRow, lc LiveCheck, in diskSources) DiskRow {
	r.ServerID, r.Mount = sourceHostID(lc.Host), lc.Identity
	sc, _ := in.set.Get(lc.Name)
	src, ok := in.sources[sc.Source]
	src.Name = sc.Source
	r.Source = src.Type + ":" + src.Name
	o := agents.DefaultDiskOrigin(in.cfg)
	if ok && in.cfg != nil {
		t := src.DiskThresholds(in.cfg.Discovery)
		r.Thresholds = &DiskThresholds{WarnPct: t.WarnPct, CritPct: t.CritPct,
			InodeWarnPct: t.InodeWarnPct, InodeCritPct: t.InodeCritPct}
		if agents.DiskPatchSets(src.Disk) {
			o = agents.DiskOrigin{Source: agents.DiskFromDataSource, Name: src.Name, File: src.File}
		}
	}
	r.ThresholdSource, r.ThresholdName, r.ThresholdFile = o.Source, o.Name, o.File
	return r
}

// collectDisks is one row per disk check of lcs, whose rows (same order)
// carry the effective status. The order of lcs is kept.
func collectDisks(lcs []LiveCheck, rows []CheckStatus, in diskSources) []DiskRow {
	out := []DiskRow{}
	for i, lc := range lcs {
		if !isDiskCheck(lc) {
			continue
		}
		cs := rows[i]
		r := DiskRow{Check: lc.Name, Host: lc.Host, Status: cs.Status.String(), StatusLabel: cs.StatusLabel,
			Message: cs.Message, LastResultAt: cs.LastResultAt}
		if lc.AgentID != "" {
			r = agentDisk(r, lc, in)
		} else {
			r = sourceDisk(r, lc, in)
		}
		if in.latest != nil {
			if d, ok := in.latest(lc.Name); ok {
				r = withMeasurement(r, d)
			}
		}
		if in.forecast != nil {
			if fc, ok := in.forecast(lc.Name); ok {
				r.Forecast = &fc
			}
		}
		out = append(out, r)
	}
	return out
}

// matchDisk reports whether r passes q's status and text filters; lq is
// q.Q in lower case.
func matchDisk(r DiskRow, q DisksQuery, lq string) bool {
	if len(q.Statuses) > 0 && !slices.Contains(q.Statuses, r.Status) {
		return false
	}
	return lq == "" || containsFold(r.Host, lq) || containsFold(r.Mount, lq)
}

// compareOpt orders a present value before a missing one, and present
// values ascending (descending with desc).
func compareOpt[T cmp.Ordered](a, b *T, desc bool) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	case desc:
		return cmp.Compare(*b, *a)
	}
	return cmp.Compare(*a, *b)
}

// compareDiskNames orders by host, mount, then check name.
func compareDiskNames(a, b DiskRow) int {
	return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.Mount, b.Mount), strings.Compare(a.Check, b.Check))
}

// fillHours is r's forecast hours to critical while it is filling (0 for a
// disk past critical that is still filling); nil otherwise.
func fillHours(r DiskRow) *int {
	if r.Forecast == nil || r.Forecast.State != forecast.Filling {
		return nil
	}
	return r.Forecast.CriticalInHours
}

// sortDisks orders rows for sort: used (highest used % first), fill (the
// filling disks soonest to reach critical first, then the others by used
// %), free (fewest available bytes first), host (then mount) or mount
// (then host).
// Disks without the measured value go last; ties fall back to host, mount
// and check name.
func sortDisks(rows []DiskRow, sort string) {
	slices.SortFunc(rows, func(a, b DiskRow) int {
		switch sort {
		case "used":
			if c := compareOpt(a.UsedPct, b.UsedPct, true); c != 0 {
				return c
			}
		case "fill":
			if c := compareOpt(fillHours(a), fillHours(b), false); c != 0 {
				return c
			}
			if c := compareOpt(a.UsedPct, b.UsedPct, true); c != 0 {
				return c
			}
		case "free":
			if c := compareOpt(a.AvailBytes, b.AvailBytes, false); c != 0 {
				return c
			}
		case "mount":
			if c := strings.Compare(a.Mount, b.Mount); c != 0 {
				return c
			}
		}
		return compareDiskNames(a, b)
	})
}

// countDisks counts rows by status: Total is len(rows) and Critical the
// down rows labelled critical.
func countDisks(rows []DiskRow) StatusCounts {
	c := StatusCounts{Total: len(rows)}
	for _, r := range rows {
		switch r.Status {
		case check.StatusUp.String():
			c.Up++
		case check.StatusWarning.String():
			c.Warning++
		case check.StatusDown.String():
			c.Down++
			if r.StatusLabel == alert.LabelCritical {
				c.Critical++
			}
		default:
			c.Unknown++
		}
	}
	return c
}

// buildDisks filters, sorts and pages rows. It is pure; Statuses and
// Total count every row, Matched the rows the filters keep.
func buildDisks(rows []DiskRow, q DisksQuery) DisksView {
	view := DisksView{Sort: q.Sort, Page: q.Page, PerPage: q.PerPage, Total: len(rows),
		Statuses: countDisks(rows), Disks: []DiskRow{}}
	lq := strings.ToLower(q.Q)
	var kept []DiskRow
	for _, r := range rows {
		if matchDisk(r, q, lq) {
			kept = append(kept, r)
		}
	}
	view.Matched = len(kept)
	sortDisks(kept, q.Sort) // kept is this call's own slice
	view.Disks = append(view.Disks, pageOf(kept, q.Page, q.PerPage)...)
	return view
}

func (s *Server) diskRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/inventory/disks", s.handleDisks)
}

func (s *Server) handleDisks(w http.ResponseWriter, r *http.Request) {
	q, err := parseDisksQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	silent, err := s.manager.SilentAgents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	in := diskSources{outputs: s.manager.Outputs(), set: s.sourceChecks.Load(), latest: s.engine.LatestDisk,
		forecast: s.engine.DiskForecast}
	if rt := s.runtime(); rt != nil {
		in.cfg, in.sources = rt.Config, rt.Sources
	}
	// The rows need no incidents: acked and held stay unset.
	lcs, rows := s.liveRows(silent, nil, time.Now())
	writeJSON(w, http.StatusOK, buildDisks(collectDisks(lcs, rows, in), q))
}
