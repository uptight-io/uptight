package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/forecast"
	"uptight.io/uptight/internal/store"
)

const (
	// maxChecksLimit caps the limit of GET /api/v1/checks.
	maxChecksLimit = 1000
	// resultsLimit and maxResultsLimit are the default and maximum limit of
	// GET /api/v1/checks/{name}/results.
	resultsLimit    = 50
	maxResultsLimit = 500
)

var errInvalidOffset = errors.New("invalid offset")

func (s *Server) checkRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/checks", s.handleChecks)
	api.HandleFunc("GET /api/v1/checks/{name}", s.handleCheckDetail)
	api.HandleFunc("GET /api/v1/checks/{name}/results", s.handleCheckResults)
	api.HandleFunc("GET /api/v1/checks/{name}/history", s.handleCheckHistory)
}

// handleChecks lists the live checks in liveChecks order, filtered by owner,
// source, type, env and status (comma lists), agent and q, and paged by
// limit (1..1000; all rows without it) and offset. X-Total-Count is the
// number of matching rows. The vulnerability alert checks are left out
// unless owner lists central or source lists vulnerability.
func (s *Server) handleChecks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	bad := func(err error) { writeJSON(w, http.StatusBadRequest, errorBody(err.Error())) }
	limit, err := parseLimit(q, 0, maxChecksLimit)
	if err != nil {
		bad(err)
		return
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		if offset, err = strconv.Atoi(v); err != nil || offset < 0 {
			bad(errInvalidOffset)
			return
		}
	}
	statuses, err := parseStatuses(q.Get("status"))
	if err != nil {
		bad(err)
		return
	}
	f := rowFilter{owners: commaList(q.Get("owner")), sources: commaList(q.Get("source")),
		types: commaList(q.Get("type")), envs: commaList(q.Get("env")), statuses: statuses,
		agent: q.Get("agent"), lq: strings.ToLower(strings.TrimSpace(q.Get("q")))}

	silent, err := s.manager.SilentAgents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	open, err := s.st.OpenIncidents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	_, rows := s.liveRows(silent, open, time.Now())
	// The vulnerability alert checks are listed only when asked for
	// (Judgment call o).
	withVulns := slices.Contains(f.owners, vulnOwner) || slices.Contains(f.sources, vulnSource)
	out := []CheckStatus{}
	for _, row := range rows {
		if row.Source == vulnSource && !withVulns {
			continue
		}
		if f.match(row) {
			out = append(out, row)
		}
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(len(out)))
	out = out[min(offset, len(out)):]
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, http.StatusOK, out)
}

// CheckOwnership says who owns a check and whether the UI may edit it.
// Version, UpdatedBy and UpdatedAt describe a UI-owned check.
type CheckOwnership struct {
	Owner     string     `json:"owner"`
	File      string     `json:"file"`
	Revision  string     `json:"revision"`
	Editable  bool       `json:"editable"`
	Version   int        `json:"version"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// CheckSettings are a check's effective settings.
type CheckSettings struct {
	IntervalMS        int64 `json:"interval_ms"`
	RetryIntervalMS   int64 `json:"retry_interval_ms,omitempty"`
	TimeoutMS         int64 `json:"timeout_ms"`
	FailThreshold     int   `json:"fail_threshold"`
	RecoveryThreshold int   `json:"recovery_threshold"`
	// CertWarnDays is the effective certificate warn days; only for http,
	// http-flow, cert and agent-http checks (and agent checks with a health
	// URL).
	CertWarnDays int `json:"cert_warn_days,omitempty"`
	// MaxMS is the effective latency limit in milliseconds (slower is
	// degraded); for http-flow the default of steps without their own
	// expect.max_ms. Omitted when none applies.
	MaxMS int `json:"max_ms,omitempty"`
	// Zip reports whether this http check (or any step of an http-flow)
	// validates a zip download; omitted when unset.
	Zip bool `json:"zip,omitempty"`
	// ForecastWarnDays is a disk check's effective forecast_warn_days;
	// omitted when off and for other checks. not_running says why it
	// has no effect (the edition lacks it), "" when it runs.
	ForecastWarnDays           int    `json:"forecast_warn_days,omitempty"`
	ForecastWarnDaysNotRunning string `json:"forecast_warn_days_not_running,omitempty"`
	// Intermittent is the effective intermittent-failure detection.
	Intermittent CheckIntermittent `json:"intermittent"`
}

// CheckIntermittent is a check's effective intermittent-failure detection:
// an INTERMITTENT warning opens when failures of the last of runs failed.
type CheckIntermittent struct {
	Enabled  bool `json:"enabled"`
	Failures int  `json:"failures"`
	Of       int  `json:"of"`
}

// detailMaxMS is the max_ms the check page shows: s.MaxMS, except 0 for
// an http-flow whose every step has its own expect.max_ms (no step
// inherits the default).
func detailMaxMS(c config.Check, s config.Settings) int {
	if c.Type == "http-flow" && !slices.ContainsFunc(c.Steps, func(st config.Step) bool { return st.Expect.MaxMS <= 0 }) {
		return 0
	}
	return s.MaxMS
}

func detailRetryIntervalMS(lc LiveCheck) int64 {
	if lc.Source == "heartbeat" || lc.Source == sourceCheckSource ||
		lc.Check.Type == "internal" || lc.Check.Type == config.VulnerabilityCheckType {
		return 0
	}
	if lc.Settings.RetryInterval <= 0 || lc.Settings.RetryInterval >= lc.Settings.Interval {
		return 0
	}
	return lc.Settings.RetryInterval.Milliseconds()
}

// certWarnTypes are the hub check types that evaluate certificates.
var certWarnTypes = []string{"http", "http-flow", "cert"}

// certWarnSpec reports whether check name's spec in out carries certificate
// warn days (agent http, or a health URL).
func certWarnSpec(out agents.Output, name string) bool {
	for _, c := range out.Checks {
		if c.Name == name {
			return c.Spec.CertWarnDays > 0
		}
	}
	return false
}

// CheckRouting is where a down alert of the check goes.
type CheckRouting struct {
	Rules         []string `json:"rules"`
	Channels      []string `json:"channels"`
	RemindEveryMS int64    `json:"remind_every_ms"`
}

// CheckService is a service the check belongs to, with its status.
type CheckService struct {
	Name    string `json:"name"`
	Display string `json:"display"`
	Status  string `json:"status"`
}

// CheckStats summarizes the last 24 hours of results.
type CheckStats struct {
	UpPct float64 `json:"up_pct"`
	AvgMS int     `json:"avg_ms"`
	Total int     `json:"total"`
}

// CheckDetail is the GET /api/v1/checks/{name} response.
type CheckDetail struct {
	Check          CheckStatus    `json:"check"`
	RetiredAt      *time.Time     `json:"retired_at"`
	DefinitionYAML string         `json:"definition_yaml"`
	Ownership      CheckOwnership `json:"ownership"`
	Settings       CheckSettings  `json:"settings"`
	Routing        CheckRouting   `json:"routing"`
	Services       []CheckService `json:"services"`
	OpenIncidentID *int64         `json:"open_incident_id"`
	Mutes          []MuteView     `json:"mutes"`
	// Maintenance is the active maintenance windows covering the check.
	Maintenance []MaintenanceRef `json:"maintenance"`
	Stats24h    CheckStats       `json:"stats_24h"`
	// Disk is a live disk check's latest measurement; null otherwise.
	Disk *check.DiskInfo `json:"disk"`
	// DiskSpec is a live disk check's effective thresholds as assigned to its
	// agent; null for other checks, retired checks, and before the agent's
	// first computed assignment.
	DiskSpec *agentproto.DiskSpec `json:"disk_spec"`
	// DiskForecast is a live disk check's fill-time forecast, as on GET
	// /api/v1/inventory/disks; null for other checks and until central's
	// first forecast after it starts.
	DiskForecast *forecast.Disk `json:"disk_forecast"`
	// Host is a live cpu, memory or io check's latest measurement; null
	// otherwise.
	Host *check.HostInfo `json:"host"`
	// HostSpec is a live cpu, memory or io check's effective thresholds as
	// assigned to its agent; null as DiskSpec is.
	HostSpec *agentproto.HostSpec `json:"host_spec"`
	// Container is a live container or container-runtime check's latest
	// detail (replicas, image, health output, restarts); absent otherwise,
	// and until the check's first result on this node (latestinfo.go).
	Container *check.ContainerInfo `json:"container,omitempty"`
	// Discovery is the inventory item a live discovered check watches and
	// why; null for every other check.
	Discovery *CheckDiscovery `json:"discovery"`
	// Discovered names a live discovered check's inventory item; null for
	// every other check.
	//
	// Deprecated: use Discovery; removed in the next minor release.
	Discovered *CheckDiscovered `json:"discovered"`
	// Locations is a run_from check's locations; null for other checks.
	Locations []LocationView `json:"locations"`
	// Quorum is the number of locations that must agree on a failure; 0
	// for a check without run_from.
	Quorum int `json:"quorum"`
	// LocationsNote says when more agents matched than are used, when the
	// quorum cannot be reached, or that the agents are not loaded yet.
	LocationsNote string `json:"locations_note"`
	// Intermittent is the open INTERMITTENT warning: the failures among the
	// last runs, the newest failure and the incident; null when none.
	Intermittent *IntermittentView `json:"intermittent"`
}

// CheckDiscovery is the inventory item a live discovered check watches and
// why it is watched.
type CheckDiscovery struct {
	AgentID       string     `json:"agent_id"`
	Kind          string     `json:"kind"`
	Identity      string     `json:"identity"`
	Reason        string     `json:"reason"` // decision|rule|default|kept|unknown
	Rule          string     `json:"rule"`
	RuleFile      string     `json:"rule_file"`
	DecisionID    int64      `json:"decision_id"`
	DecisionScope string     `json:"decision_scope"` // server|all, "" unless reason decision
	DecidedBy     string     `json:"decided_by"`
	DecidedAt     *time.Time `json:"decided_at"`
	WatchedOn     int        `json:"watched_on"` // live discovered checks of this kind+identity, all agents
	// Vendor, Version and VendorSource are a java item's runtime as its
	// agent reports it now (see GET /api/v1/java); omitted when empty, for
	// other kinds, and while the agent no longer reports the item.
	Vendor       string `json:"vendor,omitempty"`
	Version      string `json:"version,omitempty"`
	VendorSource string `json:"vendor_source,omitempty"`
}

// whyUnknown is the reason of a discovered check whose agent has no
// computed verdict for its item (no Output yet, or no Why key).
const whyUnknown = "unknown"

// discoveryOf is lc's discovery from out, its agent's last computed Output
// (ok false: none). It reads the Why that Compute recorded with the verdict
// that put lc in the assignment, so it never re-decides the item. WatchedOn
// is left zero for the caller.
func discoveryOf(lc LiveCheck, out agents.Output, ok bool) *CheckDiscovery {
	d := &CheckDiscovery{AgentID: lc.AgentID, Kind: lc.Kind, Identity: lc.Identity, Reason: whyUnknown}
	if !ok {
		return d
	}
	if lc.Kind == "java" {
		for _, it := range out.Java {
			if it.Identity == lc.Identity {
				d.Vendor, d.Version, d.VendorSource = it.Vendor, it.Version, it.VendorSource
				break
			}
		}
	}
	why, found := out.Why[lc.Kind+"|"+lc.Identity]
	if !found {
		return d
	}
	d.Reason = why.Reason
	switch why.Reason {
	case agents.WhyRule:
		d.Rule, d.RuleFile = why.RuleName, why.RuleFile
	case agents.WhyDecision:
		if dec := why.Decision; dec != nil {
			at := dec.CreatedAt
			d.DecisionID, d.DecidedBy, d.DecidedAt = dec.ID, dec.CreatedBy, &at
			d.DecisionScope = "server"
			if dec.AgentID == "" {
				d.DecisionScope = "all"
			}
		}
	}
	return d
}

// watchedOn is the number of live discovered checks watching kind and
// identity, on every agent.
func watchedOn(live []LiveCheck, kind, identity string) int {
	n := 0
	for _, lc := range live {
		if lc.Source == "discovered" && lc.Kind == kind && lc.Identity == identity {
			n++
		}
	}
	return n
}

// agentCheckFile is the config file of agent check name in out, "" when
// absent.
func agentCheckFile(out agents.Output, name string) string {
	for _, c := range out.Checks {
		if c.Name == name && c.Source == "agent_check" {
			return c.File
		}
	}
	return ""
}

// diskSpecOf is a copy of the disk spec of check name in out, nil when name
// is absent or not a disk check.
func diskSpecOf(out agents.Output, name string) *agentproto.DiskSpec {
	for _, c := range out.Checks {
		if c.Name == name && c.Spec.Disk != nil {
			return new(*c.Spec.Disk)
		}
	}
	return nil
}

// hostSpecOf is a copy of the host spec of check name in out, nil when name
// is absent or not a cpu, memory or io check.
func hostSpecOf(out agents.Output, name string) *agentproto.HostSpec {
	for _, c := range out.Checks {
		if c.Name == name && c.Spec.Host != nil {
			return new(*c.Spec.Host)
		}
	}
	return nil
}

// CheckDiscovered is the inventory item a discovered check watches.
//
// Deprecated: use CheckDiscovery; removed in the next minor release.
type CheckDiscovered struct {
	AgentID  string `json:"agent_id"`
	Kind     string `json:"kind"`
	Identity string `json:"identity"`
}

// pathCheckName is the check name of the request path. A name with a "/"
// (sent as %2F) never names a check.
func pathCheckName(r *http.Request) (string, bool) {
	name := r.PathValue("name")
	return name, name != "" && !strings.Contains(name, "/")
}

func writeCheckNotFound(w http.ResponseWriter) {
	writeJSON(w, http.StatusNotFound, errorBody("check not found"))
}

// findLive returns the live check named name.
func (s *Server) findLive(name string) (LiveCheck, bool) {
	for _, lc := range s.liveChecks() {
		if lc.Name == name {
			return lc, true
		}
	}
	return LiveCheck{}, false
}

// stats24h summarizes check id's last 24 hours.
func (s *Server) stats24h(ctx context.Context, id int64, now time.Time) (CheckStats, error) {
	bars, err := s.st.HistoryBars(ctx, []int64{id}, now)
	if err != nil {
		return CheckStats{}, err
	}
	var st CheckStats
	up, latency := 0, 0
	for _, b := range bars[id] {
		st.Total += b.Total
		up += b.Up
		latency += b.AvgMS * b.Total
	}
	if st.Total > 0 {
		st.UpPct = math.Round(10000*float64(up)/float64(st.Total)) / 100
		st.AvgMS = int(math.Round(float64(latency) / float64(st.Total)))
	}
	return st, nil
}

func (s *Server) handleCheckDetail(w http.ResponseWriter, r *http.Request) {
	name, ok := pathCheckName(r)
	if !ok {
		writeCheckNotFound(w)
		return
	}
	lc, live := s.findLive(name)
	if !live {
		s.storedCheckDetail(w, r, name)
		return
	}
	ctx, now := r.Context(), time.Now()
	silent, err := s.manager.SilentAgents(ctx)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	lcs, snaps := s.liveChecks(), s.engine.SnapshotAll()
	ms := s.mutes.Load()
	row := checkRow(lc, snaps[name], silent)
	row.Muted = s.muted(name, lc.Check, lc.Services, now)
	row.RunFrom = s.runFromHint(lc)
	if row.OpenIncidentID != nil {
		inc, err := s.st.IncidentByID(ctx, *row.OpenIncidentID)
		switch {
		case err == nil:
			row.Acked, row.Held = inc.AckedAt != nil, inc.HeldEvent != ""
		case !errors.Is(err, store.ErrIncidentNotFound):
			writeAdminError(w, r, err)
			return
		}
	}
	d := CheckDetail{
		Check: row, OpenIncidentID: row.OpenIncidentID, Services: []CheckService{},
		Ownership: CheckOwnership{Owner: lc.Owner, File: lc.File},
		Settings: CheckSettings{IntervalMS: lc.Settings.Interval.Milliseconds(),
			RetryIntervalMS: detailRetryIntervalMS(lc),
			TimeoutMS: lc.Settings.Timeout.Milliseconds(), FailThreshold: lc.Settings.FailThreshold,
			RecoveryThreshold: lc.Settings.RecoveryThreshold, MaxMS: detailMaxMS(lc.Check, lc.Settings),
			Zip:          lc.Check.HasZipExpect(),
			Intermittent: CheckIntermittent(lc.Settings.Intermittent)},
		Routing:     CheckRouting{Rules: []string{}, Channels: []string{}},
		Maintenance: maintenanceRefs(s.runtime(), s.windows.Load(), name, lc.Check, lc.Services, now),
	}
	if lc.Check.Type == "disk" && lc.Settings.ForecastWarnDays > 0 {
		d.Settings.ForecastWarnDays = lc.Settings.ForecastWarnDays
		d.Settings.ForecastWarnDaysNotRunning = notRunning(edition.DiskForecastWarnings)
	}
	if iv, ok := s.engine.IntermittentState(name); ok {
		d.Intermittent = &iv
	}
	if fc, ok := s.engine.DiskForecast(name); ok {
		d.DiskForecast = &fc
	}
	if di, ok := s.engine.LatestDisk(name); ok {
		d.Disk = &di
	}
	if hi, ok := s.engine.LatestHost(name); ok {
		d.Host = &hi
	}
	if ci, ok := LatestInfoOf[check.ContainerInfo](s.engine, name); ok {
		d.Container = &ci
	}
	if lc.AgentID == "" {
		if views, q, note, ok := s.engine.Locations(name, lc.Check, lc.Settings); ok {
			d.Locations, d.Quorum, d.LocationsNote = views, q, note
		}
	}
	// The value shown is always the registry's (what the hold uses; 21 for
	// an agent <= 0.4.2), never the spec's.
	if lc.AgentID == "" && slices.Contains(certWarnTypes, lc.Check.Type) {
		d.Settings.CertWarnDays = lc.Settings.CertWarnDays
	}
	switch lc.Source {
	case "discovered":
		out, ok := s.manager.Output(lc.AgentID)
		d.Discovery = discoveryOf(lc, out, ok)
		d.Discovery.WatchedOn = watchedOn(lcs, lc.Kind, lc.Identity)
		d.Discovered = &CheckDiscovered{AgentID: lc.AgentID, Kind: lc.Kind, Identity: lc.Identity}
		if ok {
			d.DiskSpec = diskSpecOf(out, name)
			d.HostSpec = hostSpecOf(out, name)
			if certWarnSpec(out, name) {
				d.Settings.CertWarnDays = lc.Settings.CertWarnDays
			}
		}
	case "agent_check":
		if out, ok := s.manager.Output(lc.AgentID); ok {
			d.Ownership.File = agentCheckFile(out, name)
			d.DiskSpec = diskSpecOf(out, name)
			d.HostSpec = hostSpecOf(out, name)
			if certWarnSpec(out, name) {
				d.Settings.CertWarnDays = lc.Settings.CertWarnDays
			}
		}
	}
	rt := s.runtime()
	if rt != nil {
		if raw, ok := rt.Checks[name]; ok && lc.AgentID == "" {
			def, err := config.ObjectYAML(redactCheckFor(raw, hideLiterals(r)))
			if err != nil {
				writeAdminError(w, r, err)
				return
			}
			d.DefinitionYAML = string(def)
		}
		if lc.Owner == "git" {
			d.Ownership.Revision = rt.Revision
		}
		if rt.Router != nil {
			rules, route := rt.Router.Explain(alert.Subject{Check: name, Type: lc.Check.Type, Env: lc.Check.Env,
				Severity: lc.Check.Severity, Tags: lc.Check.Tags, Services: lc.Services, Level: check.StatusDown},
				lc.Check.ExtraChannels)
			if rules != nil {
				d.Routing.Rules = rules
			}
			if route.Channels != nil {
				d.Routing.Channels = route.Channels
			}
			d.Routing.RemindEveryMS = route.RemindEvery.Milliseconds()
		}
		if len(lc.Services) > 0 {
			members := serviceMembers(lcs, snaps, silent)
			for _, svc := range lc.Services {
				roll := rt.Services.Rollup(svc, members[svc])
				d.Services = append(d.Services, CheckService{Name: svc, Display: roll.Display, Status: roll.Status})
			}
		}
	}
	if lc.Owner == "ui" {
		o, err := s.st.UIObject(ctx, "check", name)
		switch {
		case err == nil:
			updated := o.UpdatedAt
			d.Ownership.Editable, d.Ownership.Version = true, o.Version
			d.Ownership.UpdatedBy, d.Ownership.UpdatedAt = o.UpdatedBy, &updated
		case !errors.Is(err, store.ErrUIObjectNotFound):
			writeAdminError(w, r, err)
			return
		}
	}
	if d.Mutes, err = s.muteViews(ctx, ms.Matching(name, lc.Check, lc.Services, now), now); err != nil {
		writeAdminError(w, r, err)
		return
	}
	if d.Stats24h, err = s.stats24h(ctx, lc.ID, now); err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// storedCheckDetail answers the detail of a check that is not live (retired,
// usually) from its checks row, with empty settings and routing.
func (s *Server) storedCheckDetail(w http.ResponseWriter, r *http.Request, name string) {
	rec, err := s.st.CheckByName(r.Context(), name)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	d := CheckDetail{
		Check: CheckStatus{Name: rec.Name, Type: rec.Type, Env: rec.Env, Severity: rec.Severity,
			Status: check.StatusUnknown, StatusLabel: alert.LevelLabel(rec.Type, check.StatusUnknown), ID: rec.ID, Owner: rec.Owner, AgentID: rec.AgentID,
			Tags: map[string]string{}, Services: []string{}},
		RetiredAt: rec.RetiredAt, Ownership: CheckOwnership{Owner: rec.Owner},
		Routing:  CheckRouting{Rules: []string{}, Channels: []string{}},
		Services: []CheckService{}, Mutes: []MuteView{}, Maintenance: []MaintenanceRef{},
	}
	if d.Stats24h, err = s.stats24h(r.Context(), rec.ID, time.Now()); err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// checkRecord resolves the path's check name through CheckByName, retired
// checks included. On failure it has answered.
func (s *Server) checkRecord(w http.ResponseWriter, r *http.Request) (store.CheckRecord, bool) {
	name, ok := pathCheckName(r)
	if !ok {
		writeCheckNotFound(w)
		return store.CheckRecord{}, false
	}
	rec, err := s.st.CheckByName(r.Context(), name)
	if err != nil {
		writeAdminError(w, r, err)
		return store.CheckRecord{}, false
	}
	return rec, true
}

// ResultView is one stored result.
type ResultView struct {
	Time   time.Time    `json:"time"`
	Status check.Status `json:"status"`
	// StatusLabel is alert.LevelLabel of the check's type and Status.
	StatusLabel string          `json:"status_label"`
	LatencyMS   int               `json:"latency_ms"`
	Timing      *check.HTTPTiming `json:"timing,omitempty"`
	Message     string            `json:"message"`
	Steps       json.RawMessage `json:"steps"`
	Certs       json.RawMessage `json:"certs"`
	// Disk is a disk check's measurement (stored with non-up results only).
	Disk json.RawMessage `json:"disk"`
	// Host is a cpu, memory or io check's measurement (stored with non-up
	// results only).
	Host json.RawMessage `json:"host"`
}

var (
	emptyJSONList = json.RawMessage(`[]`)
	jsonNull      = json.RawMessage(`null`)
)

// resultView is the view of rec, a result of a check of checkType; steps,
// certs, disk and host come from its detail.
func resultView(rec store.ResultRecord, checkType string) ResultView {
	v := ResultView{Time: rec.Time.UTC(), Status: rec.Status, StatusLabel: alert.LevelLabel(checkType, rec.Status), LatencyMS: rec.LatencyMS,
		Timing: rec.Timing.Sanitized(), Message: rec.Message,
		Steps: emptyJSONList, Certs: emptyJSONList, Disk: jsonNull, Host: jsonNull}
	var d struct {
		Steps json.RawMessage `json:"steps"`
		Certs json.RawMessage `json:"certs"`
		Disk  json.RawMessage `json:"disk"`
		Host  json.RawMessage `json:"host"`
	}
	if len(rec.Detail) > 0 && json.Unmarshal(rec.Detail, &d) == nil {
		if len(d.Steps) > 0 && string(d.Steps) != "null" {
			v.Steps = d.Steps
		}
		if len(d.Certs) > 0 && string(d.Certs) != "null" {
			v.Certs = d.Certs
		}
		if len(d.Disk) > 0 && string(d.Disk) != "null" {
			v.Disk = d.Disk
		}
		if len(d.Host) > 0 && string(d.Host) != "null" {
			v.Host = d.Host
		}
	}
	return v
}

// handleCheckResults lists a check's results newest first: limit (default
// 50, max 500), before (an RFC3339Nano cursor), problems=1, and a time
// window: from (RFC 3339, inclusive) and to (RFC 3339, exclusive), with from
// before to when both are set. The upper bound is the earlier of to and
// before, so paging with before stays inside the window.
func (s *Server) handleCheckResults(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := parseLimit(q, resultsLimit, maxResultsLimit)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	var before, from, to time.Time
	for _, p := range []struct {
		name string
		t    *time.Time
	}{{"before", &before}, {"from", &from}, {"to", &to}} {
		if v := q.Get(p.name); v != "" {
			if *p.t, err = time.Parse(time.RFC3339Nano, v); err != nil {
				writeJSON(w, http.StatusBadRequest, errorBody("invalid "+p.name))
				return
			}
		}
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		writeJSON(w, http.StatusBadRequest, errorBody("from must be before to"))
		return
	}
	rec, ok := s.checkRecord(w, r)
	if !ok {
		return
	}
	// One extra row says whether there is a next page.
	recs, err := s.st.QueryResults(r.Context(), rec.ID, store.ResultQuery{Before: before, From: from, To: to,
		Limit: limit + 1, OnlyProblems: q.Get("problems") == "1"})
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	resp := listResponse[ResultView]{Items: []ResultView{}}
	if len(recs) > limit {
		recs = recs[:limit]
		cursor := recs[limit-1].Time.UTC().Format(time.RFC3339Nano)
		resp.NextCursor = &cursor
	}
	for _, rr := range recs {
		resp.Items = append(resp.Items, resultView(rr, rec.Type))
	}
	writeJSON(w, http.StatusOK, resp)
}

// HistoryBucket is one step of a check's history.
type HistoryBucket struct {
	T       time.Time `json:"t"`
	Total   int       `json:"total"`
	Up      int       `json:"up"`
	Warning int       `json:"warning"`
	Down    int       `json:"down"`
	AvgMS   int       `json:"avg_ms"`
	MinMS   int       `json:"min_ms"`
	MaxMS   int       `json:"max_ms"`
	// MaxValue and MaxValue2 are a disk check's peak used % and inode %,
	// or a cpu, memory or io check's peak busy or used % and pressure %, in
	// the bucket; null when no result in it had one.
	MaxValue  *int `json:"max_value"`
	MaxValue2 *int `json:"max_value2"`
	// AvgDNSMS..AvgDownloadMS and AvgBytes are the bucket's mean HTTP phase
	// durations (ms) and download size (bytes); omitted when unmeasured.
	AvgDNSMS      *int   `json:"avg_dns_ms,omitempty"`
	AvgConnectMS  *int   `json:"avg_connect_ms,omitempty"`
	AvgTLSMS      *int   `json:"avg_tls_ms,omitempty"`
	AvgWaitMS     *int   `json:"avg_wait_ms,omitempty"`
	AvgDownloadMS *int   `json:"avg_download_ms,omitempty"`
	AvgBytes      *int64 `json:"avg_bytes,omitempty"`
}

// HistoryView is the GET /api/v1/checks/{name}/history response.
type HistoryView struct {
	Range   string          `json:"range"`
	Step    string          `json:"step"`
	Buckets []HistoryBucket `json:"buckets"`
	From    time.Time       `json:"from"` // start of the first slot
	To      time.Time       `json:"to"`   // central's now
	// Latency says whether latency_ms is a response time for this check.
	Latency        bool           `json:"latency"`
	MonitoredSince time.Time      `json:"monitored_since"` // checks.created_at
	RetiredAt      *time.Time     `json:"retired_at"`
	RawSince       time.Time      `json:"raw_since"` // now - retention.raw
	Summary        HistorySummary `json:"summary"`
	// Incidents overlap the range, newest opened first, at most
	// historyIncidentLimit; IncidentsOverlapping counts all of them.
	Incidents            []HistoryIncident `json:"incidents"`
	IncidentsOverlapping int               `json:"incidents_overlapping"`
}

// historyIncidentLimit caps HistoryView.Incidents.
const historyIncidentLimit = 50

// p95Timeout bounds the p95 query of one history request.
var p95Timeout = 3 * time.Second

// latencyTypes are the check types whose latency_ms is a response time.
var latencyTypes = []string{"http", "http-flow", "tcp", "ping", "dns", "cert", "agent-http", "agent-tcp"}

// healthKinds are the process kinds whose latency is a response time when
// they have a health URL.
var healthKinds = []string{"pm2", "java", "node", "systemd"}

// HistorySummary sums a history range. AvgMS (weighted by total) and MaxMS
// are null unless the check has latency and Total > 0. P95MS is the 95th
// percentile of raw results' latency (percentile_disc), null when not
// computed: no latency, no results, a range older than raw retention, or a
// query over p95Timeout.
type HistorySummary struct {
	Total           int  `json:"total"`
	Up              int  `json:"up"`
	Warning         int  `json:"warning"`
	Down            int  `json:"down"`
	Unknown         int  `json:"unknown"`
	AvgMS           *int `json:"avg_ms"`
	MaxMS           *int `json:"max_ms"`
	P95MS           *int `json:"p95_ms"`
	IncidentsOpened int  `json:"incidents_opened"`
}

// HistoryIncident is an incident overlapping a history range.
type HistoryIncident struct {
	ID        int64        `json:"id"`
	Level     check.Status `json:"level"`      // current level
	PeakLevel check.Status `json:"peak_level"` // highest level reached
	// LevelLabel and PeakLevelLabel are alert.LevelLabel of the check's type
	// and Level and PeakLevel.
	LevelLabel     string     `json:"level_label"`
	PeakLevelLabel string     `json:"peak_level_label"`
	OpenedAt       time.Time  `json:"opened_at"`
	ResolvedAt     *time.Time `json:"resolved_at"`
	AckedBy        string     `json:"acked_by"`
}

// rangeStart is the start of the first slot of history range rng at now, in
// UTC: the current hour - 23h (24h) or - 167h (7d), so 24 or 168 hourly
// slots, or the current UTC day - 29 (30d) or - 89 (90d).
func rangeStart(rng string, now time.Time) time.Time {
	now = now.UTC()
	switch rng {
	case "7d":
		return now.Truncate(time.Hour).Add(-167 * time.Hour)
	case "30d":
		return now.Truncate(24*time.Hour).AddDate(0, 0, -29)
	case "90d":
		return now.Truncate(24*time.Hour).AddDate(0, 0, -89)
	}
	return now.Truncate(time.Hour).Add(-23 * time.Hour)
}

// historySummary sums buckets. Unknown is what is neither up, warning nor
// down. With latency and results, AvgMS is the average weighted by total and
// MaxMS the largest max of the buckets with results. It never sets P95MS or
// IncidentsOpened.
func historySummary(buckets []HistoryBucket, latency bool) HistorySummary {
	var sum HistorySummary
	weighted, maxMS := 0, 0
	for _, b := range buckets {
		sum.Total += b.Total
		sum.Up += b.Up
		sum.Warning += b.Warning
		sum.Down += b.Down
		if b.Total > 0 {
			weighted += b.AvgMS * b.Total
			maxMS = max(maxMS, b.MaxMS)
		}
	}
	sum.Unknown = max(0, sum.Total-sum.Up-sum.Warning-sum.Down)
	if latency && sum.Total > 0 {
		sum.AvgMS = new(int(math.Round(float64(weighted) / float64(sum.Total))))
		sum.MaxMS = new(maxMS)
	}
	return sum
}

// healthURLSpec reports whether check name in out has a health URL.
func healthURLSpec(out agents.Output, name string) bool {
	for _, c := range out.Checks {
		if c.Name == name {
			return c.Spec.HealthURL != ""
		}
	}
	return false
}

// latencyFor reports whether a check's latency_ms is a response time: true
// for latencyTypes, and for healthKinds whose current assignment (out, when
// haveOut) has a health URL. Every other type, including ones added later,
// is false.
func latencyFor(typ, name string, out agents.Output, haveOut bool) bool {
	if slices.Contains(latencyTypes, typ) {
		return true
	}
	return slices.Contains(healthKinds, typ) && haveOut && healthURLSpec(out, name)
}

func historyBucket(b store.Bucket) HistoryBucket {
	return HistoryBucket{T: b.Start.UTC(), Total: b.Total, Up: b.Up, Warning: b.Warning, Down: b.Down,
		AvgMS: b.AvgMS, MinMS: b.MinMS, MaxMS: b.MaxMS, MaxValue: b.MaxValue, MaxValue2: b.MaxValue2,
		AvgDNSMS: b.AvgDNSMS, AvgConnectMS: b.AvgConnectMS, AvgTLSMS: b.AvgTLSMS,
		AvgWaitMS: b.AvgWaitMS, AvgDownloadMS: b.AvgDownloadMS, AvgBytes: b.AvgBytes}
}

// maxOf is a fresh pointer to the larger of a and b; nil only when both are
// nil.
func maxOf(a, b *int) *int {
	switch {
	case a == nil && b == nil:
		return nil
	case a == nil:
		return new(*b)
	case b == nil:
		return new(*a)
	}
	return new(max(*a, *b))
}

type weightedAvgInt struct {
	sum   float64
	count int
}

func (w *weightedAvgInt) add(v *int, n int) {
	if v != nil && n > 0 {
		w.sum += float64(*v) * float64(n)
		w.count += n
	}
}

func (w weightedAvgInt) avg() *int {
	if w.count == 0 {
		return nil
	}
	return new(int(math.Round(w.sum / float64(w.count))))
}

// dailyBuckets sums ascending hourly buckets per UTC day: counts add up, the
// average is weighted by total, min and max span the day, MaxValue and
// MaxValue2 are the day's max of the hourly maxima (nil when every hour's is),
// and HTTP phase timings and download size are total-weighted across hours
// that measured them.
func dailyBuckets(hours []store.Bucket) []HistoryBucket {
	out := []HistoryBucket{}
	latency := 0 // the current day's sum of AvgMS * Total
	var dns, conn, tlsW, wait, dl weightedAvgInt
	var bytesSum float64
	var bytesN int
	flush := func() {
		if n := len(out); n > 0 {
			b := &out[n-1]
			if b.Total > 0 {
				b.AvgMS = int(math.Round(float64(latency) / float64(b.Total)))
			}
			b.AvgDNSMS, b.AvgConnectMS, b.AvgTLSMS, b.AvgWaitMS, b.AvgDownloadMS =
				dns.avg(), conn.avg(), tlsW.avg(), wait.avg(), dl.avg()
			if bytesN > 0 {
				b.AvgBytes = new(int64(math.Round(bytesSum / float64(bytesN))))
			}
		}
	}
	for _, h := range hours {
		day := h.Start.UTC().Truncate(24 * time.Hour)
		if n := len(out); n == 0 || !out[n-1].T.Equal(day) {
			flush()
			out = append(out, HistoryBucket{T: day, MinMS: h.MinMS, MaxMS: h.MaxMS,
				MaxValue: maxOf(h.MaxValue, nil), MaxValue2: maxOf(h.MaxValue2, nil)})
			latency = 0
			dns, conn, tlsW, wait, dl = weightedAvgInt{}, weightedAvgInt{}, weightedAvgInt{}, weightedAvgInt{}, weightedAvgInt{}
			bytesSum, bytesN = 0, 0
		}
		d := &out[len(out)-1]
		d.Total += h.Total
		d.Up += h.Up
		d.Warning += h.Warning
		d.Down += h.Down
		d.MinMS, d.MaxMS = min(d.MinMS, h.MinMS), max(d.MaxMS, h.MaxMS)
		d.MaxValue, d.MaxValue2 = maxOf(d.MaxValue, h.MaxValue), maxOf(d.MaxValue2, h.MaxValue2)
		latency += h.AvgMS * h.Total
		dns.add(h.AvgDNSMS, h.Total)
		conn.add(h.AvgConnectMS, h.Total)
		tlsW.add(h.AvgTLSMS, h.Total)
		wait.add(h.AvgWaitMS, h.Total)
		dl.add(h.AvgDownloadMS, h.Total)
		if h.AvgBytes != nil && h.Total > 0 {
			bytesSum += float64(*h.AvgBytes) * float64(h.Total)
			bytesN += h.Total
		}
	}
	flush()
	return out
}

// hourlyWithRecent returns id's hours from from to now: rollups before the
// previous hour, then the previous and current hours from raw results, which
// Maintain has not rolled up yet (HistoryBars does the same for 24h).
func (s *Server) hourlyWithRecent(ctx context.Context, id int64, from, now time.Time) ([]store.Bucket, error) {
	recent := now.Truncate(time.Hour).Add(-time.Hour)
	hours, err := s.st.HourlyHistory(ctx, id, from, recent)
	if err != nil {
		return nil, err
	}
	bars, err := s.st.HistoryBars(ctx, []int64{id}, now)
	if err != nil {
		return nil, err
	}
	for _, b := range bars[id] {
		if !b.Start.Before(recent) {
			hours = append(hours, b)
		}
	}
	return hours, nil
}

// handleCheckHistory returns a check's history over range. Every range is
// the slots from rangeStart to now, the last one partial:
//   - 24h: hourly, the current hour - 23h on (HistoryBars);
//   - 7d: hourly, the current hour - 167h on (168 slots; it used to start
//     168h back, one hour more than is drawn);
//   - 30d and 90d: UTC days, today - 29 or - 89 on.
//
// Every range includes the recent hours that are not rolled up yet. Each
// bucket's max_value and max_value2 are a disk check's peak used % and inode
// % (a cpu, memory or io check's peak busy or used % and pressure %), null
// when no result in the bucket had one; a day's are the max of its hourly
// maxima.
//
// Besides the buckets it sends from (the first slot's start) and to (now);
// latency (latencyFor; a live agent check's current assignment decides for
// process kinds); monitored_since (checks.created_at), retired_at and
// raw_since (now - retention.raw); a summary of the buckets (historySummary)
// with p95_ms, the percentile_disc(0.95) of raw results' latency in
// [from, now], computed only for latency checks with results whose range
// starts within raw retention and omitted (null, one WARN line) when the
// query exceeds p95Timeout; incidents_opened, the incidents opened in the
// range; and the incidents overlapping the range (newest opened first, at
// most historyIncidentLimit, never null) with their count.
func (s *Server) handleCheckHistory(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	if rng == "" {
		rng = "24h"
	}
	if !slices.Contains([]string{"24h", "7d", "30d", "90d"}, rng) {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid range"))
		return
	}
	rec, ok := s.checkRecord(w, r)
	if !ok {
		return
	}
	ctx, now := r.Context(), time.Now().UTC()
	from := rangeStart(rng, now)
	view := HistoryView{Range: rng, Step: "1h", Buckets: []HistoryBucket{}, From: from, To: now,
		MonitoredSince: rec.CreatedAt.UTC(), RawSince: now.Add(-s.retention().Raw), Incidents: []HistoryIncident{}}
	if rec.RetiredAt != nil {
		view.RetiredAt = new(rec.RetiredAt.UTC())
	}
	switch rng {
	case "24h":
		bars, err := s.st.HistoryBars(ctx, []int64{rec.ID}, now)
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		for _, b := range bars[rec.ID] {
			view.Buckets = append(view.Buckets, historyBucket(b))
		}
	case "7d":
		hours, err := s.hourlyWithRecent(ctx, rec.ID, from, now)
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		for _, b := range hours {
			view.Buckets = append(view.Buckets, historyBucket(b))
		}
	default:
		hours, err := s.hourlyWithRecent(ctx, rec.ID, from, now)
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		view.Step, view.Buckets = "1d", dailyBuckets(hours)
	}

	if lc, live := s.findLive(rec.Name); live && lc.AgentID != "" {
		out, ok := s.manager.Output(lc.AgentID)
		view.Latency = latencyFor(rec.Type, rec.Name, out, ok)
	} else {
		view.Latency = latencyFor(rec.Type, rec.Name, agents.Output{}, false)
	}
	view.Summary = historySummary(view.Buckets, view.Latency)
	if view.Latency && view.Summary.Total > 0 && !from.Before(view.RawSince) {
		start := time.Now()
		p95, ok, err := s.st.LatencyP95(ctx, rec.ID, from, now, p95Timeout)
		switch {
		case err != nil:
			writeAdminError(w, r, err)
			return
		case ok:
			view.Summary.P95MS = new(p95)
		case time.Since(start) >= p95Timeout:
			slog.WarnContext(ctx, "history p95 skipped: query timed out", "check", rec.Name, "range", rng)
		}
	}

	incs, overlapping, opened, err := s.st.CheckIncidentsInRange(ctx, rec.Name, from, now, historyIncidentLimit)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	for _, inc := range incs {
		hi := HistoryIncident{ID: inc.ID, Level: inc.Level, PeakLevel: inc.PeakLevel,
			LevelLabel: alert.LevelLabel(rec.Type, inc.Level), PeakLevelLabel: alert.LevelLabel(rec.Type, inc.PeakLevel),
			OpenedAt: inc.OpenedAt.UTC(), AckedBy: inc.AckedBy}
		if inc.ResolvedAt != nil {
			hi.ResolvedAt = new(inc.ResolvedAt.UTC())
		}
		view.Incidents = append(view.Incidents, hi)
	}
	view.IncidentsOverlapping, view.Summary.IncidentsOpened = overlapping, opened
	writeJSON(w, http.StatusOK, view)
}
