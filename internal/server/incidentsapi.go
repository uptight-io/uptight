package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/store"
)

const (
	// listLimit and maxListLimit are the default and maximum limit of the
	// incident and audit lists.
	listLimit    = 50
	maxListLimit = 500
	// recentIncidents is how far back state=recent reaches.
	recentIncidents = 7 * 24 * time.Hour
)

func (s *Server) incidentRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/incidents", s.handleIncidents)
	api.HandleFunc("GET /api/v1/incidents/{id}", s.handleIncident)
	api.HandleFunc("POST /api/v1/incidents/{id}/ack", s.handleAckIncident)
	api.HandleFunc("GET /api/v1/checks/{name}/incidents", s.handleCheckIncidents)
	api.HandleFunc("GET /api/v1/audit", s.handleAudit)
}

// IncidentView is one incident of the incident APIs.
type IncidentView struct {
	ID       int64        `json:"id"`
	Check    string       `json:"check"`
	Type     string       `json:"type"`
	Env      string       `json:"env"`
	Severity string       `json:"severity"`
	AgentID  string       `json:"agent_id"`
	Host     string       `json:"host"`
	Level    check.Status `json:"level"`
	// LevelLabel is alert.LevelLabel(Type, Level): "critical" for a down
	// disk, cpu, memory or io incident, else the level.
	LevelLabel string     `json:"level_label"`
	OpenedAt   time.Time  `json:"opened_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
	DurationMS int64      `json:"duration_ms"`
	Message    string     `json:"message"`
	Channels   []string   `json:"channels"`
	AckedAt    *time.Time `json:"acked_at"`
	AckedBy    string     `json:"acked_by"`
	Held       bool       `json:"held"`
	Muted      bool       `json:"muted"`
	// Group is the alert group (storm or flapping) of the incident, null
	// when none.
	Group *IncidentGroupView `json:"group"`
	// Kind is incidentKindStatus, or incidentKindIntermittent for an
	// INTERMITTENT warning (some of the check's last runs failed without it
	// going down).
	Kind string `json:"kind"`
	// Value is incidentValue: the live % of an open disk, cpu, memory or io
	// incident's check, null for any other incident or without a
	// measurement.
	Value *int `json:"value"`
}

// resourceTypes are the check types whose incidents have a live Value.
var resourceTypes = []string{"disk", "cpu", "memory", "io"}

// liveValue is the engine's latest measurement of check name of type typ:
// a disk's used %, a cpu or io check's busy % or a memory check's used %.
// ok is false for any other type, or when central has no measurement of the
// check (none since it started, or the latest result carried none).
func (s *Server) liveValue(name, typ string) (int, bool) {
	switch typ {
	case "disk":
		if d, ok := s.engine.LatestDisk(name); ok {
			return d.UsedPct, true
		}
	case "cpu", "memory", "io":
		if h, ok := s.engine.LatestHost(name); ok && h.Pct != nil {
			return *h.Pct, true
		}
	}
	return 0, false
}

// incidentValue is v's Value: liveValue of its check while it is open,
// else nil.
func (s *Server) incidentValue(v IncidentView) *int {
	if v.ResolvedAt != nil {
		return nil
	}
	if n, ok := s.liveValue(v.Check, v.Type); ok {
		return &n
	}
	return nil
}

// The IncidentView kinds.
const (
	incidentKindStatus       = "status"
	incidentKindIntermittent = "intermittent"
)

// IncidentGroupView names the alert group of an incident.
type IncidentGroupView struct {
	ID      int64  `json:"id"`
	Kind    string `json:"kind"`
	Key     string `json:"key"`
	Value   string `json:"value"`
	Service string `json:"service,omitempty"`
	Display string `json:"display,omitempty"`
}

// TimelineEntry is one entry of an incident's timeline: an incident event, or
// a notification (kind "notification") with its delivery state.
type TimelineEntry struct {
	At    time.Time    `json:"at"`
	Kind  string       `json:"kind"`
	Level check.Status `json:"level,omitempty"`
	// LevelLabel is alert.LevelLabel of the check's type and Level, on an
	// event entry that has a level.
	LevelLabel string     `json:"level_label,omitempty"`
	Message    string     `json:"message,omitempty"`
	Actor      string     `json:"actor,omitempty"`
	Channel    string     `json:"channel,omitempty"`
	Event      string     `json:"event,omitempty"`
	Status     string     `json:"status,omitempty"`
	Attempts   int        `json:"attempts,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
	SentAt     *time.Time `json:"sent_at,omitempty"`
}

// incidentViews returns the views of sums at now. Muted is true for a live
// check a mute or maintenance window matches now; Held only for an open incident.
func (s *Server) incidentViews(sums []store.IncidentSummary, now time.Time) []IncidentView {
	live := map[string]LiveCheck{}
	if len(sums) > 0 {
		for _, lc := range s.liveChecks() {
			live[lc.Name] = lc
		}
	}
	out := make([]IncidentView, len(sums))
	for i, sm := range sums {
		end := now
		if sm.ResolvedAt != nil {
			end = *sm.ResolvedAt
		}
		v := IncidentView{ID: sm.ID, Check: sm.Incident.Check, Type: sm.Type, Env: sm.Env, Severity: sm.Severity,
			AgentID: sm.AgentID, Host: sm.Host, Level: sm.Level, LevelLabel: alert.LevelLabel(sm.Type, sm.Level), OpenedAt: sm.OpenedAt,
			ResolvedAt: sm.ResolvedAt, DurationMS: max(0, end.Sub(sm.OpenedAt).Milliseconds()),
			Message: sm.Message, Channels: sm.Channels, AckedAt: sm.AckedAt, AckedBy: sm.AckedBy,
			Held: sm.ResolvedAt == nil && sm.HeldEvent != "", Kind: incidentKindStatus}
		if sm.Intermittent {
			v.Kind = incidentKindIntermittent
		}
		if v.Channels == nil {
			v.Channels = []string{}
		}
		if sm.GroupID != 0 {
			v.Group = &IncidentGroupView{
				ID:      sm.GroupID,
				Kind:    sm.GroupKind,
				Key:     sm.GroupKey,
				Value:   sm.GroupValue,
				Service: sm.GroupService,
				Display: sm.GroupDisplay,
			}
		}
		if lc, ok := live[sm.Incident.Check]; ok {
			v.Muted = s.muted(lc.Name, lc.Check, lc.Services, now)
		}
		v.Value = s.incidentValue(v)
		out[i] = v
	}
	return out
}

// parseBeforeID reads the before_id cursor: 0 when absent, otherwise a
// positive integer.
func parseBeforeID(r *http.Request) (int64, bool) {
	v := r.URL.Query().Get("before_id")
	if v == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(v, 10, 64)
	return n, err == nil && n > 0
}

// listParams reads limit and before_id, answering 400 on a bad value.
func listParams(w http.ResponseWriter, r *http.Request) (limit int, before int64, ok bool) {
	limit, err := parseLimit(r.URL.Query(), listLimit, maxListLimit)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return 0, 0, false
	}
	before, ok = parseBeforeID(r)
	if !ok {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid before_id"))
		return 0, 0, false
	}
	return limit, before, true
}

// writeIncidentList answers the page of incidents matching f; f.Limit is the
// page size.
func (s *Server) writeIncidentList(w http.ResponseWriter, r *http.Request, f store.IncidentFilter) {
	limit := f.Limit
	f.Limit = limit + 1 // one extra row says whether there is a next page
	sums, err := s.st.ListIncidents(r.Context(), f)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	resp := listResponse[IncidentView]{Items: []IncidentView{}}
	if len(sums) > limit {
		sums = sums[:limit]
		cursor := strconv.FormatInt(sums[limit-1].ID, 10)
		resp.NextCursor = &cursor
	}
	resp.Items = append(resp.Items, s.incidentViews(sums, time.Now())...)
	writeJSON(w, http.StatusOK, resp)
}

// incidentSortValue is the sort=value of GET /api/v1/incidents (valueSorted).
// It needs the engine's live measurements, so it is not a store sort.
const incidentSortValue = "value"

// incidentSorts are the values of GET /api/v1/incidents ?sort=; newest is
// the default.
var incidentSorts = []string{store.IncidentSortNewest, store.IncidentSortOldest, store.IncidentSortLevel,
	store.IncidentSortDuration, incidentSortValue}

const (
	// maxIncidentOffset caps ?offset= of the incident list; past the last
	// page a page is just empty.
	maxIncidentOffset = 1_000_000
	// maxHostPrefix caps ?host= of the incident list (a DNS name's length).
	maxHostPrefix = 253
	// maxValueSorted caps the open incidents sort=value ranks by their live
	// value. Any beyond it (a fleet with more open disk, cpu, memory and io
	// incidents than that) follow the ranked ones, newest first.
	maxValueSorted = 10_000
)

var (
	errInvalidState      = errors.New("invalid state")
	errInvalidBeforeID   = errors.New("invalid before_id")
	errInvalidHost       = errors.New("invalid host")
	errCursorNeedsNewest = errors.New("invalid before_id: the before_id cursor pages sort=newest only; use offset")
	errCursorWithOffset  = errors.New("invalid offset: use before_id or offset, not both")
)

// IncidentList is the GET /api/v1/incidents response: the listResponse
// envelope plus the sort and offset paging. NextCursor is set for
// sort=newest when more incidents follow: pass it back as before_id.
// NextOffset and PrevOffset are the offsets of the next and previous pages
// (null when there is none, and always null on a page asked for with
// before_id); the first page is offset 0.
type IncidentList struct {
	Items      []IncidentView `json:"items"`
	NextCursor *string        `json:"next_cursor"`
	Sort       string         `json:"sort"`
	Offset     int            `json:"offset"`
	NextOffset *int           `json:"next_offset"`
	PrevOffset *int           `json:"prev_offset"`
}

// parseIncidentQuery reads GET /api/v1/incidents' state, check, env,
// severity, type (a comma list), host (a prefix), sort, limit, offset and
// before_id into a store filter (its Limit is the page size, its Sort may be
// incidentSortValue). now is the duration sort's now and the start of
// state=recent's window.
func parseIncidentQuery(q url.Values, now time.Time) (store.IncidentFilter, error) {
	f := store.IncidentFilter{State: q.Get("state"), Check: q.Get("check"), Env: q.Get("env"),
		Severity: q.Get("severity"), Types: commaList(q.Get("type")), HostPrefix: strings.TrimSpace(q.Get("host")),
		Sort: q.Get("sort"), Now: now}
	if f.State == "" {
		f.State = "open"
	}
	if !slices.Contains([]string{"open", "recent", "all"}, f.State) {
		return f, errInvalidState
	}
	if f.State == "recent" {
		f.Since = now.Add(-recentIncidents)
	}
	if f.Sort == "" {
		f.Sort = store.IncidentSortNewest
	}
	if !slices.Contains(incidentSorts, f.Sort) {
		return f, errInvalidSort
	}
	if len(f.HostPrefix) > maxHostPrefix {
		return f, errInvalidHost
	}
	var err error
	if f.Limit, err = parseLimit(q, listLimit, maxListLimit); err != nil {
		return f, err
	}
	if v := q.Get("offset"); v != "" {
		if f.Offset, err = strconv.Atoi(v); err != nil || f.Offset < 0 || f.Offset > maxIncidentOffset {
			return f, errInvalidOffset
		}
	}
	if v := q.Get("before_id"); v != "" {
		if f.BeforeID, err = strconv.ParseInt(v, 10, 64); err != nil || f.BeforeID < 1 {
			return f, errInvalidBeforeID
		}
		switch {
		case f.Sort != store.IncidentSortNewest:
			return f, errCursorNeedsNewest
		case q.Has("offset"):
			return f, errCursorWithOffset
		}
	}
	return f, nil
}

// handleIncidents lists incidents (parseIncidentQuery) in the asked sort,
// paged by the before_id cursor (sort=newest) or by offset (any sort).
func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	f, err := parseIncidentQuery(r.URL.Query(), time.Now())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	limit := f.Limit
	f.Limit = limit + 1 // one extra row says whether there is a next page
	var sums []store.IncidentSummary
	if f.Sort == incidentSortValue {
		sums, err = s.valueSorted(r.Context(), f)
	} else {
		sums, err = s.st.ListIncidents(r.Context(), f)
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	resp := IncidentList{Items: []IncidentView{}, Sort: f.Sort, Offset: f.Offset}
	more := len(sums) > limit
	if more {
		sums = sums[:limit]
		if f.Sort == store.IncidentSortNewest {
			cursor := strconv.FormatInt(sums[limit-1].ID, 10)
			resp.NextCursor = &cursor
		}
	}
	if f.BeforeID == 0 {
		if more {
			resp.NextOffset = new(f.Offset + limit)
		}
		if f.Offset > 0 {
			resp.PrevOffset = new(max(0, f.Offset-limit))
		}
	}
	resp.Items = append(resp.Items, s.incidentViews(sums, time.Now())...)
	writeJSON(w, http.StatusOK, resp)
}

// valueSorted returns f.Limit incidents matching f from f.Offset on, in
// value order: first the open disk, cpu, memory and io incidents whose
// check has a live value (liveValue), highest first and ties newest first;
// then every other matching incident (resolved ones, other types, and
// those without a measurement), newest first. The ranked incidents are at
// most maxValueSorted open ones, read in Go; the rest are paged in SQL.
func (s *Server) valueSorted(ctx context.Context, f store.IncidentFilter) ([]store.IncidentSummary, error) {
	types := resourceTypes
	if len(f.Types) > 0 {
		types = slices.DeleteFunc(slices.Clone(f.Types), func(t string) bool { return !slices.Contains(resourceTypes, t) })
	}
	type ranked struct {
		sum   store.IncidentSummary
		value int
	}
	var top []ranked
	if len(types) > 0 { // an empty Types would match every type
		of := f
		of.State, of.Types, of.Sort, of.Offset, of.Limit = "open", types, store.IncidentSortNewest, 0, maxValueSorted
		open, err := s.st.ListIncidents(ctx, of)
		if err != nil {
			return nil, err
		}
		for _, sum := range open {
			if v, ok := s.liveValue(sum.Incident.Check, sum.Type); ok {
				top = append(top, ranked{sum, v})
			}
		}
		// Stable: open is newest first, so ties stay newest first.
		slices.SortStableFunc(top, func(a, b ranked) int { return b.value - a.value })
	}
	out := make([]store.IncidentSummary, 0, f.Limit)
	for _, r := range top[min(f.Offset, len(top)):min(f.Offset+f.Limit, len(top))] {
		out = append(out, r.sum)
	}
	if len(out) == f.Limit {
		return out, nil
	}
	rest := f
	rest.Sort, rest.Offset, rest.Limit = store.IncidentSortNewest, max(0, f.Offset-len(top)), f.Limit-len(out)
	for _, r := range top {
		rest.ExcludeIDs = append(rest.ExcludeIDs, r.sum.ID)
	}
	more, err := s.st.ListIncidents(ctx, rest)
	if err != nil {
		return nil, err
	}
	return append(out, more...), nil
}

func (s *Server) handleCheckIncidents(w http.ResponseWriter, r *http.Request) {
	limit, before, ok := listParams(w, r)
	if !ok {
		return
	}
	rec, ok := s.checkRecord(w, r)
	if !ok {
		return
	}
	s.writeIncidentList(w, r, store.IncidentFilter{State: "all", Check: rec.Name, BeforeID: before, Limit: limit})
}

// pathIncidentID reads the incident id of the path, answering 400 when it is
// not a positive integer.
func pathIncidentID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid id"))
		return 0, false
	}
	return id, true
}

// timeline merges the events and notifications of an incident of a check of
// checkType by time; on a tie events come first. An event entry with a level
// carries its label.
func timeline(checkType string, events []store.IncidentEvent, deliveries []store.Delivery) []TimelineEntry {
	out := make([]TimelineEntry, 0, len(events)+len(deliveries))
	for _, e := range events {
		te := TimelineEntry{At: e.At, Kind: e.Kind, Level: e.Level, Message: e.Message, Actor: e.Actor}
		if e.Level != check.StatusUnknown {
			te.LevelLabel = alert.LevelLabel(checkType, e.Level)
		}
		out = append(out, te)
	}
	for _, d := range deliveries {
		out = append(out, TimelineEntry{At: d.CreatedAt, Kind: "notification", Channel: d.Channel, Event: d.Event,
			Status: d.Status, Attempts: d.Attempts, LastError: d.LastError, SentAt: d.SentAt})
	}
	slices.SortStableFunc(out, func(a, b TimelineEntry) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		switch {
		case a.Kind == "notification" && b.Kind != "notification":
			return 1
		case a.Kind != "notification" && b.Kind == "notification":
			return -1
		}
		return 0
	})
	return out
}

func (s *Server) handleIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := pathIncidentID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	sum, err := s.st.IncidentByID(ctx, id)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	events, err := s.st.IncidentEvents(ctx, id)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	deliveries, err := s.st.IncidentDeliveries(ctx, id)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	for i := range deliveries {
		deliveries[i].LastError = s.scrubText(deliveries[i].LastError)
	}
	writeJSON(w, http.StatusOK, struct {
		Incident IncidentView    `json:"incident"`
		Timeline []TimelineEntry `json:"timeline"`
	}{s.incidentViews([]store.IncidentSummary{sum}, time.Now())[0], timeline(sum.Type, events, deliveries)})
}

func (s *Server) handleAckIncident(w http.ResponseWriter, r *http.Request) {
	id, ok := pathIncidentID(w, r)
	if !ok {
		return
	}
	ctx, now := context.WithoutCancel(r.Context()), time.Now()
	inc, _, err := s.st.AckIncident(ctx, id, actor(r), now)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if inc.ResolvedAt != nil {
		writeJSON(w, http.StatusConflict, errorBody("incident resolved"))
		return
	}
	sum, err := s.st.IncidentByID(ctx, id)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.incidentViews([]store.IncidentSummary{sum}, now)[0])
}

// AuditView is one audit log row.
type AuditView struct {
	ID         int64           `json:"id"`
	At         time.Time       `json:"at"`
	Actor      string          `json:"actor"`
	Action     string          `json:"action"`
	TargetKind string          `json:"target_kind"`
	Target     string          `json:"target"`
	Detail     json.RawMessage `json:"detail"`
}

// handleAudit lists the audit log. Reading it needs the audit_log feature;
// rows are recorded in every edition (Server.audit and the store).
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	if !edition.Has(edition.AuditLog) {
		writeNeedsFeature(w, edition.AuditLog)
		return
	}
	limit, before, ok := listParams(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	rows, err := s.st.ListAudit(r.Context(), store.AuditFilter{TargetKind: q.Get("target_kind"),
		Target: q.Get("target"), BeforeID: before, Limit: limit + 1})
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	resp := listResponse[AuditView]{Items: []AuditView{}}
	if len(rows) > limit {
		rows = rows[:limit]
		cursor := strconv.FormatInt(rows[limit-1].ID, 10)
		resp.NextCursor = &cursor
	}
	for _, e := range rows {
		detail := e.Detail
		if len(detail) == 0 {
			detail = json.RawMessage(`{}`)
		}
		resp.Items = append(resp.Items, AuditView{ID: e.ID, At: e.At.UTC(), Actor: e.Actor, Action: e.Action,
			TargetKind: e.TargetKind, Target: e.Target, Detail: detail})
	}
	writeJSON(w, http.StatusOK, resp)
}

// audit records one audit row after a successful action. A failure is logged
// and never fails the request.
func (s *Server) audit(ctx context.Context, r *http.Request, action, kind, target string, detail any) {
	raw := json.RawMessage(`{}`)
	if detail != nil {
		b, err := json.Marshal(detail)
		if err != nil {
			slog.Error("audit detail", "action", action, "error", err)
			return
		}
		raw = b
	}
	e := store.AuditEntry{At: time.Now(), Actor: actor(r), Action: action, TargetKind: kind, Target: target,
		Detail: raw}
	if p, ok := authz.From(r.Context()); ok {
		e.ActorUserID, e.Auth = p.UserID, p.Auth()
	}
	err := s.st.RecordAudit(ctx, e)
	if err != nil {
		slog.Error("record audit", "action", action, "target", target, "error", err)
	}
}
