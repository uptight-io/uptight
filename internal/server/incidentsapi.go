package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/store"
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
}

// The IncidentView kinds.
const (
	incidentKindStatus       = "status"
	incidentKindIntermittent = "intermittent"
)

// IncidentGroupView names the alert group of an incident.
type IncidentGroupView struct {
	ID    int64  `json:"id"`
	Kind  string `json:"kind"`
	Key   string `json:"key"`
	Value string `json:"value"`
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
			AgentID: sm.AgentID, Host: sm.DisplayHost, Level: sm.Level, LevelLabel: alert.LevelLabel(sm.Type, sm.Level), OpenedAt: sm.OpenedAt,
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
			v.Group = &IncidentGroupView{ID: sm.GroupID, Kind: sm.GroupKind, Key: sm.GroupKey, Value: sm.GroupValue}
		}
		if lc, ok := live[sm.Incident.Check]; ok {
			v.Muted = s.muted(lc.Name, lc.Check, lc.Services, now)
		}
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

func (s *Server) handleIncidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	if state == "" {
		state = "open"
	}
	if !slices.Contains([]string{"open", "recent", "all"}, state) {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid state"))
		return
	}
	limit, before, ok := listParams(w, r)
	if !ok {
		return
	}
	f := store.IncidentFilter{State: state, Check: q.Get("check"), Env: q.Get("env"), Severity: q.Get("severity"),
		BeforeID: before, Limit: limit}
	if state == "recent" {
		f.Since = time.Now().Add(-recentIncidents)
	}
	s.writeIncidentList(w, r, f)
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

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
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
	err := s.st.RecordAudit(ctx, store.AuditEntry{At: time.Now(), Actor: actor(r), Action: action,
		TargetKind: kind, Target: target, Detail: raw})
	if err != nil {
		slog.Error("record audit", "action", action, "target", target, "error", err)
	}
}
