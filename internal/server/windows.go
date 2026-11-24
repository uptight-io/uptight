package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

const (
	// defaultMinWindow is the shortest window when Server.MinWindow is 0.
	defaultMinWindow = time.Minute
	// maxWindow caps a window's total length (starts_at to ends_at).
	maxWindow = 24 * time.Hour
	// maxWindowText is maxWindow as error messages show it.
	maxWindowText = "24h"
	// maxActiveWindows caps the windows active at once.
	maxActiveWindows = 50
	// maxWindowTargets caps a window's targets.
	maxWindowTargets = 20
	// maxWindowReason caps a window's reason, in bytes.
	maxWindowReason = 500
	// windowHistory is how far back GET /api/v1/maintenance lists ended
	// windows; windowListLimit caps how many it lists.
	windowHistory   = 7 * 24 * time.Hour
	windowListLimit = 200
)

// minWindow is MinWindow, or defaultMinWindow when it is 0.
func (s *Server) minWindow() time.Duration {
	if s.MinWindow > 0 {
		return s.MinWindow
	}
	return defaultMinWindow
}

// WindowSet is an immutable set of DB maintenance windows.
type WindowSet struct{ windows []store.MaintenanceWindow }

// NewWindowSet returns the set of ws.
func NewWindowSet(ws []store.MaintenanceWindow) *WindowSet {
	return &WindowSet{windows: slices.Clone(ws)}
}

// windowMatches reports whether w's targets cover check name (c, in
// services), as for a config maintenance window.
func windowMatches(w store.MaintenanceWindow, name string, c config.Check, services []string) bool {
	return config.Maintenance{Targets: w.Targets}.Matches(name, c, services)
}

// Matching is the windows of s active at at whose targets cover check name
// (c, in services), in set order; a nil set matches none.
func (s *WindowSet) Matching(name string, c config.Check, services []string, at time.Time) []store.MaintenanceWindow {
	if s == nil {
		return nil
	}
	var out []store.MaintenanceWindow
	for _, w := range s.windows {
		if w.ActiveAt(at) && windowMatches(w, name, c, services) {
			out = append(out, w)
		}
	}
	return out
}

// mutedExcept is muted ignoring DB window skip (0: none): a live mute, an
// active config maintenance window or an active DB window covers the check.
func (s *Server) mutedExcept(name string, c config.Check, services []string, at time.Time, skip int64) bool {
	rt := s.runtime()
	if s.mutes.Load().Muted(name, c, services, at) || len(activeMaintenance(rt, name, c, services, at)) > 0 {
		return true
	}
	if _, quiet := configQuietUntil(rt, name, at); quiet {
		return true
	}
	for _, w := range s.windows.Load().Matching(name, c, services, at) {
		if w.ID != skip {
			return true
		}
	}
	return false
}

// coveredChecks is the sorted names of the live checks w's targets cover.
func (s *Server) coveredChecks(w store.MaintenanceWindow) []string {
	out := []string{}
	for _, lc := range s.liveChecks() {
		if windowMatches(w, lc.Name, lc.Check, lc.Services) {
			out = append(out, lc.Name)
		}
	}
	slices.Sort(out)
	return out
}

// WindowView is one DB maintenance window in the API.
type WindowView struct {
	ID             int64                      `json:"id"`
	Source         string                     `json:"source"`
	Targets        []config.MaintenanceTarget `json:"targets"`
	TargetsSummary string                     `json:"targets_summary"`
	Reason         string                     `json:"reason"`
	StartsAt       time.Time                  `json:"starts_at"`
	EndsAt         time.Time                  `json:"ends_at"`
	CreatedBy      string                     `json:"created_by"`
	Announce       []string                   `json:"announce"`
	Active         bool                       `json:"active"`
	EndedAt        *time.Time                 `json:"ended_at"`
	EndedBy        string                     `json:"ended_by"`
	Expired        bool                       `json:"expired"`
	CoveredChecks  *int                       `json:"covered_checks,omitempty"`
	// OpenIncidents is set by GET /api/v1/maintenance/windows/{id} only.
	OpenIncidents *int     `json:"open_incidents,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`
}

// windowView is w's view at now.
func windowView(w store.MaintenanceWindow, now time.Time) WindowView {
	announce := w.Announce
	if announce == nil {
		announce = []string{}
	}
	targets := w.Targets
	if targets == nil {
		targets = []config.MaintenanceTarget{}
	}
	return WindowView{
		ID: w.ID, Source: w.Source, Targets: targets, TargetsSummary: alert.TargetsSummary(w.Targets),
		Reason: w.Reason, StartsAt: w.StartsAt, EndsAt: w.EndsAt, CreatedBy: w.CreatedBy, Announce: announce,
		Active: w.ActiveAt(now), EndedAt: w.EndedAt, EndedBy: w.EndedBy, Expired: w.Expired,
	}
}

// windowMaintenanceView is w's item in GET /api/v1/maintenance.
func windowMaintenanceView(w store.MaintenanceWindow, now time.Time) MaintenanceView {
	wv := windowView(w, now)
	v := MaintenanceView{Name: "#" + strconv.FormatInt(w.ID, 10), Owner: "adhoc", Reason: w.Reason,
		Active: wv.Active, Summary: wv.TargetsSummary, Source: w.Source, CreatedBy: w.CreatedBy, Window: &wv}
	if wv.Active {
		end := w.EndsAt
		v.CurrentEnd = &end
	}
	return v
}

// windowInfo is the announcement info of w in phase.
func windowInfo(w store.MaintenanceWindow, phase string) alert.MaintenanceInfo {
	return alert.MaintenanceInfo{ID: w.ID, Phase: phase, Targets: w.Targets, Summary: alert.TargetsSummary(w.Targets),
		Reason: w.Reason, CreatedBy: w.CreatedBy, StartsAt: w.StartsAt, EndsAt: w.EndsAt}
}

// windowNotification is the announcement of info, an event of w at at.
func (s *Server) windowNotification(info alert.MaintenanceInfo, at time.Time) alert.Notification {
	n := alert.Notification{Event: alert.EventMaintenance, Message: alert.MaintenanceMessage(info), At: at,
		Maintenance: &info}
	if base := strings.TrimRight(s.sc.PublicURL, "/"); base != "" {
		n.Link = base + "/settings?tab=maintenance"
	}
	return n
}

// windowAnnouncement is info announced to w's channels at at.
func (s *Server) windowAnnouncement(w store.MaintenanceWindow, info alert.MaintenanceInfo, at time.Time) store.WindowAnnouncement {
	return store.WindowAnnouncement{Channels: w.Announce, Notification: s.windowNotification(info, at)}
}

// windowEndHooks are the hooks of a window ending at at: the covered checks
// and the end announcement with its incident counts.
func (s *Server) windowEndHooks(at time.Time) store.WindowEndHooks {
	return store.WindowEndHooks{
		Covered: s.coveredChecks,
		Announce: func(w store.MaintenanceWindow, incs []store.WindowIncident) store.WindowAnnouncement {
			info := windowInfo(w, "ended")
			info.EndedAt, info.EndedBy, info.Expired, info.Opened = w.End(), w.EndedBy, w.Expired, len(incs)
			rt := s.runtime()
			for _, in := range incs {
				if !in.Open {
					continue
				}
				held := false
				if rt != nil {
					if lc, ok := s.engine.lookup(rt, in.Check); ok {
						held = s.mutedExcept(in.Check, lc.check, rt.Services.Of(lc.check), at, w.ID)
					}
				}
				if held {
					info.StillHeld++
				} else {
					info.StillOpen++
				}
			}
			return s.windowAnnouncement(w, info, at)
		},
	}
}

// expireWindows ends the windows whose end has passed, under the leader's
// fence; it does nothing without one. It returns how many it ended, for
// logging only.
func (s *Server) expireWindows(ctx context.Context, now time.Time) int {
	f, ok := s.leaderFence()
	if !ok {
		return 0
	}
	ws, err := s.st.ExpireMaintenanceWindows(ctx, now, s.windowEndHooks(now), f)
	if err != nil {
		if ctx.Err() == nil {
			slog.Error("expire maintenance windows", "error", err)
		}
		return 0
	}
	for _, w := range ws {
		slog.Info("maintenance window expired", "window", w.ID, "created_by", w.CreatedBy)
	}
	return len(ws)
}

func (s *Server) windowRoutes(api *http.ServeMux) {
	api.HandleFunc("POST /api/v1/maintenance/windows", s.handleCreateWindow)
	api.HandleFunc("GET /api/v1/maintenance/windows/{id}", s.handleGetWindow)
	api.HandleFunc("PATCH /api/v1/maintenance/windows/{id}", s.handleChangeWindow)
	api.HandleFunc("DELETE /api/v1/maintenance/windows/{id}", s.handleEndWindow)
}

// flexList is a JSON string or list of strings.
type flexList []string

func (l *flexList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*l = flexList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("tag values must be a string or a list of strings")
	}
	*l = many
	return nil
}

// targetReq is one target of a window request.
type targetReq struct {
	Check   string              `json:"check"`
	Server  string              `json:"server"`
	Service string              `json:"service"`
	Tags    map[string]flexList `json:"tags"`
}

func (t targetReq) target() config.MaintenanceTarget {
	out := config.MaintenanceTarget{Check: t.Check, Server: t.Server, Service: t.Service}
	if len(t.Tags) > 0 {
		out.Tags = make(map[string]config.StringList, len(t.Tags))
		for k, v := range t.Tags {
			out.Tags[k] = config.StringList(v)
		}
	}
	return out
}

// hasControl reports whether s holds a control character.
func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

// controlField is the field of t holding a control character, or "".
func controlField(t config.MaintenanceTarget) string {
	switch {
	case hasControl(t.Check):
		return "check"
	case hasControl(t.Server):
		return "server"
	case hasControl(t.Service):
		return "service"
	}
	for k, vals := range t.Tags {
		if hasControl(k) || slices.ContainsFunc(vals, hasControl) {
			return "tags"
		}
	}
	return ""
}

// validateTargets returns the first problem of ts (Judgment call x
// included), or "".
func validateTargets(rt *Runtime, ts []config.MaintenanceTarget) string {
	switch {
	case len(ts) == 0:
		return "targets: at least one target is required"
	case len(ts) > maxWindowTargets:
		return fmt.Sprintf("targets: at most %d", maxWindowTargets)
	}
	services := map[string]bool{}
	for _, svc := range rt.Config.Services {
		services[svc.Name] = true
	}
	if ps := config.ValidateMaintenanceTargets(ts, services); len(ps) > 0 {
		return ps[0].Field + ": " + ps[0].Msg
	}
	for i, t := range ts {
		if f := controlField(t); f != "" {
			return fmt.Sprintf("targets[%d].%s: control characters are not allowed", i, f)
		}
	}
	return ""
}

// windowID parses the {id} path value; on error it answers 400.
func windowID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid id"))
		return 0, false
	}
	return id, true
}

func (s *Server) handleCreateWindow(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Targets  []targetReq `json:"targets"`
		Duration string      `json:"duration"`
		Reason   string      `json:"reason"`
		Announce *[]string   `json:"announce"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	rt := s.runtime()
	if rt == nil {
		writeJSON(w, http.StatusServiceUnavailable, errorBody("not ready"))
		return
	}
	bad := func(msg string) { writeJSON(w, http.StatusBadRequest, errorBody(msg)) }
	targets := make([]config.MaintenanceTarget, len(req.Targets))
	for i, t := range req.Targets {
		targets[i] = t.target()
	}
	if msg := validateTargets(rt, targets); msg != "" {
		bad(msg)
		return
	}
	min := s.minWindow()
	if req.Duration == "" {
		bad(fmt.Sprintf(`duration is required (%s to %s, e.g. "30m")`, alert.FormatDuration(min), maxWindowText))
		return
	}
	d, err := time.ParseDuration(req.Duration)
	if err != nil {
		bad(fmt.Sprintf("duration: invalid duration %q", req.Duration))
		return
	}
	if d < min || d > maxWindow {
		bad(fmt.Sprintf("duration must be between %s and %s", alert.FormatDuration(min), maxWindowText))
		return
	}
	reason := strings.TrimSpace(check.CleanText(req.Reason))
	if len(reason) > maxWindowReason {
		bad(fmt.Sprintf("reason: at most %d bytes", maxWindowReason))
		return
	}
	announce := slices.Clone(rt.MaintenanceAnnounce)
	if req.Announce != nil {
		for _, ch := range *req.Announce {
			if !rt.ChannelSet[ch] {
				bad(fmt.Sprintf("announce: unknown channel %q", ch))
				return
			}
		}
		if len(*req.Announce) == 0 && len(rt.MaintenanceAnnounce) > 0 && authFrom(r.Context()).Scoped {
			bad("announce: a maintenance token cannot turn off the default channels (maintenance_announce)")
			return
		}
		announce = slices.Clone(*req.Announce)
	}
	if announce == nil {
		announce = []string{}
	}
	f, ok := s.leaderFence()
	if !ok {
		writeAdminError(w, r, store.ErrNotLeader)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	now := time.Now()
	win, err := s.st.CreateMaintenanceWindow(ctx, store.MaintenanceWindow{Targets: targets, Reason: reason,
		StartsAt: now, EndsAt: now.Add(d), CreatedBy: actor(r), Source: windowSource(r), Announce: announce,
		CreatedAt: now}, maxActiveWindows, func(out store.MaintenanceWindow) store.WindowAnnouncement {
		return s.windowAnnouncement(out, windowInfo(out, "started"), now)
	}, f)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	// The window is committed; a failed reload is retried by the sweep loop.
	if err := s.reloadMutes(ctx); err != nil {
		slog.Error("reload mutes after maintenance window create", "window", win.ID, "error", err)
	}
	v := windowView(win, now)
	covered := len(s.coveredChecks(win))
	v.CoveredChecks = &covered
	switch live := len(s.liveChecks()); {
	case covered == 0:
		v.Warnings = []string{"targets cover no live check right now"}
	case covered == live && covered > 1:
		v.Warnings = []string{fmt.Sprintf("targets cover every live check (%d)", covered)}
	}
	writeJSON(w, http.StatusCreated, v)
}

// coveredView is w's view at now with covered_checks.
func (s *Server) coveredView(w store.MaintenanceWindow, now time.Time) WindowView {
	v := windowView(w, now)
	covered := len(s.coveredChecks(w))
	v.CoveredChecks = &covered
	return v
}

func (s *Server) handleGetWindow(w http.ResponseWriter, r *http.Request) {
	id, ok := windowID(w, r)
	if !ok {
		return
	}
	win, err := s.st.MaintenanceWindowByID(r.Context(), id)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	open, err := s.st.OpenIncidents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	covered := s.coveredChecks(win)
	n := 0
	for _, name := range covered {
		if _, ok := open[name]; ok {
			n++
		}
	}
	v := windowView(win, time.Now())
	c := len(covered)
	v.CoveredChecks, v.OpenIncidents = &c, &n
	writeJSON(w, http.StatusOK, v)
}

// ownedWindow reads window id for a change by r. A maintenance token may
// change only the windows it opened (Judgment call t); otherwise it answers
// 403 and returns false.
func (s *Server) ownedWindow(w http.ResponseWriter, r *http.Request, id int64) (store.MaintenanceWindow, bool) {
	win, err := s.st.MaintenanceWindowByID(r.Context(), id)
	if err != nil {
		writeAdminError(w, r, err)
		return win, false
	}
	if a := authFrom(r.Context()); a.Scoped && win.CreatedBy != a.Name {
		writeJSON(w, http.StatusForbidden,
			errorBody(fmt.Sprintf("maintenance window #%d was opened by %s", win.ID, win.CreatedBy)))
		return win, false
	}
	return win, true
}

func (s *Server) handleChangeWindow(w http.ResponseWriter, r *http.Request) {
	id, ok := windowID(w, r)
	if !ok {
		return
	}
	var req struct {
		Duration string     `json:"duration"`
		EndsAt   *time.Time `json:"ends_at"`
	}
	if !decodeStrict(w, r, &req) {
		return
	}
	bad := func(msg string) { writeJSON(w, http.StatusBadRequest, errorBody(msg)) }
	if (req.Duration == "") == (req.EndsAt == nil) {
		bad("set exactly one of duration or ends_at")
		return
	}
	old, ok := s.ownedWindow(w, r, id)
	if !ok {
		return
	}
	now := time.Now()
	if old.EndedAt != nil || !old.EndsAt.After(now) {
		writeAdminError(w, r, store.ErrWindowEnded)
		return
	}
	var end time.Time
	if req.EndsAt != nil {
		end = req.EndsAt.UTC()
	} else {
		d, err := time.ParseDuration(req.Duration)
		if err != nil {
			bad(fmt.Sprintf("duration: invalid duration %q", req.Duration))
			return
		}
		end = now.Add(d)
	}
	min := s.minWindow()
	if end.Sub(now) < min {
		bad(fmt.Sprintf("the new end must be at least %s from now; DELETE ends a window now", alert.FormatDuration(min)))
		return
	}
	if end.After(old.StartsAt.Add(maxWindow)) {
		bad(fmt.Sprintf("a window lasts at most %s in total (started %s)", maxWindowText,
			old.StartsAt.UTC().Format(time.RFC3339)))
		return
	}
	f, ok := s.leaderFence()
	if !ok {
		writeAdminError(w, r, store.ErrNotLeader)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	by := actor(r)
	cur, err := s.st.ChangeMaintenanceWindowEnd(ctx, id, end, by, now,
		func(before, after store.MaintenanceWindow) store.WindowAnnouncement {
			phase := "extended"
			if after.EndsAt.Before(before.EndsAt) {
				phase = "shortened"
			}
			info := windowInfo(after, phase)
			info.ChangedBy = by
			return s.windowAnnouncement(after, info, now)
		}, f)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if err := s.reloadMutes(ctx); err != nil {
		slog.Error("reload mutes after maintenance window change", "window", id, "error", err)
	}
	writeJSON(w, http.StatusOK, s.coveredView(cur, now))
}

func (s *Server) handleEndWindow(w http.ResponseWriter, r *http.Request) {
	id, ok := windowID(w, r)
	if !ok {
		return
	}
	if _, ok := s.ownedWindow(w, r, id); !ok {
		return
	}
	f, ok := s.leaderFence()
	if !ok {
		writeAdminError(w, r, store.ErrNotLeader)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	now := time.Now()
	win, ended, err := s.st.EndMaintenanceWindow(ctx, id, actor(r), now, s.windowEndHooks(now), f)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if ended {
		// The end is committed; a failed reload is retried by the sweep loop.
		if err := s.reloadMutes(ctx); err != nil {
			slog.Error("reload mutes after maintenance window end", "window", id, "error", err)
		}
		s.releaseHeld(ctx, now)
	}
	writeJSON(w, http.StatusOK, s.coveredView(win, now))
}
