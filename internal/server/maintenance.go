package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/config"
)

// activeMaintenance returns the maintenance windows of rt (nil: none) that
// match check name (c, in services) and are active at at, in config order.
func activeMaintenance(rt *Runtime, name string, c config.Check, services []string, at time.Time) []config.Maintenance {
	if rt == nil {
		return nil
	}
	var out []config.Maintenance
	for _, m := range rt.Maintenance {
		if !m.Matches(name, c, services) {
			continue
		}
		if _, _, ok := m.Active(at); ok {
			out = append(out, m)
		}
	}
	return out
}

// muted reports whether check name (c, in services) is muted at at: by a
// live mute, an active config maintenance window of the live runtime or an
// active DB maintenance window. It is the one mute predicate of every site
// that holds, releases, skips or shows alerts.
func (s *Server) muted(name string, c config.Check, services []string, at time.Time) bool {
	return s.mutedExcept(name, c, services, at, 0)
}

// MaintenanceRef is an active maintenance window covering a check: a config
// window (Source "config") or a DB window (Name "#<id>", ID, Source api|ui,
// CreatedBy).
type MaintenanceRef struct {
	Name      string    `json:"name"`
	ID        int64     `json:"id,omitempty"`
	Source    string    `json:"source"`
	CreatedBy string    `json:"created_by,omitempty"`
	Reason    string    `json:"reason"`
	EndsAt    time.Time `json:"ends_at"`
}

// maintenanceRefs is the active windows of rt, then of ws, covering a check
// at at; never nil.
func maintenanceRefs(rt *Runtime, ws *WindowSet, name string, c config.Check, services []string,
	at time.Time) []MaintenanceRef {
	out := []MaintenanceRef{}
	for _, m := range activeMaintenance(rt, name, c, services, at) {
		_, end, _ := m.Active(at)
		out = append(out, MaintenanceRef{Name: m.Name, Source: "config", Reason: m.Reason, EndsAt: end})
	}
	for _, w := range ws.Matching(name, c, services, at) {
		out = append(out, MaintenanceRef{Name: "#" + strconv.FormatInt(w.ID, 10), ID: w.ID, Source: w.Source,
			CreatedBy: w.CreatedBy, Reason: w.Reason, EndsAt: w.EndsAt})
	}
	if until, quiet := configQuietUntil(rt, name, at); quiet {
		out = append(out, configQuietRef(rt, until))
	}
	return out
}

// MaintenanceView is one maintenance window of GET /api/v1/maintenance.
type MaintenanceView struct {
	Name       string     `json:"name"`
	Owner      string     `json:"owner"` // git|ui
	File       string     `json:"file"`
	Reason     string     `json:"reason"`
	Active     bool       `json:"active"`
	CurrentEnd *time.Time `json:"current_end"`
	NextStart  *time.Time `json:"next_start"`
	NextEnd    *time.Time `json:"next_end"`
	Summary    string     `json:"summary"`
	// Source is config for a config window, api|ui for a DB window.
	Source string `json:"source"`
	// CreatedBy and Window are set for DB windows only.
	CreatedBy string      `json:"created_by,omitempty"`
	Window    *WindowView `json:"window,omitempty"`
}

// maintenanceView is m's view at now.
func maintenanceView(m config.Maintenance, now time.Time) MaintenanceView {
	v := MaintenanceView{Name: m.Name, Owner: "git", File: m.File, Reason: m.Reason, Summary: maintenanceSummary(m),
		Source: "config"}
	if m.File == config.UIFile {
		v.Owner = "ui"
	}
	if _, end, ok := m.Active(now); ok {
		v.Active, v.CurrentEnd = true, &end
	}
	if start, end, ok := m.Next(now); ok {
		v.NextStart, v.NextEnd = &start, &end
	}
	return v
}

func (s *Server) maintenanceRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/maintenance", s.handleListMaintenance)
}

// handleListMaintenance lists every maintenance window of the live config
// (git, then UI) in config order, then the DB windows live or ended within
// windowHistory, active ones first, then newest first (at most
// windowListLimit).
func (s *Server) handleListMaintenance(w http.ResponseWriter, r *http.Request) {
	items := []MaintenanceView{}
	now := time.Now()
	if rt := s.runtime(); rt != nil {
		for _, m := range rt.Maintenance {
			items = append(items, maintenanceView(m, now))
		}
	}
	ws, err := s.st.ListMaintenanceWindows(r.Context(), now.Add(-windowHistory), now, windowListLimit)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	for _, win := range ws {
		items = append(items, windowMaintenanceView(win, now))
	}
	writeJSON(w, http.StatusOK, listResponse[MaintenanceView]{Items: items})
}

// maintenanceSummary is the one-line summary of a window:
//
//	once 2026-11-20 02:00 → 2026-11-20 04:00 UTC · 1 target
//	daily 02:00 UTC for 2h · 2 targets
//	weekly Sun,Wed 02:00 Europe/London for 2h · 3 targets
func maintenanceSummary(m config.Maintenance) string {
	targets := fmt.Sprintf("%d targets", len(m.Targets))
	if len(m.Targets) == 1 {
		targets = "1 target"
	}
	if r := m.Repeat; r != nil {
		tz := r.Timezone
		if tz == "" {
			tz = "UTC"
		}
		sched := "daily"
		if len(r.Days) > 0 {
			days := make([]string, len(r.Days))
			for i, d := range r.Days {
				days[i] = titleCase(d)
			}
			sched = "weekly " + strings.Join(days, ",")
		}
		return fmt.Sprintf("%s %s %s for %s · %s", sched, r.At, tz, alert.FormatDuration(r.Duration.Duration), targets)
	}
	if m.Start == nil || m.End == nil {
		return targets
	}
	const layout = "2006-01-02 15:04"
	return fmt.Sprintf("once %s → %s UTC · %s", m.Start.UTC().Format(layout), m.End.UTC().Format(layout), targets)
}

// titleCase upper-cases the first letter of a lower-case day name.
func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}
