package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/store"
)

const (
	// oncallWindow is how far ahead GET /api/v1/oncall lists shifts.
	oncallWindow = 28 * 24 * time.Hour
	// maxOverrideSpan caps an override's length.
	maxOverrideSpan = 90 * 24 * time.Hour
	// maxOverrideReason caps an override's reason, in bytes.
	maxOverrideReason = 500
	// localLayout formats shift times in the rotation's zone.
	localLayout = "2006-01-02 15:04 MST"
	// localInput is the override time format read in the rotation's zone
	// (what <input type="datetime-local"> sends).
	localInput = "2006-01-02T15:04"
)

// HandoffView is a rotation's handoff with its defaults filled in.
type HandoffView struct {
	Day string `json:"day"` // "" for every: 1d
	At  string `json:"at"`
}

// ShiftView is one segment of a rotation's schedule.
type ShiftView struct {
	Channel    string    `json:"channel"`
	Start      time.Time `json:"start"`
	End        time.Time `json:"end"`
	StartLocal string    `json:"start_local"` // localLayout in the rotation's zone
	EndLocal   string    `json:"end_local"`
	OverrideID int64     `json:"override_id"`
}

// OverrideView is one on-call override.
type OverrideView struct {
	ID        int64     `json:"id"`
	Channel   string    `json:"channel"`
	StartsAt  time.Time `json:"starts_at"`
	EndsAt    time.Time `json:"ends_at"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Active    bool      `json:"active"`
	Stale     bool      `json:"stale"` // its channel is no longer configured
}

// OnCallView is one rotation of GET /api/v1/oncall. Current is Shifts[0]:
// its End is the next real change (a handoff or an override boundary).
type OnCallView struct {
	Name      string         `json:"name"`
	Timezone  string         `json:"timezone"`
	Every     string         `json:"every"`
	Handoff   HandoffView    `json:"handoff"`
	File      string         `json:"file"`
	Rotation  []string       `json:"rotation"`
	Current   ShiftView      `json:"current"`
	Shifts    []ShiftView    `json:"shifts"`
	Overrides []OverrideView `json:"overrides"`
	// NotRunning says why nobody is paged from the rotation, when the
	// running edition lacks escalations; "" when it runs.
	NotRunning string `json:"not_running,omitempty"`
}

func (s *Server) oncallRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/oncall", s.handleOnCall)
	api.HandleFunc("POST /api/v1/oncall/{name}/overrides", s.handleCreateOverride)
	api.HandleFunc("DELETE /api/v1/oncall/{name}/overrides/{id}", s.handleDeleteOverride)
}

// findRotation returns the live rotation named by the path and the runtime,
// or answers 404.
func (s *Server) findRotation(w http.ResponseWriter, r *http.Request) (*Runtime, config.OnCall, bool) {
	name := r.PathValue("name")
	if rt := s.runtime(); rt != nil {
		for _, rot := range rt.Config.OnCall {
			if rot.Name == name {
				return rt, rot, true
			}
		}
	}
	writeJSON(w, http.StatusNotFound, errorBody("unknown rotation"))
	return nil, config.OnCall{}, false
}

// rotationLocation is rot's zone, UTC when it does not load (validation
// rejects that).
func rotationLocation(rot config.OnCall) *time.Location {
	if loc, err := rot.Location(); err == nil {
		return loc
	}
	return time.UTC
}

func overrideView(o config.OnCallOverride, channels map[string]bool, now time.Time) OverrideView {
	return OverrideView{ID: o.ID, Channel: o.Channel, StartsAt: o.StartsAt.UTC(), EndsAt: o.EndsAt.UTC(),
		Reason: o.Reason, CreatedBy: o.CreatedBy, CreatedAt: o.CreatedAt.UTC(),
		Active: !now.Before(o.StartsAt) && now.Before(o.EndsAt), Stale: !channels[o.Channel]}
}

// onCallView renders rot over [now, now+oncallWindow); overrides are every
// rotation's live overrides.
func onCallView(rot config.OnCall, overrides []config.OnCallOverride, channels map[string]bool,
	now time.Time) (OnCallView, error) {
	loc := rotationLocation(rot)
	v := OnCallView{Name: rot.Name, Timezone: loc.String(), Every: rot.Every, File: rot.File,
		Handoff:  HandoffView{Day: rot.Handoff.Day, At: rot.Handoff.At},
		Rotation: append([]string{}, rot.Rotation...), Shifts: []ShiftView{}, Overrides: []OverrideView{}}
	if v.Every == "" {
		v.Every = "1w"
	}
	if v.Every == "1d" {
		v.Handoff.Day = ""
	} else if v.Handoff.Day == "" {
		v.Handoff.Day = "monday"
	}
	if v.Handoff.At == "" {
		v.Handoff.At = "09:00"
	}
	shifts, err := rot.Schedule(overrides, channels, now, now.Add(oncallWindow))
	if err != nil {
		return v, err
	}
	for _, sh := range shifts {
		v.Shifts = append(v.Shifts, ShiftView{Channel: sh.Channel, Start: sh.Start.UTC(), End: sh.End.UTC(),
			StartLocal: sh.Start.In(loc).Format(localLayout), EndLocal: sh.End.In(loc).Format(localLayout),
			OverrideID: sh.OverrideID})
	}
	if len(v.Shifts) > 0 {
		v.Current = v.Shifts[0]
	}
	for _, o := range overrides {
		if o.Rotation == rot.Name {
			v.Overrides = append(v.Overrides, overrideView(o, channels, now))
		}
	}
	slices.SortStableFunc(v.Overrides, func(a, b OverrideView) int {
		if c := a.StartsAt.Compare(b.StartsAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return v, nil
}

// handleOnCall lists every rotation by name: who is on call now, the shifts
// of the next 4 weeks and the active and upcoming overrides.
func (s *Server) handleOnCall(w http.ResponseWriter, r *http.Request) {
	items := []OnCallView{}
	rt := s.runtime()
	if rt == nil || len(rt.Config.OnCall) == 0 {
		writeJSON(w, http.StatusOK, listResponse[OnCallView]{Items: items})
		return
	}
	now := time.Now().UTC()
	overrides, err := s.st.OnCallOverrides(r.Context(), now)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	off := notRunning(edition.Escalations)
	for _, rot := range rt.Config.OnCall {
		v, err := onCallView(rot, overrides, rt.ChannelSet, now)
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		v.NotRunning = off
		items = append(items, v)
	}
	slices.SortFunc(items, func(a, b OnCallView) int { return strings.Compare(a.Name, b.Name) })
	writeJSON(w, http.StatusOK, listResponse[OnCallView]{Items: items})
}

// parseOverrideTime reads RFC 3339, or localInput in loc.
func parseOverrideTime(v string, loc *time.Location) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC(), true
	}
	if t, err := time.ParseInLocation(localInput, v, loc); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

// errOverride is a 400 of an override request.
type errOverride string

func (e errOverride) Error() string { return string(e) }

// newOverride validates an override request for rot at now.
func newOverride(rot config.OnCall, channels map[string]bool, channel, startsAt, endsAt, reason string,
	now time.Time) (config.OnCallOverride, error) {
	loc := rotationLocation(rot)
	o := config.OnCallOverride{Rotation: rot.Name, Channel: channel,
		Reason: strings.TrimSpace(check.CleanText(reason))}
	if !channels[channel] {
		return o, errOverride(fmt.Sprintf("channel: unknown channel %q", channel))
	}
	var ok bool
	if o.StartsAt, ok = parseOverrideTime(startsAt, loc); !ok {
		return o, errOverride("starts_at: invalid time")
	}
	if o.EndsAt, ok = parseOverrideTime(endsAt, loc); !ok {
		return o, errOverride("ends_at: invalid time")
	}
	switch {
	case !o.EndsAt.After(o.StartsAt):
		return o, errOverride("ends_at must be after starts_at")
	case !o.EndsAt.After(now):
		return o, errOverride("ends_at must be in the future")
	case o.EndsAt.Sub(o.StartsAt) > maxOverrideSpan:
		return o, errOverride("an override may span at most 90 days")
	case len(o.Reason) > maxOverrideReason:
		return o, errOverride(fmt.Sprintf("reason: at most %d bytes", maxOverrideReason))
	}
	return o, nil
}

// handleCreateOverride stores an override of a rotation, audited as
// oncall.override.create. It needs the escalations feature; deleting an
// override does not, as cleanup is never harmful.
func (s *Server) handleCreateOverride(w http.ResponseWriter, r *http.Request) {
	if !edition.Has(edition.Escalations) {
		writeNeedsFeature(w, edition.Escalations)
		return
	}
	rt, rot, ok := s.findRotation(w, r)
	if !ok {
		return
	}
	var req struct {
		Channel  string `json:"channel"`
		StartsAt string `json:"starts_at"`
		EndsAt   string `json:"ends_at"`
		Reason   string `json:"reason"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	now := time.Now().UTC()
	o, err := newOverride(rot, rt.ChannelSet, req.Channel, req.StartsAt, req.EndsAt, req.Reason, now)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	o.CreatedBy, o.CreatedAt = actor(r), now
	o, err = s.st.CreateOnCallOverride(context.WithoutCancel(r.Context()), o)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, overrideView(o, rt.ChannelSet, now))
}

// handleDeleteOverride soft-deletes an override, audited as
// oncall.override.delete.
func (s *Server) handleDeleteOverride(w http.ResponseWriter, r *http.Request) {
	_, rot, ok := s.findRotation(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid id"))
		return
	}
	err = s.st.DeleteOnCallOverride(context.WithoutCancel(r.Context()), rot.Name, id, actor(r), time.Now().UTC())
	if errors.Is(err, store.ErrOverrideNotFound) {
		writeJSON(w, http.StatusNotFound, errorBody("override not found"))
		return
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// oncallSummary is `<every> [<day> ]<at> <timezone>: <rotation>`.
func oncallSummary(r config.OnCall) string {
	every, day, at, tz := r.Every, r.Handoff.Day, r.Handoff.At, r.Timezone
	if every == "" {
		every = "1w"
	}
	if day == "" {
		day = "monday"
	}
	if at == "" {
		at = "09:00"
	}
	if tz == "" {
		tz = "UTC"
	}
	when := day + " " + at
	if every == "1d" {
		when = at
	}
	return every + " " + when + " " + tz + ": " + strings.Join(r.Rotation, ", ")
}
