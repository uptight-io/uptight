package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

const (
	minMute = time.Minute
	maxMute = 30 * 24 * time.Hour
	// maxMuteReason caps a mute's reason, in bytes.
	maxMuteReason = 500
	// muteHistory is how far back GET /api/v1/mutes lists ended mutes.
	muteHistory = 7 * 24 * time.Hour
)

// muteKinds are the valid mute kinds.
var muteKinds = []string{"check", "server", "service", "tag"}

// MuteSet is an immutable set of mutes, matched against checks.
type MuteSet struct {
	mutes []store.Mute
}

// NewMuteSet returns the set of ms.
func NewMuteSet(ms []store.Mute) *MuteSet {
	return &MuteSet{mutes: slices.Clone(ms)}
}

// Muted reports whether a mute of m matches check name (c, in services) at
// at. A nil set mutes nothing.
func (m *MuteSet) Muted(name string, c config.Check, services []string, at time.Time) bool {
	if m == nil {
		return false
	}
	for _, mu := range m.mutes {
		if muteMatches(mu, name, c, services, at) {
			return true
		}
	}
	return false
}

// Matching returns the mutes of m that match check name (c, in services) at
// at, in set order.
func (m *MuteSet) Matching(name string, c config.Check, services []string, at time.Time) []store.Mute {
	if m == nil {
		return nil
	}
	var out []store.Mute
	for _, mu := range m.mutes {
		if muteMatches(mu, name, c, services, at) {
			out = append(out, mu)
		}
	}
	return out
}

// muteMatches reports whether mu is in force at at and covers check name: a
// check mute by name, a server mute by the check's agent tag (its checks and
// heartbeat), a service mute by membership, and a tag mute when every key has
// one of its values.
func muteMatches(mu store.Mute, name string, c config.Check, services []string, at time.Time) bool {
	if mu.EndedAt != nil || at.Before(mu.StartsAt) || !at.Before(mu.EndsAt) {
		return false
	}
	switch mu.Kind {
	case "check":
		return mu.Target == name
	case "server":
		return mu.Target != "" && c.Tags["agent"] == mu.Target
	case "service":
		return slices.Contains(services, mu.Target)
	case "tag":
		if len(mu.Tags) == 0 {
			return false
		}
		for k, vals := range mu.Tags {
			v, ok := c.Tags[k]
			if !ok || !slices.Contains(vals, v) {
				return false
			}
		}
		return true
	}
	return false
}

// reloadMutes loads the mutes and the DB maintenance windows active now. On
// error both previous sets stay live and mutesStale is set, so the next
// sweep tick retries.
func (s *Server) reloadMutes(ctx context.Context) error {
	// Serialised, so a slow reload never overwrites a newer set.
	s.mutesMu.Lock()
	defer s.mutesMu.Unlock()
	now := time.Now()
	ms, err := s.st.ActiveMutes(ctx, now)
	if err != nil {
		s.mutesStale.Store(true)
		return err
	}
	ws, err := s.st.ActiveMaintenanceWindows(ctx, now)
	if err != nil {
		s.mutesStale.Store(true)
		return fmt.Errorf("load maintenance windows: %w", err)
	}
	s.mutes.Store(NewMuteSet(ms))
	s.windows.Store(NewWindowSet(ws))
	s.mutesStale.Store(false)
	return nil
}

// releaseHeld releases the held notification of every open incident whose
// check is live and no longer muted (by a mute, a config maintenance window
// or a DB maintenance window) at now. It does nothing while the mute set is
// stale, since a failed reload may have missed a newer mute.
func (s *Server) releaseHeld(ctx context.Context, now time.Time) {
	rt := s.runtime()
	if rt == nil || s.mutesStale.Load() {
		return
	}
	held, err := s.st.HeldIncidents(ctx)
	if err != nil {
		slog.Error("list held incidents", "error", err)
		return
	}
	for _, inc := range held {
		lc, ok := s.engine.lookup(rt, inc.Check)
		if !ok || s.muted(inc.Check, lc.check, rt.Services.Of(lc.check), now) {
			continue
		}
		if err := s.engine.Release(ctx, inc.Check, now); err != nil {
			slog.Error("release held incident", "check", inc.Check, "incident", inc.ID, "error", err)
		}
	}
	// A check that started flapping while muted and is still failing is
	// announced now: its member incident is held by the flapping group, not
	// listed above.
	for name, snap := range s.engine.SnapshotAll() {
		if snap.State.FlappingSince.IsZero() || snap.OpenID == 0 {
			continue
		}
		lc, ok := s.engine.lookup(rt, name)
		if !ok || s.muted(name, lc.check, rt.Services.Of(lc.check), now) {
			continue
		}
		if err := s.engine.AnnounceFlapping(ctx, name, now); err != nil {
			slog.Error("announce flapping check", "check", name, "error", err)
		}
	}
}

// skipReminder reports whether a live check is muted (by a mute or a
// maintenance window) now, so its reminders are held back.
func (s *Server) skipReminder(name string) bool {
	rt := s.runtime()
	if rt == nil {
		return false
	}
	lc, ok := s.engine.lookup(rt, name)
	if !ok {
		return false
	}
	return s.muted(name, lc.check, rt.Services.Of(lc.check), time.Now())
}

// MuteView is one mute in the API.
type MuteView struct {
	ID            int64               `json:"id"`
	Kind          string              `json:"kind"`
	Target        string              `json:"target"`
	TargetDisplay string              `json:"target_display"`
	Tags          map[string][]string `json:"tags"`
	Reason        string              `json:"reason"`
	StartsAt      time.Time           `json:"starts_at"`
	EndsAt        time.Time           `json:"ends_at"`
	CreatedBy     string              `json:"created_by"`
	EndedAt       *time.Time          `json:"ended_at"`
	EndedBy       string              `json:"ended_by"`
	Active        bool                `json:"active"`
}

// muteView is the view of m at now; display is its target as shown.
func muteView(m store.Mute, display string, now time.Time) MuteView {
	tags := m.Tags
	if tags == nil {
		tags = map[string][]string{}
	}
	return MuteView{
		ID: m.ID, Kind: m.Kind, Target: m.Target, TargetDisplay: display, Tags: tags, Reason: m.Reason,
		StartsAt: m.StartsAt, EndsAt: m.EndsAt, CreatedBy: m.CreatedBy, EndedAt: m.EndedAt, EndedBy: m.EndedBy,
		Active: m.EndedAt == nil && !now.Before(m.StartsAt) && now.Before(m.EndsAt),
	}
}

// agentDisplay is the display host of agent id, or id when the agent is gone.
func (s *Server) agentDisplay(ctx context.Context, id string) (string, error) {
	a, err := s.st.AgentByID(ctx, id)
	if errors.Is(err, store.ErrAgentNotFound) {
		return id, nil
	}
	if err != nil {
		return "", err
	}
	return a.DisplayHost, nil
}

// muteViews returns the views of ms at now. A server mute shows its agent's
// display host; every other mute shows its target.
func (s *Server) muteViews(ctx context.Context, ms []store.Mute, now time.Time) ([]MuteView, error) {
	hosts := map[string]string{}
	out := make([]MuteView, 0, len(ms))
	for _, m := range ms {
		display := m.Target
		if m.Kind == "server" {
			h, ok := hosts[m.Target]
			if !ok {
				var err error
				if h, err = s.agentDisplay(ctx, m.Target); err != nil {
					return nil, err
				}
				hosts[m.Target] = h
			}
			display = h
		}
		out = append(out, muteView(m, display, now))
	}
	return out, nil
}

func (s *Server) muteRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/mutes", s.handleListMutes)
	api.HandleFunc("POST /api/v1/mutes", s.handleCreateMute)
	api.HandleFunc("DELETE /api/v1/mutes/{id}", s.handleEndMute)
}

// handleListMutes lists, newest first, the active mutes (active=1) or every
// mute that ended or expired within the last 7 days or is still live.
func (s *Server) handleListMutes(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	var ms []store.Mute
	var err error
	if r.URL.Query().Get("active") == "1" {
		ms, err = s.st.ActiveMutes(r.Context(), now)
		slices.Reverse(ms)
	} else {
		ms, err = s.st.ListMutes(r.Context(), now.Add(-muteHistory))
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	views, err := s.muteViews(r.Context(), ms, now)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, listResponse[MuteView]{Items: views})
}

// validTagSelector reports whether every key and value is non-empty and every
// key has at least one value.
func validTagSelector(tags map[string][]string) bool {
	if len(tags) == 0 {
		return false
	}
	for k, vals := range tags {
		if k == "" || len(vals) == 0 || slices.Contains(vals, "") {
			return false
		}
	}
	return true
}

// cleanReason cleans a mute reason and caps it at maxMuteReason bytes on a
// rune boundary.
func cleanReason(s string) string {
	s = strings.TrimSpace(check.CleanText(s))
	if len(s) <= maxMuteReason {
		return s
	}
	n := maxMuteReason
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// muteTarget checks that a mute's target names something live: an agent, a
// configured service or a live check (tag mutes have no target). It returns
// the target as shown and whether it is known.
func (s *Server) muteTarget(ctx context.Context, kind, target string) (display string, known bool, err error) {
	rt := s.runtime()
	switch kind {
	case "server":
		a, err := s.st.AgentByID(ctx, target)
		if errors.Is(err, store.ErrAgentNotFound) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		return a.DisplayHost, true, nil
	case "service":
		known = rt != nil && slices.ContainsFunc(rt.Config.Services, func(svc config.Service) bool { return svc.Name == target })
	case "check":
		if rt != nil {
			_, known = s.engine.lookup(rt, target)
		}
	default:
		known = true
	}
	return target, known, nil
}

func (s *Server) handleCreateMute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind     string              `json:"kind"`
		Target   string              `json:"target"`
		Tags     map[string][]string `json:"tags"`
		Duration string              `json:"duration"`
		EndsAt   *time.Time          `json:"ends_at"`
		Reason   string              `json:"reason"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	bad := func(msg string) { writeJSON(w, http.StatusBadRequest, errorBody(msg)) }
	if !slices.Contains(muteKinds, req.Kind) {
		bad("invalid kind")
		return
	}
	if req.Kind == "tag" {
		if req.Target != "" {
			bad("invalid target")
			return
		}
		if !validTagSelector(req.Tags) {
			bad("tags required")
			return
		}
	} else if req.Target == "" || len(req.Tags) > 0 {
		bad("invalid target")
		return
	}
	now := time.Now()
	var d time.Duration
	switch {
	case req.Duration != "" && req.EndsAt == nil:
		var err error
		if d, err = time.ParseDuration(req.Duration); err != nil {
			bad("invalid duration")
			return
		}
	case req.Duration == "" && req.EndsAt != nil:
		d = req.EndsAt.Sub(now)
	default:
		bad("invalid duration")
		return
	}
	if d < minMute || d > maxMute {
		bad("invalid duration")
		return
	}
	ctx := context.WithoutCancel(r.Context())
	display, known, err := s.muteTarget(ctx, req.Kind, req.Target)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if !known {
		bad("unknown target")
		return
	}
	ends := now.Add(d)
	if req.EndsAt != nil {
		ends = *req.EndsAt
	}
	m, err := s.st.CreateMute(ctx, store.Mute{Kind: req.Kind, Target: req.Target, Tags: req.Tags,
		Reason: cleanReason(req.Reason), StartsAt: now, EndsAt: ends, CreatedBy: actor(r), CreatedAt: now})
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	// The mute is committed; a failed reload is retried by the sweep loop.
	if err := s.reloadMutes(ctx); err != nil {
		slog.Error("reload mutes after create", "mute", m.ID, "error", err)
	}
	writeJSON(w, http.StatusCreated, muteView(m, display, now))
}

func (s *Server) handleEndMute(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid id"))
		return
	}
	ctx := context.WithoutCancel(r.Context())
	now := time.Now()
	if _, err := s.st.EndMute(ctx, id, actor(r), now); err != nil {
		writeAdminError(w, r, err)
		return
	}
	// The end is committed; a failed reload is retried by the sweep loop.
	if err := s.reloadMutes(ctx); err != nil {
		slog.Error("reload mutes after end", "mute", id, "error", err)
	}
	s.releaseHeld(ctx, now)
	w.WriteHeader(http.StatusNoContent)
}
