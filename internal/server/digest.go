package server

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"time"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

const (
	defaultDigestInterval = 15 * time.Second
	defaultDigestGrace    = time.Hour
)

func (s *Server) digestInterval() time.Duration {
	if s.DigestInterval > 0 {
		return s.DigestInterval
	}
	return defaultDigestInterval
}

func (s *Server) digestGrace() time.Duration {
	if s.DigestGrace > 0 {
		return s.DigestGrace
	}
	return defaultDigestGrace
}

// digestLoop checks on each tick whether the configured daily digest is due
// for the current local date in its timezone and records/queues it once
// under leader fence f.
func (s *Server) digestLoop(ctx context.Context, f store.Fence) {
	t := time.NewTicker(s.digestInterval())
	defer t.Stop()
	for {
		if _, ok := s.leaderFence(); ok {
			if _, err := s.runDigestOnce(ctx, time.Now(), &f); err != nil &&
				ctx.Err() == nil && !errors.Is(err, store.ErrNotLeader) {
				slog.Error("daily digest failed", "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// runDigestOnce checks whether a daily digest is due at now under fence f,
// records the run for its local calendar date, and enqueues notifications
// when any down incident or open source/config error exists. sent is true
// when an outbox notification was queued.
func (s *Server) runDigestOnce(ctx context.Context, now time.Time, f *store.Fence) (sent bool, err error) {
	rt := s.runtime()
	if rt == nil || rt.Config == nil || !rt.Config.DailyDigest.On() {
		return false, nil
	}
	dd := rt.Config.DailyDigest
	date, sched, ok := dd.DueSlot(now, s.digestGrace())
	if !ok {
		return false, nil
	}
	info, err := s.buildDigestPayload(ctx, rt, date, sched, now)
	if err != nil {
		return false, err
	}
	link := ""
	if s.engine != nil {
		link = s.engine.groupLink()
	}
	lvl := check.StatusDown
	if info.IncidentsTotal == 0 {
		lvl = check.StatusWarning
	}
	n := alert.Notification{
		Event:    alert.EventDigest,
		Type:     "internal",
		Severity: "info",
		Level:    lvl,
		At:       now.UTC(),
		Link:     link,
		Digest:   &info,
	}
	rec := store.DailyDigestRecord{
		Date:         date,
		Timezone:     dd.ZoneName(),
		ScheduledAt:  sched.UTC(),
		CreatedAt:    now.UTC(),
		Incidents:    info.IncidentsTotal,
		SourceErrors: info.SourceErrorsTotal,
	}
	created, _, err := s.st.RecordAndEnqueueDigest(ctx, rec, n, dd.Channels, f)
	if err != nil {
		return false, err
	}
	if !created {
		return false, nil
	}
	return info.IncidentsTotal > 0 || info.SourceErrorsTotal > 0, nil
}

func (s *Server) buildDigestPayload(ctx context.Context, rt *Runtime, date string, scheduled, now time.Time) (alert.DigestInfo, error) {
	sums, err := s.st.ListIncidents(ctx, store.IncidentFilter{
		State: "open",
		Sort:  store.IncidentSortOldest,
	})
	if err != nil {
		return alert.DigestInfo{}, err
	}

	live := map[string]LiveCheck{}
	for _, lc := range s.liveChecks() {
		live[lc.Name] = lc
	}

	incs := make([]alert.DigestIncident, 0)
	hasConfigIncident := false
	for _, sum := range sums {
		if sum.Level != check.StatusDown {
			continue
		}
		if sum.Check == configCheck {
			hasConfigIncident = true
		}
		// Only individual mute holds use held_event with GroupID == 0; storm/flapping
		// members also set held_event = 'opened' and rely on s.muted below when muted.
		muted := sum.HeldEvent != "" && sum.GroupID == 0
		silenced := len(sum.Channels) == 0
		if lc, ok := live[sum.Check]; ok {
			if s.muted(lc.Name, lc.Check, lc.Services, now) {
				muted = true
			}
			if lc.Check.Type != "internal" && rt != nil {
				silenced = len(rt.RouteCheck(lc.Check, check.StatusDown).Channels) == 0
			} else if lc.Check.Type == "internal" {
				silenced = false
			}
		}
		di := alert.DigestIncident{
			IncidentID: sum.ID,
			Check:      sum.Check,
			Type:       sum.Type,
			Env:        sum.Env,
			Severity:   sum.Severity,
			Host:       sum.Host,
			LevelLabel: alert.LevelLabel(sum.Type, sum.Level),
			OpenedAt:   sum.OpenedAt.UTC(),
			Message:    cleanDigestText(rt.Scrubber, sum.Message),
			GroupKind:  sum.GroupKind,
			Muted:      muted,
			Silenced:   silenced,
			Acked:      sum.AckedAt != nil,
			AckedBy:    sum.AckedBy,
		}
		incs = append(incs, di)
	}

	srcErrs := make([]alert.DigestSourceError, 0)
	s.sources.mu.Lock()
	for _, name := range slices.Sorted(maps.Keys(rt.Sources)) {
		src := rt.Sources[name]
		if src.Pull() {
			if _, why := pullerFor(src.Type); why != "" {
				continue
			}
		}
		if r, ok := s.sources.runs[name]; ok && r.lastErr != "" {
			srcErrs = append(srcErrs, alert.DigestSourceError{
				Source: name,
				Type:   src.Type,
				Error:  cleanDigestText(rt.Scrubber, r.lastErr),
				At:     r.lastErrAt.UTC(),
			})
		}
	}
	s.sources.mu.Unlock()

	if !hasConfigIncident {
		cs := s.currentStatus()
		var cfgErr string
		switch {
		case cs.LastFetchError != "":
			cfgErr = "config fetch failed: " + cs.LastFetchError
		case !cs.LastReload.Applied && !cs.LastReload.Unchanged && len(cs.LastReload.Problems) > 0:
			cfgErr = "config rejected: " + cs.LastReload.Problems[0]
		}
		if cfgErr != "" {
			srcErrs = append(srcErrs, alert.DigestSourceError{
				Source: configCheck,
				Type:   "config",
				Error:  cleanDigestText(rt.Scrubber, cfgErr),
				At:     cs.At.UTC(),
			})
		}
	}

	info := alert.DigestInfo{
		Date:              date,
		At:                rt.Config.DailyDigest.At,
		Timezone:          rt.Config.DailyDigest.ZoneName(),
		ScheduledAt:       scheduled.UTC(),
		IncidentsTotal:    len(incs),
		Incidents:         incs[:min(len(incs), alert.MaxDigestItems)],
		SourceErrorsTotal: len(srcErrs),
		SourceErrors:      srcErrs[:min(len(srcErrs), alert.MaxDigestItems)],
	}
	return info, nil
}

func cleanDigestText(scrubber *secrets.Scrubber, s string) string {
	if scrubber != nil {
		s = scrubber.Scrub(s)
	}
	return check.CleanText(s)
}
