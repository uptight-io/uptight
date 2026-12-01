package server

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"

	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/store"
)

// hostLimitGrace is how long an installation may stay over its license's
// host limit before the notice says the grace period has ended. The limit
// is soft: nothing turns off, before or after.
const hostLimitGrace = 30 * 24 * time.Hour

// HostUsage states.
const (
	hostsOK         = "ok"
	hostsOver       = "over"
	hostsGraceEnded = "grace_ended"
)

// HostUsage is the leader's last count of the hosts this installation
// monitors against its license's host limit (EditionView.Hosts).
type HostUsage struct {
	Hosts    int `json:"hosts"`
	MaxHosts int `json:"max_hosts"`
	// State is ok (within the limit), over (over it, within the grace
	// period) or grace_ended. Monitoring and alerting continue in every
	// state.
	State string `json:"state"`
	// OverSince is when the count went over the limit and GraceEnds 30 days
	// later; both are absent while State is ok.
	OverSince *time.Time `json:"over_since,omitempty"`
	GraceEnds *time.Time `json:"grace_ends,omitempty"`
	CheckedAt time.Time  `json:"checked_at"`
}

// EditionView is GET /api/v1/edition and SummaryView.Edition: the running
// edition and, under a host limit, the host count against it.
type EditionView struct {
	edition.Info
	// Hosts is absent while the edition has no host limit (Community, an
	// unlimited license), and until the leader's first count under it.
	Hosts *HostUsage `json:"hosts,omitempty"`
}

// hostLimitLog remembers the last state checkHostLimit logged, so it logs
// at the first check of a leadership term and on each change.
type hostLimitLog struct {
	mu    sync.Mutex
	state string
}

func (l *hostLimitLog) swap(state string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := l.state
	l.state = state
	return prev
}

// hostKey is the name a host is counted under: an agent's host and a data
// source's host of the same name are one host.
func hostKey(hostname, displayHost string) string {
	h := strings.TrimSpace(hostname)
	if h == "" {
		h = strings.TrimSpace(displayHost)
	}
	return strings.ToLower(h)
}

// countHosts counts the hosts this installation monitors: every agent that
// is neither retired nor revoked (a silent one too), and every host a data
// source reports until its checks are forgotten, by host name.
func (s *Server) countHosts(ctx context.Context, now time.Time) (int, error) {
	list, err := s.manager.Agents(ctx)
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	for _, a := range list {
		if a.RevokedAt == nil {
			seen[hostKey(a.Hostname, a.DisplayHost)] = true
		}
	}
	for _, h := range s.sourceServerHosts(now) {
		seen[hostKey(h.row.Hostname, h.row.DisplayHost)] = true
	}
	delete(seen, "")
	return len(seen), nil
}

// checkHostLimit counts the hosts against the running edition's host limit
// and records the count, so every node can show it and the grace period
// survives restarts and failovers. Under no limit it leaves the record as
// it is: hostUsage shows nothing then, and a later count under the same
// limit keeps when it went over, so a restart that did not read the license
// (or an expiry and a renewal on the same plan) does not start a new grace
// period; a different limit starts afresh (RecordPlanUsage). It logs when
// the state changes; it never turns anything off. The leader calls it from
// the maintain loop.
func (s *Server) checkHostLimit(ctx context.Context, now time.Time) error {
	limit := edition.Current().MaxHosts
	if limit <= 0 {
		s.hostLimit.swap("")
		return nil
	}
	n, err := s.countHosts(ctx, now)
	if err != nil {
		return err
	}
	u, err := s.st.RecordPlanUsage(ctx, n, limit, now)
	if err != nil {
		return err
	}
	v := usageView(u, now)
	prev := s.hostLimit.swap(v.State)
	if prev == v.State {
		return nil
	}
	attrs := []any{"hosts", v.Hosts, "max_hosts", v.MaxHosts}
	switch v.State {
	case hostsOK:
		if prev != "" {
			slog.Info("host limit: the installation is back within its license's host limit", attrs...)
		}
	case hostsOver:
		slog.Warn("host limit: the installation monitors more hosts than its license covers; monitoring and alerting continue",
			append(attrs, "grace_ends", v.GraceEnds.Format(time.DateOnly))...)
	case hostsGraceEnded:
		slog.Warn("host limit: the installation monitors more hosts than its license covers and the grace period has ended; monitoring and alerting continue",
			append(attrs, "grace_ended", v.GraceEnds.Format(time.DateOnly))...)
	}
	return nil
}

// usageView is the HostUsage of u at now.
func usageView(u store.PlanUsage, now time.Time) *HostUsage {
	v := &HostUsage{Hosts: u.Hosts, MaxHosts: u.MaxHosts, State: hostsOK, CheckedAt: u.CheckedAt.UTC()}
	if u.OverSince != nil && u.Hosts > u.MaxHosts {
		since := u.OverSince.UTC()
		ends := since.Add(hostLimitGrace)
		v.OverSince, v.GraceEnds, v.State = &since, &ends, hostsOver
		if !now.Before(ends) {
			v.State = hostsGraceEnded
		}
	}
	return v
}

// hostUsage is the recorded host count under the running edition's limit,
// or nil when there is no limit or no count under it yet (a license that
// changed since the leader's last count shows nothing until its next).
func (s *Server) hostUsage(ctx context.Context, now time.Time) (*HostUsage, error) {
	limit := edition.Current().MaxHosts
	if limit <= 0 {
		return nil, nil
	}
	u, err := s.st.LoadPlanUsage(ctx)
	if err != nil || u == nil || u.MaxHosts != limit {
		return nil, err
	}
	return usageView(*u, now), nil
}

// editionView is the running edition with its host usage. A failed read of
// the host count is logged and leaves Hosts out: it never fails the caller.
func (s *Server) editionView(ctx context.Context, now time.Time) EditionView {
	v := EditionView{Info: edition.Current()}
	hosts, err := s.hostUsage(ctx, now)
	if err != nil && ctx.Err() == nil {
		slog.Warn("host usage unavailable", "error", err)
	}
	v.Hosts = hosts
	return v
}
