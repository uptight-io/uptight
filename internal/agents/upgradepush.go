package agents

import (
	"context"
	"log/slog"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

// upgradeSnapshotTTL is how old the fleet snapshot upgradeOrder plans on may
// be before it is read again (Judgment q). A variable for tests.
var upgradeSnapshotTTL = 5 * time.Second

const (
	// upgradeSnapshotTimeout bounds the snapshot read of one push.
	upgradeSnapshotTimeout = 2 * time.Second
	// upgradeSilentGrace is the extra silence allowed while an upgrade is
	// pending: the package restarts the agent, which runs a full discovery
	// before its first push (Judgment x).
	upgradeSilentGrace = 2 * time.Minute

	// Limits of an agent's upgrade report.
	maxUpgradeReason = 256
	maxUpgradeError  = 2048
)

// UpgradeError is a refused Upgrade now (409). Msg is safe to show.
type UpgradeError struct{ Msg string }

func (e *UpgradeError) Error() string { return e.Msg }

// SetCentralVersion sets central's own build version, which the latest
// rings resolve to. "" is "dev".
func (m *Manager) SetCentralVersion(v string) {
	if v == "" {
		v = "dev"
	}
	m.centralVersion.Store(&v)
}

// CentralVersion is central's own build version: "dev" before
// SetCentralVersion.
func (m *Manager) CentralVersion() string {
	if p := m.centralVersion.Load(); p != nil {
		return *p
	}
	return "dev"
}

// tail returns the last n bytes of s at most, without splitting a UTF-8
// sequence.
func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// sanitizeUpgradeReport returns a cleaned copy of r: Reason cleaned and cut
// to maxUpgradeReason bytes; Method kept only when it is apt or self; Last
// dropped when its version is not strict x.y.z or its state is not one of
// agentproto.UpgradeStates; Last.Error cleaned and cut to its last
// maxUpgradeError bytes (the tail of the apt output). r is not modified.
func sanitizeUpgradeReport(r *agentproto.UpgradeReport) *agentproto.UpgradeReport {
	out := &agentproto.UpgradeReport{Auto: r.Auto, Supported: r.Supported,
		Reason: truncate(check.CleanText(r.Reason), maxUpgradeReason)}
	if r.Method == agentproto.UpgradeMethodApt || r.Method == agentproto.UpgradeMethodSelf {
		out.Method = r.Method
	}
	if l := r.Last; l != nil {
		if _, ok := agentproto.ParseStrictVersion(l.Version); ok && slices.Contains(agentproto.UpgradeStates, l.State) {
			out.Last = &agentproto.UpgradeOutcome{Version: l.Version, State: l.State,
				Error: tail(check.CleanText(l.Error), maxUpgradeError), At: l.At}
		}
	}
	return out
}

// sameOutcome reports whether a and b are the same outcome (nil equals nil).
func sameOutcome(a, b *agentproto.UpgradeOutcome) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Version == b.Version && a.State == b.State && a.Error == b.Error && a.At.Equal(b.At)
}

// noteUpgradeReport stores the agent's sanitised report r when it differs
// from the stored one, and updates a.Upgrade. LastSeenAt is now when Last
// changed and kept otherwise (Judgment e).
func (m *Manager) noteUpgradeReport(ctx context.Context, a *store.Agent, r *agentproto.UpgradeReport, now time.Time) error {
	r = sanitizeUpgradeReport(r)
	old := a.Upgrade
	if old != nil && old.Auto == r.Auto && old.Supported == r.Supported && old.Reason == r.Reason &&
		old.Method == r.Method && sameOutcome(old.Last, r.Last) {
		return nil
	}
	st := store.UpgradeState{UpgradeReport: *r}
	if r.Last != nil {
		if old != nil && old.LastSeenAt != nil && sameOutcome(old.Last, r.Last) {
			st.LastSeenAt = old.LastSeenAt
		} else {
			st.LastSeenAt = new(now)
		}
	}
	if err := m.st.SetUpgradeReport(ctx, a.ID, st); err != nil {
		return err
	}
	a.Upgrade = &st
	return nil
}

// markUpgradeDone stores Done on a's request once a reports a version at or
// above it (Judgment t). An error is logged: the request then still reads
// as succeeded from the agent's version.
func (m *Manager) markUpgradeDone(ctx context.Context, a *store.Agent) {
	q := a.UpgradeRequested
	if q == nil || q.Done {
		return
	}
	t, ok := agentproto.ParseStrictVersion(q.Version)
	if !ok || !atLeast(a.Version, t) {
		return
	}
	done := *q
	done.Done = true
	if err := m.st.SetUpgradeRequest(ctx, a.ID, done); err != nil {
		slog.Error("mark agent upgrade done", "agent", a.ID, "error", err)
		return
	}
	a.UpgradeRequested = &done
}

// rolloutAgent is a as the rollout sees it; tags are its effective tags.
func rolloutAgent(a store.Agent, tags map[string]string, silent bool) RolloutAgent {
	revoked := a.RevokedAt != nil
	return RolloutAgent{ID: a.ID, DisplayHost: a.DisplayHost, Version: a.Version, Tags: tags,
		Counted: !revoked && !silent, Revoked: revoked, VersionSince: a.VersionSince,
		Report: a.Upgrade, Requested: a.UpgradeRequested}
}

// effectiveTags is a's computed tags from outs, or its BaseTags while it has
// no computed Output.
func (m *Manager) effectiveTags(outs map[string]Output, a store.Agent) map[string]string {
	if out, ok := outs[a.ID]; ok {
		return out.Tags
	}
	return m.BaseTags(a)
}

// pendingRequest reports whether a has a request with no outcome yet.
func pendingRequest(a store.Agent, now time.Time) bool {
	return a.UpgradeRequested != nil && !a.UpgradeRequested.Done &&
		outcome(RolloutAgent{Version: a.Version, Report: a.Upgrade, Requested: a.UpgradeRequested}, now).kind == outcomePending
}

// refreshUpgradeSnapshot reads the fleet again when the snapshot is older
// than upgradeSnapshotTTL. The caller holds upgradeMu. It reports whether
// a snapshot is usable.
func (m *Manager) refreshUpgradeSnapshot(ctx context.Context, now time.Time) bool {
	if m.upgradeSnap != nil && now.Before(m.upgradeSnapAt.Add(upgradeSnapshotTTL)) {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, upgradeSnapshotTimeout)
	defer cancel()
	list, err := m.st.ListAgentSummaries(ctx)
	if err != nil {
		if now.Sub(m.upgradeErrAt) >= time.Minute || m.upgradeErrAt.IsZero() {
			m.upgradeErrAt = now
			slog.Error("agent upgrade snapshot; no upgrade orders this push", "error", err)
		}
		return false
	}
	m.upgradeSnap, m.upgradeSnapAt = list, now
	return true
}

// patchUpgradeSnapshot replaces (or adds) a's entry of the snapshot, as a
// summary (no inventory). The caller holds upgradeMu.
func (m *Manager) patchUpgradeSnapshot(a store.Agent) {
	if m.upgradeSnap == nil {
		return
	}
	a.Inventory, a.KeyHash, a.InventoryHash = nil, "", ""
	if i := slices.IndexFunc(m.upgradeSnap, func(s store.Agent) bool { return s.ID == a.ID }); i >= 0 {
		m.upgradeSnap[i] = a
		return
	}
	m.upgradeSnap = append(m.upgradeSnap, a)
}

// upgradeOrder is the upgrade order of a's push at now, or nil. A new
// request is recorded before it is sent; errors are logged and never fail
// the push. The caller holds a's lock and has checked supportsUpgrade.
func (m *Manager) upgradeOrder(ctx context.Context, cfg *config.Config, a store.Agent, now time.Time) *agentproto.UpgradeOrder {
	pending := pendingRequest(a, now)
	// Without rings only a pending (manual) request is ever sent.
	if len(cfg.AgentUpgrades) == 0 && !pending {
		return nil
	}
	central := m.CentralVersion()
	// Steady state (Judgment ac): no target ever exceeds central.
	if cv, ok := agentproto.ParseStrictVersion(central); ok && atLeast(a.Version, cv) && !pending {
		return nil
	}

	m.upgradeMu.Lock()
	defer m.upgradeMu.Unlock()
	if !m.refreshUpgradeSnapshot(ctx, now) {
		return nil
	}
	m.patchUpgradeSnapshot(a)
	outs, loadedAt := m.Outputs(), m.loadTime()
	list := make([]RolloutAgent, 0, len(m.upgradeSnap))
	var self RolloutAgent
	for _, s := range m.upgradeSnap {
		ra := rolloutAgent(s, m.effectiveTags(outs, s), m.silent(s, now, loadedAt))
		if s.ID == a.ID {
			self = ra
		}
		list = append(list, ra)
	}
	ro := PlanRollout(cfg.AgentUpgrades, central, list, now)
	up := ro.Agents[a.ID]
	switch {
	case up.New:
		r := nextRequest(self, up, now)
		if err := m.st.SetUpgradeRequest(ctx, a.ID, r); err != nil {
			slog.Error("record agent upgrade request", "agent", a.ID, "error", err)
			return nil
		}
		a.UpgradeRequested = &r
		m.patchUpgradeSnapshot(a)
		slog.Info("agent upgrade requested", "agent", a.ID, "host", a.DisplayHost, "ring", up.Ring,
			"version", r.Version, "attempt", r.Attempt, "canary", r.Canary)
		return &agentproto.UpgradeOrder{Version: r.Version}
	case up.Send != "":
		return &agentproto.UpgradeOrder{Version: up.Send}
	}
	return nil
}

// RolloutOf plans the rollout of list (Manager.Agents) with the live
// config, the agents' effective tags and m.now(); it fills
// UpgradeNowVersion. A nil config gives no rings.
func (m *Manager) RolloutOf(list []AgentStatus) Rollout {
	var rings []config.AgentUpgradeRing
	if cfg := m.cfg(); cfg != nil {
		rings = cfg.AgentUpgrades
	}
	now, central, outs := m.now(), m.CentralVersion(), m.Outputs()
	agents := make([]RolloutAgent, len(list))
	for i, a := range list {
		agents[i] = rolloutAgent(a.Agent, m.effectiveTags(outs, a.Agent), a.Silent)
	}
	ro := PlanRollout(rings, central, agents, now)
	for _, ra := range agents {
		if ManualUpgradeRefusal(central, ra, now) == "" {
			up := ro.Agents[ra.ID]
			up.UpgradeNowVersion = central
			ro.Agents[ra.ID] = up
		}
	}
	return ro
}

// RequestUpgrade records a manual request (Upgrade now) for central's
// version. It bypasses rings, windows, gates, canaries and max_parallel,
// never the agent's own limits (ManualUpgradeRefusal); a refusal is an
// *UpgradeError. An unknown or retired agent is store.ErrAgentNotFound.
// silent reports whether the agent is silent (it installs on its next
// push).
func (m *Manager) RequestUpgrade(ctx context.Context, id string) (r store.UpgradeRequest, silent bool, err error) {
	l := m.lockFor(id)
	l.Lock()
	defer l.Unlock()
	m.upgradeMu.Lock()
	defer m.upgradeMu.Unlock()
	a, err := m.st.AgentByID(ctx, id)
	if err != nil {
		return r, false, err
	}
	if a.RetiredAt != nil {
		return r, false, store.ErrAgentNotFound
	}
	now, central := m.now(), m.CentralVersion()
	silent = m.silent(a, now, m.loadTime())
	ra := rolloutAgent(a, nil, silent)
	if msg := ManualUpgradeRefusal(central, ra, now); msg != "" {
		return r, silent, &UpgradeError{Msg: msg}
	}
	r = store.UpgradeRequest{Version: central, At: now, Attempt: 1, Manual: true}
	if err := m.st.SetUpgradeRequest(ctx, id, r); err != nil {
		return store.UpgradeRequest{}, silent, err
	}
	a.UpgradeRequested = &r
	m.patchUpgradeSnapshot(a)
	slog.Info("agent upgrade requested", "agent", id, "host", a.DisplayHost, "ring", "",
		"version", r.Version, "attempt", r.Attempt, "canary", false, "manual", true)
	return r, silent, nil
}

// upgradeGrace reports whether silent agent a has a pending upgrade request
// and is within SilentAfter + upgradeSilentGrace of its last push, so the
// sweep does not report its heartbeat down yet.
func (m *Manager) upgradeGrace(a store.Agent, now time.Time) bool {
	q := a.UpgradeRequested
	if q == nil || q.Done || !now.Before(q.At.Add(upgradeNoReport)) || a.LastSeenAt == nil {
		return false
	}
	return now.Sub(*a.LastSeenAt) < m.sc.SilentAfter.Duration+upgradeSilentGrace
}
