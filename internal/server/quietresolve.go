package server

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

const reasonThresholdsRaised = "thresholds raised in config"

// WithResolveBatch returns ctx carrying a quiet-resolve batch unless ctx
// already carries one, plus a flush function that writes collected resolved
// notifications to outbox when the batch exits.
func (e *Engine) WithResolveBatch(ctx context.Context, cause, target string, at time.Time) (context.Context, func() error) {
	if store.QuietResolveFrom(ctx) != nil {
		return ctx, func() error { return nil }
	}
	batch := store.NewQuietResolveBatch(cause, target, at, e.groupLink())
	return store.WithQuietResolve(ctx, batch), func() error {
		if batch.Empty() {
			return nil
		}
		fence, ok := e.leaderFence()
		if !ok {
			return store.ErrNotLeader
		}
		return withDB(ctx, func(dctx context.Context) error {
			return e.st.FlushQuietResolves(dctx, batch, fence)
		})
	}
}

type thresholdSnapshot struct {
	disk     map[string]agentproto.DiskSpec
	forecast map[string]int
	host     map[string]agentproto.HostSpec
}

func diskSpecFromConfig(t config.DiskThresholds) agentproto.DiskSpec {
	return agentproto.DiskSpec{
		WarnPct: t.WarnPct, CritPct: t.CritPct,
		InodeWarnPct: t.InodeWarnPct, InodeCritPct: t.InodeCritPct,
	}
}

func hostSpecFromConfig(t config.HostThresholds) agentproto.HostSpec {
	return agentproto.HostSpec{
		WarnPct: t.WarnPct, CritPct: t.CritPct,
		WindowS: int(t.Window / time.Second), PressureWarnPct: t.PressureWarnPct,
	}
}

// snapshotOpenThresholds records effective disk, forecast, and host thresholds
// of currently open checks before applyRuntime replaces live agent/source defs.
func (s *Server) snapshotOpenThresholds(old *Runtime) thresholdSnapshot {
	snap := thresholdSnapshot{
		disk:     map[string]agentproto.DiskSpec{},
		forecast: map[string]int{},
		host:     map[string]agentproto.HostSpec{},
	}
	if old == nil {
		return snap
	}
	open := s.engine.OpenChecks()
	if len(open) == 0 {
		return snap
	}
	reg := s.manager.Registry()
	srcs := s.sourceChecks.Load()
	for _, name := range open {
		if ci, ok := reg.Get(name); ok {
			switch {
			case ci.Check.Type == "disk":
				snap.disk[name] = agentproto.NormalizeDiskSpec(ci.Spec.Disk)
				snap.forecast[name] = ci.Settings.ForecastWarnDays
			case agentproto.IsHostKind(ci.Check.Type):
				snap.host[name] = agentproto.NormalizeHostSpec(ci.Check.Type, ci.Spec.Host)
			}
			continue
		}
		if sc, ok := srcs.Get(name); ok {
			src, ok := old.Sources[sc.Source]
			if !ok {
				continue
			}
			switch {
			case sc.Check.Type == "disk":
				snap.disk[name] = diskSpecFromConfig(src.DiskThresholds(old.Config.Discovery))
				snap.forecast[name] = sc.Settings.ForecastWarnDays
			case agentproto.IsHostKind(sc.Check.Type):
				snap.host[name] = hostSpecFromConfig(src.HostThresholds(old.Config.Discovery, sc.Check.Type))
			}
		}
	}
	return snap
}

func diskThresholdsLoosened(oldD, newD agentproto.DiskSpec, oldFc, newFc int) bool {
	return newD.WarnPct > oldD.WarnPct ||
		newD.CritPct > oldD.CritPct ||
		newD.InodeWarnPct > oldD.InodeWarnPct ||
		newD.InodeCritPct > oldD.InodeCritPct ||
		(oldFc > 0 && (newFc == 0 || newFc < oldFc))
}

func hostThresholdsLoosened(oldH, newH agentproto.HostSpec) bool {
	return newH.WarnPct > oldH.WarnPct ||
		newH.CritPct > oldH.CritPct ||
		(oldH.PressureWarnPct > 0 && (newH.PressureWarnPct == 0 || newH.PressureWarnPct > oldH.PressureWarnPct))
}

func (s *Server) sourceFresh(name string, src config.Source, now time.Time) bool {
	s.sources.mu.Lock()
	sn, ok := s.sources.seen[name]
	var last time.Time
	if ok {
		last = sn.LastAt
	}
	s.sources.mu.Unlock()
	return ok && now.Sub(last) < src.Stale()
}

// resolveRelaxedThresholds resolves open disk and host incidents whose latest
// measurement is already up under newly relaxed thresholds in rt.
func (s *Server) resolveRelaxedThresholds(ctx context.Context, rt *Runtime, prev thresholdSnapshot, now time.Time) {
	if rt == nil || (len(prev.disk) == 0 && len(prev.host) == 0) {
		return
	}
	reg := s.manager.Registry()
	srcs := s.sourceChecks.Load()
	names := s.engine.OpenChecks()
	slices.Sort(names)

	for _, name := range names {
		open, stateStatus, isOpen := s.engine.openInfo(name)
		if !isOpen || open.intermittent || stateStatus == check.StatusUnknown || strings.HasPrefix(open.message, "no data: ") {
			continue
		}

		var (
			cfgCopy   *config.Check
			isDisk    bool
			isHost    bool
			newDisk   agentproto.DiskSpec
			newFc     int
			newHost   agentproto.HostSpec
		)
		if ci, ok := reg.Get(name); ok {
			if s.engine.silent != nil && s.engine.silent(ci.AgentID, now) {
				continue
			}
			c := ci.Check
			cfgCopy = &c
			switch {
			case ci.Check.Type == "disk":
				isDisk = true
				newDisk = agentproto.NormalizeDiskSpec(ci.Spec.Disk)
				newFc = ci.Settings.ForecastWarnDays
			case agentproto.IsHostKind(ci.Check.Type):
				isHost = true
				newHost = agentproto.NormalizeHostSpec(ci.Check.Type, ci.Spec.Host)
			}
		} else if sc, ok := srcs.Get(name); ok {
			src, ok := rt.Sources[sc.Source]
			if !ok || !s.sourceFresh(name, src, now) {
				continue
			}
			c := sc.Check
			cfgCopy = &c
			switch {
			case sc.Check.Type == "disk":
				isDisk = true
				newDisk = diskSpecFromConfig(src.DiskThresholds(rt.Config.Discovery))
				newFc = sc.Settings.ForecastWarnDays
			case agentproto.IsHostKind(sc.Check.Type):
				isHost = true
				newHost = hostSpecFromConfig(src.HostThresholds(rt.Config.Discovery, sc.Check.Type))
			}
		}

		switch {
		case isDisk:
			oldDisk, ok := prev.disk[name]
			if !ok || !diskThresholdsLoosened(oldDisk, newDisk, prev.forecast[name], newFc) {
				continue
			}
			d, ok := s.engine.LatestDisk(name)
			if !ok || agentproto.EvalDiskStatus(d, newDisk) != check.StatusUp {
				continue
			}
			if s.engine.forecastWarning(name, newFc, check.Result{Status: check.StatusUp, Disk: &d}).Status != check.StatusUp {
				continue
			}
		case isHost:
			oldHost, ok := prev.host[name]
			if !ok || !hostThresholdsLoosened(oldHost, newHost) {
				continue
			}
			h, ok := s.engine.LatestHost(name)
			if !ok || h.WarmingUp || h.HostDevice || (h.OOMKills != nil && *h.OOMKills > 0) || h.Pct == nil {
				continue
			}
			if agentproto.EvalHostStatus(h, newHost) != check.StatusUp {
				continue
			}
		default:
			continue
		}

		if err := s.engine.Resolve(ctx, name, reasonThresholdsRaised, now, cfgCopy); err != nil {
			slog.Error("resolve threshold-relaxed check", "check", name, "error", err)
		}
	}
}
