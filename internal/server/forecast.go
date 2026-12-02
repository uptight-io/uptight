package server

import (
	"context"
	"log/slog"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/forecast"
	"uptight.io/uptight/internal/store"
)

// Disk fill-time forecasts: every forecastEvery the leader reads the last
// forecast.Window of hourly peaks (results_hourly, plus the raw current
// hours) of every live disk check and fits a forecast to each
// (forecast.FitDisk). The forecasts live in memory (Engine.SetForecasts)
// and feed GET /api/v1/inventory/disks, GET /api/v1/checks/{name}, the
// dashboard rows and the optional forecast_warn_days warning. Nothing new
// is collected or stored.

const (
	// forecastFirst is the wait before a term's first forecast, so the
	// promotion has loaded the config and agents; forecastEvery the wait
	// between forecasts. The data is hourly: more often gains little.
	forecastFirst = 30 * time.Second
	forecastEvery = 15 * time.Minute
)

// forecastLoop refreshes the disk forecasts until ctx ends.
func (s *Server) forecastLoop(ctx context.Context) {
	t := time.NewTimer(forecastFirst)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.refreshForecasts(ctx, time.Now()); err != nil && ctx.Err() == nil {
				slog.Warn("disk forecasts", "error", err)
			}
			t.Reset(forecastEvery)
		}
	}
}

// refreshForecasts computes and installs every live disk check's forecast.
func (s *Server) refreshForecasts(ctx context.Context, now time.Time) error {
	lcs := s.liveChecks()
	in := diskSources{outputs: s.manager.Outputs(), set: s.sourceChecks.Load()}
	if rt := s.runtime(); rt != nil {
		in.cfg, in.sources = rt.Config, rt.Sources
	}
	rows := collectDisks(lcs, make([]CheckStatus, len(lcs)), in)
	ids := make(map[string]int64, len(rows))
	var list []int64
	for _, lc := range lcs {
		if isDiskCheck(lc) && lc.ID != 0 {
			ids[lc.Name] = lc.ID
			list = append(list, lc.ID)
		}
	}
	buckets, err := s.st.ServiceHours(ctx, list, now.Add(-forecast.Window), now)
	if err != nil {
		return err
	}
	s.engine.SetForecasts(diskForecasts(rows, ids, buckets, now))
	return nil
}

// diskForecasts fits the forecast of each disk row with a check id in ids
// from its hourly buckets, against its effective critical thresholds (the
// built-in ones while they are unknown). It is pure.
func diskForecasts(rows []DiskRow, ids map[string]int64, buckets map[int64][]store.Bucket, now time.Time) map[string]forecast.Disk {
	out := make(map[string]forecast.Disk, len(rows))
	for _, r := range rows {
		id, ok := ids[r.Check]
		if !ok {
			continue
		}
		crit, inodeCrit := agentproto.DefaultDiskSpec.CritPct, agentproto.DefaultDiskSpec.InodeCritPct
		if r.Thresholds != nil {
			crit, inodeCrit = r.Thresholds.CritPct, r.Thresholds.InodeCritPct
		}
		space, inodes := bucketPoints(buckets[id])
		out[r.Check] = forecast.FitDisk(space, inodes, crit, inodeCrit, now)
	}
	return out
}

// bucketPoints are the hourly peaks of bs: used % and inode %, each at its
// hour's start. Hours without a value are left out.
func bucketPoints(bs []store.Bucket) (space, inodes []forecast.Point) {
	for _, b := range bs {
		if b.MaxValue != nil {
			space = append(space, forecast.Point{At: b.Start, Pct: *b.MaxValue})
		}
		if b.MaxValue2 != nil {
			inodes = append(inodes, forecast.Point{At: b.Start, Pct: *b.MaxValue2})
		}
	}
	return space, inodes
}
