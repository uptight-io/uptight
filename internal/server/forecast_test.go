package server

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/edition/editiontest"
	"uptight.io/uptight/internal/forecast"
	"uptight.io/uptight/internal/store"
)

func TestDiskForecastsPure(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 30, 0, 0, time.UTC)
	var bs []store.Bucket
	for h := 71; h >= 0; h-- {
		used := int(math.Ceil(86 - 3*float64(h)/24))
		b := store.Bucket{Start: now.Truncate(time.Hour).Add(-time.Duration(h) * time.Hour), MaxValue: &used}
		if h < 30 {
			ino := 10
			b.MaxValue2 = &ino
		}
		bs = append(bs, b)
	}
	space, inodes := bucketPoints(bs)
	require.Len(t, space, 72)
	require.Len(t, inodes, 30)

	rows := []DiskRow{
		{Check: "a:disk:root"}, // thresholds unknown: the built-in 95
		{Check: "b:disk:data", Thresholds: &DiskThresholds{WarnPct: 80, CritPct: 90, InodeWarnPct: 85, InodeCritPct: 95}},
		{Check: "c:disk:none"}, // no check id: skipped
	}
	ids := map[string]int64{"a:disk:root": 1, "b:disk:data": 2}
	out := diskForecasts(rows, ids, map[int64][]store.Bucket{1: bs, 2: bs}, now)
	require.Len(t, out, 2)
	a, b := out["a:disk:root"], out["b:disk:data"]
	require.Equal(t, forecast.Filling, a.State)
	require.Equal(t, 95, a.Space.CriticalPct)
	require.Equal(t, 90, b.Space.CriticalPct)
	require.Less(t, *b.CriticalInHours, *a.CriticalInHours)
	require.NotNil(t, a.Inodes)
	require.Equal(t, forecast.NotFilling, a.Inodes.State)
	require.Equal(t, now, a.ComputedAt)
}

// TestDiskForecastAPI seeds three days of hourly peaks of a disk filling 3
// points a day, then checks the forecast on the disk inventory, the check
// detail and the dashboard row, and the Team forecast_warn_days warning.
func TestDiskForecastAPI(t *testing.T) {
	editiontest.Without(t, edition.DiskForecastWarnings)
	e := newAgentEnvExtra(t, `defaults:
  by_type:
    disk: { forecast_warn_days: 7 }
`, nil)
	ctx := context.Background()
	key := e.enroll(t, agentID(1), "web1")
	items := []agentproto.InventoryItem{{Kind: "disk", Identity: "/data", Display: "/data", State: "mounted"}}
	result := func(pct int) agentproto.ResultMsg {
		return agentproto.ResultMsg{Check: "web1:disk:data", Status: check.StatusUp, Message: "/data 86% used", At: time.Now(),
			Disk: &check.DiskInfo{Mount: "/data", FSType: "xfs", SizeBytes: 1000, UsedBytes: uint64(pct * 10),
				AvailBytes: uint64(1000 - pct*10), UsedPct: pct}}
	}
	e.push(t, key, pushReq(agentID(1), "web1", items))
	e.push(t, key, pushReq(agentID(1), "web1", items, result(86)))

	rec, err := e.st.CheckByName(ctx, "web1:disk:data")
	require.NoError(t, err)
	now := time.Now().UTC()
	// The previous months' partition, for hours before a month boundary.
	require.NoError(t, e.st.Maintain(ctx, now.Add(-4*24*time.Hour), store.Retention{Raw: 30 * 24 * time.Hour, Hourly: 400 * 24 * time.Hour}))
	for h := 72; h >= 2; h-- {
		at := now.Truncate(time.Hour).Add(-time.Duration(h) * time.Hour)
		used := int(math.Ceil(86 - 3*float64(h)/24))
		_, err := e.st.Pool().Exec(ctx, `INSERT INTO results_hourly
			(bucket, check_id, total, up, warning, down, avg_ms, min_ms, max_ms, max_value, max_value2)
			VALUES ($1, $2, 60, 60, 0, 0, 0, 0, 0, $3, NULL)`, at, rec.ID, used)
		require.NoError(t, err)
	}

	// Before the first forecast: null.
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/inventory/disks", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"forecast":null`)

	require.NoError(t, e.s.refreshForecasts(ctx, time.Now()))

	var v DisksView
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/inventory/disks", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	data := diskByCheck(t, v.Disks, "web1:disk:data")
	require.NotNil(t, data.Forecast, body)
	fc := *data.Forecast
	require.Equal(t, forecast.Filling, fc.State, body)
	require.Equal(t, forecast.Space, fc.Resource)
	require.InDelta(t, 3, fc.Space.RatePerDay, 0.3)
	require.Equal(t, "full in about 5 days", fc.Summary)
	require.Equal(t, "about 3 days", fc.Space.CriticalIn)
	require.Nil(t, fc.Inodes)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/web1:disk:data", "")
	require.Equal(t, http.StatusOK, code, body)
	var d struct {
		DiskForecast *forecast.Disk `json:"disk_forecast"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &d))
	require.NotNil(t, d.DiskForecast)
	require.Equal(t, "full in about 5 days", d.DiskForecast.Summary)
	require.Contains(t, body, `"forecast_warn_days":7`)
	require.Contains(t, body, `"forecast_warn_days_not_running":"disk forecast warnings (forecast_warn_days) need an Uptight Team license"`)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/dashboard?view=all", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"disk_forecast":"full in about 5 days"`)

	// Community: forecast_warn_days is accepted, logged as not running,
	// and the disk stays up.
	require.Len(t, forecastWarnings(e.s.runtime().Config), 1)
	e.push(t, key, pushReq(agentID(1), "web1", items, result(86)))
	e.push(t, key, pushReq(agentID(1), "web1", items, result(86)))
	st, _, ok := e.s.engine.Snapshot("web1:disk:data")
	require.True(t, ok)
	require.Equal(t, check.StatusUp, st.Status)

	// Team: two up results later the disk is a warning, with the estimate.
	editiontest.With(t, edition.DiskForecastWarnings)
	require.Empty(t, forecastWarnings(e.s.runtime().Config))
	e.push(t, key, pushReq(agentID(1), "web1", items, result(86)))
	e.push(t, key, pushReq(agentID(1), "web1", items, result(86)))
	st, _, _ = e.s.engine.Snapshot("web1:disk:data")
	require.Equal(t, check.StatusWarning, st.Status)
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/web1:disk:data", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, "/data 86% used, critical (95%) in about 3 days")
	require.NotContains(t, body, "forecast_warn_days_not_running")

	// A cleanup since the forecast: no warning until the next one.
	e.push(t, key, pushReq(agentID(1), "web1", items, result(40)))
	e.push(t, key, pushReq(agentID(1), "web1", items, result(40)))
	st, _, _ = e.s.engine.Snapshot("web1:disk:data")
	require.Equal(t, check.StatusUp, st.Status)
}

func TestForecastWarnDaysConfig(t *testing.T) {
	seven, zero := 7, 0
	s := config.Effective(config.Defaults{ByType: map[string]config.SettingsPatch{"disk": {ForecastWarnDays: &seven}}},
		config.Check{Name: "h:disk:root", Type: "disk"})
	require.Equal(t, 7, s.ForecastWarnDays)
	s = config.Effective(config.Defaults{}, config.Check{Name: "h:disk:root", Type: "disk"})
	require.Zero(t, s.ForecastWarnDays, "off by default")

	cfg := &config.Config{Defaults: config.Defaults{Overrides: []config.Override{{SettingsPatch: config.SettingsPatch{ForecastWarnDays: &zero}}}}}
	require.False(t, setsForecastWarn(cfg), "0 is off")
	cfg.Defaults.Overrides[0].ForecastWarnDays = &seven
	require.True(t, setsForecastWarn(cfg))
	editiontest.Without(t, edition.DiskForecastWarnings)
	w := forecastWarnings(cfg)
	require.Len(t, w, 1)
	require.True(t, strings.Contains(w[0], "Team"), w[0])
}
