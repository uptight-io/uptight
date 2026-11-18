package alert

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/config"
)

var mt0 = time.Date(2026, 11, 11, 14, 0, 0, 0, time.UTC)

func fclStarted() MaintenanceInfo {
	return MaintenanceInfo{ID: 7, Phase: "started", Targets: []config.MaintenanceTarget{{Service: "shop"}},
		Summary: "service shop", Reason: "Deploy shop #482", CreatedBy: "jenkins", StartsAt: mt0, EndsAt: mt0.Add(30 * time.Minute)}
}

func TestTargetsSummary(t *testing.T) {
	require.Equal(t, "check web-*, server app-0*, service shop, tags env=prod role=web|api", TargetsSummary([]config.MaintenanceTarget{
		{Check: "web-*"}, {Server: "app-0*"}, {Service: "shop"},
		{Tags: map[string]config.StringList{"role": {"web", "api"}, "env": {"prod"}}},
	}))
	many := make([]config.MaintenanceTarget, 100)
	for i := range many {
		many[i] = config.MaintenanceTarget{Check: strings.Repeat("a", 10)}
	}
	s := TargetsSummary(many)
	require.LessOrEqual(t, len(s), 300)
	require.True(t, strings.HasSuffix(s, "…"), s)
	require.True(t, utf8.ValidString(s))

	multi := make([]config.MaintenanceTarget, 100)
	for i := range multi {
		multi[i] = config.MaintenanceTarget{Check: "ééé"}
	}
	s = TargetsSummary(multi)
	require.LessOrEqual(t, len(s), 300)
	require.True(t, utf8.ValidString(s))
	require.Empty(t, TargetsSummary(nil))
}

func TestMaintenanceMessage(t *testing.T) {
	m := fclStarted()
	require.Equal(t, "Maintenance started: service shop — Deploy shop #482 (by jenkins) until 14:30 UTC (30m). Alerts for these checks are held.", MaintenanceMessage(m))

	m.Reason = ""
	require.Equal(t, "Maintenance started: service shop (by jenkins) until 14:30 UTC (30m). Alerts for these checks are held.", MaintenanceMessage(m))

	m = fclStarted()
	m.StartsAt = time.Date(2026, 11, 10, 23, 50, 0, 0, time.UTC)
	m.EndsAt = m.StartsAt.Add(30 * time.Minute)
	require.Equal(t, "Maintenance started: service shop — Deploy shop #482 (by jenkins) until Nov 11 00:20 UTC (30m). Alerts for these checks are held.", MaintenanceMessage(m))

	m = fclStarted()
	m.Phase, m.EndsAt, m.ChangedBy = "extended", mt0.Add(time.Hour), "jenkins"
	require.Equal(t, "Maintenance extended: service shop until 15:00 UTC (by jenkins)", MaintenanceMessage(m))
	m.Phase, m.EndsAt, m.ChangedBy = "shortened", mt0.Add(15*time.Minute), "alice"
	require.Equal(t, "Maintenance shortened: service shop until 14:15 UTC (by alice)", MaintenanceMessage(m))

	m = fclStarted()
	m.Phase, m.EndedAt, m.EndedBy, m.Opened, m.StillOpen = "ended", mt0.Add(12*time.Minute), "jenkins", 2, 1
	require.Equal(t, "Maintenance ended: service shop after 12m (ended early by jenkins). 2 incidents opened during the window; 1 still open and now alerting.", MaintenanceMessage(m))

	m = fclStarted()
	m.Phase, m.EndedAt, m.Expired = "ended", mt0.Add(30*time.Minute), true
	require.Equal(t, "Maintenance ended: service shop after 30m (expired). 0 incidents opened during the window; 0 still open and now alerting.", MaintenanceMessage(m))

	m.Opened, m.StillOpen, m.StillHeld = 1, 0, 1
	require.Equal(t, "Maintenance ended: service shop after 30m (expired). 1 incident opened during the window; 0 still open and now alerting. 1 still muted by another mute or window.", MaintenanceMessage(m))
}

func maintenanceNotification(m MaintenanceInfo) Notification {
	return Notification{Event: EventMaintenance, Message: MaintenanceMessage(m), At: m.StartsAt, Maintenance: &m}
}

func TestMaintenanceTitleBody(t *testing.T) {
	n := maintenanceNotification(fclStarted())
	require.Equal(t, "Maintenance started: service shop", Title(n))
	require.Equal(t, n.Message, Body(n))
	n.Link = "https://c/settings?tab=maintenance"
	require.Equal(t, n.Message+"\n"+n.Link, Body(n))

	m := fclStarted()
	for _, phase := range []string{"extended", "shortened", "ended"} {
		m.Phase = phase
		require.Equal(t, "Maintenance "+phase+": service shop", MaintenanceTitle(m))
	}
}
