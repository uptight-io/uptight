package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/testutil"
)

func TestCheckFingerprintIgnoresConfigQuiet(t *testing.T) {
	set := config.Settings{Interval: time.Minute, FailThreshold: 2, ConfigQuiet: 5 * time.Minute}
	other := set
	other.ConfigQuiet = time.Minute
	require.Equal(t, checkFingerprint([]byte(`{"name":"a"}`), set), checkFingerprint([]byte(`{"name":"a"}`), other))

	other = set
	other.FailThreshold = 3
	require.NotEqual(t, checkFingerprint([]byte(`{"name":"a"}`), set), checkFingerprint([]byte(`{"name":"a"}`), other),
		"a settings change is a change")
	require.NotEqual(t, checkFingerprint([]byte(`{"name":"a"}`), set), checkFingerprint([]byte(`{"name":"b"}`), set),
		"a spec change is a change")
}

func TestCarryChanges(t *testing.T) {
	t0 := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	now := t0.Add(2 * time.Minute)

	// The first apply on a node quiets nothing.
	require.Empty(t, carryChanges(nil, map[string]string{"a": "1"}, now))

	prev := &Runtime{
		Fingerprints: map[string]string{"same": "1", "edited": "1", "quieting": "1", "old": "1", "removed": "1"},
		ChangedAt:    map[string]time.Time{"quieting": t0, "old": t0.Add(-2 * config.MaxConfigQuiet)},
	}
	got := carryChanges(prev, map[string]string{"same": "1", "edited": "2", "quieting": "1", "old": "1", "new": "1"}, now)
	require.Equal(t, map[string]time.Time{
		"edited":   now, // fingerprint changed
		"new":      now, // not in the previous runtime
		"quieting": t0,  // unchanged, its quiet carries on
	}, got, "unchanged checks keep no entry; entries older than MaxConfigQuiet are dropped")
}

func TestConfigQuietUntil(t *testing.T) {
	t0 := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	rt := &Runtime{
		ChangedAt: map[string]time.Time{"a": t0, "off": t0},
		Settings: map[string]config.Settings{
			"a":   {ConfigQuiet: 5 * time.Minute},
			"off": {ConfigQuiet: 0},
			"b":   {ConfigQuiet: 5 * time.Minute},
		},
	}
	until, quiet := configQuietUntil(rt, "a", t0.Add(4*time.Minute))
	require.True(t, quiet)
	require.Equal(t, t0.Add(5*time.Minute), until)

	_, quiet = configQuietUntil(rt, "a", t0.Add(5*time.Minute))
	require.False(t, quiet, "the quiet ends at changed + config_quiet")

	_, quiet = configQuietUntil(rt, "off", t0.Add(time.Second))
	require.False(t, quiet, "config_quiet: 0s turns it off")

	_, quiet = configQuietUntil(rt, "b", t0)
	require.False(t, quiet, "an unchanged check has no quiet")

	_, quiet = configQuietUntil(nil, "a", t0)
	require.False(t, quiet)
}

func TestMaintenanceRefsIncludeConfigQuiet(t *testing.T) {
	t0 := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	rt := &Runtime{
		Revision:  "abc123",
		ChangedAt: map[string]time.Time{"a": t0},
		Settings:  map[string]config.Settings{"a": {ConfigQuiet: 5 * time.Minute}},
	}
	refs := maintenanceRefs(rt, nil, "a", config.Check{Name: "a"}, nil, t0.Add(time.Minute))
	require.Len(t, refs, 1)
	require.Equal(t, configChangeSource, refs[0].Source)
	require.Equal(t, t0.Add(5*time.Minute), refs[0].EndsAt)
	require.Contains(t, refs[0].Reason, "(revision abc123)")

	rt.Revision = "9ee7c6dbae277db16eace839829f1a96fc2e6ea8c5655e9ecdcb15bd9a47e9ed"
	refs = maintenanceRefs(rt, nil, "a", config.Check{Name: "a"}, nil, t0.Add(time.Minute))
	require.Contains(t, refs[0].Reason, "(revision 9ee7c6dbae27)")

	require.Empty(t, maintenanceRefs(rt, nil, "a", config.Check{Name: "a"}, nil, t0.Add(6*time.Minute)))
}

// TestConfigQuietHoldsThenReleases: a check a reload adds opens its
// incident but sends nothing during the quiet; once the quiet is over, the
// release sweep announces the incident still open. Checks of the first
// apply are not quieted.
func TestConfigQuietHoldsThenReleases(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	first := newTarget(t, http.StatusInternalServerError)
	added := newTarget(t, http.StatusInternalServerError)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()
	require.NoError(t, s.reloadMutes(ctx))

	rev1 := loadConfig(t, configYAML([]string{checkYAML("first", first.URL)}, "http://127.0.0.1:1", catchAll))
	rev2 := loadConfig(t, configYAML([]string{checkYAML("first", first.URL), checkYAML("added", added.URL)}, "http://127.0.0.1:1", catchAll))
	require.NoError(t, s.Apply(ctx, rev1, "rev1"))
	require.Eventually(t, func() bool { return len(outboxEvents(t, st, "first", alert.EventOpened)) == 1 }, waitFor, tick,
		"the first apply quiets nothing")

	require.NoError(t, s.Apply(ctx, rev2, "rev2"))
	until, quiet := configQuietUntil(s.runtime(), "added", time.Now())
	require.True(t, quiet)
	require.WithinDuration(t, time.Now().Add(config.DefaultConfigQuiet), until, 5*time.Second)
	_, quiet = configQuietUntil(s.runtime(), "first", time.Now())
	require.False(t, quiet, "an unchanged check is not quieted")

	require.Eventually(t, func() bool { _, open := openIncidentMessage(t, st, "added"); return open }, waitFor, tick)
	time.Sleep(settle)
	require.Empty(t, outboxEvents(t, st, "added", alert.EventOpened), "held during the quiet")

	// The quiet ends: the release sweep sends the held opened alert once.
	s.runtime().ChangedAt["added"] = time.Now().Add(-2 * config.DefaultConfigQuiet)
	s.releaseHeld(ctx, time.Now())
	require.Len(t, outboxEvents(t, st, "added", alert.EventOpened), 1)
	s.releaseHeld(ctx, time.Now())
	require.Len(t, outboxEvents(t, st, "added", alert.EventOpened), 1, "announced once")
}
