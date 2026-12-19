package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestDailyDigestLoadAndValidate(t *testing.T) {
	okCh := "channels:\n  - name: slack-ops\n    type: slack\n    webhook_url: https://hooks.example/1\n" +
		"alert_rules:\n  - name: all\n    match: {}\n    channels: [slack-ops]\n"

	// Absent is off.
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": okCh}))
	require.NoError(t, err)
	require.Nil(t, cfg.DailyDigest)
	require.False(t, cfg.DailyDigest.On())
	_, err = Validate(cfg, ValidateOptions{})
	require.NoError(t, err)

	// Valid enabled digest (enabled defaults to true when omitted).
	cfg, err = LoadDir(writeDir(t, map[string]string{
		"a.yaml": okCh + "daily_digest:\n  at: \"09:00\"\n  timezone: America/Los_Angeles\n  channels: [slack-ops]\n",
	}))
	require.NoError(t, err)
	require.NotNil(t, cfg.DailyDigest)
	require.True(t, cfg.DailyDigest.On())
	require.Equal(t, "a.yaml", cfg.DailyDigest.File)
	require.Equal(t, "America/Los_Angeles", cfg.DailyDigest.ZoneName())
	_, err = Validate(cfg, ValidateOptions{})
	require.NoError(t, err)

	// Disabled allows omitting at and channels.
	cfg, err = LoadDir(writeDir(t, map[string]string{
		"a.yaml": okCh + "daily_digest:\n  enabled: false\n",
	}))
	require.NoError(t, err)
	require.False(t, cfg.DailyDigest.On())
	_, err = Validate(cfg, ValidateOptions{})
	require.NoError(t, err)

	// Unknown key is rejected strictly.
	_, err = LoadDir(writeDir(t, map[string]string{
		"a.yaml": okCh + "daily_digest:\n  at: \"09:00\"\n  bogus: 1\n",
	}))
	require.ErrorContains(t, err, "bogus")

	// Defining daily_digest in two files fails.
	_, err = LoadDir(writeDir(t, map[string]string{
		"a.yaml": "daily_digest:\n  at: \"09:00\"\n  channels: [c]\n",
		"b.yaml": "daily_digest:\n  at: \"10:00\"\n  channels: [c]\n",
	}))
	require.ErrorContains(t, err, "daily_digest defined in both a.yaml and b.yaml")
}

func TestDailyDigestValidateErrors(t *testing.T) {
	ch := []Channel{{Name: "slack-ops", Type: "slack", WebhookURL: "https://hooks.example/1"}}
	rules := []AlertRule{{Name: "all", Channels: []string{"slack-ops"}}}

	cases := []struct {
		name string
		dd   *DailyDigest
		opts ValidateOptions
		want string
	}{
		{
			name: "missing at and channels when enabled",
			dd:   &DailyDigest{},
			want: "at is required",
		},
		{
			name: "missing channels",
			dd:   &DailyDigest{At: "09:00"},
			want: "at least one channel is required",
		},
		{
			name: "bad time",
			dd:   &DailyDigest{At: "25:00", Channels: StringList{"slack-ops"}},
			want: "must be HH:MM (24h)",
		},
		{
			name: "unknown timezone",
			dd:   &DailyDigest{At: "09:00", Timezone: "Mars/Olympus", Channels: StringList{"slack-ops"}},
			want: `unknown time zone "Mars/Olympus"`,
		},
		{
			name: "Local timezone forbidden",
			dd:   &DailyDigest{At: "09:00", Timezone: "Local", Channels: StringList{"slack-ops"}},
			want: `unknown time zone "Local"`,
		},
		{
			name: "duplicate channel",
			dd:   &DailyDigest{At: "09:00", Channels: StringList{"slack-ops", "slack-ops"}},
			want: `duplicate channel "slack-ops"`,
		},
		{
			name: "unknown channel",
			dd:   &DailyDigest{At: "09:00", Channels: StringList{"missing"}},
			want: `unknown channel "missing"`,
		},
		{
			name: "bad time rejected even when disabled",
			dd:   &DailyDigest{Enabled: new(false), At: "9:00"},
			want: "must be HH:MM (24h)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Validate(&Config{Channels: ch, AlertRules: rules, DailyDigest: tc.dd}, tc.opts)
			require.ErrorContains(t, err, tc.want)
		})
	}

	// SkipRefs skips channel reference checks.
	_, err := Validate(&Config{
		DailyDigest: &DailyDigest{At: "09:00", Channels: StringList{"missing"}},
	}, ValidateOptions{SkipRefs: true})
	require.NoError(t, err)
}

func TestDailyDigestMergeClones(t *testing.T) {
	git := &Config{
		DailyDigest: &DailyDigest{
			Enabled:  new(true),
			At:       "08:30",
			Timezone: "Europe/Warsaw",
			Channels: StringList{"c1"},
			File:     "alerting.yaml",
		},
	}
	merged, _ := Merge(git, &Config{})
	require.NotNil(t, merged.DailyDigest)
	require.Equal(t, "08:30", merged.DailyDigest.At)
	merged.DailyDigest.Channels[0] = "changed"
	*merged.DailyDigest.Enabled = false
	require.Equal(t, "c1", git.DailyDigest.Channels[0])
	require.True(t, *git.DailyDigest.Enabled)
}

func TestDailyDigestScheduleAndDST(t *testing.T) {
	loc, err := time.LoadLocation("America/Los_Angeles")
	require.NoError(t, err)

	dd := &DailyDigest{At: "09:00", Timezone: "America/Los_Angeles", Channels: StringList{"c"}}

	// Before scheduled time -> not due, Next is today 09:00.
	now := time.Date(2026, 12, 19, 8, 59, 0, 0, loc)
	_, _, ok := dd.DueSlot(now, time.Hour)
	require.False(t, ok)
	next, ok := dd.Next(now)
	require.True(t, ok)
	require.True(t, next.Equal(time.Date(2026, 12, 19, 9, 0, 0, 0, loc)))

	// At and within grace -> due for 2026-12-19.
	now = time.Date(2026, 12, 19, 9, 5, 0, 0, loc)
	date, sched, ok := dd.DueSlot(now, time.Hour)
	require.True(t, ok)
	require.Equal(t, "2026-12-19", date)
	require.True(t, sched.Equal(time.Date(2026, 12, 19, 9, 0, 0, 0, loc)))

	// Past grace -> not due, waits for tomorrow.
	now = time.Date(2026, 12, 19, 10, 5, 0, 0, loc)
	_, _, ok = dd.DueSlot(now, time.Hour)
	require.False(t, ok)
	next, ok = dd.Next(now)
	require.True(t, ok)
	require.True(t, next.Equal(time.Date(2026, 12, 20, 9, 0, 0, 0, loc)))

	// Crossing midnight after a late-night schedule within grace hits yesterday's date.
	late := &DailyDigest{At: "23:55", Timezone: "UTC", Channels: StringList{"c"}}
	now = time.Date(2026, 12, 20, 0, 5, 0, 0, time.UTC)
	date, sched, ok = late.DueSlot(now, time.Hour)
	require.True(t, ok)
	require.Equal(t, "2026-12-19", date)
	require.True(t, sched.Equal(time.Date(2026, 12, 19, 23, 55, 0, 0, time.UTC)))

	// DST fall-back day (2026-11-01): 09:00 is in PST (-08:00), 25h after 09:00 PDT.
	now = time.Date(2026, 11, 1, 9, 0, 0, 0, loc)
	date, sched, ok = dd.DueSlot(now, time.Hour)
	require.True(t, ok)
	require.Equal(t, "2026-11-01", date)
	_, off := sched.Zone()
	require.Equal(t, -8*3600, off)

	// Disabled digest never returns a due slot or next run.
	offDD := &DailyDigest{Enabled: new(false), At: "09:00", Channels: StringList{"c"}}
	_, _, ok = offDD.DueSlot(now, time.Hour)
	require.False(t, ok)
	_, ok = offDD.Next(now)
	require.False(t, ok)
}
