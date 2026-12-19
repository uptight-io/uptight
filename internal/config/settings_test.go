package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestEffectiveOrder(t *testing.T) {
	two, five, nine, one := 2, 5, 9, 1
	d := Defaults{
		SettingsPatch: SettingsPatch{FailThreshold: &two},
		ByType:        map[string]SettingsPatch{"ping": {FailThreshold: &five}},
		Overrides:     []Override{{Match: Match{Env: StringList{"prod"}}, SettingsPatch: SettingsPatch{FailThreshold: &nine}}},
	}
	require.Equal(t, 2, Effective(d, Check{Type: "http", Env: "dev"}).FailThreshold)
	require.Equal(t, 5, Effective(d, Check{Type: "ping", Env: "dev"}).FailThreshold)
	require.Equal(t, 9, Effective(d, Check{Type: "ping", Env: "prod"}).FailThreshold)
	require.Equal(t, 1, Effective(d, Check{Type: "ping", Env: "prod", SettingsPatch: SettingsPatch{FailThreshold: &one}}).FailThreshold)
	z := Effective(Defaults{}, Check{})
	require.Equal(t, Settings{Interval: 60 * time.Second, Timeout: 10 * time.Second, FailThreshold: 2, RecoveryThreshold: 2, MaxRedirects: 10, CertWarnDays: DefaultCertWarnDays,
		Intermittent: Intermittent{Failures: 3, Of: 10}, ConfigQuiet: DefaultConfigQuiet}, z)
}

func TestEffectiveDurationsAndMaxRedirects(t *testing.T) {
	zero := 0
	d := Defaults{SettingsPatch: SettingsPatch{
		Interval: &Duration{30 * time.Second}, Timeout: &Duration{5 * time.Second},
	}}
	s := Effective(d, Check{MaxRedirects: &zero})
	require.Equal(t, 30*time.Second, s.Interval)
	require.Equal(t, 5*time.Second, s.Timeout)
	require.Equal(t, 0, s.MaxRedirects)
}

func TestMatchesCheck(t *testing.T) {
	c := Check{Name: "portal-orders", Type: "http-flow", Env: "prod", Severity: "critical", Tags: map[string]string{"team": "web"}}
	for _, tc := range []struct {
		name string
		m    Match
		want bool
	}{
		{"empty", Match{}, true},
		{"env hit", Match{Env: StringList{"dev", "prod"}}, true},
		{"env miss", Match{Env: StringList{"dev"}}, false},
		{"severity miss", Match{Severity: StringList{"info"}}, false},
		{"type hit", Match{Type: StringList{"http-flow"}}, true},
		{"type miss", Match{Type: StringList{"http"}}, false},
		{"glob hit", Match{Check: StringList{"x", "portal-*"}}, true},
		{"glob miss", Match{Check: StringList{"www-*"}}, false},
		{"tag hit", Match{Tags: map[string]StringList{"team": {"web", "db"}}}, true},
		{"tag wrong value", Match{Tags: map[string]StringList{"team": {"db"}}}, false},
		{"tag missing key", Match{Tags: map[string]StringList{"owner": {"web"}}}, false},
		{"level ignored", Match{Level: StringList{"down"}}, true},
		{"all must hold", Match{Env: StringList{"prod"}, Severity: StringList{"info"}}, false},
	} {
		require.Equal(t, tc.want, tc.m.MatchesCheck(c), tc.name)
	}
}

func TestEffectiveConfigQuiet(t *testing.T) {
	d5 := func(d time.Duration) *Duration { return &Duration{d} }
	c := Check{Name: "api", Type: "http", Env: "prod"}
	require.Equal(t, DefaultConfigQuiet, Effective(Defaults{}, c).ConfigQuiet)

	d := Defaults{SettingsPatch: SettingsPatch{ConfigQuiet: d5(time.Minute)},
		ByType: map[string]SettingsPatch{"http": {ConfigQuiet: d5(2 * time.Minute)}}}
	require.Equal(t, 2*time.Minute, Effective(d, c).ConfigQuiet)
	require.Equal(t, time.Minute, Effective(d, Check{Type: "tcp"}).ConfigQuiet)

	own := c
	own.ConfigQuiet = d5(0)
	require.Equal(t, time.Duration(0), Effective(d, own).ConfigQuiet, "0s turns the quiet off")

	own.ConfigQuiet = d5(2 * MaxConfigQuiet)
	require.Equal(t, 2*time.Minute, Effective(d, own).ConfigQuiet, "out of range values are ignored")
}

func TestValidateConfigQuiet(t *testing.T) {
	const head = "checks:\n  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x.example\n"
	_, err := validateYAML(t, "defaults:\n  config_quiet: 10m\n"+head+"    config_quiet: 0s\n", ValidateOptions{})
	require.NoError(t, err)

	_, err = validateYAML(t, head+"    config_quiet: 2h\n", ValidateOptions{})
	require.ErrorContains(t, err, "config_quiet must be between 0s and 1h0m0s")
	_, err = validateYAML(t, "defaults:\n  config_quiet: -1m\n"+head, ValidateOptions{})
	require.ErrorContains(t, err, "config_quiet must be between")
}

func TestEffectiveRetryInterval(t *testing.T) {
	dur := func(d time.Duration) *Duration { return &Duration{d} }
	c := Check{Name: "api", Type: "http", Env: "prod"}
	require.Equal(t, time.Duration(0), Effective(Defaults{}, c).RetryInterval)

	d := Defaults{
		SettingsPatch: SettingsPatch{RetryInterval: dur(20 * time.Second)},
		ByType:        map[string]SettingsPatch{"http": {RetryInterval: dur(10 * time.Second)}},
		Overrides: []Override{{
			Match:         Match{Env: StringList{"prod"}},
			SettingsPatch: SettingsPatch{RetryInterval: dur(5 * time.Second)},
		}},
	}
	require.Equal(t, 5*time.Second, Effective(d, c).RetryInterval)
	require.Equal(t, 10*time.Second, Effective(d, Check{Type: "http", Env: "dev"}).RetryInterval)
	require.Equal(t, 20*time.Second, Effective(d, Check{Type: "tcp", Env: "dev"}).RetryInterval)

	own := c
	own.RetryInterval = dur(0)
	require.Equal(t, time.Duration(0), Effective(d, own).RetryInterval, "0s turns retry_interval off")
}
