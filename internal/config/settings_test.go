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
		Intermittent: Intermittent{Failures: 3, Of: 10}}, z)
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
