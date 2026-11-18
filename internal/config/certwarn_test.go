package config

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEffectiveCertWarnDays(t *testing.T) {
	require.Equal(t, 5, DefaultCertWarnDays)

	prod := Check{Name: "api-1", Type: "http", Env: "prod"}
	require.Equal(t, 5, Effective(Defaults{}, prod).CertWarnDays)

	d := Defaults{SettingsPatch: SettingsPatch{CertWarnDays: new(7)}}
	require.Equal(t, 7, Effective(d, prod).CertWarnDays)
	require.Equal(t, 7, Effective(d, Check{Type: "tcp", Env: "prod"}).CertWarnDays)

	d.ByType = map[string]SettingsPatch{"http": {CertWarnDays: new(9)}}
	require.Equal(t, 9, Effective(d, prod).CertWarnDays)
	require.Equal(t, 7, Effective(d, Check{Type: "cert", Env: "prod"}).CertWarnDays)

	d.Overrides = []Override{{Match: Match{Env: StringList{"prod"}}, SettingsPatch: SettingsPatch{CertWarnDays: new(14)}}}
	require.Equal(t, 14, Effective(d, prod).CertWarnDays)
	require.Equal(t, 9, Effective(d, Check{Type: "http", Env: "staging"}).CertWarnDays)

	d.Overrides = append(d.Overrides, Override{Match: Match{Check: StringList{"api-*"}}, SettingsPatch: SettingsPatch{CertWarnDays: new(30)}})
	require.Equal(t, 30, Effective(d, prod).CertWarnDays, "the later override wins")

	own := prod
	own.Cert = &CertOpts{WarnDays: new(3)}
	require.Equal(t, 3, Effective(d, own).CertWarnDays, "the check's own cert.warn_days wins")

	empty := prod
	empty.Cert = &CertOpts{}
	require.Equal(t, 30, Effective(d, empty).CertWarnDays, "cert: {} inherits the levels")

	bad := prod
	bad.Cert = &CertOpts{WarnDays: new(-2)}
	require.Equal(t, 5, Effective(Defaults{SettingsPatch: SettingsPatch{CertWarnDays: new(0)}}, bad).CertWarnDays,
		"unvalidated non-positive values are ignored")

	agent := Defaults{ByType: map[string]SettingsPatch{"agent-http": {CertWarnDays: new(10)}}}
	require.Equal(t, 10, Effective(agent, Check{Type: "agent-http"}).CertWarnDays)
}
