package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSourcesLoadAndValidate(t *testing.T) {
	const good = `sources:
  - name: telegraf
    type: push
    env: prod
    token: ${secret:telegraf_token}
    hosts: ["db-*"]
    tags: { team: data }
    cpu: { warn_pct: 70, crit_pct: 80 }
    disk: { warn_pct: 75 }
  - name: prom
    type: prometheus
    env: prod
    url: https://prometheus.example:9090
    headers: { Authorization: "Bearer ${secret:prom}" }
    interval: 30s
    queries: { cpu: 'up' }
  - name: influx
    type: influxdb
    env: staging
    url: http://influx.example:8086
    database: telegraf
`
	cfg, _, _, err := LoadBytes([]byte(good), "a.yaml")
	require.NoError(t, err)
	require.Len(t, cfg.Sources, 3)
	require.Equal(t, "a.yaml", cfg.Sources[0].File)
	_, err = validateYAML(t, good, ValidateOptions{})
	require.NoError(t, err)

	s := cfg.Sources[0]
	require.False(t, s.Pull())
	require.True(t, cfg.Sources[1].Pull())
	require.Equal(t, "critical", s.CheckSeverity())
	require.Equal(t, DefaultSourceStale, s.Stale())
	require.Equal(t, DefaultSourceForget, s.Forget())
	require.Equal(t, 30*time.Second, cfg.Sources[1].PollInterval())
	require.True(t, s.AcceptsHost("db-01"))
	require.False(t, s.AcceptsHost("web-01"))
	require.True(t, cfg.Sources[1].AcceptsHost("anything"))
	require.Equal(t, HostThresholds{WarnPct: 70, CritPct: 80, Window: 5 * time.Minute, PressureWarnPct: 40},
		s.HostThresholds(Discovery{}, "cpu"))
	require.Equal(t, DiskThresholds{WarnPct: 75, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}, s.DiskThresholds(Discovery{}))

	merged, _ := Merge(cfg, &Config{})
	require.Equal(t, cfg.Sources, merged.Sources)
	merged.Sources[0].Hosts[0] = "changed"
	require.Equal(t, "db-*", cfg.Sources[0].Hosts[0], "Merge copies")
}

func TestSourcesUnknownKey(t *testing.T) {
	_, _, _, err := LoadBytes([]byte("sources:\n  - name: a\n    type: push\n    nope: 1\n"), "a.yaml")
	require.ErrorContains(t, err, "nope")
}

func TestSourcesProblems(t *testing.T) {
	for body, want := range map[string]string{
		"sources:\n  - name: Bad Name\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n":                                                                     "name must match",
		"sources:\n  - name: a\n    type: zabbix\n    env: prod\n":                                                                                                         "type must be one of push, prometheus, influxdb",
		"sources:\n  - name: a\n    type: push\n    token: 0123456789abcdefgh\n":                                                                                           "env is required",
		"sources:\n  - name: a\n    type: push\n    env: prod\n":                                                                                                           "needs a token",
		"sources:\n  - name: a\n    type: push\n    env: prod\n    token: short\n":                                                                                         "at least 16 characters",
		"sources:\n  - name: a\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n    url: http://x\n":                                                         "url: not used by a push source",
		"sources:\n  - name: a\n    type: prometheus\n    env: prod\n    url: ftp://x\n":                                                                                   "url must be an http or https URL",
		"sources:\n  - name: a\n    type: prometheus\n    env: prod\n    url: https://u:p@x\n":                                                                             "put credentials in headers",
		"sources:\n  - name: a\n    type: prometheus\n    env: prod\n    url: https://x\n    interval: 1s\n":                                                               "interval must be between 10s and 1h0m0s",
		"sources:\n  - name: a\n    type: influxdb\n    env: prod\n    url: https://x\n":                                                                                   "needs a database",
		"sources:\n  - name: a\n    type: prometheus\n    env: prod\n    url: https://x\n    queries: { load: x }\n":                                                       `unknown metric "load"`,
		"sources:\n  - name: a\n    type: prometheus\n    env: prod\n    url: https://x\n    token: 0123456789abcdefgh\n":                                                  "only a push source has a token",
		"sources:\n  - name: a\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n    stale_after: 2h\n    forget_after: 1h\n":                                 "forget_after must be longer than stale_after",
		"sources:\n  - name: a\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n    tags: { host: x }\n":                                                     `tag "host" is reserved`,
		"sources:\n  - name: a\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n    cpu: { warn_pct: 99, crit_pct: 90 }\n":                                   "warn_pct",
		"sources:\n  - name: a\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n  - name: a\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n": "duplicate name",
	} {
		_, err := validateYAML(t, body, ValidateOptions{})
		require.ErrorContains(t, err, want, body)
	}
}

func TestSourcesInterpolate(t *testing.T) {
	cfg := &Config{Sources: []Source{{Name: "a", Type: SourcePush, Token: "${secret:tok}",
		Headers: map[string]string{"X": "${secret:h}"}}}}
	out, values, err := InterpolateCentral(cfg, mapResolver{"tok": "token-value-0123456", "h": "header-value"})
	require.NoError(t, err)
	require.Equal(t, "token-value-0123456", out.Sources[0].Token)
	require.Equal(t, "header-value", out.Sources[0].Headers["X"])
	require.ElementsMatch(t, []string{"token-value-0123456", "header-value"}, values, "scrubbed from logs and alerts")
	require.Equal(t, "${secret:tok}", cfg.Sources[0].Token, "the raw config is untouched")

	_, _, err = InterpolateCentral(cfg, mapResolver{})
	require.ErrorContains(t, err, `source "a"`)
}
