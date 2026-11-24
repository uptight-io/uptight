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

func TestTargetedSources(t *testing.T) {
	const good = `sources:
  - name: switches
    type: snmp
    env: prod
    community: ${secret:snmp_community}
    targets:
      - core-sw-1.example.com
      - { name: nas-01, address: "10.0.0.20:1161" }
  - name: legacy
    type: ssh
    env: prod
    user: uptight
    private_key: ${secret:uptight_ssh_key}
    known_hosts: /etc/uptight/known_hosts
    targets: [old-db.example.com:2222]
  - name: netdata
    type: netdata
    env: prod
    targets: [{ name: web-01, address: "http://web-01:19999" }]
  - name: glances
    type: glances
    env: prod
    interval: 30s
    targets: ["http://pi.local:61208"]
`
	cfg, _, _, err := LoadBytes([]byte(good), "a.yaml")
	require.NoError(t, err)
	_, err = validateYAML(t, good, ValidateOptions{})
	require.NoError(t, err)
	sw := cfg.Sources[0]
	require.True(t, sw.Pull())
	require.True(t, sw.Targeted())
	require.Equal(t, "core-sw-1.example.com", sw.Targets[0].TargetName())
	require.Equal(t, "nas-01", sw.Targets[1].TargetName())
	require.Equal(t, "old-db.example.com", cfg.Sources[1].Targets[0].TargetName())
	require.Equal(t, "pi.local", cfg.Sources[3].Targets[0].TargetName())
	require.False(t, Source{Type: SourcePrometheus}.Targeted())

	for body, want := range map[string]string{
		"sources:\n  - name: a\n    type: snmp\n    env: prod\n    community: c\n":                                      "list at least one target",
		"sources:\n  - name: a\n    type: snmp\n    env: prod\n    targets: [x]\n":                                      "needs a community",
		"sources:\n  - name: a\n    type: snmp\n    env: prod\n    community: c\n    targets: [x, X]\n":                 `host "X" listed twice`,
		"sources:\n  - name: a\n    type: snmp\n    env: prod\n    community: c\n    targets: [\"http://x\"]\n":         "not a URL",
		"sources:\n  - name: a\n    type: snmp\n    env: prod\n    community: c\n    url: http://x\n    targets: [x]\n": "url: not used by a snmp source",
		"sources:\n  - name: a\n    type: ssh\n    env: prod\n    targets: [x]\n":                                       "needs a user",
		"sources:\n  - name: a\n    type: ssh\n    env: prod\n    user: u\n    private_key: k\n    targets: [x]\n":      "known_hosts file",
		"sources:\n  - name: a\n    type: netdata\n    env: prod\n    targets: [x]\n":                                   "http or https URL",
		"sources:\n  - name: a\n    type: glances\n    env: prod\n    user: u\n    targets: [\"http://x\"]\n":           "only an ssh source has user",
		"sources:\n  - name: a\n    type: netdata\n    env: prod\n    community: c\n    targets: [\"http://x\"]\n":      "only an snmp source has a community",
		"sources:\n  - name: a\n    type: prometheus\n    env: prod\n    url: http://x\n    targets: [x]\n":             "has a url, not targets",
		"sources:\n  - name: a\n    type: push\n    env: prod\n    token: 0123456789abcdefgh\n    targets: [x]\n":       "are for the snmp and ssh sources",
	} {
		_, err := validateYAML(t, body, ValidateOptions{})
		require.ErrorContains(t, err, want, body)
	}
}
