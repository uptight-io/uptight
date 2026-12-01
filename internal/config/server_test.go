package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// topLevelAuthRe finds a top-level auth: key.
var topLevelAuthRe = regexp.MustCompile(`(?m)^auth:`)

// writeServerYAML writes body as a server.yaml. A body without a top-level
// auth block gets auth.mode: header, so tests about other settings need no
// sign-in settings (a server.yaml without auth.mode runs native).
func writeServerYAML(t *testing.T, body string) string {
	t.Helper()
	if !topLevelAuthRe.MatchString(body) {
		if body != "" && !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		body += "auth:\n  mode: header\n"
	}
	return writeRawServerYAML(t, body)
}

// writeRawServerYAML writes body as a server.yaml, as it is.
func writeRawServerYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestLoadServerConfigDefaultsAndEnv(t *testing.T) {
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	p := writeServerYAML(t, "database_url: postgres://file\napi_token: filetoken\nconfig:\n  git:\n    url: https://example.com/r.git\n")
	c, err := LoadServerConfig(p)
	require.NoError(t, err)
	require.Equal(t, ":8090", c.Listen)
	require.Equal(t, "postgres://file", c.DatabaseURL)
	require.Equal(t, "filetoken", c.APIToken)
	require.Equal(t, 60*time.Second, c.Config.Poll.Duration)
	require.Equal(t, 720*time.Hour, c.Retention.Raw.Duration)
	require.Equal(t, 9600*time.Hour, c.Retention.Hourly.Duration)
	require.Equal(t, 256, c.Concurrency)
	require.NotNil(t, c.Config.Git)
	require.Equal(t, "main", c.Config.Git.Branch)
	require.Equal(t, "/var/lib/uptight/config", c.Config.Git.WorkDir)

	t.Setenv("UPTIGHT_DATABASE_URL", "postgres://env")
	t.Setenv("UPTIGHT_API_TOKEN", "envtoken")
	c, err = LoadServerConfig(p)
	require.NoError(t, err)
	require.Equal(t, "postgres://env", c.DatabaseURL)
	require.Equal(t, "envtoken", c.APIToken)
}

func TestLoadServerConfigErrors(t *testing.T) {
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	cases := map[string]struct{ body, err string }{
		"no db":        {"api_token: t\nconfig:\n  dir: /x\n", "database_url is required"},
		"no token":     {"database_url: d\nconfig:\n  dir: /x\n", "api_token is required"},
		"no src":       {"database_url: d\napi_token: t\n", "config: exactly one of dir or git is required"},
		"both":         {"database_url: d\napi_token: t\nconfig:\n  dir: /x\n  git:\n    url: u\n", "config: exactly one of dir or git is required"},
		"unknown":      {"database_url: d\napi_token: t\nbogus: 1\nconfig:\n  dir: /x\n", "bogus"},
		"raw < 24h":    {"database_url: d\napi_token: t\nconfig:\n  dir: /x\nretention:\n  raw: 23h\n", "retention.raw must be >= 24h"},
		"hourly < raw": {"database_url: d\napi_token: t\nconfig:\n  dir: /x\nretention:\n  raw: 48h\n  hourly: 24h\n", "retention.hourly must be >= retention.raw"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadServerConfig(writeServerYAML(t, tc.body))
			require.ErrorContains(t, err, tc.err)
		})
	}
}

const agentsBase = "database_url: d\napi_token: t\nconfig:\n  dir: /x\n"

func TestLoadServerConfigAgentsDefaults(t *testing.T) {
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase))
	require.NoError(t, err)
	require.Empty(t, c.Agents.EnrollmentTokens)
	require.Equal(t, 15*time.Second, c.Agents.PushInterval.Duration)
	require.Equal(t, 45*time.Second, c.Agents.SilentAfter.Duration)
	require.Equal(t, 5*time.Minute, c.Agents.LateResultAge.Duration)
}

func TestLoadServerConfigAgentsParsed(t *testing.T) {
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	body := agentsBase + "agents:\n  push_interval: 10s\n  silent_after: 30s\n  late_result_age: 2m\n  enrollment_tokens:\n    - name: prod\n      token: 0123456789abcdef\n      tags: {env: prod}\n"
	c, err := LoadServerConfig(writeServerYAML(t, body))
	require.NoError(t, err)
	require.Equal(t, 10*time.Second, c.Agents.PushInterval.Duration)
	require.Equal(t, 30*time.Second, c.Agents.SilentAfter.Duration)
	require.Equal(t, 2*time.Minute, c.Agents.LateResultAge.Duration)
	require.Equal(t, []EnrollmentToken{{Name: "prod", Token: "0123456789abcdef", Tags: map[string]string{"env": "prod"}}}, c.Agents.EnrollmentTokens)
}

func TestLoadServerConfigAgentsErrors(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	cases := map[string]struct{ body, err string }{
		"silent too small": {"agents:\n  push_interval: 20s\n  silent_after: 30s\n", "agents.silent_after must be >= 2 x push_interval"},
		"empty token":      {"agents:\n  enrollment_tokens:\n    - name: a\n      token: 0123456789abcdef\n    - name: b\n      token: \"\"\n", "agents.enrollment_tokens[1].token is required"},
		"short token":      {"agents:\n  enrollment_tokens:\n    - name: a\n      token: short\n", "agents.enrollment_tokens[0].token must be at least 16 characters"},
		"duplicate":        {"agents:\n  enrollment_tokens:\n    - name: a\n      token: 0123456789abcdef\n    - name: b\n      token: 0123456789abcdef\n", "agents.enrollment_tokens: duplicate token"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadServerConfig(writeServerYAML(t, agentsBase+tc.body))
			require.ErrorContains(t, err, tc.err)
		})
	}
}

func TestLoadServerConfigEnrollmentTokenEnv(t *testing.T) {
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "envtoken-0123456789")
	body := agentsBase + "agents:\n  enrollment_tokens:\n    - name: prod\n      token: 0123456789abcdef\n"
	c, err := LoadServerConfig(writeServerYAML(t, body))
	require.NoError(t, err)
	require.Len(t, c.Agents.EnrollmentTokens, 2)
	require.Equal(t, EnrollmentToken{Name: "env", Token: "envtoken-0123456789"}, c.Agents.EnrollmentTokens[1])

	c, err = LoadServerConfig(writeServerYAML(t, agentsBase))
	require.NoError(t, err)
	require.Equal(t, []EnrollmentToken{{Name: "env", Token: "envtoken-0123456789"}}, c.Agents.EnrollmentTokens)
}

// F38 (ledger T3): errors about the env token name it, not an index the
// operator cannot find in server.yaml.
func TestLoadServerConfigEnrollmentTokenEnvErrors(t *testing.T) {
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "0123456789abcdef")
	body := agentsBase + "agents:\n  enrollment_tokens:\n    - name: prod\n      token: 0123456789abcdef\n"
	_, err := LoadServerConfig(writeServerYAML(t, body))
	require.EqualError(t, err, "agents.enrollment_tokens: env token (UPTIGHT_ENROLLMENT_TOKEN) duplicates another token")

	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "short")
	_, err = LoadServerConfig(writeServerYAML(t, agentsBase))
	require.EqualError(t, err, "agents.enrollment_tokens: env token (UPTIGHT_ENROLLMENT_TOKEN) must be at least 16 characters")
}

func clearHAEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"UPTIGHT_DATABASE_URL", "UPTIGHT_API_TOKEN", "UPTIGHT_ENROLLMENT_TOKEN", "UPTIGHT_MCP_TOKEN", "UPTIGHT_NODE_ID", "UPTIGHT_ADVERTISE_URL", "UPTIGHT_DEADMAN_URL"} {
		t.Setenv(k, "")
	}
}

func TestLoadServerConfigHADefaults(t *testing.T) {
	clearHAEnv(t)
	host, err := os.Hostname()
	require.NoError(t, err)
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase+"listen: \":9090\"\n"))
	require.NoError(t, err)
	require.Equal(t, host, c.HA.NodeID)
	require.Equal(t, "http://"+host+":9090", c.HA.AdvertiseURL)
	require.Equal(t, 10*time.Second, c.HA.LeaseTTL.Duration)
	require.Equal(t, 2*time.Second, c.HA.RenewEvery.Duration)
	require.Equal(t, "", c.Deadman.URL)
	require.Equal(t, "GET", c.Deadman.Method)
	require.Equal(t, time.Minute, c.Deadman.Interval.Duration)
	require.Equal(t, 10*time.Second, c.Deadman.Timeout.Duration)
}

func TestLoadServerConfigHAEnv(t *testing.T) {
	clearHAEnv(t)
	t.Setenv("UPTIGHT_NODE_ID", "n2")
	t.Setenv("UPTIGHT_ADVERTISE_URL", "http://10.0.0.2:8080")
	t.Setenv("UPTIGHT_DEADMAN_URL", "https://hc.example/abc")
	body := agentsBase + "ha:\n  node_id: n1\n  advertise_url: http://10.0.0.1:8080\ndeadman:\n  url: https://hc.example/file\n"
	c, err := LoadServerConfig(writeServerYAML(t, body))
	require.NoError(t, err)
	require.Equal(t, "n2", c.HA.NodeID)
	require.Equal(t, "http://10.0.0.2:8080", c.HA.AdvertiseURL)
	require.Equal(t, "https://hc.example/abc", c.Deadman.URL)
}

func TestLoadServerConfigHAValidation(t *testing.T) {
	clearHAEnv(t)
	cases := map[string]struct{ body, err string }{
		"lease ttl":        {"ha: {lease_ttl: 31s}\n", "ha.lease_ttl must be <= 30s"},
		"renew":            {"ha: {renew_every: 4s}\n", "ha.renew_every x 3 must be <= ha.lease_ttl"},
		"advertise":        {"ha: {advertise_url: ftp://x}\n", "ha.advertise_url must be an http(s) URL"},
		"node id":          {"ha: {node_id: \"a/b\"}\n", "ha.node_id must be 1-64 characters of letters, digits, '.', '_' or '-'"},
		"deadman url":      {"deadman: {url: x}\n", "deadman.url must be an http(s) URL"},
		"method":           {"deadman: {url: \"https://h/x\", method: PUT}\n", "deadman.method must be GET, HEAD or POST"},
		"interval":         {"deadman: {url: \"https://h/x\", interval: 5s}\n", "deadman.interval must be >= 10s"},
		"timeout":          {"deadman: {url: \"https://h/x\", interval: 10s, timeout: 10s}\n", "deadman.timeout must be < deadman.interval"},
		"node id long":     {"ha: {node_id: \"" + strings.Repeat("a", 65) + "\"}\n", "ha.node_id must be 1-64 characters of letters, digits, '.', '_' or '-'"},
		"advertise nohost": {"ha: {advertise_url: \"http://\"}\n", "ha.advertise_url must be an http(s) URL"},
		"lease ttl neg":    {"ha: {lease_ttl: -3s}\n", "ha.lease_ttl must be > 0"},
		"renew neg":        {"ha: {lease_ttl: 3s, renew_every: -1s}\n", "ha.renew_every must be > 0"},
		"timeout neg":      {"deadman: {url: \"https://h/x\", timeout: -1s}\n", "deadman.timeout must be > 0"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadServerConfig(writeServerYAML(t, agentsBase+tc.body))
			require.EqualError(t, err, tc.err)
		})
	}
}

func TestLoadServerConfigRejectsUnknownHAKey(t *testing.T) {
	clearHAEnv(t)
	_, err := LoadServerConfig(writeServerYAML(t, agentsBase+"ha: {nope: 1}\n"))
	require.ErrorContains(t, err, "field nope not found")
}

// clearMCPEnv clears every env override the MCP token checks compare with.
func clearMCPEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"UPTIGHT_DATABASE_URL", "UPTIGHT_API_TOKEN", "UPTIGHT_ENROLLMENT_TOKEN", "UPTIGHT_MCP_TOKEN"} {
		t.Setenv(k, "")
	}
}

const mcpTwoTokens = "mcp:\n  tokens:\n    - name: alice\n      token: 0123456789abcdef0123\n    - name: ci.bot-1\n      token: fedcba9876543210fedc\n"

func TestLoadServerConfigMCPTokens(t *testing.T) {
	clearMCPEnv(t)
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase))
	require.NoError(t, err)
	require.Empty(t, c.MCP.Tokens)
	require.False(t, c.MCP.Enabled())

	c, err = LoadServerConfig(writeServerYAML(t, agentsBase+mcpTwoTokens))
	require.NoError(t, err)
	require.Equal(t, []MCPToken{{"alice", "0123456789abcdef0123"}, {"ci.bot-1", "fedcba9876543210fedc"}}, c.MCP.Tokens)
	require.True(t, c.MCP.Enabled())
}

func TestLoadServerConfigMCPEnvToken(t *testing.T) {
	clearMCPEnv(t)
	t.Setenv("UPTIGHT_MCP_TOKEN", "env-mcp-token-0123456")
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase+mcpTwoTokens))
	require.NoError(t, err)
	require.Equal(t, []MCPToken{
		{"alice", "0123456789abcdef0123"},
		{"ci.bot-1", "fedcba9876543210fedc"},
		{Name: "env", Token: "env-mcp-token-0123456"},
	}, c.MCP.Tokens)
	require.True(t, c.MCP.Enabled())

	c, err = LoadServerConfig(writeServerYAML(t, agentsBase))
	require.NoError(t, err)
	require.Equal(t, []MCPToken{{"env", "env-mcp-token-0123456"}}, c.MCP.Tokens)
}

func mcpTokenBody(pairs ...string) string {
	b := "mcp:\n  tokens:\n"
	for i := 0; i+1 < len(pairs); i += 2 {
		b += "    - name: " + pairs[i] + "\n      token: " + pairs[i+1] + "\n"
	}
	return b
}

func TestLoadServerConfigMCPTokenErrors(t *testing.T) {
	const tok = "0123456789abcdef"
	enroll := "agents:\n  enrollment_tokens:\n    - name: prod\n      token: " + tok + "\n"
	cases := map[string]struct {
		body string
		env  map[string]string
		err  string
	}{
		"no name":        {body: agentsBase + mcpTokenBody(`""`, tok), err: "mcp.tokens[0].name is required"},
		"bad name":       {body: agentsBase + mcpTokenBody(`"a b"`, tok), err: "mcp.tokens[0].name must be 1-64 characters of letters, digits, '.', '_' or '-'"},
		"long name":      {body: agentsBase + mcpTokenBody(strings.Repeat("a", 65), tok), err: "mcp.tokens[0].name must be 1-64 characters of letters, digits, '.', '_' or '-'"},
		"dup name":       {body: agentsBase + mcpTokenBody("alice", tok, "alice", "fedcba9876543210"), err: `mcp.tokens[1].name "alice" is already used`},
		"no token":       {body: agentsBase + mcpTokenBody("alice", `""`), err: "mcp.tokens[0].token is required"},
		"short token":    {body: agentsBase + mcpTokenBody("alice", "short"), err: "mcp.tokens[0].token must be at least 16 characters"},
		"space in token": {body: agentsBase + mcpTokenBody("alice", `"0123456789 abcdef"`), err: "mcp.tokens[0].token must be printable ASCII with no spaces"},
		"non-ascii":      {body: agentsBase + mcpTokenBody("alice", `"0123456789abcdé"`), err: "mcp.tokens[0].token must be printable ASCII with no spaces"},
		"file api_token": {
			body: strings.Replace(agentsBase, "api_token: t\n", "api_token: "+tok+"\n", 1) + mcpTokenBody("alice", tok),
			err:  "mcp.tokens[0].token must differ from api_token",
		},
		"env api_token": {
			body: agentsBase + mcpTokenBody("alice", tok),
			env:  map[string]string{"UPTIGHT_API_TOKEN": tok},
			err:  "mcp.tokens[0].token must differ from api_token",
		},
		"file enrollment": {
			body: agentsBase + enroll + mcpTokenBody("alice", tok),
			err:  "mcp.tokens[0].token must differ from every agents.enrollment_tokens token",
		},
		"env enrollment": {
			body: agentsBase + mcpTokenBody("alice", tok),
			env:  map[string]string{"UPTIGHT_ENROLLMENT_TOKEN": tok},
			err:  "mcp.tokens[0].token must differ from every agents.enrollment_tokens token",
		},
		"dup token": {body: agentsBase + mcpTokenBody("alice", tok, "bob", tok), err: "mcp.tokens[1].token duplicates another MCP token"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			clearMCPEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := LoadServerConfig(writeServerYAML(t, tc.body))
			require.EqualError(t, err, tc.err)
		})
	}

	t.Run("unknown key", func(t *testing.T) {
		clearMCPEnv(t)
		_, err := LoadServerConfig(writeServerYAML(t, agentsBase+"mcp:\n  bogus: 1\n"))
		require.ErrorContains(t, err, "bogus")
	})
}

func TestLoadServerConfigMCPEnvTokenErrors(t *testing.T) {
	cases := map[string]struct {
		body, env, err string
	}{
		"short": {
			body: agentsBase,
			env:  "short",
			err:  "mcp.tokens: env token (UPTIGHT_MCP_TOKEN) must be at least 16 characters",
		},
		"api_token": {
			body: strings.Replace(agentsBase, "api_token: t\n", "api_token: t-0123456789abcdef\n", 1),
			env:  "t-0123456789abcdef",
			err:  "mcp.tokens: env token (UPTIGHT_MCP_TOKEN) must differ from api_token",
		},
		"enrollment": {
			body: agentsBase + "agents:\n  enrollment_tokens:\n    - name: prod\n      token: 0123456789abcdef\n",
			env:  "0123456789abcdef",
			err:  "mcp.tokens: env token (UPTIGHT_MCP_TOKEN) must differ from every agents.enrollment_tokens token",
		},
		"duplicate": {
			body: agentsBase + mcpTwoTokens,
			env:  "fedcba9876543210fedc",
			err:  "mcp.tokens: env token (UPTIGHT_MCP_TOKEN) duplicates another MCP token",
		},
		"name clash": {
			body: agentsBase + mcpTokenBody("env", "0123456789abcdef0123"),
			env:  "env-mcp-token-0123456",
			err:  `mcp.tokens: env token (UPTIGHT_MCP_TOKEN) is named "env", which server.yaml already uses`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			clearMCPEnv(t)
			t.Setenv("UPTIGHT_MCP_TOKEN", tc.env)
			_, err := LoadServerConfig(writeServerYAML(t, tc.body))
			require.EqualError(t, err, tc.err)
		})
	}
}

// clearMaintenanceEnv clears every env override the maintenance token checks
// compare with.
func clearMaintenanceEnv(t *testing.T) {
	t.Helper()
	clearMCPEnv(t)
	t.Setenv("UPTIGHT_MAINTENANCE_TOKEN", "")
}

func maintenanceTokenBody(pairs ...string) string {
	b := "maintenance:\n  tokens:\n"
	for i := 0; i+1 < len(pairs); i += 2 {
		b += "    - name: " + pairs[i] + "\n      token: " + pairs[i+1] + "\n"
	}
	return b
}

func TestLoadServerConfigMaintenanceTokens(t *testing.T) {
	clearMaintenanceEnv(t)
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase))
	require.NoError(t, err)
	require.Empty(t, c.Maintenance.Tokens)

	tok := strings.Repeat("j", MinMaintenanceTokenLen)
	c, err = LoadServerConfig(writeServerYAML(t, agentsBase+maintenanceTokenBody("jenkins", tok)))
	require.NoError(t, err)
	require.Equal(t, []MaintenanceToken{{Name: "jenkins", Token: tok}}, c.Maintenance.Tokens)
}

func TestLoadServerConfigMaintenanceEnvToken(t *testing.T) {
	clearMaintenanceEnv(t)
	env := strings.Repeat("e", 40)
	t.Setenv("UPTIGHT_MAINTENANCE_TOKEN", env)
	tok := strings.Repeat("j", 32)
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase+maintenanceTokenBody("jenkins", tok)))
	require.NoError(t, err)
	require.Equal(t, []MaintenanceToken{{"jenkins", tok}, {Name: "env", Token: env}}, c.Maintenance.Tokens)
}

func TestLoadServerConfigMaintenanceTokenErrors(t *testing.T) {
	tok := strings.Repeat("a", 32)
	tok2 := strings.Repeat("b", 32)
	enroll := "agents:\n  enrollment_tokens:\n    - name: prod\n      token: " + tok + "\n"
	cases := map[string]struct {
		body string
		env  map[string]string
		err  string
	}{
		"short token":    {body: agentsBase + maintenanceTokenBody("jenkins", tok[:31]), err: "maintenance.tokens[0].token must be at least 32 characters"},
		"space in token": {body: agentsBase + maintenanceTokenBody("jenkins", `"`+tok[:16]+" "+tok[:16]+`"`), err: "maintenance.tokens[0].token must be printable ASCII with no spaces"},
		"no token":       {body: agentsBase + maintenanceTokenBody("jenkins", `""`), err: "maintenance.tokens[0].token is required"},
		"api_token": {
			body: strings.Replace(agentsBase, "api_token: t\n", "api_token: "+tok+"\n", 1) + maintenanceTokenBody("jenkins", tok),
			err:  "maintenance.tokens[0].token must differ from api_token",
		},
		"enrollment": {
			body: agentsBase + enroll + maintenanceTokenBody("jenkins", tok),
			err:  "maintenance.tokens[0].token must differ from every agents.enrollment_tokens token",
		},
		"mcp": {
			body: agentsBase + mcpTokenBody("alice", tok) + maintenanceTokenBody("jenkins", tok),
			err:  "maintenance.tokens[0].token must differ from every mcp.tokens token",
		},
		"dup token": {
			body: agentsBase + maintenanceTokenBody("jenkins", tok, "deploy", tok),
			err:  "maintenance.tokens[1].token duplicates another maintenance token",
		},
		"no name":  {body: agentsBase + maintenanceTokenBody(`""`, tok), err: "maintenance.tokens[0].name is required"},
		"bad name": {body: agentsBase + maintenanceTokenBody(`"bad name"`, tok), err: "maintenance.tokens[0].name must be 1-64 characters of letters, digits, '.', '_' or '-'"},
		"dup name": {
			body: agentsBase + maintenanceTokenBody("jenkins", tok, "jenkins", tok2),
			err:  `maintenance.tokens[1].name "jenkins" is already used`,
		},
		"short env token": {
			body: agentsBase,
			env:  map[string]string{"UPTIGHT_MAINTENANCE_TOKEN": tok[:31]},
			err:  "maintenance.tokens: env token (UPTIGHT_MAINTENANCE_TOKEN) must be at least 32 characters",
		},
		"env name clash": {
			body: agentsBase + maintenanceTokenBody("env", tok),
			env:  map[string]string{"UPTIGHT_MAINTENANCE_TOKEN": tok2},
			err:  `maintenance.tokens: env token (UPTIGHT_MAINTENANCE_TOKEN) is named "env", which server.yaml already uses`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			clearMaintenanceEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := LoadServerConfig(writeServerYAML(t, tc.body))
			require.EqualError(t, err, tc.err)
		})
	}

	t.Run("unknown key", func(t *testing.T) {
		clearMaintenanceEnv(t)
		_, err := LoadServerConfig(writeServerYAML(t, agentsBase+"maintenance:\n  bogus: 1\n"))
		require.ErrorContains(t, err, "bogus")
	})
}

func TestVulnConfigDefaults(t *testing.T) {
	t.Setenv("UPTIGHT_NVD_API_KEY", "")
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	for name, body := range map[string]string{
		"no block":    agentsBase,
		"empty block": agentsBase + "vulnerabilities: {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, err := LoadServerConfig(writeServerYAML(t, body))
			require.NoError(t, err)
			v := c.Vulnerabilities
			require.True(t, v.On())
			require.Equal(t, 24*time.Hour, v.Refresh.Duration)
			require.Equal(t, VulnFeeds{Ubuntu: DefaultUbuntuFeed, NVD: DefaultNVDFeed, KEV: DefaultKEVFeed, EPSS: DefaultEPSSFeed}, v.Feeds)
			require.True(t, v.AnyFeed())
		})
	}
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase+`vulnerabilities:
  enabled: false
  refresh: 12h
  nvd_api_key: ${secret:nvd}
  feeds:
    kev: http://mirror.local/kev.json
  nixos:
    aliases: {openssl: ["openssl:openssl"]}
    ignore: [less]
`))
	require.NoError(t, err)
	v := c.Vulnerabilities
	require.False(t, v.On())
	require.Equal(t, 12*time.Hour, v.Refresh.Duration)
	require.Equal(t, "${secret:nvd}", v.NVDAPIKey)
	require.Equal(t, "http://mirror.local/kev.json", v.Feeds.KEV)
	require.Equal(t, DefaultUbuntuFeed, v.Feeds.Ubuntu)
	require.Equal(t, []string{"openssl:openssl"}, v.NixOS.Aliases["openssl"])
	require.Equal(t, []string{"less"}, v.NixOS.Ignore)

	// A literal ServerConfig (every test harness) has no feed URLs.
	var lit ServerConfig
	require.True(t, lit.Vulnerabilities.On())
	require.False(t, lit.Vulnerabilities.AnyFeed())
	require.Equal(t, VulnFeeds{}, lit.Vulnerabilities.Feeds)
}

func TestVulnConfigErrors(t *testing.T) {
	t.Setenv("UPTIGHT_NVD_API_KEY", "")
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	cases := map[string]struct{ body, err string }{
		"refresh":   {"vulnerabilities:\n  refresh: 30m\n", "vulnerabilities.refresh must be >= 1h"},
		"ubuntu":    {"vulnerabilities:\n  feeds:\n    ubuntu: ftp://x/all.zip\n", "vulnerabilities.feeds.ubuntu must be an http(s) URL"},
		"kev":       {"vulnerabilities:\n  feeds:\n    kev: kev.json\n", "vulnerabilities.feeds.kev must be an http(s) URL"},
		"epss":      {"vulnerabilities:\n  feeds:\n    epss: //x\n", "vulnerabilities.feeds.epss must be an http(s) URL"},
		"nvd url":   {"vulnerabilities:\n  feeds:\n    nvd: file:///x/\n", "vulnerabilities.feeds.nvd must be an http(s) URL"},
		"nvd slash": {"vulnerabilities:\n  feeds:\n    nvd: https://nvd.example/feeds\n", "vulnerabilities.feeds.nvd must end with /"},
		"alias":     {"vulnerabilities:\n  nixos:\n    aliases:\n      openssl: [openssl]\n", `vulnerabilities.nixos.aliases.openssl: "openssl" must be vendor:product`},
		"unknown":   {"vulnerabilities:\n  bogus: 1\n", "bogus"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadServerConfig(writeServerYAML(t, agentsBase+tc.body))
			require.ErrorContains(t, err, tc.err)
		})
	}
}

func TestVulnConfigEnv(t *testing.T) {
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_NVD_API_KEY", "from-env")
	c, err := LoadServerConfig(writeServerYAML(t, agentsBase+"vulnerabilities:\n  nvd_api_key: from-file\n"))
	require.NoError(t, err)
	require.Equal(t, "from-env", c.Vulnerabilities.NVDAPIKey)
}
