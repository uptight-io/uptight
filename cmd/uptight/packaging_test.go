package main

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
)

// These tests run the shell functions of the Debian maintainer scripts on the
// packaged templates, so a template edit that the postinst no longer matches
// fails `go test` (and so `make uptight`) instead of a fresh install.

const (
	debDir    = "../../dist/ubuntu-24.04/debian"
	webDebDir = "../../dist/web-ubuntu-24.04/debian"
	templates = "../../dist/templates"
)

// shellBlock returns the lines between "# BEGIN name" and "# END name" in a
// maintainer script.
func shellBlock(t *testing.T, script, name string) string {
	t.Helper()
	raw, err := os.ReadFile(script)
	require.NoError(t, err)
	s := string(raw)
	begin := strings.Index(s, "\n# BEGIN "+name)
	end := strings.Index(s, "\n# END "+name+"\n")
	require.True(t, begin >= 0 && end > begin, "%s: no BEGIN/END %s block", script, name)
	return s[begin+1 : end]
}

// runShell runs block followed by call under sh, with args as $1.. .
func runShell(t *testing.T, block, call string, args ...string) (string, error) {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	cmd := exec.Command("sh", append([]string{"-c", block + "\n" + call, "sh"}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	require.Empty(t, errb.String())
	return out.String(), err
}

func TestDebianDirsIdentical(t *testing.T) {
	for base, copies := range map[string][]string{
		debDir:    {"../../dist/ubuntu-18.04/debian", "../../dist/ubuntu-20.04/debian", "../../dist/ubuntu-22.04/debian"},
		webDebDir: {"../../dist/web-ubuntu-22.04/debian"},
	} {
		for _, c := range copies {
			n := 0
			require.NoError(t, filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				rel, _ := filepath.Rel(base, p)
				want, _ := os.ReadFile(p)
				got, err := os.ReadFile(filepath.Join(c, rel))
				require.NoError(t, err)
				require.Equal(t, string(want), string(got), "%s/%s differs from %s", c, rel, base)
				n++
				return nil
			}))
			var m int
			require.NoError(t, filepath.WalkDir(c, func(_ string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() {
					m++
				}
				return err
			}))
			require.Equal(t, n, m, "%s has extra files", c)
		}
	}
}

// testSecretKey is a valid auth.secret_key (base64 of 32 bytes) for the
// packaged server.yaml.
var testSecretKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

// unsetEnv removes k from the environment for the test (central warns when
// UPTIGHT_WEB_ALLOW_HTTP is set at all, even empty) and restores it after.
func unsetEnv(t *testing.T, k string) {
	t.Helper()
	t.Setenv(k, "")
	require.NoError(t, os.Unsetenv(k))
}

// TestPackagedServerYAML checks a new install's server.yaml: the template
// with its tokens filled in, and built-in sign-in turned on, valid as soon
// as database_url is set.
func TestPackagedServerYAML(t *testing.T) {
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_WEB_TOKEN", "")
	t.Setenv("UPTIGHT_AUTH_SECRET_KEY", "")
	// No longer read (auth.allow_http replaced it), and http://localhost
	// passes without allow_http.
	unsetEnv(t, "UPTIGHT_WEB_ALLOW_HTTP")
	block := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "gen_server_yaml")
	tmpl := filepath.Join(templates, "server.example.yaml")
	api, enr, mcp, relay := strings.Repeat("ab", 32), strings.Repeat("cd", 16), strings.Repeat("ef", 16), strings.Repeat("12", 32)
	const call = `gen_server_yaml "$1" "$2" "$3" "$4" "$5" "$6"`

	out, err := runShell(t, block, call, tmpl, api, enr, mcp, relay, testSecretKey)
	require.NoError(t, err, "gen_server_yaml no longer matches dist/templates/server.example.yaml")
	raw, err := os.ReadFile(tmpl)
	require.NoError(t, err)
	// The two generated tokens add two lines each, and the appended auth
	// block (a blank line, ten comment lines, six lines of YAML) seventeen.
	require.Equal(t, strings.Count(string(raw), "\n")+4+17, strings.Count(out, "\n"), "only the generated tokens and the auth block add lines")
	require.True(t, strings.HasSuffix(out, "\nauth:\n  mode: native\n  secret_key: \""+testSecretKey+"\"\n  web_tokens:\n    - name: web\n      token: \""+relay+"\"\n"),
		"the auth block is appended last")
	require.Contains(t, out, "\n#   sudo uptight users setup-link --admin <your-name>\n", "the auth block says how to make the first admin")
	require.Contains(t, out, "grep setup_url", "and where the logged setup link is")
	for _, gone := range []string{"UPTIGHT_WEB_AUTH", "UPTIGHT_WEB_ALLOW_HTTP", "UPTIGHT_WEB_PUBLIC_URL"} {
		require.NotContains(t, out, gone, "uptight-web reads sign-in settings from central")
	}
	require.Contains(t, out, "allow_http: true", "the auth block names the http escape hatch")
	require.Equal(t, 1, strings.Count(out, "\npublic_url: http://localhost:8091\n"))
	require.NotContains(t, out, "uptight.example.com\n")

	p := writeFile(t, t.TempDir(), "server.yaml", out)
	_, err = config.LoadServerConfig(p)
	require.EqualError(t, err, "database_url is required", "database_url is the one value left to set")

	t.Setenv("UPTIGHT_DATABASE_URL", "postgres://uptight@localhost/uptight")
	sc, err := config.LoadServerConfig(p)
	require.NoError(t, err, "a new server.yaml is valid in native mode once database_url is set")
	require.Equal(t, api, sc.APIToken)
	require.Equal(t, []config.EnrollmentToken{{Name: "default", Token: enr}}, sc.Agents.EnrollmentTokens)
	require.Equal(t, []config.MCPToken{{Name: "default", Token: mcp}}, sc.MCP.Tokens)
	require.True(t, sc.MCP.Enabled(), "a new install serves MCP tokens made in Settings > Tokens too")
	require.NotNil(t, sc.MCP.Enable, "mcp.enabled is written, not inferred from the token")
	require.Equal(t, "/etc/uptight/secrets.yaml", sc.SecretsFile)
	require.Equal(t, "/etc/uptight/config", sc.Config.Dir)
	require.Equal(t, "127.0.0.1:8090", sc.Listen, "the starter check probes this address")
	require.Equal(t, "http://localhost:8091", sc.PublicURL, "uptight-web on this host, as web.env.example has it")
	require.Equal(t, config.AuthModeNative, sc.Auth.Mode, "a new install signs people in itself")
	require.True(t, sc.Auth.Native())
	require.False(t, sc.Auth.Combined(), "no header users next to sign-in")
	require.True(t, sc.Auth.Local.On(), "local accounts are how the first admin signs in")
	require.Equal(t, "admin", sc.Auth.Local.RequireTOTP)
	require.Equal(t, "off", sc.Auth.APITokenAccess, "api_token does not open /api/ in native mode")
	require.Equal(t, authz.RoleNone, sc.Auth.Header.DefaultRole)
	require.Equal(t, []config.WebToken{{Name: "web", Token: relay}}, sc.Auth.WebTokens)
	require.Equal(t, testSecretKey, sc.Auth.SecretKey)
	key, _, err := sc.Auth.Keys()
	require.NoError(t, err)
	require.Len(t, key, 32)
	require.Empty(t, sc.Auth.Warnings())

	// A template line it relies on going away is an error, not a quiet miss.
	for _, r := range [][2]string{
		{"\napi_token: \"\"\n", "\napi_token: x\n"},
		{"\n  tokens: []\n", "\n  tokens: [x]\n"},
		{"\n  # enabled: true\n", "\n  # enabled: false\n"},
		{"\npublic_url: https://uptight.example.com\n", "\npublic_url: https://example.org\n"},
	} {
		require.Contains(t, string(raw), r[0])
		broken := writeFile(t, t.TempDir(), "server.example.yaml", strings.Replace(string(raw), r[0], r[1], 1))
		_, err = runShell(t, block, call, broken, api, enr, mcp, relay, testSecretKey)
		require.Error(t, err, "template without %q", r[0])
	}
	// So is a line it relies on appearing twice.
	twice := writeFile(t, t.TempDir(), "server.example.yaml", string(raw)+"public_url: https://uptight.example.com\n")
	_, err = runShell(t, block, call, twice, api, enr, mcp, relay, testSecretKey)
	require.Error(t, err, "public_url twice")

	// The relay token and the secret key are required: a call without the
	// key (rand_key failed) or without both fails.
	_, err = runShell(t, block, call, tmpl, api, enr, mcp, relay, "")
	require.Error(t, err)
	_, err = runShell(t, block, `gen_server_yaml "$1" "$2" "$3" "$4" "$5"`, tmpl, api, enr, mcp, relay)
	require.Error(t, err)
	_, err = runShell(t, block, `gen_server_yaml "$1" "$2" "$3" "$4"`, tmpl, api, enr, mcp)
	require.Error(t, err)
}

// TestPackagedSecretKey runs the postinst's rand_key, as the install does,
// and loads its key into a generated server.yaml: base64 of 32 bytes, new
// every time.
func TestPackagedSecretKey(t *testing.T) {
	block := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "rand_key")
	a, err := runShell(t, block, `rand_key`)
	require.NoError(t, err)
	b, err := runShell(t, block, `rand_key`)
	require.NoError(t, err)
	require.NotEqual(t, a, b)
	require.NotContains(t, a, "\n", "one line, as gen_server_yaml quotes it")
	raw, err := base64.StdEncoding.DecodeString(a)
	require.NoError(t, err)
	require.Len(t, raw, 32)
	k, err := auth.DecodeKey(a)
	require.NoError(t, err)
	require.Equal(t, raw, k)

	t.Setenv("UPTIGHT_DATABASE_URL", "postgres://uptight@localhost/uptight")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_WEB_TOKEN", "")
	t.Setenv("UPTIGHT_AUTH_SECRET_KEY", "")
	unsetEnv(t, "UPTIGHT_WEB_ALLOW_HTTP")
	gen := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "gen_server_yaml")
	out, err := runShell(t, gen+"\n"+block, `gen_server_yaml "$1" "$2" "$3" "$4" "$5" "$(rand_key)"`,
		filepath.Join(templates, "server.example.yaml"), strings.Repeat("ab", 32), strings.Repeat("0", 32), strings.Repeat("1", 32), strings.Repeat("2", 32))
	require.NoError(t, err)
	sc, err := config.LoadServerConfig(writeFile(t, t.TempDir(), "server.yaml", out))
	require.NoError(t, err)
	require.True(t, sc.Auth.Native())
	key, _, err := sc.Auth.Keys()
	require.NoError(t, err)
	require.Len(t, key, 32)
}

// TestPackagedWebEnv checks web.env.example: only the two keys uptight-web
// needs, matching a new central; how people sign in comes from central, so
// none of the variables that moved to server.yaml is left; the optional
// listener settings are shown, commented.
func TestPackagedWebEnv(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/web.env.example")
	require.NoError(t, err)
	env := map[string]string{}
	for _, l := range strings.Split(string(raw), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		require.True(t, ok, "not KEY=value: %q", l)
		_, dup := env[k]
		require.False(t, dup, "%s twice", k)
		env[k] = v
	}
	unsetEnv(t, "UPTIGHT_WEB_ALLOW_HTTP")
	sc := packagedConfig(t)
	require.Equal(t, map[string]string{"UPTIGHT_API_URL": "http://" + sc.Listen, "UPTIGHT_WEB_TOKEN": ""}, env,
		"the API URL of a new central, and the token fill_web_token fills")
	for _, k := range []string{"UPTIGHT_WEB_LISTEN", "UPTIGHT_WEB_TLS", "UPTIGHT_WEB_TLS_CERT", "UPTIGHT_WEB_TLS_KEY",
		"UPTIGHT_WEB_STATUS_LISTEN", "UPTIGHT_WEB_TRUST_PROXY"} {
		require.Equal(t, 1, strings.Count(string(raw), "\n# "+k+"="), "%s is shown once, commented", k)
	}
	require.Contains(t, string(raw), "\n# UPTIGHT_WEB_LISTEN=0.0.0.0:8091\n", "the LAN recipe's listen address")
	for _, k := range []string{"UPTIGHT_WEB_AUTH", "UPTIGHT_WEB_PUBLIC_URL", "UPTIGHT_WEB_ALLOW_HTTP", "UPTIGHT_WEB_IDENTITY_HEADER",
		"UPTIGHT_WEB_DEFAULT_USER", "UPTIGHT_WEB_GROUPS_HEADER", "UPTIGHT_WEB_PROXY_ADDRS", "UPTIGHT_API_TOKEN"} {
		require.NotContains(t, string(raw), k, "%s is no longer an uptight-web setting", k)
	}
}

// packagedConfig loads server.yaml as the uptight postinst writes it, with
// database_url set.
func packagedConfig(t *testing.T) *config.ServerConfig {
	t.Helper()
	t.Setenv("UPTIGHT_DATABASE_URL", "postgres://uptight@localhost/uptight")
	for _, k := range []string{"UPTIGHT_API_TOKEN", "UPTIGHT_ENROLLMENT_TOKEN", "UPTIGHT_MCP_TOKEN", "UPTIGHT_WEB_TOKEN", "UPTIGHT_AUTH_SECRET_KEY"} {
		t.Setenv(k, "")
	}
	sc, err := config.LoadServerConfig(writeFile(t, t.TempDir(), "server.yaml", packagedServerYAML(t, strings.Repeat("ab", 32), strings.Repeat("34", 32))))
	require.NoError(t, err)
	return sc
}

// TestPackagedMCPTemplate checks the commented mcp example in
// server.example.yaml is valid once uncommented.
func TestPackagedMCPTemplate(t *testing.T) {
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_DATABASE_URL", "postgres://uptight@localhost/uptight")
	raw, err := os.ReadFile(filepath.Join(templates, "server.example.yaml"))
	require.NoError(t, err)
	s := string(raw)
	require.Equal(t, 1, strings.Count(s, "\nmcp:\n  tokens: []\n"), "server.example.yaml needs one mcp: block with tokens: []")

	// The enrollment example shares the token line, so uncomment only the
	// lines that follow "mcp:".
	at := strings.Index(s, "\nmcp:\n")
	head, mcpPart := s[:at], s[at:]
	for _, r := range [][2]string{
		{"\nmcp:\n  tokens: []\n", "\nmcp:\n  tokens:\n"},
		{"\n  #  - name: alice\n", "\n  - name: alice\n"},
		{"\n  #    token: <32 hex characters>\n", "\n    token: 0123456789abcdef0123456789abcdef\n"},
	} {
		require.Equal(t, 1, strings.Count(mcpPart, r[0]), "the mcp: block needs %q once", r[0])
		mcpPart = strings.Replace(mcpPart, r[0], r[1], 1)
	}
	require.Equal(t, 1, strings.Count(head, "\napi_token: \"\"\n"))
	s = strings.Replace(head, "\napi_token: \"\"\n", "\napi_token: \""+strings.Repeat("ab", 32)+"\"\n", 1) + mcpPart
	// The template's own auth block is commented out, and a server.yaml
	// without auth.mode is native, which needs more than this test sets.
	s += "auth:\n  mode: header\n"
	sc, err := config.LoadServerConfig(writeFile(t, t.TempDir(), "server.yaml", s))
	require.NoError(t, err)
	require.Equal(t, []config.MCPToken{{Name: "alice", Token: "0123456789abcdef0123456789abcdef"}}, sc.MCP.Tokens)
}

// TestPackagedVulnTemplate checks the commented vulnerabilities example in
// server.example.yaml is valid once uncommented and shows the default feeds.
func TestPackagedVulnTemplate(t *testing.T) {
	t.Setenv("UPTIGHT_NVD_API_KEY", "")
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_DATABASE_URL", "postgres://uptight@localhost/uptight")
	raw, err := os.ReadFile(filepath.Join(templates, "server.example.yaml"))
	require.NoError(t, err)
	s := string(raw)
	at := strings.Index(s, "\n# vulnerabilities:\n")
	require.Positive(t, at, "server.example.yaml needs a commented vulnerabilities: block")
	head, lines := s[:at+1], strings.Split(s[at+1:], "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "#") {
			break
		}
		lines[i] = strings.TrimPrefix(strings.TrimPrefix(l, "#"), " ")
	}
	require.Equal(t, 1, strings.Count(head, "\napi_token: \"\"\n"))
	head = strings.Replace(head, "\napi_token: \"\"\n", "\napi_token: \""+strings.Repeat("ab", 32)+"\"\n", 1)
	sc, err := config.LoadServerConfig(writeFile(t, t.TempDir(), "server.yaml", head+strings.Join(lines, "\n")+"\nauth:\n  mode: header\n"))
	require.NoError(t, err)
	v := sc.Vulnerabilities
	require.True(t, v.On())
	require.Equal(t, config.VulnFeeds{Ubuntu: config.DefaultUbuntuFeed, NVD: config.DefaultNVDFeed,
		KEV: config.DefaultKEVFeed, EPSS: config.DefaultEPSSFeed}, v.Feeds)
	require.Equal(t, []string{"man-db"}, v.NixOS.Ignore)
}

func TestPackagedSecretsAndStarter(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_SLACK_ALERTS_URL", "") // restored after the test
	require.NoError(t, os.Unsetenv("UPTIGHT_SECRET_SLACK_ALERTS_URL"))
	secretsFile := filepath.Join(templates, "secrets.example.yaml")
	_, err := secrets.NewResolver(secretsFile)
	require.NoError(t, err, "a comment-only secrets.yaml must load")

	raw, err := os.ReadFile(filepath.Join(templates, "starter.yaml"))
	require.NoError(t, err)
	dir := t.TempDir()
	writeFile(t, dir, "uptight.yaml", string(raw))
	for _, args := range [][]string{{dir}, {"--secrets-file", secretsFile, dir}} {
		var out, errb bytes.Buffer
		require.Equal(t, 0, runValidate(args, &out, &errb), out.String()+errb.String())
		require.Contains(t, out.String(), "ok: 1 checks, 0 channels, 0 rules")
	}

	// The commented Slack section is valid once uncommented, with its secret.
	lines := strings.Split(string(raw), "\n")
	on := false
	for i, l := range lines {
		if strings.HasPrefix(l, "# channels:") {
			on = true
		}
		if on {
			lines[i] = strings.TrimPrefix(strings.TrimPrefix(l, "#"), " ")
		}
	}
	require.True(t, on, "starter.yaml has a commented channels: section")
	dir2 := t.TempDir()
	writeFile(t, dir2, "uptight.yaml", strings.Join(lines, "\n"))
	sf := writeFile(t, t.TempDir(), "secrets.yaml", "slack_alerts_url: https://hooks.slack.com/services/T/B/x\n")
	var out, errb bytes.Buffer
	require.Equal(t, 0, runValidate([]string{"--strict-secrets", "--secrets-file", sf, dir2}, &out, &errb), out.String()+errb.String())
	require.Equal(t, "ok: 1 checks, 1 channels, 1 rules, 0 services, 0 agent checks\n", out.String())
}

// packagedServerYAML is server.yaml as the uptight postinst writes it, with
// api and relay as its api_token and relay token and testSecretKey as its
// secret key.
func packagedServerYAML(t *testing.T, api, relay string) string {
	t.Helper()
	gen := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "gen_server_yaml")
	out, err := runShell(t, gen, `gen_server_yaml "$1" "$2" "$3" "$4" "$5" "$6"`, filepath.Join(templates, "server.example.yaml"),
		api, strings.Repeat("0", 32), strings.Repeat("1", 32), relay, testSecretKey)
	require.NoError(t, err)
	return out
}

func TestPackagedWebToken(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/web.env.example")
	require.NoError(t, err)
	example := string(raw)
	require.Equal(t, 1, strings.Count("\n"+example, "\nUPTIGHT_WEB_TOKEN=\n"), "web.env.example needs one empty UPTIGHT_WEB_TOKEN= line")
	// A web.env from before the relay token, which only had the api_token.
	old := strings.Replace(example, "\nUPTIGHT_WEB_TOKEN=\n", "\nUPTIGHT_API_TOKEN=\n", 1)

	a := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "fill_web_token")
	b := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "fill_web_token")
	body := func(s string) string { return s[strings.Index(s, "\n"):] }
	require.Equal(t, body(a), body(b), "fill_web_token differs between uptight.postinst and uptight-web.postinst")
	require.NotContains(t, a, "api_token", "relay token only: uptight-web no longer starts on central's api_token")

	api, relay := strings.Repeat("ef", 32), strings.Repeat("34", 32)
	serverYAML := packagedServerYAML(t, api, relay)
	apiOnly := "api_token: \"" + api + "\"\n"

	for _, tc := range []struct {
		name, web, env, server string
		want                   string // "" means not filled
	}{
		{"relay from server.yaml", example, "", serverYAML, relay},
		{"relay from the env file", example, "UPTIGHT_DATABASE_URL=x\nUPTIGHT_WEB_TOKEN=\"from-env-" + relay + "\"\n", serverYAML, "from-env-" + relay},
		{"the relay token named web", example, "", apiOnly + "auth:\n  mode: header\n  web_tokens:\n    - name: other\n      token: \"" +
			strings.Repeat("o", 32) + "\"\n    - token: '" + relay + "'   # web\n      name: web\n  header:\n    default_role: viewer\n", relay},
		{"else the first relay token", example, "", apiOnly + "auth:\n  web_tokens:\n    - name: a\n      token: " + relay + "\n    - name: b\n      token: x\n", relay},
		{"an api_token line left from before is no reason to skip", example + "UPTIGHT_API_TOKEN=mine\n", "", serverYAML, relay},
		{"a relay token in another block is not one", example, "", apiOnly + "mcp:\n  web_tokens:\n    - name: web\n      token: x\n", ""},
		{"no relay token: the api_token is not used", example, "", apiOnly, ""},
		{"a relay secret reference", example, "", apiOnly + "auth:\n  web_tokens:\n    - name: web\n      token: ${secret:web_token}\n", ""},
		{"api_token in the env file is not used", example, "UPTIGHT_API_TOKEN=\"from-env\"\n", "api_token: x\n", ""},
		{"an older web.env with no UPTIGHT_WEB_TOKEN line", old, "", serverYAML, ""},
		{"relay already set", strings.Replace(example, "\nUPTIGHT_WEB_TOKEN=\n", "\nUPTIGHT_WEB_TOKEN=mine\n", 1), "", serverYAML, ""},
		{"no central here", example, "", "", ""},
		{"central token empty", example, "", "auth:\n  web_tokens:\n    - name: web\n      token: \"\"\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			web := writeFile(t, dir, "web.env", tc.web)
			require.NoError(t, os.Chmod(web, 0o640))
			args := []string{web, filepath.Join(dir, "env"), filepath.Join(dir, "server.yaml")}
			if tc.env != "" {
				writeFile(t, dir, "env", tc.env)
			}
			if tc.server != "" {
				writeFile(t, dir, "server.yaml", tc.server)
			}
			for _, block := range []string{a, b} {
				require.NoError(t, os.WriteFile(web, []byte(tc.web), 0o640))
				out, err := runShell(t, block, `fill_web_token "$1" "$2" "$3"`, args...)
				require.Empty(t, out, "prints nothing (no tokens)")
				require.Equal(t, tc.want != "", err == nil)
				got, rerr := os.ReadFile(web)
				require.NoError(t, rerr)
				if tc.want == "" {
					require.Equal(t, tc.web, string(got))
					continue
				}
				require.Equal(t, strings.Replace(tc.web, "\nUPTIGHT_WEB_TOKEN=\n", "\nUPTIGHT_WEB_TOKEN="+tc.want+"\n", 1), string(got))
				require.NotContains(t, string(got), api, "never the api_token")
				st, serr := os.Stat(web)
				require.NoError(t, serr)
				require.Equal(t, fs.FileMode(0o640), st.Mode().Perm())
				entries, _ := os.ReadDir(dir)
				for _, e := range entries {
					require.NotContains(t, e.Name(), "dpkg-tmp")
				}
			}
		})
	}
}

// TestPackagedAuthInit runs `uptight auth init` on a packaged install, as
// both postinsts leave it: it keeps the package's secret key and relay
// token, leaves native mode on, and finds web.env already holding that token.
func TestPackagedAuthInit(t *testing.T) {
	cliEnvClean(t)
	unsetEnv(t, "UPTIGHT_WEB_ALLOW_HTTP")
	dir := t.TempDir()
	relay := strings.Repeat("56", 32)
	s := packagedServerYAML(t, testAPIToken, relay)
	for old, repl := range map[string]string{
		"database_url: \"\"":                        "database_url: \"postgres://u@127.0.0.1:1/x\"",
		"  dir: /etc/uptight/config":                "  dir: " + dir,
		"secrets_file: /etc/uptight/secrets.yaml\n": "",
	} {
		require.Equal(t, 1, strings.Count(s, old), old)
		s = strings.Replace(s, old, repl, 1)
	}
	path := writeFile(t, dir, "server.yaml", s)
	raw, err := os.ReadFile("../../deploy/web.env.example")
	require.NoError(t, err)
	webEnv := writeFile(t, dir, "web.env", string(raw))
	_, err = runShell(t, shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "fill_web_token"),
		`fill_web_token "$1" "$2" "$3"`, webEnv, filepath.Join(dir, "env"), path)
	require.NoError(t, err)
	filled, err := os.ReadFile(webEnv)
	require.NoError(t, err)
	require.Contains(t, string(filled), "\nUPTIGHT_WEB_TOKEN="+relay+"\n")
	require.NotContains(t, string(filled), testAPIToken, "the web host never gets the api_token")

	r := runCLI(runAuth, path, "init", "--web-env", webEnv)
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Kept the auth.secret_key")
	require.Contains(t, r.stderr, "Kept the auth.web_tokens")
	sc, err := config.LoadServerConfig(path)
	require.NoError(t, err)
	require.Equal(t, []config.WebToken{{Name: "web", Token: relay}}, sc.Auth.WebTokens)
	require.Equal(t, testSecretKey, sc.Auth.SecretKey)
	require.Equal(t, config.AuthModeNative, sc.Auth.Mode)
	after0, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, s, string(after0), "nothing to add: server.yaml is left as it was")
	after, err := os.ReadFile(webEnv)
	require.NoError(t, err)
	require.Contains(t, string(after), "\nUPTIGHT_WEB_TOKEN="+relay+"\n")
	require.NotContains(t, string(after), testAPIToken)
}

// TestPackagedStarterCondition checks the postinst sees config yaml at any
// depth, as config.LoadDir does, so the starter never joins a config kept in
// subdirectories.
func TestPackagedStarterCondition(t *testing.T) {
	block := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "has_config_yaml")
	for _, tc := range []struct {
		name  string
		files []string
		want  bool
	}{
		{"empty", nil, false},
		{"top-level yaml", []string{"uptight.yaml"}, true},
		{"top-level yml", []string{"a.yml"}, true},
		{"only in a subdirectory", []string{"prod/checks.yaml"}, true},
		{"deep", []string{"a/b/c/x.yml"}, true},
		{"only in a dot-directory", []string{".git/x.yaml"}, false},
		{"other files only", []string{"README", "x.yaml.bak", "sub/notes.txt"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, f := range tc.files {
				require.NoError(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o755))
				writeFile(t, filepath.Join(dir, filepath.Dir(f)), filepath.Base(f), "checks: []\n")
			}
			_, err := runShell(t, block, `has_config_yaml "$1"`, dir)
			require.Equal(t, tc.want, err == nil)
			if tc.want {
				_, lerr := config.LoadDir(dir)
				require.NoError(t, lerr, "the loader reads the same files")
			}
		})
	}
	_, err := runShell(t, block, `has_config_yaml "$1"`, filepath.Join(t.TempDir(), "missing"))
	require.Error(t, err)
}

// TestPackagedStarterHeader checks uptight.postrm recognises the starter, so
// purge removes it and keeps a uptight.yaml the user wrote.
func TestPackagedStarterHeader(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(templates, "starter.yaml"))
	require.NoError(t, err)
	first := strings.SplitN(string(raw), "\n", 2)[0]
	out, err := runShell(t, shellBlock(t, filepath.Join(debDir, "uptight.postrm"), "starter_header"), `printf '%s' "$starter_header"`)
	require.NoError(t, err)
	require.Equal(t, first, out, "uptight.postrm's starter_header must be starter.yaml's first line")
}

// TestPackagedWebTokenEdgeCases: a CRLF line is filled, from a CRLF
// server.yaml too; a symlinked web.env is left alone and reported as not
// filled; an api_token-only web.env is never filled.
func TestPackagedWebTokenEdgeCases(t *testing.T) {
	a := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "fill_web_token")
	b := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "fill_web_token")
	relay := strings.Repeat("r", 40)
	for _, block := range []string{a, b} {
		dir := t.TempDir()
		server := writeFile(t, dir, "server.yaml", "api_token: \"tok1\"\nauth:\n  web_tokens:\n    - name: web\n      token: "+relay+"\n")
		web := filepath.Join(dir, "web.env")
		const apiOnly = "UPTIGHT_API_URL=http://x\r\nUPTIGHT_API_TOKEN=\r\n"
		require.NoError(t, os.WriteFile(web, []byte(apiOnly), 0o640))
		_, err := runShell(t, block, `fill_web_token "$1" "$2" "$3"`, web, filepath.Join(dir, "env"), server)
		require.Error(t, err)
		got, err := os.ReadFile(web)
		require.NoError(t, err)
		require.Equal(t, apiOnly, string(got))

		target := writeFile(t, dir, "target.env", "UPTIGHT_WEB_TOKEN=\n")
		link := filepath.Join(dir, "link.env")
		require.NoError(t, os.Symlink(target, link))
		_, err = runShell(t, block, `fill_web_token "$1" "$2" "$3"`, link, filepath.Join(dir, "env"), server)
		require.Error(t, err)
		fi, err := os.Lstat(link)
		require.NoError(t, err)
		require.Equal(t, fs.ModeSymlink, fi.Mode().Type(), "still a symlink")
		got, err = os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, "UPTIGHT_WEB_TOKEN=\n", string(got))

		// A CRLF web.env and server.yaml get the relay token.
		crlf := writeFile(t, dir, "crlf.yaml", "api_token: \"tok1\"\r\nauth:\r\n  web_tokens:\r\n    - name: web\r\n      token: \""+relay+"\"\r\n")
		require.NoError(t, os.WriteFile(web, []byte("UPTIGHT_WEB_TOKEN=\r\nUPTIGHT_API_TOKEN=\r\n"), 0o640))
		_, err = runShell(t, block, `fill_web_token "$1" "$2" "$3"`, web, filepath.Join(dir, "env"), crlf)
		require.NoError(t, err)
		got, err = os.ReadFile(web)
		require.NoError(t, err)
		require.Equal(t, "UPTIGHT_WEB_TOKEN="+relay+"\nUPTIGHT_API_TOKEN=\r\n", string(got))
	}
}

// TestPackagedEnvTemplatesInert keeps env.example and agent.env.example all
// comments and blank lines: postinst installs them as /etc/uptight/env and
// /etc/uptight/agent.env, where they must change nothing, and postrm purge
// deletes them only while that is still true. Both scripts must also name
// their template.
func TestPackagedEnvTemplatesInert(t *testing.T) {
	for _, tc := range []struct{ template, script, install string }{
		{"env.example", "uptight.postinst", "env.example usr/share/uptight/"},
		{"agent.env.example", "uptight-agent.postinst", "agent.env.example usr/share/uptight-agent/"},
	} {
		raw, err := os.ReadFile(filepath.Join(templates, tc.template))
		require.NoError(t, err)
		for i, line := range strings.Split(string(raw), "\n") {
			l := strings.TrimSpace(line)
			require.True(t, l == "" || strings.HasPrefix(l, "#"), "%s line %d is not a comment: %q", tc.template, i+1, line)
		}
		script, err := os.ReadFile(filepath.Join(debDir, tc.script))
		require.NoError(t, err)
		require.Contains(t, string(script), "/usr/share/", tc.script)
		require.Contains(t, string(script), tc.template, tc.script)
		pkg := strings.TrimSuffix(tc.script, ".postinst")
		install, err := os.ReadFile(filepath.Join(debDir, pkg+".install"))
		require.NoError(t, err)
		require.Contains(t, string(install), tc.install)
	}
}

// TestPackagedWebUnits checks uptight-web's units keep the state directory
// for its self-signed certificate, reload on SIGHUP (a renewed certificate)
// and that purge removes that state.
func TestPackagedWebUnits(t *testing.T) {
	for _, unit := range []string{filepath.Join(webDebDir, "uptight-web.service"), "../../deploy/uptight-web.service"} {
		raw, err := os.ReadFile(unit)
		require.NoError(t, err)
		for _, l := range []string{"StateDirectory=uptight-web", "StateDirectoryMode=0700", "ExecReload=/bin/kill -HUP $MAINPID"} {
			require.Contains(t, "\n"+string(raw), "\n"+l+"\n", "%s: %s", unit, l)
		}
		require.NotContains(t, string(raw), "UPTIGHT_WEB_STATE_DIR", "%s: systemd's $STATE_DIRECTORY names it", unit)
	}
	raw, err := os.ReadFile(filepath.Join(webDebDir, "uptight-web.postrm"))
	require.NoError(t, err)
	require.Contains(t, string(raw), "\n\trm -rf /var/lib/uptight-web\n")
}

// runWebPostinst runs uptight-web's postinst with args, its /etc/uptight
// under root and the system commands it calls stubbed.
func runWebPostinst(t *testing.T, root string, args ...string) string {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	raw, err := os.ReadFile(filepath.Join(webDebDir, "uptight-web.postinst"))
	require.NoError(t, err)
	example, err := filepath.Abs("../../deploy/web.env.example")
	require.NoError(t, err)
	script := strings.NewReplacer(
		"/usr/share/uptight-web/web.env.example", example,
		"/usr/share/uptight/", filepath.Join(root, "usr-share-uptight")+"/",
		"/etc/uptight/", filepath.Join(root, "etc")+"/",
	).Replace(string(raw))
	require.NotContains(t, script, "/etc/uptight")
	bin := filepath.Join(root, "bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	for name, body := range map[string]string{
		"getent":   "exit 0",
		"addgroup": "exit 0",
		"adduser":  "exit 0",
		"install":  `while [ $# -gt 2 ]; do shift; done; cp "$1" "$2" && chmod 0640 "$2"`,
		// the postinst no longer compares versions
		"dpkg": "exit 2",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	}
	cmd := exec.Command("sh", append([]string{"-c", script, "postinst"}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	require.NoError(t, cmd.Run(), errb.String())
	require.Empty(t, errb.String())
	return strings.ReplaceAll(out.String(), filepath.Join(root, "etc")+"/", "/etc/uptight/")
}

// TestPackagedWebPostinstConfigure runs uptight-web's postinst configure: a
// new web.env gets central's relay token when central is on this host and
// says that uptight-web follows central; an existing web.env is never
// changed except to fill an empty token, whatever older settings it has.
func TestPackagedWebPostinstConfigure(t *testing.T) {
	api, relay := strings.Repeat("ef", 32), strings.Repeat("34", 32)
	packaged := packagedServerYAML(t, api, relay)
	raw, err := os.ReadFile("../../deploy/web.env.example")
	require.NoError(t, err)
	example := string(raw)
	filled := strings.Replace(example, "\nUPTIGHT_WEB_TOKEN=\n", "\nUPTIGHT_WEB_TOKEN="+relay+"\n", 1)
	const follows = "uptight-web: uptight-web follows central's server.yaml (auth.mode, public_url).\n"
	const setToken = "set UPTIGHT_WEB_TOKEN in /etc/uptight/web.env to a relay token"
	// web.env as 0.12 left it, in header mode behind a proxy.
	headerEnv := "UPTIGHT_WEB_AUTH=header\nUPTIGHT_API_URL=http://localhost:8090\nUPTIGHT_WEB_TOKEN=" + relay +
		"\nUPTIGHT_API_TOKEN=\nUPTIGHT_WEB_PUBLIC_URL=https://u.example.com\nUPTIGHT_WEB_PROXY_ADDRS=127.0.0.1\n"

	for _, tc := range []struct {
		name         string
		server       string // central's server.yaml on this host ("" none)
		unpacked     bool   // the uptight package is unpacked, not configured
		web          string // an existing web.env ("" none)
		from         string // the version upgraded from
		want, out    string // web.env after, and what the postinst prints
		wantContains string // or a part of what it prints
	}{
		{name: "new, central here", server: packaged, want: filled, out: follows},
		{name: "new, central's relay token is a reference", server: "api_token: x\npublic_url: http://localhost:8091\nauth:\n  mode: native\n  web_tokens:\n    - name: web\n      token: ${UPTIGHT_WEB_TOKEN}\n",
			want: example, wantContains: setToken},
		{name: "new, central's relay tokens in flow style", server: "auth:\n  web_tokens: [{name: web, token: " + relay + "}]\n",
			want: example, wantContains: setToken},
		{name: "new, central in header mode with only an api_token", server: "api_token: \"" + api + "\"\nauth:\n  mode: header\n",
			want: example, wantContains: setToken},
		{name: "new, uptight unpacked but not configured", unpacked: true, want: example, out: ""},
		{name: "new, central on another host", want: example,
			out: "uptight-web: central runs on another host: set UPTIGHT_API_URL and UPTIGHT_WEB_TOKEN in /etc/uptight/web.env.\n" +
				"uptight-web: UPTIGHT_WEB_TOKEN is a relay token from central's server.yaml (auth.web_tokens; sudo uptight auth init adds one). Then: systemctl restart uptight-web\n"},
		{name: "upgrade from 0.12, header mode, central here", server: packaged, web: headerEnv, from: "0.12.0-0uptight1~24.04", want: headerEnv, out: ""},
		{name: "upgrade, empty token, central here", server: packaged, web: example, from: "0.12.1-0uptight1~24.04", want: filled, out: ""},
		{name: "upgrade, api_token only, central elsewhere", web: "UPTIGHT_API_URL=http://c:8090\nUPTIGHT_API_TOKEN=" + api + "\n", from: "0.10.0-0uptight1~22.04",
			want: "UPTIGHT_API_URL=http://c:8090\nUPTIGHT_API_TOKEN=" + api + "\n", wantContains: "/etc/uptight/web.env sets no UPTIGHT_WEB_TOKEN"},
		{name: "upgrade, api_token only, central here", server: packaged, web: "UPTIGHT_API_TOKEN=" + api + "\n", from: "0.10.0-0uptight1~22.04",
			want: "UPTIGHT_API_TOKEN=" + api + "\n", wantContains: setToken},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			etc := filepath.Join(root, "etc")
			require.NoError(t, os.MkdirAll(etc, 0o755))
			if tc.server != "" {
				writeFile(t, etc, "server.yaml", tc.server)
			}
			if tc.unpacked {
				require.NoError(t, os.MkdirAll(filepath.Join(root, "usr-share-uptight"), 0o755))
				writeFile(t, filepath.Join(root, "usr-share-uptight"), "server.example.yaml", "x: 1\n")
			}
			web := filepath.Join(etc, "web.env")
			if tc.web != "" {
				require.NoError(t, os.WriteFile(web, []byte(tc.web), 0o640))
			}
			out := runWebPostinst(t, root, "configure", tc.from)
			if tc.wantContains != "" {
				require.Contains(t, out, tc.wantContains)
			} else {
				require.Equal(t, tc.out, out)
			}
			require.NotContains(t, out, "UPTIGHT_WEB_AUTH")
			require.NotContains(t, out, "UPTIGHT_WEB_PUBLIC_URL")
			got, err := os.ReadFile(web)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(got))
			st, err := os.Stat(web)
			require.NoError(t, err)
			require.Equal(t, fs.FileMode(0o640), st.Mode().Perm())
			entries, _ := os.ReadDir(etc)
			for _, e := range entries {
				require.NotContains(t, e.Name(), "dpkg-tmp")
			}

			// Configuring again (dpkg-reconfigure, or the next upgrade)
			// changes nothing.
			runWebPostinst(t, root, "configure", "0.13.0-0uptight1~24.04")
			again, err := os.ReadFile(web)
			require.NoError(t, err)
			require.Equal(t, string(got), string(again))
		})
	}
}
