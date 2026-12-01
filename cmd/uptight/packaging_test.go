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
	"go.yaml.in/yaml/v3"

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
	// Not set on a new install: http://localhost must pass without it.
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "")
	block := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "gen_server_yaml")
	tmpl := filepath.Join(templates, "server.example.yaml")
	api, enr, mcp, relay := strings.Repeat("ab", 32), strings.Repeat("cd", 16), strings.Repeat("ef", 16), strings.Repeat("12", 32)
	const call = `gen_server_yaml "$1" "$2" "$3" "$4" "$5" "$6"`

	out, err := runShell(t, block, call, tmpl, api, enr, mcp, relay, testSecretKey)
	require.NoError(t, err, "gen_server_yaml no longer matches dist/templates/server.example.yaml")
	raw, err := os.ReadFile(tmpl)
	require.NoError(t, err)
	// The two generated tokens add two lines each, and the appended auth
	// block (a blank line, seven comment lines, six lines of YAML) fourteen.
	require.Equal(t, strings.Count(string(raw), "\n")+4+14, strings.Count(out, "\n"), "only the generated tokens and the auth block add lines")
	require.True(t, strings.HasSuffix(out, "\nauth:\n  mode: native\n  secret_key: \""+testSecretKey+"\"\n  web_tokens:\n    - name: web\n      token: \""+relay+"\"\n"),
		"the auth block is appended last")
	require.Contains(t, out, "\n#   sudo uptight users setup-link --admin <your-name>\n", "the auth block says how to make the first admin")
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
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "")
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

// TestPackagedWebEnvNative checks web.env.example matches a new central:
// built-in sign-in, the same public URL, and the proxy settings commented.
func TestPackagedWebEnvNative(t *testing.T) {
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
	require.Equal(t, "native", env["UPTIGHT_WEB_AUTH"])
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "")
	sc := packagedConfig(t)
	require.Equal(t, sc.PublicURL, env["UPTIGHT_WEB_PUBLIC_URL"], "uptight-web logs an ERROR when its public URL differs from central's")
	require.Equal(t, "127.0.0.1:8091", env["UPTIGHT_WEB_LISTEN"], "public_url's port")
	require.Equal(t, "http://"+sc.Listen, env["UPTIGHT_API_URL"])
	require.Contains(t, env, "UPTIGHT_WEB_TOKEN", "fill_web_token fills it")
	for _, k := range []string{"UPTIGHT_WEB_IDENTITY_HEADER", "UPTIGHT_WEB_DEFAULT_USER", "UPTIGHT_WEB_PROXY_ADDRS", "UPTIGHT_WEB_ALLOW_HTTP"} {
		require.NotContains(t, env, k, "%s is only for the sign-in proxy or the http escape hatch", k)
		require.Contains(t, string(raw), "\n# "+k+"=", "%s is still shown, commented", k)
	}
	require.NotContains(t, string(raw), "no login of its own")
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
	sc, err := config.LoadServerConfig(writeFile(t, t.TempDir(), "server.yaml", head+strings.Join(lines, "\n")))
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
	require.Equal(t, 1, strings.Count("\n"+example, "\nUPTIGHT_API_TOKEN=\n"), "web.env.example needs one empty UPTIGHT_API_TOKEN= line")
	// An older web.env, from before the relay token.
	old := strings.Replace(example, "\nUPTIGHT_WEB_TOKEN=\n", "\n", 1)

	a := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "fill_web_token")
	b := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "fill_web_token")
	body := func(s string) string { return s[strings.Index(s, "\n"):] }
	require.Equal(t, body(a), body(b), "fill_web_token differs between uptight.postinst and uptight-web.postinst")

	api, relay := strings.Repeat("ef", 32), strings.Repeat("34", 32)
	serverYAML := packagedServerYAML(t, api, relay)
	apiOnly := "api_token: \"" + api + "\"\n"
	const webKey, apiKey = "UPTIGHT_WEB_TOKEN", "UPTIGHT_API_TOKEN"

	for _, tc := range []struct {
		name, web, env, server string
		key, want              string // key "" means not filled
	}{
		{"relay from server.yaml", example, "", serverYAML, webKey, relay},
		{"relay from the env file", example, "UPTIGHT_DATABASE_URL=x\nUPTIGHT_WEB_TOKEN=\"from-env-" + relay + "\"\n", serverYAML, webKey, "from-env-" + relay},
		{"the relay token named web", example, "", apiOnly + "auth:\n  mode: header\n  web_tokens:\n    - name: other\n      token: \"" +
			strings.Repeat("o", 32) + "\"\n    - token: '" + relay + "'   # web\n      name: web\n  header:\n    default_role: viewer\n", webKey, relay},
		{"else the first relay token", example, "", apiOnly + "auth:\n  web_tokens:\n    - name: a\n      token: " + relay + "\n    - name: b\n      token: x\n", webKey, relay},
		{"a relay token in another block is not one", example, "", apiOnly + "mcp:\n  web_tokens:\n    - name: web\n      token: x\n", apiKey, api},
		{"no relay token: the api_token", example, "", apiOnly, apiKey, api},
		{"a relay secret reference: the api_token", example, "", apiOnly + "auth:\n  web_tokens:\n    - name: web\n      token: ${secret:web_token}\n", apiKey, api},
		{"api_token from the env file", example, "UPTIGHT_API_TOKEN=\"from-env\"\n", "api_token: x\n", apiKey, "from-env"},
		{"api_token quoted with comment", example, "", "api_token: 'tok123'   # note\n", apiKey, "tok123"},
		{"an older web.env gets the api_token", old, "", serverYAML, apiKey, api},
		{"relay already set", strings.Replace(example, "\nUPTIGHT_WEB_TOKEN=\n", "\nUPTIGHT_WEB_TOKEN=mine\n", 1), "", serverYAML, "", ""},
		{"api_token already set", strings.Replace(example, "\nUPTIGHT_API_TOKEN=\n", "\nUPTIGHT_API_TOKEN=mine\n", 1), "", serverYAML, "", ""},
		{"no central here", example, "", "", "", ""},
		{"central token empty", example, "", "api_token: \"\"\n", "", ""},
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
				require.Equal(t, tc.key != "", err == nil)
				got, rerr := os.ReadFile(web)
				require.NoError(t, rerr)
				if tc.key == "" {
					require.Equal(t, tc.web, string(got))
					continue
				}
				require.Equal(t, strings.Replace(tc.web, "\n"+tc.key+"=\n", "\n"+tc.key+"="+tc.want+"\n", 1), string(got))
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
	t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "")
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
	require.Contains(t, string(filled), "\nUPTIGHT_API_TOKEN=\n", "the web host never gets the api_token")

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
// filled.
func TestPackagedWebTokenEdgeCases(t *testing.T) {
	a := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "fill_web_token")
	b := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "fill_web_token")
	for _, block := range []string{a, b} {
		dir := t.TempDir()
		server := writeFile(t, dir, "server.yaml", "api_token: \"tok1\"\n")
		web := filepath.Join(dir, "web.env")
		require.NoError(t, os.WriteFile(web, []byte("UPTIGHT_API_URL=http://x\r\nUPTIGHT_API_TOKEN=\r\n"), 0o640))
		_, err := runShell(t, block, `fill_web_token "$1" "$2" "$3"`, web, filepath.Join(dir, "env"), server)
		require.NoError(t, err)
		got, err := os.ReadFile(web)
		require.NoError(t, err)
		require.Equal(t, "UPTIGHT_API_URL=http://x\r\nUPTIGHT_API_TOKEN=tok1\n", string(got))

		target := writeFile(t, dir, "target.env", "UPTIGHT_API_TOKEN=\n")
		link := filepath.Join(dir, "link.env")
		require.NoError(t, os.Symlink(target, link))
		_, err = runShell(t, block, `fill_web_token "$1" "$2" "$3"`, link, filepath.Join(dir, "env"), server)
		require.Error(t, err)
		fi, err := os.Lstat(link)
		require.NoError(t, err)
		require.Equal(t, fs.ModeSymlink, fi.Mode().Type(), "still a symlink")
		got, err = os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, "UPTIGHT_API_TOKEN=\n", string(got))

		// A CRLF web.env and server.yaml get the relay token.
		relay := strings.Repeat("r", 40)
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

// TestPackagedCentralAuthMode runs uptight-web's postinst reader of central's
// auth.mode: a new web.env keeps built-in sign-in only when central has it,
// and otherwise gets header mode.
func TestPackagedCentralAuthMode(t *testing.T) {
	block := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "central_auth")
	relay := strings.Repeat("34", 32)
	packaged := packagedServerYAML(t, strings.Repeat("ab", 32), relay)
	const api = "api_token: \"" + "x" + "\"\n"
	for _, tc := range []struct {
		name, server, mode string
	}{
		{"the packaged server.yaml", packaged, "native"},
		{"native block", api + "auth:\n  mode: native\n  web_tokens:\n    - name: web\n      token: x\n", "native"},
		{"mode after other keys", api + "auth:\n  secret_key: \"k\"\n  web_tokens:\n    - name: web\n      token: x\n  mode: native\n", "native"},
		{"four-space indent", "auth:\n    mode: native\n", "native"},
		{"auth with a comment", "auth:   # sign-in\n  # a note\n\n  mode: native   # built-in\n", "native"},
		{"double-quoted native", "auth:\n  mode: \"native\"\n", "native"},
		{"single-quoted native", "auth:\n  mode: 'native' # x\n", "native"},
		{"CRLF", "api_token: x\r\nauth:\r\n  mode: native\r\n  secret_key: k\r\n", "native"},
		{"no auth block", api + "public_url: http://localhost:8091\n", ""},
		{"header: no mode", api + "auth:\n  web_tokens:\n    - name: web\n      token: x\n", ""},
		{"mode: header", api + "auth:\n  mode: header\n", "header"},
		{"commented-out mode", "auth:\n  # mode: native\n  web_tokens: []\n", ""},
		{"commented at column 0", "auth:\n#  mode: native\n  web_tokens: []\n", ""},
		{"a comment as the value", "auth:\n  mode: # native\n", ""},
		{"mode under a different top-level key", "mcp:\n  mode: native\nauth:\n  web_tokens: []\n", ""},
		{"mode after the auth block", "auth:\n  web_tokens: []\nother:\n  mode: native\n", ""},
		{"mode nested under auth", "auth:\n  header:\n    mode: native\n  oidc:\n    - name: x\n      mode: native\n", ""},
		{"a commented auth block", "# auth:\n#   mode: native\n", ""},
		{"a key that starts with auth", "auth_extra:\n  mode: native\n", ""},
		{"a key that starts with mode", "auth:\n  modes: native\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, t.TempDir(), "server.yaml", tc.server)
			out, err := runShell(t, block, `central_auth_mode "$1"`, p)
			require.NoError(t, err)
			require.Equal(t, tc.mode, strings.TrimSuffix(out, "\n"))
			_, err = runShell(t, block, `central_native "$1"`, p)
			require.Equal(t, tc.mode == "native", err == nil)
			if tc.mode != "" && !strings.Contains(tc.server, "\r") {
				// The reader agrees with central.
				sc := map[string]any{}
				require.NoError(t, yaml.Unmarshal([]byte(tc.server), &sc))
				require.Equal(t, tc.mode, sc["auth"].(map[string]any)["mode"])
			}
		})
	}
	_, err := runShell(t, block, `central_native "$1"`, filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)
}

// TestPackagedCentralPublicURL checks the postinst's public URL readers: the
// packaged server.yaml and web.env.example agree, so a new install prints
// where uptight-web is.
func TestPackagedCentralPublicURL(t *testing.T) {
	block := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "central_auth")
	packaged := writeFile(t, t.TempDir(), "server.yaml", packagedServerYAML(t, strings.Repeat("ab", 32), strings.Repeat("34", 32)))
	central, err := runShell(t, block, `central_public_url "$1"`, packaged)
	require.NoError(t, err)
	web, err := runShell(t, block, `web_public_url "$1"`, "../../deploy/web.env.example")
	require.NoError(t, err)
	require.Equal(t, "http://localhost:8091\n", central)
	require.Equal(t, central, web)

	for _, tc := range []struct{ server, want string }{
		{"public_url: https://u.example.com\n", "https://u.example.com"},
		{"public_url: \"https://u.example.com/\"   # people open this\n", "https://u.example.com"},
		{"public_url: 'https://u.example.com'\r\n", "https://u.example.com"},
		{"# public_url: https://u.example.com\nauth:\n  public_url: https://x\n", ""},
		{"public_url:\n", ""},
	} {
		p := writeFile(t, t.TempDir(), "server.yaml", tc.server)
		out, err := runShell(t, block, `central_public_url "$1"`, p)
		require.NoError(t, err)
		require.Equal(t, tc.want, strings.TrimSuffix(out, "\n"), tc.server)
	}
	for _, tc := range []struct{ env, want string }{
		{"UPTIGHT_WEB_PUBLIC_URL=https://u.example.com/\n", "https://u.example.com"},
		{"UPTIGHT_WEB_PUBLIC_URL=\"https://u.example.com\"\r\n", "https://u.example.com"},
		{"UPTIGHT_WEB_PUBLIC_URL=http://a\nUPTIGHT_WEB_PUBLIC_URL=http://b\n", "http://b"},
		{"# UPTIGHT_WEB_PUBLIC_URL=http://a\n", ""},
	} {
		p := writeFile(t, t.TempDir(), "web.env", tc.env)
		out, err := runShell(t, block, `web_public_url "$1"`, p)
		require.NoError(t, err)
		require.Equal(t, tc.want, strings.TrimSuffix(out, "\n"), tc.env)
	}
}

// TestPackagedWebAuthHeader checks the postinst's switch of a new web.env to
// header mode: one UPTIGHT_WEB_AUTH=header line, owner and mode kept, the
// rest as it was (UPTIGHT_WEB_PUBLIC_URL too: header mode uses it for the
// Origin check).
func TestPackagedWebAuthHeader(t *testing.T) {
	block := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "central_auth")
	raw, err := os.ReadFile("../../deploy/web.env.example")
	require.NoError(t, err)
	example := string(raw)
	require.Equal(t, 1, strings.Count("\n"+example, "\nUPTIGHT_WEB_AUTH=native\n"))
	const comment = "# Header mode, set by the uptight-web package: central had no auth.mode: native then.\n"
	for _, tc := range []struct{ name, in, want string }{
		{"web.env.example", example, strings.Replace(example, "UPTIGHT_WEB_AUTH=native\n", comment+"UPTIGHT_WEB_AUTH=header\n", 1)},
		{"CRLF and twice", "A=1\r\nUPTIGHT_WEB_AUTH=native\r\nUPTIGHT_WEB_AUTH=native\r\n", "A=1\r\n" + comment + "UPTIGHT_WEB_AUTH=header\n"},
		{"none", "A=1\n# UPTIGHT_WEB_AUTH=native\n", "A=1\n# UPTIGHT_WEB_AUTH=native\n" + comment + "UPTIGHT_WEB_AUTH=header\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			web := filepath.Join(dir, "web.env")
			require.NoError(t, os.WriteFile(web, []byte(tc.in), 0o640))
			out, err := runShell(t, block, `set_web_auth_header "$1"`, web)
			require.NoError(t, err)
			require.Empty(t, out)
			got, err := os.ReadFile(web)
			require.NoError(t, err)
			require.Equal(t, tc.want, string(got))
			st, err := os.Stat(web)
			require.NoError(t, err)
			require.Equal(t, fs.FileMode(0o640), st.Mode().Perm())
			entries, _ := os.ReadDir(dir)
			require.Len(t, entries, 1, "no dpkg-tmp left")
		})
	}
	// A symlink is left alone.
	dir := t.TempDir()
	target := writeFile(t, dir, "target.env", "UPTIGHT_WEB_AUTH=native\n")
	link := filepath.Join(dir, "link.env")
	require.NoError(t, os.Symlink(target, link))
	_, err = runShell(t, block, `set_web_auth_header "$1"`, link)
	require.Error(t, err)
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "UPTIGHT_WEB_AUTH=native\n", string(got))
}

// keptHeader is what keep_web_auth_header appends to an upgraded web.env.
const keptHeader = "# Added by the uptight-web package on upgrade to keep header mode (a sign-in proxy), as before; " +
	"to switch to built-in sign-in set UPTIGHT_WEB_AUTH=native (central needs auth.mode: native).\nUPTIGHT_WEB_AUTH=header\n"

// TestPackagedKeepWebAuthHeader checks the upgrade step that keeps an older
// uptight-web in header mode: before native became the default, a web.env
// that named no mode meant header. Only a web.env that sets no mode gets the
// one line (and its comment); the rest stays as it was, owner and mode too.
func TestPackagedKeepWebAuthHeader(t *testing.T) {
	block := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "central_auth")
	// web.env as the 0.12.0 package installed it: no UPTIGHT_WEB_AUTH line.
	old := "UPTIGHT_API_URL=http://localhost:8090\nUPTIGHT_WEB_TOKEN=" + strings.Repeat("34", 32) + "\nUPTIGHT_API_TOKEN=\n# UPTIGHT_WEB_PUBLIC_URL=https://uptight.example.com\n"
	example, err := os.ReadFile("../../deploy/web.env.example")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, in string
		added    bool
	}{
		{"no line", old, true},
		{"only a commented line", old + "# UPTIGHT_WEB_AUTH=native\n", true},
		{"no trailing newline", "A=1\nB=2", true},
		{"CRLF", strings.ReplaceAll(old, "\n", "\r\n"), true},
		{"an empty value meant header too", old + "UPTIGHT_WEB_AUTH=\n", true},
		{"an empty quoted value", old + "UPTIGHT_WEB_AUTH=\"\"\r\n", true},
		{"the last line is empty", old + "UPTIGHT_WEB_AUTH=native\nUPTIGHT_WEB_AUTH=  \n", true},
		{"empty file", "", true},
		{"native", old + "UPTIGHT_WEB_AUTH=native\n", false},
		{"header", "UPTIGHT_WEB_AUTH=header\n" + old, false},
		{"header, CRLF", "UPTIGHT_WEB_AUTH=header\r\n", false},
		{"indented", "  UPTIGHT_WEB_AUTH=native\n", false},
		{"export", "export UPTIGHT_WEB_AUTH=header\n", false},
		{"web.env.example", string(example), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			web := filepath.Join(dir, "web.env")
			require.NoError(t, os.WriteFile(web, []byte(tc.in), 0o640))
			want := tc.in
			if tc.added {
				if want != "" && !strings.HasSuffix(want, "\n") {
					want += "\n"
				}
				want += keptHeader
			}
			for run := 1; run <= 2; run++ {
				out, err := runShell(t, block, `keep_web_auth_header "$1"`, web)
				require.Empty(t, out)
				require.Equal(t, tc.added && run == 1, err == nil, "run %d", run)
				got, rerr := os.ReadFile(web)
				require.NoError(t, rerr)
				require.Equal(t, want, string(got), "run %d", run)
				st, serr := os.Stat(web)
				require.NoError(t, serr)
				require.Equal(t, fs.FileMode(0o640), st.Mode().Perm())
				entries, _ := os.ReadDir(dir)
				require.Len(t, entries, 1, "no dpkg-tmp left")
			}
		})
	}
	// A symlink, even to a web.env without the line, is left alone; so is a
	// missing web.env.
	dir := t.TempDir()
	target := writeFile(t, dir, "target.env", old)
	link := filepath.Join(dir, "link.env")
	require.NoError(t, os.Symlink(target, link))
	_, err = runShell(t, block, `keep_web_auth_header "$1"`, link)
	require.Error(t, err)
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, old, string(got))
	_, err = runShell(t, block, `keep_web_auth_header "$1"`, filepath.Join(dir, "missing.env"))
	require.Error(t, err)
	_, err = os.Stat(filepath.Join(dir, "missing.env"))
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// TestPackagedBlankWebAPIToken checks that a new web.env next to a native
// central keeps no api_token: native mode never uses it.
func TestPackagedBlankWebAPIToken(t *testing.T) {
	block := shellBlock(t, filepath.Join(webDebDir, "uptight-web.postinst"), "central_auth")
	dir := t.TempDir()
	web := filepath.Join(dir, "web.env")
	in := "UPTIGHT_WEB_AUTH=native\nUPTIGHT_WEB_TOKEN=\nUPTIGHT_API_TOKEN=abc\r\n# UPTIGHT_API_TOKEN=keep\n"
	require.NoError(t, os.WriteFile(web, []byte(in), 0o640))
	out, err := runShell(t, block, `blank_web_api_token "$1"`, web)
	require.NoError(t, err)
	require.Empty(t, out)
	got, err := os.ReadFile(web)
	require.NoError(t, err)
	require.Equal(t, "UPTIGHT_WEB_AUTH=native\nUPTIGHT_WEB_TOKEN=\nUPTIGHT_API_TOKEN=\n# UPTIGHT_API_TOKEN=keep\n", string(got))
	st, err := os.Stat(web)
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o640), st.Mode().Perm())
	entries, _ := os.ReadDir(dir)
	require.Len(t, entries, 1, "no dpkg-tmp left")

	target := writeFile(t, dir, "target.env", "UPTIGHT_API_TOKEN=abc\n")
	link := filepath.Join(dir, "link.env")
	require.NoError(t, os.Symlink(target, link))
	_, err = runShell(t, block, `blank_web_api_token "$1"`, link)
	require.Error(t, err)
	got, err = os.ReadFile(target)
	require.NoError(t, err)
	require.Equal(t, "UPTIGHT_API_TOKEN=abc\n", string(got))
}

// runWebPostinst runs uptight-web's postinst with args, its /etc/uptight
// under root and the system commands it calls stubbed (dpkg
// --compare-versions knows only 0.12.0 and earlier as older than 0.12.1).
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
		"dpkg": `[ "$1" = --compare-versions ] && [ "$3" = lt ] && [ "$4" = '0.12.1~' ] || exit 2
case "$2" in 0.12.0* | 0.11.* | 0.[0-9].*) exit 0 ;; *) exit 1 ;; esac`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	}
	cmd := exec.Command("sh", append([]string{"-c", script, "postinst"}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	require.NoError(t, cmd.Run(), errb.String())
	require.Empty(t, errb.String())
	return out.String()
}

// TestPackagedWebPostinstConfigure runs uptight-web's postinst configure:
// a new web.env follows central's auth.mode, and an upgrade from before
// native was the default keeps a web.env that names no mode in header mode.
func TestPackagedWebPostinstConfigure(t *testing.T) {
	api, relay := strings.Repeat("ef", 32), strings.Repeat("34", 32)
	packaged := packagedServerYAML(t, api, relay)
	native := func(tokens string) string {
		return "api_token: \"" + api + "\"\npublic_url: http://localhost:8091\nauth:\n  mode: native\n" + tokens
	}
	old := "UPTIGHT_API_URL=http://localhost:8090\nUPTIGHT_WEB_TOKEN=" + relay + "\nUPTIGHT_API_TOKEN=\n"
	envLine := func(web, key string) (string, bool) {
		val, found := "", false
		for _, l := range strings.Split(web, "\n") {
			if v, ok := strings.CutPrefix(l, key+"="); ok {
				val, found = v, true
			}
		}
		return val, found
	}

	t.Run("upgrade", func(t *testing.T) {
		for _, tc := range []struct {
			name, from, web string
			added           bool
		}{
			{"from 0.12.0, no mode", "0.12.0-0uptight1~24.04", old, true},
			{"from 0.11, no mode", "0.11.3-0uptight1~22.04", old, true},
			{"from 0.12.0, native", "0.12.0-0uptight1~24.04", old + "UPTIGHT_WEB_AUTH=native\n", false},
			{"from 0.12.0, header", "0.12.0-0uptight1~24.04", "UPTIGHT_WEB_AUTH=header\n" + old, false},
			{"from 0.12.1, no mode on purpose", "0.12.1-0uptight1~24.04", old, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				root := t.TempDir()
				etc := filepath.Join(root, "etc")
				require.NoError(t, os.MkdirAll(etc, 0o755))
				writeFile(t, etc, "server.yaml", packaged)
				web := filepath.Join(etc, "web.env")
				require.NoError(t, os.WriteFile(web, []byte(tc.web), 0o640))
				out := runWebPostinst(t, root, "configure", tc.from)
				got, err := os.ReadFile(web)
				require.NoError(t, err)
				if tc.added {
					require.Equal(t, tc.web+keptHeader, string(got))
					require.Contains(t, out, "added UPTIGHT_WEB_AUTH=header to ")
				} else {
					require.Equal(t, tc.web, string(got))
					require.Empty(t, out)
				}
				st, err := os.Stat(web)
				require.NoError(t, err)
				require.Equal(t, fs.FileMode(0o640), st.Mode().Perm())
				// Configuring again (dpkg-reconfigure, or the next upgrade)
				// changes nothing.
				require.Empty(t, runWebPostinst(t, root, "configure", "0.12.1-0uptight1~24.04"))
				again, err := os.ReadFile(web)
				require.NoError(t, err)
				require.Equal(t, string(got), string(again))
			})
		}
	})

	for _, tc := range []struct {
		name, server, mode, webToken, out string
	}{
		{"native central", packaged, "native", relay, "at http://localhost:8091 on this host"},
		{"native central, relay token a reference", native("  web_tokens:\n    - name: web\n      token: ${UPTIGHT_WEB_TOKEN}\n"), "native", "", "set UPTIGHT_WEB_TOKEN in "},
		{"native central, relay tokens in flow style", native("  web_tokens: [{name: web, token: " + relay + "}]\n"), "native", "", "set UPTIGHT_WEB_TOKEN in "},
		{"native central, no relay token", native(""), "native", "", "set UPTIGHT_WEB_TOKEN in "},
		{"header central", "api_token: \"" + api + "\"\nauth:\n  web_tokens:\n    - name: web\n      token: " + relay + "\n", "header", relay, "because central does"},
		{"central on another host", "", "native", "", "central runs on another host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			etc := filepath.Join(root, "etc")
			require.NoError(t, os.MkdirAll(etc, 0o755))
			if tc.server != "" {
				writeFile(t, etc, "server.yaml", tc.server)
			}
			out := runWebPostinst(t, root, "configure", "")
			require.Contains(t, out, tc.out)
			raw, err := os.ReadFile(filepath.Join(etc, "web.env"))
			require.NoError(t, err)
			web := string(raw)
			mode, _ := envLine(web, "UPTIGHT_WEB_AUTH")
			require.Equal(t, tc.mode, mode)
			tok, _ := envLine(web, "UPTIGHT_WEB_TOKEN")
			require.Equal(t, tc.webToken, tok)
			apiTok, found := envLine(web, "UPTIGHT_API_TOKEN")
			require.True(t, found)
			if tc.mode == "native" {
				require.Empty(t, apiTok, "native mode never uses the api_token")
				require.NotContains(t, out, "header mode")
			}
			require.NotContains(t, web, "Added by the uptight-web package on upgrade")
			entries, _ := os.ReadDir(etc)
			for _, e := range entries {
				require.NotContains(t, e.Name(), "dpkg-tmp")
			}
		})
	}
}
