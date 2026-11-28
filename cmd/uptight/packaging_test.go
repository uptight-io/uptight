package main

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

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

func TestPackagedServerYAML(t *testing.T) {
	t.Setenv("UPTIGHT_DATABASE_URL", "")
	t.Setenv("UPTIGHT_API_TOKEN", "")
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	t.Setenv("UPTIGHT_MCP_TOKEN", "")
	t.Setenv("UPTIGHT_WEB_TOKEN", "")
	t.Setenv("UPTIGHT_AUTH_SECRET_KEY", "")
	block := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "gen_server_yaml")
	tmpl := filepath.Join(templates, "server.example.yaml")
	api, enr, mcp, relay := strings.Repeat("ab", 32), strings.Repeat("cd", 16), strings.Repeat("ef", 16), strings.Repeat("12", 32)

	out, err := runShell(t, block, `gen_server_yaml "$1" "$2" "$3" "$4" "$5"`, tmpl, api, enr, mcp, relay)
	require.NoError(t, err, "gen_server_yaml no longer matches dist/templates/server.example.yaml")
	raw, err := os.ReadFile(tmpl)
	require.NoError(t, err)
	// The two generated tokens add two lines each, and the appended auth
	// block (a blank line, two comment lines, four lines of YAML) seven.
	require.Equal(t, strings.Count(string(raw), "\n")+4+7, strings.Count(out, "\n"), "only the generated tokens add lines")
	require.True(t, strings.HasSuffix(out, "\nauth:\n  web_tokens:\n    - name: web\n      token: \""+relay+"\"\n"),
		"the auth block is appended last")

	p := writeFile(t, t.TempDir(), "server.yaml", out)
	_, err = config.LoadServerConfig(p)
	require.EqualError(t, err, "database_url is required", "database_url is the one value left to set")

	t.Setenv("UPTIGHT_DATABASE_URL", "postgres://uptight@localhost/uptight")
	sc, err := config.LoadServerConfig(p)
	require.NoError(t, err)
	require.Equal(t, api, sc.APIToken)
	require.Equal(t, []config.EnrollmentToken{{Name: "default", Token: enr}}, sc.Agents.EnrollmentTokens)
	require.Equal(t, []config.MCPToken{{Name: "default", Token: mcp}}, sc.MCP.Tokens)
	require.True(t, sc.MCP.Enabled(), "a new install serves MCP tokens made in Settings > Tokens too")
	require.NotNil(t, sc.MCP.Enable, "mcp.enabled is written, not inferred from the token")
	require.Equal(t, "/etc/uptight/secrets.yaml", sc.SecretsFile)
	require.Equal(t, "/etc/uptight/config", sc.Config.Dir)
	require.Equal(t, "127.0.0.1:8090", sc.Listen, "the starter check probes this address")
	require.Equal(t, config.AuthModeHeader, sc.Auth.Mode, "a new install stays in header mode")
	require.Equal(t, []config.WebToken{{Name: "web", Token: relay}}, sc.Auth.WebTokens)
	require.Empty(t, sc.Auth.SecretKey)
	require.Equal(t, authz.RoleAdmin, sc.Auth.Header.DefaultRole)

	// A template line it relies on going away is an error, not a quiet miss.
	for _, r := range [][2]string{
		{"\napi_token: \"\"\n", "\napi_token: x\n"},
		{"\n  tokens: []\n", "\n  tokens: [x]\n"},
		{"\n  # enabled: true\n", "\n  # enabled: false\n"},
	} {
		require.Contains(t, string(raw), r[0])
		broken := writeFile(t, t.TempDir(), "server.example.yaml", strings.Replace(string(raw), r[0], r[1], 1))
		_, err = runShell(t, block, `gen_server_yaml "$1" "$2" "$3" "$4" "$5"`, broken, api, enr, mcp, relay)
		require.Error(t, err, "template without %q", r[0])
	}

	// The relay token is required: a four-argument call fails.
	_, err = runShell(t, block, `gen_server_yaml "$1" "$2" "$3" "$4"`, tmpl, api, enr, mcp)
	require.Error(t, err)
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
// api and relay as its api_token and relay token.
func packagedServerYAML(t *testing.T, api, relay string) string {
	t.Helper()
	gen := shellBlock(t, filepath.Join(debDir, "uptight.postinst"), "gen_server_yaml")
	out, err := runShell(t, gen, `gen_server_yaml "$1" "$2" "$3" "$4" "$5"`, filepath.Join(templates, "server.example.yaml"),
		api, strings.Repeat("0", 32), strings.Repeat("1", 32), relay)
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
// both postinsts leave it: it keeps the package's relay token, adds a secret
// key, and finds web.env already holding that token.
func TestPackagedAuthInit(t *testing.T) {
	cliEnvClean(t)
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
	require.Contains(t, r.stderr, "Added auth.secret_key")
	require.Contains(t, r.stderr, "Kept the auth.web_tokens")
	sc, err := config.LoadServerConfig(path)
	require.NoError(t, err)
	require.Equal(t, []config.WebToken{{Name: "web", Token: relay}}, sc.Auth.WebTokens)
	require.NotEmpty(t, sc.Auth.SecretKey)
	require.Equal(t, config.AuthModeHeader, sc.Auth.Mode)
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
