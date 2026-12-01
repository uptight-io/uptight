package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// sampleServerYAML is the packaged server.yaml template filled in as the
// postinst fills it, with a database_url and a config dir.
func sampleServerYAML(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile("../../dist/templates/server.example.yaml")
	require.NoError(t, err)
	s := string(b)
	for old, repl := range map[string]string{
		"api_token: \"\"":                  "api_token: \"" + testAPIToken + "\"",
		"database_url: \"\"":               "database_url: \"postgres://u@127.0.0.1:1/x\"",
		"  dir: /etc/uptight/config":       "  dir: " + dir,
		"  enrollment_tokens: []":          "  enrollment_tokens:\n    - name: default\n      token: \"" + strings.Repeat("e", 32) + "\"",
		"  tokens: []\n  #  - name: alice": "  tokens:\n    - name: default\n      token: \"" + strings.Repeat("m", 32) + "\"\n  #  - name: alice",
	} {
		require.Equal(t, 1, strings.Count(s, old), old)
		s = strings.Replace(s, old, repl, 1)
	}
	return s
}

// sampleWebEnv is deploy/web.env.example holding the api_token, as a
// web.env from before the relay token does.
func sampleWebEnv(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../deploy/web.env.example")
	require.NoError(t, err)
	s := string(b)
	if strings.Contains(s, "\nUPTIGHT_API_TOKEN=\n") {
		return strings.Replace(s, "\nUPTIGHT_API_TOKEN=\n", "\nUPTIGHT_API_TOKEN="+testAPIToken+"\n", 1)
	}
	return s + "UPTIGHT_API_TOKEN=" + testAPIToken + "\n"
}

func TestAuthInitOnSampleServerYAML(t *testing.T) {
	cliEnvClean(t)
	dir := t.TempDir()
	orig := sampleServerYAML(t, dir)
	path := writeFile(t, dir, "server.yaml", orig)
	require.NoError(t, os.Chmod(path, 0o640))
	webEnv := writeFile(t, dir, "web.env", sampleWebEnv(t))
	require.NoError(t, os.Chmod(webEnv, 0o640))
	_, err := config.LoadServerConfig(path)
	require.ErrorContains(t, err, "server.yaml has no auth.mode, and built-in sign-in (native, the default) needs: auth.secret_key",
		"the sample has no auth block, so it needs auth init")

	r := runCLI(runAuth, path, "init", "--web-env", webEnv)
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Added auth.secret_key")
	require.Contains(t, r.stderr, `Added the relay token "web"`)
	require.Contains(t, r.stderr, "Removed UPTIGHT_API_TOKEN")
	require.Contains(t, r.stderr, "systemctl restart uptight")
	require.Empty(t, r.stdout, "no secret on stdout")

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(after), orig), "server.yaml is only appended to; every comment stays")
	sc, err := config.LoadServerConfig(path)
	require.NoError(t, err)
	require.Equal(t, config.AuthModeNative, sc.Auth.Mode, "no auth.mode is native")
	require.True(t, sc.AuthModeImplicit(), "auth init writes no mode")
	key, err := auth.DecodeKey(sc.Auth.SecretKey)
	require.NoError(t, err)
	require.Len(t, key, auth.KeySize)
	require.Len(t, sc.Auth.WebTokens, 1)
	require.Equal(t, "web", sc.Auth.WebTokens[0].Name)
	relay := sc.Auth.WebTokens[0].Token
	require.GreaterOrEqual(t, len(relay), config.MinWebTokenLen)
	fi, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o640), fi.Mode().Perm())

	env, err := os.ReadFile(webEnv)
	require.NoError(t, err)
	require.Contains(t, string(env), "\nUPTIGHT_WEB_TOKEN="+relay+"\n")
	require.NotContains(t, string(env), "UPTIGHT_API_TOKEN="+testAPIToken)
	require.NotContains(t, string(env), testAPIToken, "the web host no longer holds the api_token")
	require.Contains(t, string(env), "UPTIGHT_API_URL=http://127.0.0.1:8090", "other lines stay")
	fi, err = os.Stat(webEnv)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o640), fi.Mode().Perm())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		require.NotContains(t, e.Name(), "uptight-tmp", "no temp file left")
	}

	// Idempotent: a second run changes nothing.
	r = runCLI(runAuth, path, "init", "--web-env", webEnv)
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Kept the auth.secret_key")
	require.Contains(t, r.stderr, "Kept the auth.web_tokens")
	require.Contains(t, r.stderr, "set in "+webEnv+" already")
	require.NotContains(t, r.stderr, "systemctl restart")
	again, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, string(after), string(again))
	envAgain, err := os.ReadFile(webEnv)
	require.NoError(t, err)
	require.Equal(t, string(env), string(envAgain))
}

func TestAuthInitExistingAuthBlocks(t *testing.T) {
	cliEnvClean(t)
	key := auth.GenerateKey()
	relay := strings.Repeat("r", 40)
	cases := map[string]struct {
		auth      string
		keepKey   string // the secret key that must stay
		keepToken string // the relay token that must stay
	}{
		"mode only":            {auth: "auth:\n  mode: header\n  header:\n    default_role: viewer\n"},
		"four-space indent":    {auth: "auth:\n    mode: header # comment\n"},
		"empty":                {auth: "auth:\n"},
		"empty flow":           {auth: "auth: {}\n"},
		"empty web tokens":     {auth: "auth:\n  web_tokens: []\n  secret_key: \"\"\n"},
		"null web tokens":      {auth: "auth:\n  secret_key:\n  web_tokens:\n"},
		"key kept":             {auth: "auth:\n  secret_key: " + key + "\n", keepKey: key},
		"token kept":           {auth: "auth:\n  web_tokens:\n    - name: proxy\n      token: " + relay + "\n", keepToken: relay},
		"both kept, then more": {auth: "auth:\n  secret_key: " + key + "\n  web_tokens:\n    - {name: web, token: " + relay + "}\nlisten: :8090\n", keepKey: key, keepToken: relay},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeFile(t, dir, "server.yaml", "database_url: postgres://u@127.0.0.1:1/x\napi_token: \""+testAPIToken+
				"\"\nconfig:\n  dir: "+dir+"\n"+tc.auth)
			webEnv := writeFile(t, dir, "web.env", "UPTIGHT_API_URL=http://127.0.0.1:8090\nUPTIGHT_API_TOKEN="+testAPIToken+"\n")
			r := runCLI(runAuth, path, "init", "--web-env", webEnv)
			require.Equal(t, 0, r.code, r.stderr)
			sc, err := config.LoadServerConfigWith(path, authInitLoad)
			require.NoError(t, err)
			if sc.Auth.Native() {
				require.Contains(t, r.stderr, "Set public_url in "+path, "native without public_url: say what is left")
				_, err = config.LoadServerConfig(path)
				require.ErrorContains(t, err, "public_url", "central needs it")
			} else {
				require.NotContains(t, r.stderr, "Set public_url")
			}
			_, err = auth.DecodeKey(sc.Auth.SecretKey)
			require.NoError(t, err)
			if tc.keepKey != "" {
				require.Equal(t, tc.keepKey, sc.Auth.SecretKey)
			}
			require.NotEmpty(t, sc.Auth.WebTokens)
			token := pickWebToken(sc.Auth.WebTokens)
			if tc.keepToken != "" {
				require.Equal(t, tc.keepToken, token)
			}
			env, err := os.ReadFile(webEnv)
			require.NoError(t, err)
			require.Equal(t, "UPTIGHT_API_URL=http://127.0.0.1:8090\n"+
				"# uptight-web's relay token: a token from auth.web_tokens in server.yaml. It replaces UPTIGHT_API_TOKEN.\n"+
				"UPTIGHT_WEB_TOKEN="+token+"\n", string(env))
			before, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, 0, runCLI(runAuth, path, "init", "--web-env", webEnv).code)
			after, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, string(before), string(after), "idempotent")
		})
	}
}

func TestAuthInitRefusals(t *testing.T) {
	cliEnvClean(t)
	dir := t.TempDir()
	base := "database_url: postgres://u@127.0.0.1:1/x\napi_token: \"" + testAPIToken + "\"\nconfig:\n  dir: " + dir + "\n"

	path := writeFile(t, dir, "flow.yaml", base+"auth: {mode: header}\n")
	r := runCLI(runAuth, path, "init", "--web-env", filepath.Join(dir, "none.env"))
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "flow style")

	// An edit that would not load leaves server.yaml as it was.
	bad := base + "auth:\n  previous_secret_keys: [nope]\n"
	path = writeFile(t, dir, "bad.yaml", bad)
	r = runCLI(runAuth, path, "init", "--web-env", filepath.Join(dir, "none.env"))
	require.Equal(t, 78, r.code, r.stderr)
	require.Contains(t, r.stderr, "is unchanged")
	require.Contains(t, r.stderr, "bad.yaml")
	require.NotContains(t, r.stderr, "uptight-tmp")
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, bad, string(got))

	// No web.env on this host: server.yaml is still set up.
	path = writeFile(t, dir, "ok.yaml", base)
	r = runCLI(runAuth, path, "init", "--web-env", filepath.Join(dir, "none.env"))
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "On the uptight-web host, set UPTIGHT_WEB_TOKEN")

	// A web.env with another relay token is left alone.
	other := "UPTIGHT_WEB_TOKEN=" + strings.Repeat("o", 40) + "\n"
	webEnv := writeFile(t, dir, "other.env", other)
	r = runCLI(runAuth, path, "init", "--web-env", webEnv)
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "different UPTIGHT_WEB_TOKEN")
	got, err = os.ReadFile(webEnv)
	require.NoError(t, err)
	require.Equal(t, other, string(got))

	// --keep-api-token is gone: uptight-web no longer reads UPTIGHT_API_TOKEN.
	webEnv = writeFile(t, dir, "keep.env", "UPTIGHT_API_TOKEN=abc\nUPTIGHT_WEB_TOKEN=\n")
	r = runCLI(runAuth, path, "init", "--web-env", webEnv, "--keep-api-token")
	require.Equal(t, 2, r.code, r.stderr)
	// An empty UPTIGHT_WEB_TOKEN line is filled and UPTIGHT_API_TOKEN goes.
	r = runCLI(runAuth, path, "init", "--web-env", webEnv)
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Removed UPTIGHT_API_TOKEN")
	sc, err := config.LoadServerConfigWith(path, authInitLoad)
	require.NoError(t, err)
	got, err = os.ReadFile(webEnv)
	require.NoError(t, err)
	require.Equal(t, "UPTIGHT_WEB_TOKEN="+sc.Auth.WebTokens[0].Token+"\n", string(got))

	// A symlinked web.env is left alone.
	link := filepath.Join(dir, "link.env")
	require.NoError(t, os.Symlink(webEnv, link))
	r = runCLI(runAuth, path, "init", "--web-env", link)
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "symlink")
}

func TestAuthInitRespectsEnvOverrides(t *testing.T) {
	cliEnvClean(t)
	dir := t.TempDir()
	envRelay := strings.Repeat("v", 40)
	t.Setenv("UPTIGHT_AUTH_SECRET_KEY", auth.GenerateKey())
	t.Setenv("UPTIGHT_WEB_TOKEN", envRelay)
	base := "database_url: postgres://u@127.0.0.1:1/x\napi_token: \"" + testAPIToken + "\"\nconfig:\n  dir: " + dir + "\n"
	path := writeFile(t, dir, "server.yaml", base)
	webEnv := writeFile(t, dir, "web.env", "UPTIGHT_API_URL=x\n")
	r := runCLI(runAuth, path, "init", "--web-env", webEnv)
	require.Equal(t, 0, r.code, r.stderr)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, base, string(got), "the variables central reads already set both")
	env, err := os.ReadFile(webEnv)
	require.NoError(t, err)
	require.Contains(t, string(env), "UPTIGHT_WEB_TOKEN="+envRelay+"\n")
}

// TestAuthInitBeforePublicURL: on a server.yaml with no auth block and no
// public_url (native by default), auth init adds the secret key and the
// relay token and says public_url is still needed; once it is set, central
// loads.
func TestAuthInitBeforePublicURL(t *testing.T) {
	cliEnvClean(t)
	dir := t.TempDir()
	base := "database_url: postgres://u@127.0.0.1:1/x\napi_token: \"" + testAPIToken + "\"\nconfig:\n  dir: " + dir + "\n"
	path := writeFile(t, dir, "server.yaml", base)
	_, err := config.LoadServerConfig(path)
	require.ErrorContains(t, err, "Set public_url (the address people open, such as https://<host>:8091), then run `sudo uptight auth init`")

	r := runCLI(runAuth, path, "init", "--web-env", filepath.Join(dir, "none.env"))
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Added auth.secret_key")
	require.Contains(t, r.stderr, "Set public_url in "+path+" to the address people open, such as https://<host>:8091")
	require.Contains(t, r.stderr, "native, the default without auth.mode")
	_, err = config.LoadServerConfig(path)
	require.ErrorContains(t, err, "needs: public_url")

	writeFile(t, dir, "server.yaml", mustRead(t, path)+"public_url: https://192.168.1.10:8091\n")
	sc, err := config.LoadServerConfig(path)
	require.NoError(t, err)
	require.True(t, sc.Auth.Native())
	r = runCLI(runAuth, path, "init", "--web-env", filepath.Join(dir, "none.env"))
	require.Equal(t, 0, r.code, r.stderr)
	require.NotContains(t, r.stderr, "Set public_url")

	// A public_url of the wrong form is still refused.
	writeFile(t, dir, "server.yaml", base+"public_url: https://uptight.example.com/sub\n")
	r = runCLI(runAuth, path, "init", "--web-env", filepath.Join(dir, "none.env"))
	require.Equal(t, 78, r.code, r.stderr)
	require.Contains(t, r.stderr, "must have no path")
}

func TestAuthReseal(t *testing.T) {
	oldKey, newKey, otherKey := auth.GenerateKey(), auth.GenerateKey(), auth.GenerateKey()
	path, st := cliDB(t, "auth:\n  secret_key: "+oldKey+"\n")
	ctx := context.Background()
	oldSealer, err := auth.ParseSealer(oldKey, nil)
	require.NoError(t, err)

	mk := func(name string) store.User {
		u, err := st.CreateUser(ctx, store.NewUser{Username: name, Origin: store.OriginNative, Role: authz.RoleViewer,
			CreatedBy: "t", CreatedVia: "cli"}, nil)
		require.NoError(t, err)
		return u
	}
	alice, bob := mk("alice"), mk("bob")
	require.NoError(t, st.BeginTOTP(ctx, alice.ID, oldSealer.Seal([]byte("seed-a"), auth.SealAD("totp", alice.ID))))
	require.NoError(t, st.BeginTOTP(ctx, bob.ID, oldSealer.Seal([]byte("seed-b"), auth.SealAD("totp", bob.ID))))
	sess, err := st.CreateSession(ctx, store.NewSession{TokenHash: auth.HashToken("s"), UserID: alice.ID, Method: "oidc:okta",
		Idle: time.Hour, Absolute: time.Hour})
	require.NoError(t, err)
	require.NoError(t, st.SetSessionIdPTokens(ctx, sess.ID, nil, oldSealer.Seal([]byte("refresh"), auth.SealAD("refresh_token", sess.ID))))

	// Nothing to do while the key has not changed.
	r := runCLI(runAuth, path, "reseal")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Sealed 0 values again with auth.secret_key; 3 values already used it.")

	// Rotate: the new key seals, the old one only opens.
	writeFile(t, filepath.Dir(path), "server.yaml", strings.Replace(mustRead(t, path),
		"secret_key: "+oldKey, "secret_key: "+newKey+"\n  previous_secret_keys: ["+oldKey+"]", 1))
	r = runCLI(runAuth, path, "reseal")
	require.Equal(t, 0, r.code, r.stderr)
	require.Contains(t, r.stderr, "Sealed 3 values again")
	require.Contains(t, r.stderr, "you can remove auth.previous_secret_keys")
	rows := cliAudit(t, st, "auth.reseal")
	require.Len(t, rows, 2)

	newOnly, err := auth.ParseSealer(newKey, nil)
	require.NoError(t, err)
	totp, err := st.TOTPOf(ctx, alice.ID)
	require.NoError(t, err)
	pt, stale, err := newOnly.Open(totp.SecretEnc, auth.SealAD("totp", alice.ID))
	require.NoError(t, err)
	require.False(t, stale)
	require.Equal(t, "seed-a", string(pt))
	var refresh []byte
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT refresh_token_enc FROM sessions WHERE id = $1`, sess.ID).Scan(&refresh))
	pt, _, err = newOnly.Open(refresh, auth.SealAD("refresh_token", sess.ID))
	require.NoError(t, err)
	require.Equal(t, "refresh", string(pt))

	// A value sealed with a key server.yaml does not have is reported, and
	// left as it is.
	otherSealer, err := auth.ParseSealer(otherKey, nil)
	require.NoError(t, err)
	carol := mk("carol")
	lost := otherSealer.Seal([]byte("seed-c"), auth.SealAD("totp", carol.ID))
	require.NoError(t, st.BeginTOTP(ctx, carol.ID, lost))
	r = runCLI(runAuth, path, "reseal")
	require.Equal(t, 1, r.code)
	require.Contains(t, r.stderr, "1 value could not be opened: two-factor seed of user "+strconv.FormatInt(carol.ID, 10))
	require.Contains(t, r.stderr, "uptight users totp-reset")
	totp, err = st.TOTPOf(ctx, carol.ID)
	require.NoError(t, err)
	require.Equal(t, lost, totp.SecretEnc)

	// Without a secret key there is nothing to reseal.
	writeFile(t, filepath.Dir(path), "server.yaml", strings.Replace(mustRead(t, path),
		"  secret_key: "+newKey+"\n  previous_secret_keys: ["+oldKey+"]\n", "", 1))
	r = runCLI(runAuth, path, "reseal")
	require.Equal(t, 78, r.code, r.stderr)
	require.Contains(t, r.stderr, "auth.secret_key is not set")
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	require.NoError(t, err)
	return string(b)
}
