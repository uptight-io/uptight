package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
)

var (
	testAPIToken = strings.Repeat("a", 40)
	testWebToken = strings.Repeat("w", 40)
	testKey      = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	testKey2     = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("j", 32)))
)

// clearAuthEnv empties every variable LoadServerConfig reads for these tests.
func clearAuthEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"UPTIGHT_DATABASE_URL", "UPTIGHT_API_TOKEN", "UPTIGHT_ENROLLMENT_TOKEN", "UPTIGHT_MCP_TOKEN",
		"UPTIGHT_MAINTENANCE_TOKEN", "UPTIGHT_WEB_TOKEN", "UPTIGHT_AUTH_SECRET_KEY", "UPTIGHT_WEB_ALLOW_HTTP",
		"UPTIGHT_OIDC_OKTA_CLIENT_SECRET", "UPTIGHT_OIDC_MY_IDP_CLIENT_SECRET", "UPTIGHT_NVD_API_KEY"} {
		t.Setenv(k, "")
	}
}

// authBase is a valid server.yaml without an auth block.
func authBase() string {
	return "database_url: d\napi_token: " + testAPIToken + "\nconfig:\n  dir: /x\npublic_url: https://uptight.example.com\n"
}

// nativeAuth is a valid native auth block, followed by extra lines (each
// indented by two spaces already).
func nativeAuth(extra string) string {
	return authBase() + "auth:\n  mode: native\n  secret_key: " + testKey + "\n  web_tokens:\n    - name: web\n      token: " +
		testWebToken + "\n" + extra
}

// oktaProvider is a valid auth.oidc entry, followed by extra lines (each
// indented by six spaces).
func oktaProvider(extra string) string {
	return "  oidc:\n    - name: okta\n      preset: okta\n      issuer: https://example.okta.com/oauth2/default\n" +
		"      client_id: 0oa1\n      client_secret: s3cret-value\n" + extra
}

func loadAuthYAML(t *testing.T, body string) (*ServerConfig, error) {
	t.Helper()
	return LoadServerConfig(writeServerYAML(t, body))
}

func TestAuthAbsentIsHeaderModeAsBefore(t *testing.T) {
	clearAuthEnv(t)
	c, err := loadAuthYAML(t, authBase())
	require.NoError(t, err)
	a := c.Auth
	require.Equal(t, AuthModeHeader, a.Mode)
	require.False(t, a.Native())
	require.True(t, a.HeaderAllowed())
	require.False(t, a.Combined())
	require.Equal(t, authz.RoleAdmin, a.Header.DefaultRole, "upgraded installs keep everyone admin")
	require.Equal(t, "admin", a.APITokenAccess)
	require.Empty(t, a.WebTokens)
	require.Equal(t, 8*time.Hour, a.Session.IdleTimeout.Duration)
	require.Equal(t, 24*time.Hour, a.Session.AbsoluteTimeout.Duration)
	require.Equal(t, 336*time.Hour, a.Session.DeviceIdle())
	require.Equal(t, 720*time.Hour, a.Session.DeviceAbsolute())
	require.True(t, a.Session.DeviceSessions())
	require.Equal(t, 15*time.Minute, a.Session.ReauthWindow.Duration)
	require.True(t, a.Local.On())
	require.Equal(t, "admin", a.Local.RequireTOTP)
	require.Equal(t, 12, a.Local.PasswordMinLength)
	require.Equal(t, LockoutConfig{Attempts: 10, Window: Duration{15 * time.Minute}, Duration: Duration{15 * time.Minute}}, a.Local.Lockout)
	require.Equal(t, 2160*time.Hour, a.Tokens.DefaultLifetime.Duration)
	require.Equal(t, 8760*time.Hour, a.Tokens.MaxLifetime.Duration)
	require.Empty(t, a.Warnings())
	require.False(t, a.UsesRoleMapping())

	// A header-mode block needs nothing else, not even a secret key.
	c, err = loadAuthYAML(t, authBase()+"auth:\n  mode: header\n  header:\n    default_role: viewer\n")
	require.NoError(t, err)
	require.Equal(t, authz.RoleViewer, c.Auth.Header.DefaultRole)
}

func TestAuthNativeDefaults(t *testing.T) {
	clearAuthEnv(t)
	c, err := loadAuthYAML(t, nativeAuth(""))
	require.NoError(t, err)
	a := c.Auth
	require.True(t, a.Native())
	require.False(t, a.HeaderAllowed(), "native mode refuses X-Forwarded-User without header.enabled")
	require.Equal(t, authz.RoleNone, a.Header.DefaultRole)
	require.Equal(t, "off", a.APITokenAccess, "api_token is only the cluster secret in native mode")
	require.Equal(t, []WebToken{{Name: "web", Token: testWebToken}}, a.WebTokens)
	cur, prev, err := a.Keys()
	require.NoError(t, err)
	require.Equal(t, []byte(strings.Repeat("k", 32)), cur)
	require.Empty(t, prev)

	// device timeouts of 0 remove "keep me signed in".
	c, err = loadAuthYAML(t, nativeAuth("  session:\n    device_idle_timeout: 0s\n"))
	require.NoError(t, err)
	require.False(t, c.Auth.Session.DeviceSessions())
	require.Equal(t, time.Duration(0), c.Auth.Session.DeviceIdle())
	require.Equal(t, 720*time.Hour, c.Auth.Session.DeviceAbsolute())
}

func TestAuthRefusals(t *testing.T) {
	clearAuthEnv(t)
	noURL := strings.Replace(nativeAuth(""), "public_url: https://uptight.example.com\n", "", 1)
	httpURL := strings.Replace(nativeAuth(""), "https://uptight.example.com", "http://uptight.example.com", 1)
	noKey := strings.Replace(nativeAuth(""), "  secret_key: "+testKey+"\n", "", 1)
	noWeb := authBase() + "auth:\n  mode: native\n  secret_key: " + testKey + "\n"
	cases := map[string]struct{ body, err string }{
		"unknown mode": {authBase() + "auth:\n  mode: saml\n", `auth.mode "saml" is unknown`},
		"unknown key":  {nativeAuth("  bogus: 1\n"), "bogus"},
		"native without a way in": {nativeAuth("  local:\n    enabled: false\n"),
			"auth.mode native needs a way to sign in"},
		"native without public_url":   {noURL, "public_url is required in native mode"},
		"native with http public_url": {httpURL, "public_url must be https in native mode"},
		"native with a public_url query": {strings.Replace(nativeAuth(""), "https://uptight.example.com", "https://uptight.example.com/?a=b", 1),
			"public_url must be an https URL"},
		"native without secret_key": {noKey + "  local:\n    require_totp: none\n", "auth.secret_key is required in native mode"},
		"require_totp without secret_key": {noKey,
			"auth.local.require_totp: admin needs auth.secret_key"},
		"short secret_key": {strings.Replace(nativeAuth(""), testKey, base64.StdEncoding.EncodeToString([]byte("short")), 1),
			"auth.secret_key must be base64 of 32 bytes, not 5 bytes"},
		"secret_key not base64":    {strings.Replace(nativeAuth(""), testKey, "not base64!!", 1), "auth.secret_key must be base64 of 32 bytes"},
		"native without web token": {noWeb, "auth.web_tokens needs at least one relay token in native mode"},
		"previous key without key": {authBase() + "auth:\n  previous_secret_keys: [" + testKey + "]\n",
			"auth.previous_secret_keys needs auth.secret_key"},
		"previous key equal to key": {nativeAuth("  previous_secret_keys: [" + testKey + "]\n"),
			"auth.previous_secret_keys[0] equals auth.secret_key"},
		"previous key short": {nativeAuth("  previous_secret_keys: [YWJj]\n"), "auth.previous_secret_keys[0] must be base64 of 32 bytes"},
		"unknown require_totp": {nativeAuth("  local:\n    require_totp: sometimes\n"),
			`auth.local.require_totp "sometimes" is unknown`},
		"short password minimum": {nativeAuth("  local:\n    password_min_length: 6\n"), "auth.local.password_min_length must be >= 8"},
		"absolute over 720h": {nativeAuth("  session:\n    absolute_timeout: 721h\n"),
			"auth.session.absolute_timeout must be <= 720h"},
		"idle over absolute": {nativeAuth("  session:\n    idle_timeout: 25h\n"),
			"auth.session.idle_timeout must be <= auth.session.absolute_timeout"},
		"device idle over absolute": {nativeAuth("  session:\n    device_idle_timeout: 800h\n"),
			"auth.session.device_idle_timeout must be <= auth.session.device_absolute_timeout"},
		"negative device idle": {nativeAuth("  session:\n    device_idle_timeout: -1h\n"),
			"auth.session.device_idle_timeout must be >= 0"},
		"token max over a year": {nativeAuth("  tokens:\n    max_lifetime: 8761h\n"), "auth.tokens.max_lifetime must be > 0 and <= 8760h"},
		"token default over max": {nativeAuth("  tokens:\n    default_lifetime: 100h\n    max_lifetime: 50h\n"),
			"auth.tokens.default_lifetime must be <= auth.tokens.max_lifetime"},
		"unknown api_token_access": {nativeAuth("  api_token_access: read\n"), `auth.api_token_access "read" is unknown`},
		"api_token_access in header mode": {authBase() + "auth:\n  api_token_access: \"off\"\n",
			"auth.api_token_access applies to native mode only"},
		"unknown header default role": {authBase() + "auth:\n  header:\n    default_role: owner\n",
			`auth.header.default_role "owner" is unknown: use none, viewer, responder, editor or admin`},
		"combined mode with responder": {nativeAuth("  header:\n    enabled: true\n    default_role: responder\n"),
			"auth.header.default_role must be none or viewer when auth.header.enabled is on in native mode"},
		"combined mode with admin": {nativeAuth("  header:\n    enabled: true\n    default_role: admin\n"),
			"auth.header.default_role must be none or viewer"},
		"header mapping unknown role": {authBase() + "auth:\n  header:\n    role_mapping:\n      - {group: sre, role: root}\n",
			`auth.header.role_mapping[0].role "root" is unknown`},
		"header mapping without group": {authBase() + "auth:\n  header:\n    role_mapping:\n      - {role: admin}\n",
			"auth.header.role_mapping[0].group is required"},

		// Relay tokens.
		"short web token": {strings.Replace(nativeAuth(""), testWebToken, strings.Repeat("w", 31), 1),
			"auth.web_tokens[0].token must be at least 32 characters"},
		"web token with space": {strings.Replace(nativeAuth(""), testWebToken, "\""+strings.Repeat("w", 32)+" x\"", 1),
			"auth.web_tokens[0].token must be printable ASCII with no spaces"},
		"web token without name": {strings.Replace(nativeAuth(""), "    - name: web\n      token", "    - token", 1),
			"auth.web_tokens[0].name is required"},
		"web token without token": {strings.Replace(nativeAuth(""), "      token: "+testWebToken+"\n", "", 1),
			"auth.web_tokens[0].token is required"},
		"duplicate web token name": {nativeAuth("    - name: web\n      token: " + strings.Repeat("v", 40) + "\n"),
			`auth.web_tokens[1].name "web" is already used`},
		"duplicate web token": {nativeAuth("    - name: web2\n      token: " + testWebToken + "\n"),
			"auth.web_tokens[1].token duplicates another relay token"},
		"web token equals api_token": {strings.Replace(nativeAuth(""), testWebToken, testAPIToken, 1),
			"auth.web_tokens[0].token must differ from api_token"},
		"web token equals enrollment token": {nativeAuth("") + "agents:\n  enrollment_tokens:\n    - name: e\n      token: " + testWebToken + "\n",
			"auth.web_tokens[0].token must differ from every agents.enrollment_tokens token"},
		"web token equals MCP token": {nativeAuth("") + "mcp:\n  tokens:\n    - name: m\n      token: " + testWebToken + "\n",
			"auth.web_tokens[0].token must differ from every mcp.tokens token"},
		"web token equals maintenance token": {nativeAuth("") + "maintenance:\n  tokens:\n    - name: m\n      token: " + testWebToken + "\n",
			"auth.web_tokens[0].token must differ from every maintenance.tokens token"},

		// OIDC providers.
		"provider without name": {nativeAuth("  oidc:\n    - issuer: https://idp.example.com\n"), "auth.oidc[0].name is required"},
		"provider name upper case": {nativeAuth(strings.Replace(oktaProvider(""), "name: okta", "name: Okta", 1)),
			`auth.oidc[0].name "Okta" must be 1-32 characters of a-z, 0-9 or '-'`},
		"duplicate provider": {nativeAuth(oktaProvider("") + strings.TrimPrefix(oktaProvider(""), "  oidc:\n")),
			`auth.oidc[1].name "okta" is already used`},
		"unknown preset": {nativeAuth(strings.Replace(oktaProvider(""), "preset: okta", "preset: auth0", 1)),
			`auth.oidc "okta": preset "auth0" is unknown`},
		"no issuer": {nativeAuth(strings.Replace(oktaProvider(""), "      issuer: https://example.okta.com/oauth2/default\n", "", 1)),
			`auth.oidc "okta": issuer is required`},
		"http issuer": {nativeAuth(strings.Replace(oktaProvider(""), "https://example.okta.com", "http://example.okta.com", 1)),
			`auth.oidc "okta": issuer must be https (insecure_http: true is for test containers only)`},
		"entra common": {nativeAuth("  oidc:\n    - name: entra\n      preset: entra\n      issuer: https://login.microsoftonline.com/common/v2.0\n" +
			"      client_id: c\n      client_secret: s\n"), `issuer uses the multi-tenant "common" endpoint`},
		"entra organizations without preset": {nativeAuth("  oidc:\n    - name: ms\n      issuer: https://login.microsoftonline.com/organizations/v2.0\n" +
			"      client_id: c\n      client_secret: s\n"), `issuer uses the multi-tenant "organizations" endpoint`},
		"entra consumers": {nativeAuth("  oidc:\n    - name: ms\n      preset: entra\n      issuer: https://login.microsoftonline.com/Consumers/v2.0\n" +
			"      client_id: c\n      client_secret: s\n"), `multi-tenant "Consumers" endpoint`},
		"google without domain": {nativeAuth("  oidc:\n    - name: google\n      preset: google\n      issuer: https://accounts.google.com\n" +
			"      client_id: c\n      client_secret: s\n"), `auth.oidc "google": Google lets any Google account sign in`},
		"google issuer without preset": {nativeAuth("  oidc:\n    - name: g\n      issuer: https://accounts.google.com\n" +
			"      client_id: c\n      client_secret: s\n"), "Google lets any Google account sign in"},
		"no client_id": {nativeAuth(strings.Replace(oktaProvider(""), "      client_id: 0oa1\n", "", 1)), `auth.oidc "okta": client_id is required`},
		"public client": {nativeAuth(strings.Replace(oktaProvider(""), "      client_secret: s3cret-value\n", "", 1)),
			`auth.oidc "okta": client_secret is required (or set UPTIGHT_OIDC_OKTA_CLIENT_SECRET); public clients are not supported`},
		"unknown client_auth":   {nativeAuth(oktaProvider("      client_auth: private_key_jwt\n")), `client_auth "private_key_jwt" is unknown`},
		"scopes without openid": {nativeAuth(oktaProvider("      scopes: [email]\n")), "scopes must include openid"},
		"alg none":              {nativeAuth(oktaProvider("      signing_algs: [none]\n")), `signing_algs: "none" is not allowed`},
		"alg HS256":             {nativeAuth(oktaProvider("      signing_algs: [RS256, HS256]\n")), `signing_algs: "HS256" is not allowed`},
		"clock skew over 5m":    {nativeAuth(oktaProvider("      clock_skew: 6m\n")), "clock_skew must be between 0 and 5m"},
		"jit without restriction": {nativeAuth(oktaProvider("      jit: {enabled: true}\n")),
			`auth.oidc "okta": jit would let every user of the issuer in`},
		"jit unknown role": {nativeAuth(oktaProvider("      jit: {enabled: true, default_role: boss}\n      allowed_groups: [u]\n")),
			`jit.default_role "boss" is unknown`},
		"unknown link_existing": {nativeAuth(oktaProvider("      link_existing: by_email\n")), `link_existing "by_email" is unknown`},
		"mapping unknown role": {nativeAuth(oktaProvider("      role_mapping:\n        - {group: sre, role: operator}\n")),
			`auth.oidc "okta": role_mapping[0].role "operator" is unknown`},
		"mapping default unknown":       {nativeAuth(oktaProvider("      role_mapping_default: guest\n")), `role_mapping_default "guest" is unknown`},
		"require_group without mapping": {nativeAuth(oktaProvider("      require_group: true\n")), "require_group needs role_mapping"},
		"groups without groups_claim": {nativeAuth("  oidc:\n    - name: google\n      preset: google\n      issuer: https://accounts.google.com\n" +
			"      client_id: c\n      client_secret: s\n      allowed_email_domains: [example.com]\n      allowed_groups: [x]\n"),
			"allowed_groups, role_mapping and require_group need groups_claim (preset google has none)"},
		"bad admins entry":   {nativeAuth(oktaProvider("      admins: [ops@example.com]\n")), "admins[0] must be sub:<subject> or email:<address>"},
		"unknown logout":     {nativeAuth(oktaProvider("      logout: front_channel\n")), `logout "front_channel" is unknown`},
		"revalidate too low": {nativeAuth(oktaProvider("      revalidate_every: 10s\n")), "revalidate_every must be 0 (off) or at least 1m"},
		"bad email domain":   {nativeAuth(oktaProvider("      allowed_email_domains: [\"@example.com\"]\n")), "allowed_email_domains[0] must be a lower-case domain"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadAuthYAML(t, tc.body)
			require.ErrorContains(t, err, tc.err)
			for _, secret := range []string{testWebToken, testAPIToken, "s3cret-value", testKey} {
				require.NotContains(t, err.Error(), secret, "errors never carry a secret")
			}
		})
	}
}

func TestAuthAccepts(t *testing.T) {
	clearAuthEnv(t)
	cases := map[string]string{
		"oidc only":           nativeAuth("  local:\n    enabled: false\n" + oktaProvider("")),
		"combined as viewer":  nativeAuth("  header:\n    enabled: true\n    default_role: viewer\n"),
		"combined as none":    nativeAuth("  header:\n    enabled: true\n"),
		"api_token as admin":  nativeAuth("  api_token_access: admin\n"),
		"localhost over http": strings.Replace(nativeAuth(""), "https://uptight.example.com", "http://localhost:8091", 1),
		"127.0.0.1 over http": strings.Replace(nativeAuth(""), "https://uptight.example.com", "http://127.0.0.1:8091", 1),
		"google with domain": nativeAuth("  oidc:\n    - name: google\n      preset: google\n      issuer: https://accounts.google.com\n" +
			"      client_id: c\n      client_secret: s\n      allowed_email_domains: [example.com]\n      jit: {enabled: true}\n"),
		"google with hd": nativeAuth("  oidc:\n    - name: google\n      preset: google\n      issuer: https://accounts.google.com\n" +
			"      client_id: c\n      client_secret: s\n      required_claims: {hd: example.com}\n"),
		"entra single tenant": nativeAuth("  oidc:\n    - name: entra\n      preset: entra\n" +
			"      issuer: https://login.microsoftonline.com/0f7e5f0c-1111-2222-3333-444455556666/v2.0\n      client_id: c\n      client_secret: s\n"),
		"jit with allow_any_user_of_issuer": nativeAuth(oktaProvider("      jit: {enabled: true}\n      allow_any_user_of_issuer: true\n")),
		"jit with required_claims":          nativeAuth(oktaProvider("      jit: {enabled: true}\n      required_claims: {tid: abc}\n")),
		"insecure_http issuer for tests": nativeAuth("  oidc:\n    - name: dex\n      issuer: http://dex:5556/dex\n      insecure_http: true\n" +
			"      client_id: c\n      client_secret: s\n"),
		"full okta": nativeAuth(oktaProvider("      display: Example SSO\n      client_auth: client_secret_post\n" +
			"      signing_algs: [RS256, ES256, PS256]\n      clock_skew: 5m\n      allowed_groups: [uptight]\n" +
			"      allowed_email_domains: [example.com]\n      required_amr: [mfa]\n      jit: {enabled: true, default_role: viewer}\n" +
			"      link_existing: header_by_verified_email\n      role_mapping:\n        - {group: uptight-admins, role: admin}\n" +
			"      role_mapping_default: viewer\n      require_group: true\n      admins: [\"sub:00u1abcd\", \"email:ops@example.com\"]\n" +
			"      logout: rp_initiated\n      revalidate_every: 1h\n")),
		"push block":   nativeAuth("  push:\n    enabled: false\n"),
		"unquoted off": nativeAuth("  api_token_access: off\n" + oktaProvider("      link_existing: off\n")),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadAuthYAML(t, body)
			require.NoError(t, err)
		})
	}

	t.Run("http with UPTIGHT_WEB_ALLOW_HTTP", func(t *testing.T) {
		t.Setenv("UPTIGHT_WEB_ALLOW_HTTP", "1")
		_, err := loadAuthYAML(t, strings.Replace(nativeAuth(""), "https://uptight.example.com", "http://uptight.lan", 1))
		require.NoError(t, err)
	})
}

func TestAuthPresets(t *testing.T) {
	clearAuthEnv(t)
	provider := func(name, preset, issuer, extra string) string {
		return "    - name: " + name + "\n      preset: " + preset + "\n      issuer: " + issuer +
			"\n      client_id: c\n      client_secret: s\n" + extra
	}
	body := nativeAuth("  oidc:\n" +
		provider("okta", "okta", "https://example.okta.com/oauth2/default", "") +
		provider("entra", "entra", "https://login.microsoftonline.com/tid/v2.0", "") +
		provider("google", "google", "https://accounts.google.com", "      allowed_email_domains: [example.com]\n") +
		provider("kc", "keycloak", "https://kc.example.com/realms/ops", "") +
		provider("ak", "authentik", "https://ak.example.com/application/o/uptight/", "") +
		"    - name: dex\n      issuer: https://dex.example.com\n      client_id: c\n      client_secret: s\n" +
		provider("custom", "okta", "https://example.okta.com", "      display: Corp\n      scopes: [openid, email]\n"+
			"      username_claim: email\n      groups_claim: grp\n"))
	c, err := loadAuthYAML(t, body)
	require.NoError(t, err)
	type want struct {
		display, username, groups string
		scopes                    []string
	}
	pe := []string{"openid", "profile", "email"}
	for i, w := range []want{
		{"Okta", "preferred_username", "groups", []string{"openid", "profile", "email", "groups"}},
		{"Microsoft", "preferred_username", "roles", pe},
		{"Google", "email", "", pe},
		{"Keycloak", "preferred_username", "groups", pe},
		{"Authentik", "preferred_username", "groups", pe},
		{"dex", "", "groups", pe},
		{"Corp", "email", "grp", []string{"openid", "email"}},
	} {
		p := c.Auth.OIDC[i]
		require.Equal(t, w.display, p.Display, p.Name)
		require.Equal(t, w.username, p.UsernameClaim, p.Name)
		require.Equal(t, w.groups, p.GroupsClaim, p.Name)
		require.Equal(t, w.scopes, p.Scopes, p.Name)
		require.Equal(t, []string{"RS256"}, p.SigningAlgs, p.Name)
		require.Equal(t, "client_secret_basic", p.ClientAuth, p.Name)
		require.Equal(t, 60*time.Second, p.ClockSkew.Duration, p.Name)
		require.Equal(t, authz.RoleNone, p.JIT.DefaultRole, p.Name)
		require.Equal(t, "off", p.LinkExisting, p.Name)
		require.Equal(t, authz.RoleNone, p.RoleMappingDefault, p.Name)
		require.Equal(t, "none", p.Logout, p.Name)
	}
	require.Equal(t, "generic", c.Auth.OIDC[5].Preset)
	require.Equal(t, []string{"preferred_username", "email", "sub"}, c.Auth.OIDC[5].UsernameClaims())
	require.Equal(t, []string{"email"}, c.Auth.OIDC[2].UsernameClaims())

	// Presets are not shared: changing one provider's scopes leaves the
	// preset alone.
	c.Auth.OIDC[1].Scopes[0] = "changed"
	require.Equal(t, "openid", OIDCPresets["entra"].Scopes[0])
}

func TestAuthEnvOverrides(t *testing.T) {
	clearAuthEnv(t)
	envKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("e", 32)))
	envWeb := strings.Repeat("x", 36)
	t.Setenv("UPTIGHT_AUTH_SECRET_KEY", envKey)
	t.Setenv("UPTIGHT_WEB_TOKEN", envWeb)
	t.Setenv("UPTIGHT_OIDC_OKTA_CLIENT_SECRET", "from-env")
	t.Setenv("UPTIGHT_OIDC_MY_IDP_CLIENT_SECRET", "from-env-2")
	body := nativeAuth(oktaProvider("") + "    - name: my-idp\n      issuer: https://idp.example.com\n      client_id: c\n")
	c, err := loadAuthYAML(t, body)
	require.NoError(t, err, "the env var supplies my-idp's missing client secret")
	require.Equal(t, envKey, c.Auth.SecretKey)
	require.Equal(t, []WebToken{{Name: "web", Token: testWebToken}, {Name: "env", Token: envWeb}}, c.Auth.WebTokens)
	require.Equal(t, "from-env", c.Auth.OIDC[0].ClientSecret, "the env var beats server.yaml")
	require.Equal(t, "from-env-2", c.Auth.OIDC[1].ClientSecret)
	require.Equal(t, "UPTIGHT_OIDC_MY_IDP_CLIENT_SECRET", ClientSecretEnv("my-idp"))

	// Native mode can come entirely from the environment.
	t.Setenv("UPTIGHT_OIDC_OKTA_CLIENT_SECRET", "")
	c, err = loadAuthYAML(t, authBase()+"auth:\n  mode: native\n")
	require.NoError(t, err)
	require.Equal(t, []WebToken{{Name: "env", Token: envWeb}}, c.Auth.WebTokens)

	// Errors about the env token name the variable.
	for _, tc := range []struct{ token, extra, err string }{
		{"short", "", "auth.web_tokens: env token (UPTIGHT_WEB_TOKEN) must be at least 32 characters"},
		{testAPIToken, "", "auth.web_tokens: env token (UPTIGHT_WEB_TOKEN) must differ from api_token"},
		{testWebToken, "", "auth.web_tokens: env token (UPTIGHT_WEB_TOKEN) duplicates another relay token"},
		{envWeb, "    - name: env\n      token: " + strings.Repeat("y", 40) + "\n",
			`auth.web_tokens: env token (UPTIGHT_WEB_TOKEN) is named "env", which server.yaml already uses`},
	} {
		t.Setenv("UPTIGHT_WEB_TOKEN", tc.token)
		_, err := loadAuthYAML(t, nativeAuth(tc.extra))
		require.EqualError(t, err, tc.err)
	}
	t.Setenv("UPTIGHT_WEB_TOKEN", "")

	// The relay token works in header mode too.
	t.Setenv("UPTIGHT_WEB_TOKEN", envWeb)
	c, err = loadAuthYAML(t, authBase())
	require.NoError(t, err)
	require.Equal(t, []WebToken{{Name: "env", Token: envWeb}}, c.Auth.WebTokens)
	t.Setenv("UPTIGHT_MCP_TOKEN", envWeb)
	_, err = loadAuthYAML(t, authBase())
	require.EqualError(t, err, "auth.web_tokens: env token (UPTIGHT_WEB_TOKEN) must differ from every mcp.tokens token")
}

func TestAuthSecretReferences(t *testing.T) {
	clearAuthEnv(t)
	sf := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(sf, []byte("auth_key: "+testKey+"\nweb_token: "+testWebToken+
		"\nokta_secret: from-file\nold_key: "+testKey2+"\n"), 0o600))
	t.Setenv("UPTIGHT_SECRET_OKTA_SECRET", "from-secret-env")
	body := authBase() + "secrets_file: " + sf + "\nauth:\n  mode: native\n  secret_key: ${secret:auth_key}\n" +
		"  previous_secret_keys: [\"${secret:old_key}\"]\n  web_tokens:\n    - name: web\n      token: ${secret:web_token}\n" +
		strings.Replace(oktaProvider(""), "s3cret-value", "${secret:okta_secret}", 1)
	c, err := loadAuthYAML(t, body)
	require.NoError(t, err)
	require.Equal(t, testKey, c.Auth.SecretKey)
	require.Equal(t, []string{testKey2}, c.Auth.PreviousSecretKeys)
	require.Equal(t, testWebToken, c.Auth.WebTokens[0].Token)
	require.Equal(t, "from-secret-env", c.Auth.OIDC[0].ClientSecret, "UPTIGHT_SECRET_* beats the secrets file")
	_, prev, err := c.Auth.Keys()
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte(strings.Repeat("j", 32))}, prev)

	// The OIDC env override beats the reference.
	t.Setenv("UPTIGHT_OIDC_OKTA_CLIENT_SECRET", "direct")
	c, err = loadAuthYAML(t, body)
	require.NoError(t, err)
	require.Equal(t, "direct", c.Auth.OIDC[0].ClientSecret)

	// A missing secret refuses to start and names the field.
	_, err = loadAuthYAML(t, strings.Replace(body, "${secret:web_token}", "${secret:nope_web}", 1))
	require.EqualError(t, err, `auth.web_tokens[0].token: secret "nope_web" not found (set UPTIGHT_SECRET_NOPE_WEB or add it to secrets_file)`)
	_, err = loadAuthYAML(t, strings.Replace(body, sf, filepath.Join(t.TempDir(), "absent.yaml"), 1))
	require.ErrorContains(t, err, "secrets_file")
}

func TestAuthCanonicalHash(t *testing.T) {
	clearAuthEnv(t)
	load := func(body string) AuthConfig {
		t.Helper()
		c, err := loadAuthYAML(t, body)
		require.NoError(t, err)
		return c.Auth
	}
	base := load(nativeAuth(oktaProvider("")))
	h := base.CanonicalHash()
	require.Len(t, h, 64)

	// Writing the defaults out changes nothing.
	explicit := load(nativeAuth("  api_token_access: \"off\"\n  header:\n    enabled: false\n    default_role: none\n" +
		"  session:\n    idle_timeout: 8h\n    absolute_timeout: 24h\n    device_idle_timeout: 336h\n    device_absolute_timeout: 720h\n" +
		"  local:\n    enabled: true\n    require_totp: admin\n    password_min_length: 12\n    passkeys: true\n" +
		"  tokens:\n    default_lifetime: 2160h\n    max_lifetime: 8760h\n" +
		oktaProvider("      scopes: [openid, profile, email, groups]\n      signing_algs: [RS256]\n      clock_skew: 60s\n")))
	require.Equal(t, h, explicit.CanonicalHash())
	require.Equal(t, base.AuthHMAC(testAPIToken), explicit.AuthHMAC(testAPIToken))

	// A config built in Go without LoadServerConfig hashes the same once
	// it says the same.
	fresh := AuthConfig{Mode: AuthModeNative, SecretKey: testKey, WebTokens: base.WebTokens,
		OIDC: []OIDCProvider{{Name: "okta", Preset: "okta", Issuer: "https://example.okta.com/oauth2/default",
			ClientID: "0oa1", ClientSecret: "s3cret-value"}}}
	require.Equal(t, h, fresh.CanonicalHash())
	require.Empty(t, fresh.OIDC[0].Scopes, "hashing does not change the config")

	// Secrets do not change CanonicalHash but do change AuthHMAC.
	other := load(strings.Replace(strings.Replace(strings.Replace(nativeAuth(oktaProvider("")), testKey, testKey2, 1),
		testWebToken, strings.Repeat("z", 40), 1), "s3cret-value", "another", 1))
	require.Equal(t, h, other.CanonicalHash())
	require.NotEqual(t, base.AuthHMAC(testAPIToken), other.AuthHMAC(testAPIToken))
	for _, s := range []string{testKey, testWebToken, "s3cret-value"} {
		require.NotContains(t, string(base.canonical(false)), s)
		require.Contains(t, string(base.canonical(true)), s)
	}

	// The HMAC depends on the api_token.
	require.NotEqual(t, base.AuthHMAC(testAPIToken), base.AuthHMAC(strings.Repeat("b", 40)))
	require.Len(t, base.AuthHMAC(testAPIToken), 64)

	// Any setting changes both.
	changed := load(nativeAuth("  session:\n    idle_timeout: 4h\n" + oktaProvider("")))
	require.NotEqual(t, h, changed.CanonicalHash())
	require.NotEqual(t, base.AuthHMAC(testAPIToken), changed.AuthHMAC(testAPIToken))

	// Relay token order does not matter.
	two := nativeAuth("    - name: web2\n      token: " + strings.Repeat("v", 40) + "\n")
	swapped := authBase() + "auth:\n  mode: native\n  secret_key: " + testKey + "\n  web_tokens:\n    - name: web2\n      token: " +
		strings.Repeat("v", 40) + "\n    - name: web\n      token: " + testWebToken + "\n"
	require.Equal(t, load(two).AuthHMAC(testAPIToken), load(swapped).AuthHMAC(testAPIToken))

	// No auth block and an empty header block are the same.
	require.Equal(t, load(authBase()).CanonicalHash(), load(authBase()+"auth:\n  mode: header\n").CanonicalHash())
	require.NotEqual(t, load(authBase()).CanonicalHash(), h)
}

func TestAuthWarnings(t *testing.T) {
	clearAuthEnv(t)
	c, err := loadAuthYAML(t, nativeAuth("  header:\n    enabled: true\n"+oktaProvider("      link_existing: header_by_username\n")+
		"    - name: dex\n      issuer: http://dex:5556/dex\n      insecure_http: true\n      client_id: c\n      client_secret: s\n"+
		"      role_mapping:\n        - {group: g, role: viewer}\n"))
	require.NoError(t, err, "header_by_username warns and never refuses")
	w := strings.Join(c.Auth.Warnings(), "\n")
	require.Contains(t, w, "auth.header.enabled is on")
	require.Contains(t, w, `auth.oidc "okta": link_existing: header_by_username`)
	require.Contains(t, w, `auth.oidc "dex": insecure_http is on`)
	require.True(t, c.Auth.UsesRoleMapping(), "role_mapping loads without Team; the edition gate warns")
	require.True(t, c.Auth.Combined())
	require.True(t, c.Auth.HeaderAllowed())

	c, err = loadAuthYAML(t, authBase()+"auth:\n"+oktaProvider("")+"  header:\n    role_mapping:\n      - {group: sre, role: responder}\n")
	require.NoError(t, err)
	require.Contains(t, c.Auth.Warnings(), "auth.oidc is ignored in header mode; set auth.mode: native to turn on sign-in")
	require.True(t, c.Auth.UsesRoleMapping())
}

func TestAuthKeys(t *testing.T) {
	// The base64 forms are tested on auth.DecodeKey; this checks Keys uses it.
	raw := []byte(strings.Repeat("\xfb", 32))
	cur, prev, err := AuthConfig{SecretKey: base64.RawURLEncoding.EncodeToString(raw),
		PreviousSecretKeys: []string{testKey}}.Keys()
	require.NoError(t, err)
	require.Equal(t, raw, cur)
	require.Equal(t, [][]byte{[]byte(strings.Repeat("k", 32))}, prev)
	_, _, err = AuthConfig{SecretKey: base64.StdEncoding.EncodeToString(raw[:31])}.Keys()
	require.ErrorContains(t, err, "auth.secret_key must be base64 of 32 bytes, not 31 bytes")
	_, _, err = AuthConfig{SecretKey: "x"}.Keys()
	require.ErrorContains(t, err, "auth.secret_key must be base64 of 32 bytes")
	_, _, err = AuthConfig{SecretKey: testKey, PreviousSecretKeys: []string{"YWJj"}}.Keys()
	require.ErrorContains(t, err, "auth.previous_secret_keys[0] must be base64 of 32 bytes")
}

func TestMCPEnabled(t *testing.T) {
	clearAuthEnv(t)
	on, off := true, false
	require.False(t, MCPConfig{}.Enabled())
	require.True(t, MCPConfig{Tokens: []MCPToken{{Name: "a", Token: "t"}}}.Enabled())
	require.True(t, MCPConfig{Enable: &on}.Enabled(), "mcp.enabled serves DB tokens with no mcp.tokens")
	require.False(t, MCPConfig{Enable: &off, Tokens: []MCPToken{{Name: "a", Token: "t"}}}.Enabled())

	c, err := loadAuthYAML(t, authBase()+"mcp:\n  enabled: true\n")
	require.NoError(t, err)
	require.True(t, c.MCP.Enabled())
	require.Empty(t, c.MCP.Tokens)
}

// TestAuthExamples checks the commented auth: blocks of the shipped
// server.yaml examples load once uncommented, in native mode.
func TestAuthExamples(t *testing.T) {
	for _, path := range []string{"../../deploy/server.example.yaml", "../../dist/templates/server.example.yaml"} {
		t.Run(path, func(t *testing.T) {
			clearAuthEnv(t)
			raw, err := os.ReadFile(path)
			require.NoError(t, err)
			s := string(raw)
			at := strings.Index(s, "\n# auth:\n")
			require.Positive(t, at, "%s needs a commented auth: block", path)
			lines := strings.Split(s[at+1:], "\n")
			n := 0
			for i, l := range lines {
				if !strings.HasPrefix(l, "#") {
					lines = lines[:i]
					break
				}
				lines[i] = strings.TrimPrefix(strings.TrimPrefix(l, "#"), " ")
				n++
			}
			require.Greater(t, n, 10)
			block := strings.Join(lines, "\n") + "\n"
			require.Contains(t, block, "  mode: header ")
			require.Contains(t, block, "${secret:auth_key}")

			sf := filepath.Join(t.TempDir(), "secrets.yaml")
			require.NoError(t, os.WriteFile(sf, []byte("auth_key: "+testKey+"\nweb_token: "+testWebToken+
				"\nokta_client_secret: s\n"), 0o600))
			c, err := loadAuthYAML(t, authBase()+"secrets_file: "+sf+"\n"+block)
			require.NoError(t, err)
			require.False(t, c.Auth.Native())
			require.Equal(t, []WebToken{{Name: "web", Token: testWebToken}}, c.Auth.WebTokens)
			require.Equal(t, authz.RoleAdmin, c.Auth.Header.DefaultRole)

			// The same block in native mode.
			c, err = loadAuthYAML(t, authBase()+"secrets_file: "+sf+"\n"+strings.Replace(block, "  mode: header ", "  mode: native ", 1))
			require.NoError(t, err)
			require.True(t, c.Auth.Native())
			require.Equal(t, "s", c.Auth.OIDC[0].ClientSecret)
		})
	}
}

func TestPasskeysDefault(t *testing.T) {
	clearAuthEnv(t)
	c, err := loadAuthYAML(t, nativeAuth(""))
	require.NoError(t, err)
	require.True(t, c.Auth.Local.PasskeysOn())
	c, err = loadAuthYAML(t, nativeAuth("  local:\n    passkeys: false\n"))
	require.NoError(t, err)
	require.False(t, c.Auth.Local.PasskeysOn())
	require.True(t, c.Auth.Local.On())
	off := false
	require.False(t, LocalAuthConfig{Enabled: &off}.PasskeysOn(), "passkeys need local accounts")
	require.True(t, LocalAuthConfig{}.PasskeysOn())
}

func TestPasskeyRP(t *testing.T) {
	native := AuthConfig{Mode: AuthModeNative}
	for _, c := range []struct{ url, rp, origin string }{
		{"https://h:8443", "h", "https://h:8443"},
		{"https://H.Example.com:443", "h.example.com", "https://h.example.com"},
		{"https://uptight.example.com/sub/path", "uptight.example.com", "https://uptight.example.com"},
		{"http://localhost:8091", "localhost", "http://localhost:8091"},
		{"http://a.localhost", "a.localhost", "http://a.localhost"},
		{"http://localhost:80", "localhost", "http://localhost"},
		{"https://xn--bcher-kva.example", "xn--bcher-kva.example", "https://xn--bcher-kva.example"},
	} {
		rp, origin, err := PasskeyRP(native, c.url)
		require.NoError(t, err, c.url)
		require.Equal(t, c.rp, rp, c.url)
		require.Equal(t, c.origin, origin, c.url)
	}
	for _, c := range []struct{ url, reason string }{
		{"https://10.0.0.5", "host is an IP address"},
		{"https://[::1]", "host is an IP address"},
		{"http://127.0.0.1", "host is an IP address"},
		{"http://uptight.lan", "plain http on a host that is not localhost"},
		{"http://uptight.lan:8091", "plain http on a host that is not localhost"},
		{"https://bücher.example", "host is not ASCII; write it in punycode (xn--…)"},
		{"https://h.example.", "host ends with a dot"},
		{"https://under_score.example", "host is not a DNS name"},
		{"", "public_url is not set"},
		{"ftp://h.example", "public_url is not http or https"},
	} {
		_, _, err := PasskeyRP(native, c.url)
		require.EqualError(t, err, c.reason, c.url)
	}
	_, _, err := PasskeyRP(AuthConfig{Mode: AuthModeHeader}, "https://h.example.com")
	require.EqualError(t, err, "header mode")
}
