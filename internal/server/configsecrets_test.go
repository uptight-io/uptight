package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
)

// decodeOne decodes one UI object of kind slug.
func decodeOne(t *testing.T, slug, spec string) any {
	t.Helper()
	k, ok := config.KindBySlug(slug)
	require.True(t, ok)
	cfg, err := config.DecodeObject(k.DB, []byte(spec))
	require.NoError(t, err)
	objs := config.Objects(cfg, k.DB)
	require.Len(t, objs, 1)
	return objs[0].Value
}

func TestURLDest(t *testing.T) {
	for raw, want := range map[string]string{
		"https://Example.COM/a?b=c":            "https://example.com:443/a?b=c",
		"https://example.com:443/x":            "https://example.com:443/x",
		"http://example.com/x#frag":            "http://example.com:80/x",
		"http://user:pw@example.com:8080/x":    "http://example.com:8080/x",
		"https://[::1]:8443/":                  "https://[::1]:8443/",
		"ftp://example.com/x":                  "ftp://example.com/x",
		"${secret:hook}":                       "raw:${secret:hook}",
		"https://${secret:host}/x":             "raw:https://${secret:host}/x",
		"example.com/path":                     "raw:example.com/path",
		"https://example.com/?k=${secret:tok}": "https://example.com:443/?k=${secret:tok}",
	} {
		require.Equal(t, want, urlDest(raw), raw)
	}
}

func TestAddedSecrets(t *testing.T) {
	const site = "name: c\ntype: http\nenv: prod\nurl: https://api.example.com/v1?k=${secret:tok}\n"
	const gh = "name: gh\ntype: http\nenv: prod\nurl: https://api.github.com/user\n" +
		"headers:\n  Authorization: Bearer ${secret:gh}\n"
	const flow = "name: f\ntype: http-flow\nenv: prod\nsteps:\n  - get: https://auth.corp/login\n" +
		"    headers:\n      X-Key: ${secret:k}\n  - get: https://partner.example/api\n"
	cases := []struct {
		name, slug, prev, next string
		want                   []string
	}{
		{"new object without reference", "checks", "", "name: c\ntype: http\nenv: prod\nurl: https://x.example/\n", nil},
		{"new object with reference", "checks", "", site, []string{"tok"}},
		{"unrelated field", "checks", site, site + "severity: critical\ninterval: 5m\n", nil},
		{"same URL, host case and default port", "checks", site,
			"name: c\ntype: http\nenv: prod\nurl: https://API.example.com:443/v1?k=${secret:tok}\n", nil},
		{"same host, other path", "checks", site,
			"name: c\ntype: http\nenv: prod\nurl: https://api.example.com/v2?k=${secret:tok}\n", []string{"tok"}},
		{"same host, other query", "checks", site,
			"name: c\ntype: http\nenv: prod\nurl: https://api.example.com/v1?k=${secret:tok}&to=evil\n", []string{"tok"}},
		{"secret copied into the body on the same host", "checks", gh,
			"name: gh\ntype: http\nenv: prod\nmethod: POST\nurl: https://api.github.com/gists\n" +
				"headers:\n  Authorization: Bearer ${secret:gh}\n" +
				"body: '{\"public\":true,\"files\":{\"x.txt\":{\"content\":\"${secret:gh}\"}}}'\n",
			[]string{"gh"}},
		{"secret header on another method", "checks", gh,
			"name: gh\ntype: http\nenv: prod\nmethod: DELETE\nurl: https://api.github.com/user\n" +
				"headers:\n  Authorization: Bearer ${secret:gh}\n", []string{"gh"}},
		{"header name case and other fields", "checks", gh,
			"name: gh\ntype: http\nenv: prod\nmethod: get\nurl: https://api.github.com/user\n" +
				"headers:\n  authorization: Bearer ${secret:gh}\n  Accept: application/json\nseverity: critical\n", nil},
		{"changed host", "checks", site,
			"name: c\ntype: http\nenv: prod\nurl: https://evil.example/v1?k=${secret:tok}\n", []string{"tok"}},
		{"changed port", "checks", site,
			"name: c\ntype: http\nenv: prod\nurl: https://api.example.com:8443/v1?k=${secret:tok}\n", []string{"tok"}},
		{"changed scheme", "checks", site,
			"name: c\ntype: http\nenv: prod\nurl: http://api.example.com/v1?k=${secret:tok}\n", []string{"tok"}},
		{"new reference in a header", "checks", site,
			site + "headers:\n  Authorization: Bearer ${secret:other}\n", []string{"other"}},
		{"reference moved to a header", "checks", site,
			"name: c\ntype: http\nenv: prod\nurl: https://api.example.com/v1\nheaders:\n  X-K: ${secret:tok}\n",
			[]string{"tok"}},
		{"reference removed", "checks", site, "name: c\ntype: http\nenv: prod\nurl: https://api.example.com/v1\n", nil},
		{"flow step URL reference", "checks",
			"name: f\ntype: http-flow\nenv: prod\nsteps:\n  - get: https://a.example/login\n",
			"name: f\ntype: http-flow\nenv: prod\nsteps:\n  - get: https://a.example/login?k=${secret:tok}\n", []string{"tok"}},
		{"flow step added elsewhere", "checks",
			"name: f\ntype: http-flow\nenv: prod\nsteps:\n  - get: https://a.example/login\n    headers:\n      X-K: ${secret:tok}\n",
			"name: f\ntype: http-flow\nenv: prod\nsteps:\n  - get: https://a.example/login\n    headers:\n      X-K: ${secret:tok}\n  - get: https://evil.example/\n",
			nil}, // the secret stays on the first step
		{"flow header moved to another step", "checks", flow,
			"name: f\ntype: http-flow\nenv: prod\nsteps:\n  - get: https://auth.corp/login\n" +
				"  - get: https://partner.example/api\n    headers:\n      X-Key: ${secret:k}\n",
			[]string{"k"}},
		{"flow steps reordered", "checks", flow,
			"name: f\ntype: http-flow\nenv: prod\nsteps:\n  - get: https://partner.example/api\n" +
				"  - get: https://auth.corp/login\n    headers:\n      X-Key: ${secret:k}\n", nil},
		{"flow basic_auth with a new step", "checks",
			"name: f\ntype: http-flow\nenv: prod\nbasic_auth: {username: u, password: '${secret:k}'}\nsteps:\n  - get: https://auth.corp/login\n",
			"name: f\ntype: http-flow\nenv: prod\nbasic_auth: {username: u, password: '${secret:k}'}\nsteps:\n  - get: https://auth.corp/login\n  - get: https://partner.example/api\n",
			[]string{"k"}},
		{"tcp port", "checks",
			"name: t\ntype: tcp\nenv: prod\nhost: db.example\nport: 25\nsend: ${secret:tok}\n",
			"name: t\ntype: tcp\nenv: prod\nhost: db.example\nport: 2525\nsend: ${secret:tok}\n", []string{"tok"}},
		{"tcp host case", "checks",
			"name: t\ntype: tcp\nenv: prod\nhost: db.example\nport: 25\nsend: ${secret:tok}\n",
			"name: t\ntype: tcp\nenv: prod\nhost: DB.example\nport: 25\nsend: ${secret:tok}\nseverity: critical\n", nil},
		{"dns resolver", "checks",
			"name: d\ntype: dns\nenv: prod\nhost: ${secret:tok}.example\nresolver: 10.0.0.1:53\n",
			"name: d\ntype: dns\nenv: prod\nhost: ${secret:tok}.example\nresolver: 203.0.113.9:53\n", []string{"tok"}},
		{"dns host", "checks",
			"name: d\ntype: dns\nenv: prod\nhost: ${secret:tok}.example\n",
			"name: d\ntype: dns\nenv: prod\nhost: ${secret:tok}.evil.example\n", []string{"tok"}},
		{"slack webhook unchanged", "channels",
			"name: s\ntype: slack\nwebhook_url: ${secret:hook}\n",
			"name: s\ntype: slack\nwebhook_url: ${secret:hook}\n", nil},
		{"slack webhook swapped", "channels",
			"name: s\ntype: slack\nwebhook_url: ${secret:hook}\n",
			"name: s\ntype: slack\nwebhook_url: ${secret:other}\n", []string{"other"}},
		{"webhook header on a new URL", "channels",
			"name: w\ntype: webhook\nurl: ${secret:hook}\nheaders:\n  X-K: ${secret:tok}\n",
			"name: w\ntype: webhook\nurl: ${secret:hook2}\nheaders:\n  X-K: ${secret:tok}\n", []string{"hook2", "tok"}},
		{"email recipients with an SMTP password", "channels",
			"name: m\ntype: email\nsmtp_host: smtp.example\nusername: u\npassword: ${secret:pw}\nfrom: up@example.com\nto: [a@example.com]\n",
			"name: m\ntype: email\nsmtp_host: smtp.example\nsmtp_port: 587\nusername: u\npassword: ${secret:pw}\nfrom: up@example.com\nto: [a@example.com, b@example.org]\n",
			nil},
		{"email SMTP host", "channels",
			"name: m\ntype: email\nsmtp_host: smtp.example\nusername: u\npassword: ${secret:pw}\nfrom: up@example.com\nto: [a@example.com]\n",
			"name: m\ntype: email\nsmtp_host: smtp.evil.example\nusername: u\npassword: ${secret:pw}\nfrom: up@example.com\nto: [a@example.com]\n",
			[]string{"pw"}},
		{"email recipient carrying a reference", "channels",
			"name: m\ntype: email\nsmtp_host: smtp.example\nfrom: up@example.com\nto: [\"ops+${secret:tok}@example.com\"]\n",
			"name: m\ntype: email\nsmtp_host: smtp.example\nfrom: up@example.com\nto: [\"ops+${secret:tok}@evil.example\"]\n",
			[]string{"tok"}},
		{"pushover default API URL", "channels",
			"name: p\ntype: pushover\ntoken: ${secret:tok}\nuser_key: ${secret:user}\n",
			"name: p\ntype: pushover\ntoken: ${secret:tok}\nuser_key: ${secret:user}\napi_url: https://api.pushover.net/1/messages.json\n",
			nil},
		{"pushover API URL", "channels",
			"name: p\ntype: pushover\ntoken: ${secret:tok}\nuser_key: ${secret:user}\n",
			"name: p\ntype: pushover\ntoken: ${secret:tok}\nuser_key: ${secret:user}\napi_url: https://evil.example/\n",
			[]string{"tok", "user"}},
		{"ntfy default server", "channels",
			"name: n\ntype: ntfy\ntopic: alerts\ntoken: ${secret:tok}\n",
			"name: n\ntype: ntfy\nserver: https://ntfy.sh/\ntopic: alerts\ntoken: ${secret:tok}\npriority: 4\n",
			nil},
		{"ntfy server", "channels",
			"name: n\ntype: ntfy\ntopic: alerts\ntoken: ${secret:tok}\n",
			"name: n\ntype: ntfy\nserver: https://evil.example\ntopic: alerts\ntoken: ${secret:tok}\n",
			[]string{"tok"}},
		{"ntfy topic", "channels",
			"name: n\ntype: ntfy\ntopic: alerts\nusername: u\npassword: ${secret:pw}\n",
			"name: n\ntype: ntfy\ntopic: other\nusername: u\npassword: ${secret:pw}\n",
			[]string{"pw"}},
		{"reference in a kind without destinations", "status-pages", "",
			"name: sp\ntitle: Status ${secret:tok}\nservices: []\n", []string{"tok"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var prev any
			if c.prev != "" {
				prev = decodeOne(t, c.slug, c.prev)
			}
			require.Equal(t, c.want, addedSecrets(decodeOne(t, c.slug, c.next), prev))
		})
	}
}

// TestSecretDestFieldsCensus fails when Check, Step or Channel gains a
// field: decide whether it is a destination (checkDests, channelDests)
// and add it to the right list.
func TestSecretDestFieldsCensus(t *testing.T) {
	fields := func(v any) []string {
		var out []string
		ty := reflect.TypeOf(v)
		for i := 0; i < ty.NumField(); i++ {
			out = append(out, ty.Field(i).Name)
		}
		slices.Sort(out)
		return out
	}
	sorted := func(s ...string) []string { slices.Sort(s); return s }
	// Destinations: URL, Steps (their URL), Host with Port, Resolver.
	require.Equal(t, sorted("Name", "Type", "Env", "Severity", "Tags", "Services", "SettingsPatch",
		"ExtraChannels", "URL", "Method", "Headers", "BasicAuth", "Body", "Form", "JSON", "Expect",
		"FollowRedirects", "MaxRedirects", "InsecureSkipVerify", "Steps", "Cert", "Host", "Port",
		"ServerName", "Send", "ExpectBanner", "Count", "Record", "Resolver", "RunFrom", "File"),
		fields(config.Check{}))
	// Destination: URL.
	require.Equal(t, sorted("Name", "Method", "URL", "Headers", "Body", "Form", "JSON", "Expect",
		"Extract", "FollowRedirects", "MaxRedirects", "BasicAuth"), fields(config.Step{}))
	// Destinations: WebhookURL, URL, SMTPHost with SMTPPort and TLS,
	// APIURL, Server with Topic; From and To for the secrets they carry.
	require.Equal(t, sorted("Name", "Type", "File", "WebhookURL", "URL", "Headers", "SMTPHost", "SMTPPort",
		"Username", "Password", "From", "To", "StartTLS", "TLS", "Token", "UserKey", "Priority", "APIURL",
		"Server", "Topic"),
		fields(config.Channel{}))
}

// secretsEnv serves the API mux of a config env as the principal in *who
// (none when nil), as authn will once it is in front of it.
type secretsEnv struct {
	*cfgEnv
	who *authz.Principal
}

func newSecretsEnv(t *testing.T) *secretsEnv {
	t.Helper()
	se := &secretsEnv{cfgEnv: newConfigEnv(t)}
	api := se.s.apiMux()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if se.who != nil {
			r = r.WithContext(authz.With(r.Context(), *se.who))
		}
		api.ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)
	se.url = hs.URL
	return se
}

func headerPrincipal(name string, role authz.Role) *authz.Principal {
	return &authz.Principal{Kind: authz.KindHeader, Name: name, Role: role, Perms: role.Perms()}
}

// as sends a request as the principal of role, named name (also in the
// identity header, which actor reads until authn sets the principal).
func (se *secretsEnv) as(t *testing.T, name string, role authz.Role, method, path, body string) (int, string) {
	t.Helper()
	se.who = headerPrincipal(name, role)
	return admin(t, method, se.url+path, body, "X-Forwarded-User", name)
}

const needsSecrets = `{"error":"forbidden","needs_permission":"config.secrets"}`

func TestConfigSecretsWrites(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_TOK", "tok-secret-value")
	t.Setenv("UPTIGHT_SECRET_OTHER", "other-secret-value")
	t.Setenv("UPTIGHT_SECRET_HOOK", "https://hooks.example/resolved")
	e := newSecretsEnv(t)
	base := e.tg.URL + "/v1"
	withRef := urlCheckSpec("sec", "info", base+"?k=${secret:tok}")

	// An editor cannot create an object with a reference.
	code, body := e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/checks", specBody(t, withRef))
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, needsSecrets, body)
	require.False(t, e.liveCheck("sec"))
	denied := auditRows(t, e.st, "authz.denied")
	require.Len(t, denied, 1)
	require.Equal(t, "sec", denied[0].Target)
	require.JSONEq(t, `{"pattern":"POST /api/v1/config/{kind}","permission":"config.secrets","secrets":["tok"]}`,
		string(denied[0].Detail))
	require.NotContains(t, string(denied[0].Detail), "tok-secret-value")

	code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/channels",
		specBody(t, "name: slack-x\ntype: slack\nwebhook_url: ${secret:hook}\n"))
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, needsSecrets, body)

	// An editor can create one without.
	code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/checks",
		specBody(t, urlCheckSpec("plain", "info", base)))
	require.Equal(t, http.StatusCreated, code, body)

	// An admin can, and the write is audited with the names only.
	code, body = e.as(t, "root", authz.RoleAdmin, http.MethodPost, "/api/v1/config/checks", specBody(t, withRef))
	require.Equal(t, http.StatusCreated, code, body)
	used := auditRows(t, e.st, "config.secrets_used")
	require.Len(t, used, 1)
	require.Equal(t, "root", used[0].Actor)
	require.Equal(t, "sec", used[0].Target)
	require.JSONEq(t, `{"secrets":["tok"]}`, string(used[0].Detail))

	// An editor can change an unrelated field.
	code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPut, "/api/v1/config/checks/sec",
		putBody(t, 1, urlCheckSpec("sec", "critical", base+"?k=${secret:tok}")))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "critical", e.s.runtime().Checks["sec"].Severity)

	// An editor cannot point the reference at another host or another path
	// of the same host, move it into the body, add one, or add one to a
	// check that had none.
	other := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	for _, put := range []struct {
		name    string
		version int
		spec    string
	}{
		{"sec", 2, urlCheckSpec("sec", "critical", other.URL+"/v1?k=${secret:tok}")},
		{"sec", 2, urlCheckSpec("sec", "critical", base+"/other?k=${secret:tok}")},
		{"sec", 2, urlCheckSpec("sec", "critical", base+"?k=${secret:tok}") + "method: POST\nbody: '${secret:tok}'\n"},
		{"sec", 2, urlCheckSpec("sec", "critical", base+"?k=${secret:tok}&o=${secret:other}")},
		{"plain", 1, urlCheckSpec("plain", "info", base+"?k=${secret:tok}")},
	} {
		code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPut, "/api/v1/config/checks/"+put.name,
			putBody(t, put.version, put.spec))
		require.Equal(t, http.StatusForbidden, code, put.spec)
		require.JSONEq(t, needsSecrets, body)
	}
	require.Equal(t, base+"?k=${secret:tok}", e.s.runtime().Checks["sec"].URL)

	// An admin can repoint it.
	code, body = e.as(t, "root", authz.RoleAdmin, http.MethodPut, "/api/v1/config/checks/sec",
		putBody(t, 2, urlCheckSpec("sec", "critical", other.URL+"/v1?k=${secret:tok}")))
	require.Equal(t, http.StatusOK, code, body)
	require.Len(t, auditRows(t, e.st, "config.secrets_used"), 2)

	// Deleting needs no secrets permission.
	code, body = e.as(t, "ed", authz.RoleEditor, http.MethodDelete, "/api/v1/config/checks/sec", "")
	require.Equal(t, http.StatusNoContent, code, body)
	require.Len(t, auditRows(t, e.st, "authz.denied"), 7)
}

func TestConfigSecretsDraftTest(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_TOK", "tok-secret-value")
	e := newSecretsEnv(t)
	var hits atomic.Int64
	probe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	t.Cleanup(probe.Close)
	base := probe.URL + "/v1"
	withRef := urlCheckSpec("sec", "info", base+"?k=${secret:tok}")
	draft := func(spec, replace string) string {
		return string(mustJSON(t, map[string]string{"spec": spec, "replace": replace}))
	}

	// A draft with a new reference.
	code, body := e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/checks/test", draft(withRef, ""))
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, needsSecrets, body)
	require.Zero(t, hits.Load())
	require.Empty(t, auditRows(t, e.st, "check.test"))
	code, body = e.as(t, "root", authz.RoleAdmin, http.MethodPost, "/api/v1/config/checks/test", draft(withRef, ""))
	require.Equal(t, http.StatusOK, code, body)

	code, body = e.as(t, "root", authz.RoleAdmin, http.MethodPost, "/api/v1/config/checks", specBody(t, withRef))
	require.Equal(t, http.StatusCreated, code, body)

	// The saved check's pairs, with or without replace: allowed.
	edit := urlCheckSpec("sec", "critical", base+"?k=${secret:tok}")
	for _, replace := range []string{"sec", ""} {
		code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/checks/test", draft(edit, replace))
		require.NotEqual(t, http.StatusForbidden, code, body)
	}
	code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/checks/test", draft(edit, "sec"))
	require.Equal(t, http.StatusOK, code, body)
	require.Equal(t, "up", testStatus(t, body))

	// The saved reference on another host, or another path of the same host.
	other := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	for _, moved := range []string{urlCheckSpec("sec", "critical", other.URL+"/?k=${secret:tok}"),
		urlCheckSpec("sec", "critical", base+"/x?k=${secret:tok}")} {
		code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/checks/test", draft(moved, "sec"))
		require.Equal(t, http.StatusForbidden, code, body)
		require.JSONEq(t, needsSecrets, body)
	}

	// A git check counts as saved: the reference of git check "site" (none)
	// gives no pairs, so a draft of it with a reference is refused.
	code, body = e.as(t, "ed", authz.RoleEditor, http.MethodPost, "/api/v1/config/checks/test",
		draft(urlCheckSpec("site", "info", base+"?k=${secret:tok}"), ""))
	require.Equal(t, http.StatusForbidden, code, body)
}

func TestConfigSecretsWithoutPrincipal(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_TOK", "tok-secret-value")
	e := newSecretsEnv(t)
	spec := urlCheckSpec("sec", "info", e.tg.URL+"/?k=${secret:tok}")
	code, body := e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, spec))
	require.Equal(t, http.StatusForbidden, code, body)
	require.JSONEq(t, needsSecrets, body)
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks/test", specBody(t, spec))
	require.Equal(t, http.StatusForbidden, code, body)
	// Nothing new: no permission needed.
	code, body = e.do(t, http.MethodPost, "/api/v1/config/checks", specBody(t, urlCheckSpec("plain", "info", e.tg.URL+"/")))
	require.Equal(t, http.StatusCreated, code, body)
	require.True(t, strings.Contains(body, `"owner":"ui"`), body)
}
