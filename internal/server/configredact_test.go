package server

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/authz"
)

// TestConfigLiteralsHiddenFromReaders: a principal without config.write
// (viewer, responder, read-only tokens) does not see literal credentials
// in check specs: header values, body, form, json, URL query values and
// userinfo, tcp send. An editor sees the spec as written.
func TestConfigLiteralsHiddenFromReaders(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_TOK", "tok-secret-value")
	e := newSecretsEnv(t)
	spec := "name: api\ntype: http\nenv: prod\nseverity: info\nmethod: POST\n" +
		"url: https://user:pw-literal@" + e.tg.URL[len("http://"):] + "/v1?api_key=q-literal&ref=${secret:tok}\n" +
		"headers:\n  Authorization: Bearer s3cr3t-literal\n  X-Ref: Bearer ${secret:tok}\n  Accept: application/json\n" +
		"body: 'token=b-literal'\n"
	code, body := e.as(t, "root", authz.RoleAdmin, http.MethodPost, "/api/v1/config/checks", specBody(t, spec))
	require.Equal(t, http.StatusCreated, code, body)

	literals := []string{"s3cr3t-literal", "q-literal", "pw-literal", "b-literal"}
	for _, path := range []string{"/api/v1/config/checks/api", "/api/v1/config/checks", "/api/v1/config/checks/api/export",
		"/api/v1/checks/api"} {
		for _, role := range []authz.Role{authz.RoleViewer, authz.RoleResponder} {
			code, body = e.as(t, "v", role, http.MethodGet, path, "")
			require.Equal(t, http.StatusOK, code, body)
			for _, lit := range literals {
				require.NotContains(t, body, lit, "%s as %s", path, role)
			}
			require.Contains(t, body, "${secret:tok}", path)
			require.Contains(t, body, "application/json", path)
		}
		code, body = e.as(t, "ed", authz.RoleEditor, http.MethodGet, path, "")
		require.Equal(t, http.StatusOK, code, body)
		for _, lit := range []string{"s3cr3t-literal", "q-literal", "b-literal"} {
			require.Contains(t, body, lit, path)
		}
	}
}
