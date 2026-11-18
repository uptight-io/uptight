package config

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func loadChecks(t *testing.T, checks string) ([]Check, error) {
	t.Helper()
	cfg, err := LoadDir(writeDir(t, map[string]string{"a.yaml": "checks:\n" + checks}))
	if err != nil {
		return nil, err
	}
	return cfg.Checks, nil
}

func TestBasicAuthDecode(t *testing.T) {
	const head = "  - name: c\n    type: http\n    env: prod\n    severity: info\n    url: https://x\n"
	checks, err := loadChecks(t, head+"    basic_auth: { username: monitor, password: \"${secret:p}\" }\n")
	require.NoError(t, err)
	ba := checks[0].BasicAuth
	require.NotNil(t, ba)
	require.Equal(t, "monitor", ba.Username)
	require.NotNil(t, ba.Password)
	require.Equal(t, "${secret:p}", *ba.Password)

	checks, err = loadChecks(t, head+"    basic_auth: { username: monitor, password: \"\" }\n")
	require.NoError(t, err)
	require.NotNil(t, checks[0].BasicAuth.Password)
	require.Equal(t, "", *checks[0].BasicAuth.Password)

	checks, err = loadChecks(t, head+"    basic_auth: { username: monitor }\n")
	require.NoError(t, err)
	require.Nil(t, checks[0].BasicAuth.Password)

	_, err = loadChecks(t, head+"    basic_auth: { user: x }\n")
	require.ErrorContains(t, err, `unknown key "user"`)

	_, err = loadChecks(t, head+"    basic_auth: { username: u, password: [redacted] }\n")
	require.ErrorContains(t, err, `basic_auth.password: write '[redacted]' in quotes to keep the stored password, or type the password`)

	flow := "  - name: f\n    type: http-flow\n    env: prod\n    severity: info\n" +
		"    basic_auth: { username: top, password: \"\" }\n" +
		"    steps:\n      - get: https://x/a\n        basic_auth: { username: u, password: \"${secret:p}\" }\n      - get: https://x/b\n"
	checks, err = loadChecks(t, flow)
	require.NoError(t, err)
	c := checks[0]
	require.Equal(t, "u", c.Steps[0].BasicAuth.Username)
	require.Equal(t, "${secret:p}", *c.Steps[0].BasicAuth.Password)
	require.Nil(t, c.Steps[1].BasicAuth)

	// Round trip through the UI object encoding keeps password: "".
	body, err := ObjectYAML(c)
	require.NoError(t, err)
	back, err := DecodeObject("check", body)
	require.NoError(t, err)
	got := back.Checks[0]
	got.File = c.File
	require.Equal(t, c, got)
	require.Equal(t, "", *got.BasicAuth.Password)
}

func TestHTTPStepsBasicAuth(t *testing.T) {
	a := &BasicAuth{Username: "a", Password: new("pa")}
	b := &BasicAuth{Username: "b", Password: new("pb")}
	h := Check{Type: "http", URL: "https://x", BasicAuth: a}
	require.Same(t, a, h.HTTPSteps()[0].BasicAuth)

	f := Check{Type: "http-flow", BasicAuth: a, Steps: []Step{
		{Method: "GET", URL: "https://x/0"},
		{Method: "GET", URL: "https://x/1", BasicAuth: b},
		{Method: "GET", URL: "https://x/2", Headers: map[string]string{"X-Trace": "t"}},
	}}
	steps := f.HTTPSteps()
	require.Same(t, a, steps[0].BasicAuth)
	require.Same(t, b, steps[1].BasicAuth)
	require.Same(t, a, steps[2].BasicAuth)
	require.Nil(t, f.Steps[0].BasicAuth, "HTTPSteps does not modify the check")
	require.Nil(t, f.Steps[2].BasicAuth)
}

func TestBasicAuthScrubValues(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	checks := []Check{
		{Name: "a", Type: "http", BasicAuth: &BasicAuth{Username: "u", Password: new("pw-1234")}},
		{Name: "b", Type: "http-flow", Steps: []Step{
			{BasicAuth: &BasicAuth{Username: "v", Password: new("pw-5678")}},
			{BasicAuth: &BasicAuth{Username: "w", Password: new("")}},
			{BasicAuth: &BasicAuth{Username: "x", Password: new("${tok}")}},
			{BasicAuth: &BasicAuth{Username: "y"}},
			{BasicAuth: &BasicAuth{Username: "${user}", Password: new("hunter2")}},
		}},
	}
	require.Equal(t, []string{"pw-1234", b64("u:pw-1234"), "pw-5678", b64("v:pw-5678"), "hunter2"}, BasicAuthScrubValues(checks))
}
