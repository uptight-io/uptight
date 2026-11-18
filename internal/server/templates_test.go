package server

import (
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/secrets"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// Each New channel template of the web UI, filled in the way a user would,
// can be created through the config API: it passes the UI-only rules, such
// as secret references in redacted fields, and strict secret resolution.
func TestWebChannelTemplatesCreate(t *testing.T) {
	for name, v := range testutil.WebChannelTemplateSecrets {
		t.Setenv(secrets.EnvName(name), v)
	}
	e := newConfigEnv(t)
	tmpls := testutil.WebChannelTemplates(t)
	types := slices.Sorted(maps.Keys(tmpls))
	require.Equal(t, []string{"email", "pushover", "slack", "webhook"}, types)
	for _, typ := range types {
		t.Run(typ, func(t *testing.T) {
			spec := testutil.FillWebChannelTemplate(t, typ, tmpls[typ])
			code, body := e.do(t, http.MethodPost, "/api/v1/config/channels", specBody(t, spec))
			require.Equal(t, http.StatusCreated, code, "%s\n%s", spec, body)
			require.Equal(t, typ, view(t, body).Type)
		})
	}
}

// The email template's comment says a relay without login needs
// starttls: false and no username or password lines. Done that way, the
// channel saves with no smtp_password secret defined.
func TestWebEmailTemplateRelayWithoutLogin(t *testing.T) {
	e := newConfigEnv(t)
	spec := testutil.FillWebChannelTemplate(t, "email", testutil.WebChannelTemplates(t)["email"])
	for _, r := range [][2]string{
		{"smtp_port: 587\n", "smtp_port: 25\nstarttls: false\n"},
		{"username: uptight\n", ""},
		{"password: ${secret:smtp_password}\n", ""},
	} {
		require.Contains(t, spec, r[0])
		spec = strings.Replace(spec, r[0], r[1], 1)
	}
	code, body := e.do(t, http.MethodPost, "/api/v1/config/channels", specBody(t, spec))
	require.Equal(t, http.StatusCreated, code, "%s\n%s", spec, body)
}
