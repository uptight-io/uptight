package testutil

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// WebChannelTemplates reads the channel templates of the web UI's New
// channel form out of web/src/kinds.js, keyed by type, exactly as the form
// shows them.
func WebChannelTemplates(t *testing.T) map[string]string {
	t.Helper()
	return WebTemplates(t, "channels")
}

// WebTemplates reads the templates of the web UI's New form for the kind
// with URL slug slug out of web/src/kinds.js, keyed by type, exactly as the
// form shows them.
func WebTemplates(t *testing.T, slug string) map[string]string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	require.True(t, ok)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "..", "web", "src", "kinds.js"))
	require.NoError(t, err)
	q := regexp.QuoteMeta(slug)
	block := regexp.MustCompile(`(?s)'?` + q + `'?: settingsKind\('` + q + `'.*?\n  \}\),\n`).Find(src)
	require.NotNil(t, block, "%s kind in kinds.js", slug)
	out := map[string]string{}
	for _, m := range regexp.MustCompile("(?m)^    '?([a-z-]+)'?: `([^`]*)`").FindAllSubmatch(block, -1) {
		out[string(m[1])] = strings.ReplaceAll(string(m[2]), `\${`, `${`)
	}
	return out
}

// WebCheckTemplates reads CHECK_TEMPLATES out of web/src/kinds.js, keyed
// by type, exactly as the New check form shows them.
func WebCheckTemplates(t *testing.T) map[string]string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	require.True(t, ok)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "..", "web", "src", "kinds.js"))
	require.NoError(t, err)
	m := regexp.MustCompile(`(?s)const CHECK_TEMPLATES = \{\n(.*?)\n\};`).FindSubmatch(src)
	require.NotNil(t, m, "CHECK_TEMPLATES in kinds.js")
	// Some templates end with `+ RUN_FROM`, the shared commented run_from
	// example.
	rf := regexp.MustCompile("const RUN_FROM = `([^`]*)`;").FindSubmatch(src)
	require.NotNil(t, rf, "RUN_FROM in kinds.js")
	out := map[string]string{}
	for _, e := range regexp.MustCompile("(?m)^  '?([a-z-]+)'?: `([^`]*)`( \\+ RUN_FROM)?,$").FindAllSubmatch(m[1], -1) {
		tmpl := string(e[2])
		if len(e[3]) > 0 {
			tmpl += string(rf[1])
		}
		out[string(e[1])] = strings.ReplaceAll(tmpl, `\${`, `${`)
	}
	return out
}

// WebChannelTemplateSecrets holds a value for every secret the filled
// channel templates reference.
var WebChannelTemplateSecrets = map[string]string{
	"slack_url":      "https://hooks.slack.com/services/T/B/x",
	"smtp_password":  "pw",
	"pushover_token": "tok",
	"pushover_user":  "user",
	"ntfy_topic":     "uptight-alerts",
	"webhook_url":    "https://hooks.example.com/uptight",
	"webhook_auth":   "Bearer tok",
}

// FillWebChannelTemplate fills in what a user must type into the template
// for typ before saving it: the name "t-<typ>" and the empty required
// values.
func FillWebChannelTemplate(t *testing.T, typ, spec string) string {
	t.Helper()
	fill := map[string][][2]string{
		"slack": {{"webhook_url: ${secret:}\n", "webhook_url: ${secret:slack_url}\n"}},
		"email": {
			{"smtp_host:\n", "smtp_host: smtp.example.com\n"},
			{"username:\n", "username: uptight\n"},
			{"from:\n", "from: uptight@example.com\n"},
			{"to: []\n", "to: [ops@example.com]\n"},
		},
	}
	require.True(t, strings.HasPrefix(spec, "name:\ntype: "+typ+"\n"), spec)
	spec = strings.Replace(spec, "name:\n", "name: t-"+typ+"\n", 1)
	for _, r := range fill[typ] {
		require.Contains(t, spec, r[0])
		spec = strings.Replace(spec, r[0], r[1], 1)
	}
	return spec
}
