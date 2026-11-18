package testutil

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// WebResourceTypes reads RESOURCE_TYPES out of web/src/view.js: the check
// types whose down status the web UI shows as critical.
func WebResourceTypes(t *testing.T) []string {
	t.Helper()
	src := webViewJS(t)
	m := regexp.MustCompile(`const RESOURCE_TYPES = \[([^\]]*)\];`).FindSubmatch(src)
	require.NotNil(t, m, "RESOURCE_TYPES in view.js")
	out := []string{}
	for _, e := range regexp.MustCompile(`'([a-z-]+)'`).FindAllSubmatch(m[1], -1) {
		out = append(out, string(e[1]))
	}
	return out
}

// WebFactKeys reads FACT_KEYS out of web/src/view.js: the tag keys the web
// UI treats as host facts (kept out of the Fleet Tags column).
func WebFactKeys(t *testing.T) []string {
	t.Helper()
	m := regexp.MustCompile(`const FACT_KEYS = \[([^\]]*)\];`).FindSubmatch(webViewJS(t))
	require.NotNil(t, m, "FACT_KEYS in view.js")
	out := []string{}
	for _, e := range regexp.MustCompile(`'([a-z0-9_.]+)'`).FindAllSubmatch(m[1], -1) {
		out = append(out, string(e[1]))
	}
	return out
}

// webViewJS is the source of web/src/view.js.
func webViewJS(t *testing.T) []byte {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	require.True(t, ok)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(here), "..", "..", "web", "src", "view.js"))
	require.NoError(t, err)
	return src
}
