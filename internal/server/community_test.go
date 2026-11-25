//go:build !pro

package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// mcpToolCount is the number of MCP tools of the open source build.
const mcpToolCount = 26

// TestEditionEndpoint: the open source build reports the Community edition
// with no paid features, and the route needs the API token.
func TestEditionEndpoint(t *testing.T) {
	e := newConfigEnv(t)
	code, body := get(t, e.url+"/api/v1/edition", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.JSONEq(t, `{"edition":"community","features":[]}`, body)
	code, _ = get(t, e.url+"/api/v1/edition", "")
	require.Equal(t, http.StatusUnauthorized, code)
}

// TestNoVulnerabilityAPI: the open source build has no vulnerability
// detection, so its API is not there and the summary says not enabled.
func TestNoVulnerabilityAPI(t *testing.T) {
	e := newConfigEnv(t)
	require.Nil(t, e.s.vulns)
	for _, path := range []string{"/api/v1/vulnerabilities", "/api/v1/vulnerability-feeds"} {
		code, _ := get(t, e.url+path, testToken)
		require.Equal(t, http.StatusNotFound, code, path)
	}
	code, body := get(t, e.url+"/api/v1/summary", testToken)
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"vulnerabilities":{"enabled":false`)
}

// TestSecondNodeRefusesToStart: one node runs per database. A second node
// started while the first is serving gives up with ErrSecondNode and never
// serves; the first is not disturbed.
func TestSecondNodeRefusesToStart(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	dir := t.TempDir()
	writeConfig(t, dir, "checks: []\n")
	a := newHANode(t, st, configsrc.Dir{Path: dir}, "a")
	stopA := startRun(t, a)
	require.Eventually(t, a.serving, waitFor, 10*time.Millisecond)

	b := newHANode(t, st, configsrc.Dir{Path: dir}, "b")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := b.Run(ctx)
	require.ErrorIs(t, err, ErrSecondNode)
	_, led := leaderOf(b)
	require.False(t, led)

	require.True(t, a.serving())
	require.NoError(t, stopA())
}
