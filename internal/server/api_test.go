package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/testutil"
)

func get(t *testing.T, url, token string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(b)
}

func TestAPIAuth(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	cfg := loadConfig(t, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	require.NoError(t, s.Apply(context.Background(), cfg, "rev1"))
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	code, body := get(t, hs.URL+"/healthz", "")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "ok", body)

	code, body = get(t, hs.URL+"/api/v1/checks", "")
	require.Equal(t, http.StatusUnauthorized, code)
	require.JSONEq(t, `{"error":"unauthorized","reason":"no_credentials"}`, body)
	code, _ = get(t, hs.URL+"/api/v1/checks", "wrong-token")
	require.Equal(t, http.StatusUnauthorized, code)

	code, body = get(t, hs.URL+"/api/v1/checks", testToken)
	require.Equal(t, http.StatusOK, code)
	var list []map[string]any
	require.NoError(t, json.Unmarshal([]byte(body), &list))
	require.Len(t, list, 2)
	require.Equal(t, "site", list[0]["name"])
	require.Equal(t, "prod", list[0]["env"])
	require.Equal(t, "uptight-config", list[1]["name"])
	require.Equal(t, "internal", list[1]["type"])
	require.Equal(t, "uptight", list[1]["env"])
	require.Equal(t, "critical", list[1]["severity"])
	require.Contains(t, list[1], "status")
	require.Contains(t, list[1], "open_incident_id")
}

func TestAPIReload(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	tg := newTarget(t, http.StatusOK)
	dir := t.TempDir()
	writeConfig(t, dir, configYAML([]string{checkYAML("site", tg.URL)}, "http://127.0.0.1:1", catchAll))
	s := newTestServer(t, st, configsrc.Dir{Path: dir})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	for range 2 { // forced: never "unchanged"
		req, err := http.NewRequest(http.MethodPost, hs.URL+"/api/v1/config/reload", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+testToken)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		var res ReloadResult
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&res))
		resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.True(t, res.Applied, res.Problems)
		require.False(t, res.Unchanged)
		require.Len(t, res.Revision, 64)
	}
}

func TestHealthzReportsDBUnavailable(t *testing.T) {
	url := testutil.NewDB(t)
	st := openStore(t, url)
	s := New(serverConfig(), st, configsrc.Dir{Path: t.TempDir()})
	t.Cleanup(s.sched.Stop)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)

	code, body := get(t, hs.URL+"/healthz", "")
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "ok", body)

	st.Close()
	code, body = get(t, hs.URL+"/healthz", "")
	require.Equal(t, http.StatusServiceUnavailable, code)
	require.Equal(t, "db unavailable", body)
}
