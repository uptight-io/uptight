package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/testutil"
)

func TestClusterCapabilities(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	code, body := get(t, hs.URL+"/api/v1/cluster", testToken)
	require.Equal(t, http.StatusOK, code, body)
	var v struct {
		Capabilities []string `json:"capabilities"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &v))
	require.Equal(t, []string{agentproto.CapContainers}, v.Capabilities)
}
