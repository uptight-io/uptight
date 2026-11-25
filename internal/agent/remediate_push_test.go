package agent

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

func TestPushRemediation(t *testing.T) {
	o := order("42", "openssl", "3.0.13-0ubuntu3.2")
	h, got := pushRequests(t, agentproto.PushResponse{Remediation: &o, RemediationAck: []string{"41"}})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	fx := newFixture(t, srv.URL, "")
	fx.cfg.AllowInsecureHTTP = true
	fx.cfg.Remediation = RemediationConfig{Enabled: true}
	p := remHost(t)
	fx.deps.Remediation = p
	require.NoError(t, writeRemResult(p.Dir, agentproto.RemediationResult{ID: "41", State: agentproto.RemediationRefused,
		Packages: []agentproto.RemediationPackageResult{}, At: time.Now()}))
	a, err := New(fx.cfg, "0.10.0", fx.deps)
	require.NoError(t, err)
	a.jitter = func() float64 { return 0 }

	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	reqs := got()
	require.Len(t, reqs, 1)
	rep := reqs[0].Remediation
	require.NotNil(t, rep)
	require.True(t, rep.Enabled)
	require.True(t, rep.Supported)
	require.Empty(t, rep.Running)
	require.Len(t, rep.Results, 1, "the unacknowledged result is reported")

	// The response acknowledged 41 and ordered 42.
	require.NoFileExists(t, filepath.Join(p.Dir, remResultsDir, "41.json"))
	got42, err := readRemRequest(filepath.Join(p.Dir, remRequestFile))
	require.NoError(t, err)
	require.Equal(t, o, got42)

	a.pushCycle(context.Background(), &st)
	reqs = got()
	require.Equal(t, "42", reqs[len(reqs)-1].Remediation.Running)
	require.Empty(t, reqs[len(reqs)-1].Remediation.Results)
	raw, err := os.ReadFile(filepath.Join(p.Dir, remRequestFile))
	require.NoError(t, err)
	require.Contains(t, string(raw), `"id":"42"`, "the resent order did not rewrite it")
}

func TestPushRemediationOffByDefault(t *testing.T) {
	h, got := pushRequests(t, agentproto.PushResponse{Remediation: &agentproto.RemediationOrder{ID: "1",
		Packages: []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}}})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	fx := newFixture(t, srv.URL, "")
	fx.cfg.AllowInsecureHTTP = true
	p := remHost(t)
	fx.deps.Remediation = p
	a, err := New(fx.cfg, "0.10.0", fx.deps)
	require.NoError(t, err)
	st := pushState{n: maxBatchResults}
	a.pushCycle(context.Background(), &st)
	require.NoFileExists(t, filepath.Join(p.Dir, remRequestFile))
	a.pushCycle(context.Background(), &st)
	reqs := got()
	rep := reqs[len(reqs)-1].Remediation
	require.False(t, rep.Enabled)
	require.Len(t, rep.Results, 1)
	require.Equal(t, agentproto.RemediationRefused, rep.Results[0].State)
}
