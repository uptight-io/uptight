package agents

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

// remPush pushes as agent id with the remediation report rep.
func remPush(t *testing.T, m *Manager, clk *fakeClock, key, id string, rep *agentproto.RemediationReport) agentproto.PushResponse {
	t.Helper()
	resp, err := m.Push(context.Background(), key, agentproto.PushRequest{AgentID: id, Hostname: "web-01",
		Version: "0.10.0", InventoryHash: agentproto.InventoryHash(nil), SentAt: clk.Now(), Remediation: rep})
	require.NoError(t, err)
	return resp
}

func TestPushRemediation(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := newUpCfg()
	m := loadUpgradeManager(t, st, cfg, clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	pkgs := []agentproto.RemediationPackage{{Name: "openssl", Version: "3.0.13-0ubuntu3.2"}}
	r, err := st.QueueRemediation(ctx, store.Remediation{AgentID: id, CVEs: []string{"CVE-2024-1"}, Packages: pkgs,
		RequestedBy: "alice", RequestedAt: clk.Now()}, nil)
	require.NoError(t, err)
	on := &agentproto.RemediationReport{Enabled: true, Supported: true}

	// Central's switch off: nothing is sent, the host report is stored.
	resp := remPush(t, m, clk, key, id, on)
	require.Nil(t, resp.Remediation)
	reps, err := st.AgentRemediations(ctx)
	require.NoError(t, err)
	require.True(t, reps[id].Enabled)

	// An old agent (no report) never gets one.
	cfg.p.Store(&config.Config{VulnerabilityRemediation: &config.VulnerabilityRemediation{Enabled: true}})
	require.Nil(t, remPush(t, m, clk, key, id, nil).Remediation)
	// The host's switch off: nothing is sent.
	require.Nil(t, remPush(t, m, clk, key, id, &agentproto.RemediationReport{Supported: true}).Remediation)

	// Both on: the order goes, and is resent until the agent takes it.
	resp = remPush(t, m, clk, key, id, on)
	require.Equal(t, &agentproto.RemediationOrder{ID: r.RequestID(), Packages: pkgs}, resp.Remediation)
	got, err := st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationSent, got.Status)
	require.NotNil(t, remPush(t, m, clk, key, id, on).Remediation)

	// Running: no order while it runs.
	clk.Advance(15 * time.Second)
	running := &agentproto.RemediationReport{Enabled: true, Supported: true, Running: r.RequestID()}
	require.Nil(t, remPush(t, m, clk, key, id, running).Remediation)
	got, err = st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationRunning, got.Status)

	// The result is recorded, audited and acknowledged.
	res := agentproto.RemediationResult{ID: r.RequestID(), State: agentproto.RemediationSucceeded, RebootRequired: true,
		Packages: []agentproto.RemediationPackageResult{{Name: "openssl", Target: "3.0.13-0ubuntu3.2", From: "3.0.13-0ubuntu3.1",
			To: "3.0.13-0ubuntu3.4", State: agentproto.PkgUpgraded}}, At: clk.Now()}
	done := &agentproto.RemediationReport{Enabled: true, Supported: true,
		Results: []agentproto.RemediationResult{res, {ID: "999", State: agentproto.RemediationFailed}, {ID: "x-1", State: "bogus"}}}
	resp = remPush(t, m, clk, key, id, done)
	require.Equal(t, []string{r.RequestID(), "999", "x-1"}, resp.RemediationAck)
	require.Nil(t, resp.Remediation)
	got, err = st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationSucceeded, got.Status)
	require.True(t, got.RebootRequired)
	require.Equal(t, "3.0.13-0ubuntu3.4", got.Result.Packages[0].To)
	audit, err := st.ListAudit(ctx, store.AuditFilter{TargetKind: RemediationAuditKind, Limit: 10})
	require.NoError(t, err)
	require.Len(t, audit, 1)
	require.Equal(t, "remediation.succeeded", audit[0].Action)
	require.Equal(t, "agent:web-01", audit[0].Actor)

	// Resent results are acknowledged again but recorded once.
	resp = remPush(t, m, clk, key, id, done)
	require.Contains(t, resp.RemediationAck, r.RequestID())
	audit, err = st.ListAudit(ctx, store.AuditFilter{TargetKind: RemediationAuditKind, Limit: 10})
	require.NoError(t, err)
	require.Len(t, audit, 1)
}

func TestPushRemediationUnsupportedHost(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := newUpCfg()
	cfg.p.Store(&config.Config{VulnerabilityRemediation: &config.VulnerabilityRemediation{Enabled: true}})
	m := loadUpgradeManager(t, st, cfg, clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	r, err := st.QueueRemediation(ctx, store.Remediation{AgentID: id, RequestedBy: "alice", RequestedAt: clk.Now(),
		Packages: []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}}, nil)
	require.NoError(t, err)
	resp := remPush(t, m, clk, key, id, &agentproto.RemediationReport{Enabled: true, Reason: "uptight-agent-remediate.path is disabled"})
	require.Nil(t, resp.Remediation)
	got, err := st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationRefused, got.Status)
	require.Contains(t, got.Reason, "uptight-agent-remediate.path is disabled")
}

// remCountingStore counts SetAgentRemediation calls.
type remCountingStore struct {
	*store.Store
	n atomic.Int64
}

func (c *remCountingStore) SetAgentRemediation(ctx context.Context, id string, r store.AgentRemediation) error {
	c.n.Add(1)
	return c.Store.SetAgentRemediation(ctx, id, r)
}

func TestPushRemediationReportWrittenOnChange(t *testing.T) {
	st := &remCountingStore{Store: openTestStore(t)}
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(), clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	rep := &agentproto.RemediationReport{Supported: true}
	remPush(t, m, clk, key, id, rep)
	clk.Advance(time.Minute)
	remPush(t, m, clk, key, id, rep)
	require.EqualValues(t, 1, st.n.Load(), "an unchanged report is not written again")
	clk.Advance(time.Minute)
	rep.Enabled = true
	remPush(t, m, clk, key, id, rep)
	require.EqualValues(t, 2, st.n.Load())
	got, err := st.AgentRemediations(context.Background())
	require.NoError(t, err)
	require.True(t, got[id].Enabled)
}

// A Store without the remediation methods (a test fake) turns it off.
func TestPushRemediationNeedsTheStore(t *testing.T) {
	st := &upgradeCountingStore{Store: openTestStore(t)}
	clk := newFakeClock()
	cfg := newUpCfg()
	cfg.p.Store(&config.Config{VulnerabilityRemediation: &config.VulnerabilityRemediation{Enabled: true}})
	m := loadUpgradeManager(t, st, cfg, clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	resp := remPush(t, m, clk, key, id, &agentproto.RemediationReport{Enabled: true, Supported: true,
		Results: []agentproto.RemediationResult{{ID: "1", State: agentproto.RemediationSucceeded}}})
	require.Empty(t, resp.RemediationAck)
	require.Nil(t, resp.Remediation)
}
