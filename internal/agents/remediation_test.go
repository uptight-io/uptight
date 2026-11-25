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

	// (An old agent, with no report, never gets one: TestPushRemediationAgentDowngraded.)
	cfg.p.Store(&config.Config{VulnerabilityRemediation: &config.VulnerabilityRemediation{Enabled: true}})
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

// remRaceStore cancels the remediation it just read, like a DELETE
// /api/v1/remediations/{id} landing between the read and the send, and can
// fail MarkRemediationRunning.
type remRaceStore struct {
	*store.Store
	cancel      bool
	failRunning atomic.Int64
}

func (c *remRaceStore) NextRemediation(ctx context.Context, id string) (*store.Remediation, error) {
	r, err := c.Store.NextRemediation(ctx, id)
	if err == nil && r != nil && c.cancel {
		if err := c.Store.CancelRemediation(ctx, r.ID, time.Now(), nil); err != nil {
			return nil, err
		}
	}
	return r, err
}

func (c *remRaceStore) MarkRemediationRunning(ctx context.Context, agentID string, id int64, at time.Time) (bool, error) {
	if c.failRunning.Load() > 0 {
		c.failRunning.Add(-1)
		return false, context.DeadlineExceeded
	}
	return c.Store.MarkRemediationRunning(ctx, agentID, id, at)
}

func TestPushRemediationCanceledWhileSending(t *testing.T) {
	ctx := context.Background()
	st := &remRaceStore{Store: openTestStore(t), cancel: true}
	clk := newFakeClock()
	cfg := newUpCfg()
	cfg.p.Store(&config.Config{VulnerabilityRemediation: &config.VulnerabilityRemediation{Enabled: true}})
	m := loadUpgradeManager(t, st, cfg, clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	r, err := st.QueueRemediation(ctx, store.Remediation{AgentID: id, RequestedBy: "alice", RequestedAt: clk.Now(),
		Packages: []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}}, nil)
	require.NoError(t, err)
	resp := remPush(t, m, clk, key, id, &agentproto.RemediationReport{Enabled: true, Supported: true})
	require.Nil(t, resp.Remediation, "a remediation canceled after it was read is never sent")
	got, err := st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationCanceled, got.Status)
}

func TestPushRemediationRunningRetried(t *testing.T) {
	ctx := context.Background()
	st := &remRaceStore{Store: openTestStore(t)}
	clk := newFakeClock()
	cfg := newUpCfg()
	cfg.p.Store(&config.Config{VulnerabilityRemediation: &config.VulnerabilityRemediation{Enabled: true}})
	m := loadUpgradeManager(t, st, cfg, clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	r, err := st.QueueRemediation(ctx, store.Remediation{AgentID: id, RequestedBy: "alice", RequestedAt: clk.Now(),
		Packages: []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}}, nil)
	require.NoError(t, err)
	require.NotNil(t, remPush(t, m, clk, key, id, &agentproto.RemediationReport{Enabled: true, Supported: true}).Remediation)
	running := &agentproto.RemediationReport{Enabled: true, Supported: true, Running: r.RequestID()}
	st.failRunning.Store(1)
	clk.Advance(15 * time.Second)
	remPush(t, m, clk, key, id, running)
	got, err := st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationSent, got.Status, "the write failed")
	clk.Advance(15 * time.Second)
	remPush(t, m, clk, key, id, running)
	got, err = st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationRunning, got.Status, "retried on the next push")
}

func TestPushRemediationLateResult(t *testing.T) {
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
	require.NotNil(t, remPush(t, m, clk, key, id, &agentproto.RemediationReport{Enabled: true, Supported: true}).Remediation)

	// The host is cut off; the leader's sweep fails the sent request.
	clk.Advance(20 * time.Minute)
	m.Sweep(ctx)
	got, err := st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationFailed, got.Status)
	require.True(t, got.Expired)

	// It reconnects with the real outcome: recorded, audited, acknowledged.
	res := agentproto.RemediationResult{ID: r.RequestID(), State: agentproto.RemediationSucceeded, RebootRequired: true,
		Packages: []agentproto.RemediationPackageResult{{Name: "openssl", Target: "3.1", From: "3.0", To: "3.1",
			State: agentproto.PkgUpgraded}}, At: clk.Now()}
	resp := remPush(t, m, clk, key, id, &agentproto.RemediationReport{Enabled: true, Supported: true,
		Results: []agentproto.RemediationResult{res}})
	require.Equal(t, []string{r.RequestID()}, resp.RemediationAck)
	got, err = st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationSucceeded, got.Status)
	require.True(t, got.RebootRequired)
	audit, err := st.ListAudit(ctx, store.AuditFilter{TargetKind: RemediationAuditKind, Target: r.RequestID(), Limit: 10})
	require.NoError(t, err)
	require.Len(t, audit, 2)
	require.Equal(t, "remediation.succeeded", audit[0].Action)
	require.Contains(t, string(audit[0].Detail), `"late": true`)
	require.Equal(t, "remediation.expired", audit[1].Action)
}

// The sweep expires open remediations even with every switch off and the
// agent gone silent.
func TestSweepExpiresRemediations(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clk := newFakeClock()
	m := loadUpgradeManager(t, st, newUpCfg(), clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	remPush(t, m, clk, key, id, &agentproto.RemediationReport{Enabled: true, Supported: true})
	r, err := st.QueueRemediation(ctx, store.Remediation{AgentID: id, RequestedBy: "alice", RequestedAt: clk.Now(),
		Packages: []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}}, nil)
	require.NoError(t, err)
	_, err = st.MarkRemediationRunning(ctx, id, r.ID, clk.Now())
	require.NoError(t, err)
	clk.Advance(RemediationTimeouts.Running + time.Minute)
	m.Sweep(ctx)
	got, err := st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationFailed, got.Status)
	require.Contains(t, got.Reason, "did not report an outcome")
}

func TestPushRemediationAgentDowngraded(t *testing.T) {
	ctx := context.Background()
	st := openTestStore(t)
	clk := newFakeClock()
	cfg := newUpCfg()
	m := loadUpgradeManager(t, st, cfg, clk, "0.10.0")
	id := agentTestID(1)
	key := upEnroll(t, m, id, "web-01", "0.10.0")
	on := &agentproto.RemediationReport{Enabled: true, Supported: true}
	remPush(t, m, clk, key, id, on)
	r, err := st.QueueRemediation(ctx, store.Remediation{AgentID: id, RequestedBy: "alice", RequestedAt: clk.Now(),
		Packages: []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}}, nil)
	require.NoError(t, err)

	cfg.p.Store(&config.Config{VulnerabilityRemediation: &config.VulnerabilityRemediation{Enabled: true}})
	resp := remPush(t, m, clk, key, id, nil) // uptight-agent 0.9.x
	require.Nil(t, resp.Remediation, "an agent with no report never gets an order")
	hosts, err := st.AgentRemediations(ctx)
	require.NoError(t, err)
	require.NotContains(t, hosts, id, "Fix now is no longer offered")
	got, err := st.Remediation(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationFailed, got.Status)
	require.Contains(t, got.Reason, "no longer supports remediation")

	// Upgraded again: the report is stored again.
	remPush(t, m, clk, key, id, on)
	hosts, err = st.AgentRemediations(ctx)
	require.NoError(t, err)
	require.True(t, hosts[id].Enabled)
}
