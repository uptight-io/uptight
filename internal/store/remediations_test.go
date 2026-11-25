package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/store"
)

func TestRemediationsLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web-1", "k1")
	enroll(t, s, "bbbbbb1", "web-2", "k2")
	pkgs := []agentproto.RemediationPackage{{Name: "openssl", Version: "3.0.13-0ubuntu3.2"}}

	_, err := s.QueueRemediation(ctx, store.Remediation{AgentID: "aaaaaa1", Packages: []agentproto.RemediationPackage{{Name: "bad name", Version: "1"}},
		RequestedBy: "alice", RequestedAt: t0}, nil)
	require.Error(t, err, "the order is validated")

	audit := &store.AuditEntry{At: t0, Actor: "alice", Action: "vulnerability.remediate", TargetKind: "remediation",
		Detail: json.RawMessage(`{"cve":"CVE-2024-1"}`)}
	r1, err := s.QueueRemediation(ctx, store.Remediation{AgentID: "aaaaaa1", CVEs: []string{"CVE-2024-1"}, Packages: pkgs,
		RequestedBy: "alice", RequestedAt: t0}, audit)
	require.NoError(t, err)
	require.Equal(t, store.RemediationQueued, r1.Status)
	r2, err := s.QueueRemediation(ctx, store.Remediation{AgentID: "aaaaaa1", CVEs: []string{"CVE-2024-2"}, Packages: pkgs,
		RequestedBy: "auto", RequestedAt: t0.Add(time.Second), Auto: true}, nil)
	require.NoError(t, err)
	_, err = s.QueueRemediation(ctx, store.Remediation{AgentID: "bbbbbb1", Packages: pkgs, RequestedBy: "bob", RequestedAt: t0}, nil)
	require.NoError(t, err)

	got, err := s.ListAudit(ctx, store.AuditFilter{TargetKind: "remediation", Limit: 10})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, r1.RequestID(), got[0].Target)

	next, err := s.NextRemediation(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Equal(t, r1.ID, next.ID)
	require.Equal(t, "web-1", next.Host)
	require.Equal(t, agentproto.RemediationOrder{ID: r1.RequestID(), Packages: pkgs}, next.Order())

	sent, err := s.MarkRemediationSent(ctx, r1.ID, t0.Add(time.Minute))
	require.NoError(t, err)
	require.True(t, sent)
	sent, err = s.MarkRemediationSent(ctx, r1.ID, t0.Add(time.Minute))
	require.NoError(t, err)
	require.False(t, sent, "only a queued remediation moves to sent")
	next, err = s.NextRemediation(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Equal(t, r1.ID, next.ID, "sent stays next until the agent takes it")
	require.Equal(t, store.RemediationSent, next.Status)

	ok, err := s.MarkRemediationRunning(ctx, "bbbbbb1", r1.ID, t0)
	require.NoError(t, err)
	require.False(t, ok, "another agent's id changes nothing")
	ok, err = s.MarkRemediationRunning(ctx, "aaaaaa1", r1.ID, t0.Add(2*time.Minute))
	require.NoError(t, err)
	require.True(t, ok)
	next, err = s.NextRemediation(ctx, "aaaaaa1")
	require.NoError(t, err)
	require.Equal(t, r2.ID, next.ID)

	res := &agentproto.RemediationResult{ID: r1.RequestID(), State: agentproto.RemediationSucceeded, RebootRequired: true,
		Packages: []agentproto.RemediationPackageResult{{Name: "openssl", Target: "3.0.13-0ubuntu3.2", From: "3.0.13-0ubuntu3.1",
			To: "3.0.13-0ubuntu3.4", State: agentproto.PkgUpgraded}}, At: t0}
	fin := &store.AuditEntry{At: t0, Actor: "agent", Action: "remediation.succeeded", TargetKind: "remediation", Target: r1.RequestID()}
	ok, err = s.FinishRemediation(ctx, "aaaaaa1", r1.ID, store.RemediationSucceeded, "", res, t0.Add(3*time.Minute), fin)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = s.FinishRemediation(ctx, "aaaaaa1", r1.ID, store.RemediationFailed, "again", nil, t0.Add(4*time.Minute), fin)
	require.NoError(t, err)
	require.False(t, ok, "a finished remediation stays finished")

	r, err := s.Remediation(ctx, r1.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationSucceeded, r.Status)
	require.True(t, r.RebootRequired)
	require.Equal(t, res, r.Result)
	require.NotNil(t, r.StartedAt)
	require.NotNil(t, r.FinishedAt)
	_, err = s.Remediation(ctx, 999)
	require.ErrorIs(t, err, store.ErrRemediationNotFound)

	list, err := s.ListRemediations(ctx, store.RemediationFilter{CVE: "CVE-2024-1"})
	require.NoError(t, err)
	require.Len(t, list, 1)
	list, err = s.ListRemediations(ctx, store.RemediationFilter{Open: true})
	require.NoError(t, err)
	require.Len(t, list, 2)
	list, err = s.ListRemediations(ctx, store.RemediationFilter{AgentID: "aaaaaa1", Limit: 1})
	require.NoError(t, err)
	require.Equal(t, r2.ID, list[0].ID, "newest first")
	list, err = s.ListRemediations(ctx, store.RemediationFilter{AgentID: "aaaaaa1", BeforeID: r2.ID})
	require.NoError(t, err)
	require.Equal(t, r1.ID, list[0].ID)

	// Cancel only while queued; a canceled one is never sent.
	require.NoError(t, s.CancelRemediation(ctx, r2.ID, t0, nil))
	sent, err = s.MarkRemediationSent(ctx, r2.ID, t0)
	require.NoError(t, err)
	require.False(t, sent, "canceled after it was read: not sent")
	require.ErrorIs(t, s.CancelRemediation(ctx, r2.ID, t0, nil), store.ErrRemediationNotFound)
	require.ErrorIs(t, s.CancelRemediation(ctx, r1.ID, t0, nil), store.ErrRemediationNotFound)
}

func TestExpireRemediations(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web-1", "k1")
	enroll(t, s, "bbbbbb1", "web-2", "k2")
	pkgs := []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}
	q := func(agent string, at time.Time) store.Remediation {
		r, err := s.QueueRemediation(ctx, store.Remediation{AgentID: agent, Packages: pkgs, RequestedBy: "x", RequestedAt: at}, nil)
		require.NoError(t, err)
		return r
	}
	now := t0.Add(48 * time.Hour)
	oldQueued := q("aaaaaa1", t0)
	freshQueued := q("aaaaaa1", now.Add(-time.Hour))
	sent := q("aaaaaa1", now.Add(-time.Hour))
	_, err := s.MarkRemediationSent(ctx, sent.ID, now.Add(-30*time.Minute))
	require.NoError(t, err)
	running := q("bbbbbb1", now.Add(-time.Hour))
	_, err = s.MarkRemediationRunning(ctx, "bbbbbb1", running.ID, now.Add(-30*time.Minute))
	require.NoError(t, err)

	to := store.RemediationTimeouts{Queued: 24 * time.Hour, Sent: 15 * time.Minute, Running: 2 * time.Hour}
	n, err := s.ExpireRemediations(ctx, "bbbbbb1", to, now)
	require.NoError(t, err)
	require.Zero(t, n, "running for 30m is fine, and the other agent's are not looked at")
	n, err = s.ExpireRemediations(ctx, "", to, now)
	require.NoError(t, err)
	require.EqualValues(t, 2, n)
	for id, want := range map[int64]string{oldQueued.ID: store.RemediationFailed, freshQueued.ID: store.RemediationQueued,
		sent.ID: store.RemediationFailed, running.ID: store.RemediationRunning} {
		r, err := s.Remediation(ctx, id)
		require.NoError(t, err)
		require.Equal(t, want, r.Status, "remediation %d", id)
	}
	r, err := s.Remediation(ctx, oldQueued.ID)
	require.NoError(t, err)
	require.Contains(t, r.Reason, "expired")
	require.True(t, r.Expired)
	audit, err := s.ListAudit(ctx, store.AuditFilter{TargetKind: store.RemediationAuditKind, Limit: 10})
	require.NoError(t, err)
	require.Len(t, audit, 2, "every expiry is audited")
	for _, e := range audit {
		require.Equal(t, "remediation.expired", e.Action)
		require.Equal(t, store.RemediationAuditActor, e.Actor)
	}

	// The host's outcome arrives late: it replaces the expiry, audited.
	res := &agentproto.RemediationResult{ID: sent.RequestID(), State: agentproto.RemediationSucceeded, RebootRequired: true,
		Packages: []agentproto.RemediationPackageResult{}, At: now}
	ok, err := s.FinishRemediation(ctx, "aaaaaa1", sent.ID, store.RemediationFailed, "no result", nil, now, nil)
	require.NoError(t, err)
	require.False(t, ok, "only a host outcome (with a result) replaces an expiry")
	ok, err = s.FinishRemediation(ctx, "aaaaaa1", sent.ID, store.RemediationSucceeded, "", res, now.Add(time.Hour),
		&store.AuditEntry{At: now, Actor: "agent:web-1", Action: "remediation.succeeded", TargetKind: store.RemediationAuditKind,
			Target: sent.RequestID(), Detail: json.RawMessage(`{"agent_id":"aaaaaa1"}`)})
	require.NoError(t, err)
	require.True(t, ok)
	r, err = s.Remediation(ctx, sent.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationSucceeded, r.Status)
	require.True(t, r.RebootRequired)
	require.True(t, r.Expired, "it stays marked: the outcome came after the expiry")
	audit, err = s.ListAudit(ctx, store.AuditFilter{TargetKind: store.RemediationAuditKind, Target: sent.RequestID(), Limit: 10})
	require.NoError(t, err)
	require.Len(t, audit, 2, "the expiry, then the late outcome")
	require.Equal(t, "remediation.succeeded", audit[0].Action, "newest first")
	require.JSONEq(t, `{"agent_id":"aaaaaa1","late":true}`, string(audit[0].Detail))
	ok, err = s.FinishRemediation(ctx, "aaaaaa1", sent.ID, store.RemediationFailed, "", res, now, nil)
	require.NoError(t, err)
	require.False(t, ok, "once recorded, it stays")

	// A revoked or retired agent's open remediations fail at once.
	fresh := q("bbbbbb1", now)
	require.NoError(t, s.RevokeAgent(ctx, "bbbbbb1", now))
	n, err = s.ExpireRemediations(ctx, "", to, now)
	require.NoError(t, err)
	require.EqualValues(t, 2, n, "running and fresh of the revoked agent")
	r, err = s.Remediation(ctx, fresh.ID)
	require.NoError(t, err)
	require.Equal(t, store.RemediationFailed, r.Status)
	require.Equal(t, "the agent was revoked or retired", r.Reason)
}

func TestForgetAgentRemediation(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web-1", "k1")
	enroll(t, s, "bbbbbb1", "web-2", "k2")
	pkgs := []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}
	for _, a := range []string{"aaaaaa1", "bbbbbb1"} {
		require.NoError(t, s.SetAgentRemediation(ctx, a, store.AgentRemediation{Enabled: true, Supported: true, UpdatedAt: t0}))
		_, err := s.QueueRemediation(ctx, store.Remediation{AgentID: a, Packages: pkgs, RequestedBy: "x", RequestedAt: t0}, nil)
		require.NoError(t, err)
	}
	n, err := s.ForgetAgentRemediation(ctx, "aaaaaa1", t0)
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
	hosts, err := s.AgentRemediations(ctx)
	require.NoError(t, err)
	require.NotContains(t, hosts, "aaaaaa1")
	require.Contains(t, hosts, "bbbbbb1")
	list, err := s.ListRemediations(ctx, store.RemediationFilter{AgentID: "aaaaaa1"})
	require.NoError(t, err)
	require.Equal(t, store.RemediationFailed, list[0].Status)
	require.Contains(t, list[0].Reason, "no longer supports remediation")
	open, err := s.OpenRemediationAgents(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"bbbbbb1": true}, open)
	n, err = s.ForgetAgentRemediation(ctx, "aaaaaa1", t0)
	require.NoError(t, err)
	require.Zero(t, n)
}

func TestAgentRemediations(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web-1", "k1")
	m, err := s.AgentRemediations(ctx)
	require.NoError(t, err)
	require.Empty(t, m)
	want := store.AgentRemediation{Enabled: true, Supported: false, Reason: "uptight-agent-remediate.path is disabled", UpdatedAt: t0.UTC()}
	require.NoError(t, s.SetAgentRemediation(ctx, "aaaaaa1", want))
	want.Supported, want.Reason = true, ""
	require.NoError(t, s.SetAgentRemediation(ctx, "aaaaaa1", want))
	m, err = s.AgentRemediations(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]store.AgentRemediation{"aaaaaa1": want}, m)
}

func TestLatestRemediations(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "web-1", "k1")
	enroll(t, s, "bbbbbb1", "web-2", "k2")
	pkgs := []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}
	q := func(agent string, cves ...string) store.Remediation {
		r, err := s.QueueRemediation(ctx, store.Remediation{AgentID: agent, CVEs: cves, Packages: pkgs, RequestedBy: "x", RequestedAt: t0}, nil)
		require.NoError(t, err)
		return r
	}
	a1 := q("aaaaaa1", "CVE-1", "CVE-2")
	_, err := s.FinishRemediation(ctx, "aaaaaa1", a1.ID, store.RemediationFailed, "boom", nil, t0, nil)
	require.NoError(t, err)
	a2 := q("aaaaaa1", "CVE-2")
	b1 := q("bbbbbb1", "CVE-1")

	got, err := s.LatestRemediations(ctx, "", []string{"CVE-1", "CVE-2", "CVE-3"})
	require.NoError(t, err)
	require.Len(t, got, 3)
	require.Equal(t, a1.ID, got[store.RemediationKey{AgentID: "aaaaaa1", CVE: "CVE-1"}].ID)
	require.Equal(t, store.RemediationFailed, got[store.RemediationKey{AgentID: "aaaaaa1", CVE: "CVE-1"}].Status)
	require.Equal(t, a2.ID, got[store.RemediationKey{AgentID: "aaaaaa1", CVE: "CVE-2"}].ID, "the newest")
	require.Equal(t, b1.ID, got[store.RemediationKey{AgentID: "bbbbbb1", CVE: "CVE-1"}].ID)
	got, err = s.LatestRemediations(ctx, "bbbbbb1", []string{"CVE-1", "CVE-2"})
	require.NoError(t, err)
	require.Len(t, got, 1)
	got, err = s.LatestRemediations(ctx, "", nil)
	require.NoError(t, err)
	require.Empty(t, got)

	open, err := s.OpenRemediationAgents(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]bool{"aaaaaa1": true, "bbbbbb1": true}, open)
}

func TestMigration00014DownUp(t *testing.T) {
	ctx := context.Background()
	s := newStore(t)
	enroll(t, s, "aaaaaa1", "a", "ka")
	tables := []string{"agent_remediation", "remediations"}
	require.Equal(t, tables, existingTables(t, s, tables))
	_, err := s.QueueRemediation(ctx, store.Remediation{AgentID: "aaaaaa1", RequestedBy: "x", RequestedAt: t0,
		Packages: []agentproto.RemediationPackage{{Name: "openssl", Version: "3.1"}}}, nil)
	require.NoError(t, err)

	require.NoError(t, store.MigrateDownTo(ctx, s, 13))
	require.Empty(t, existingTables(t, s, tables))
	require.NoError(t, s.Migrate(ctx))
	require.EqualValues(t, 14, appliedVersion(t, s))
	require.Equal(t, tables, existingTables(t, s, tables))
}
