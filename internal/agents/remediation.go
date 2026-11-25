package agents

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/store"
)

// Vulnerability remediation, central's half of the delivery. Remediations
// are queued in the store (Uptight Pro's API and automatic policy do that);
// on each push of an agent that sends a RemediationReport, central records
// the host's report and every result, acknowledges them, and sends the
// agent its oldest queued remediation when both switches are on: central's
// vulnerability_remediation.enabled and the host's remediation.enabled.
// The agent applies its own checks to every order (remediate.go in
// internal/agent); a refusal comes back as a refused result.

// RemediationTimeouts are how long a remediation may stay queued, sent and
// running before it fails.
var RemediationTimeouts = store.RemediationTimeouts{
	Queued: 24 * time.Hour, Sent: 15 * time.Minute, Running: 2 * time.Hour,
}

// RemediationAuditKind is the audit target kind of remediations.
const RemediationAuditKind = "remediation"

// remediationStore is what remediation needs of the store. *store.Store
// has it; a Store without it (a test fake) turns remediation off.
type remediationStore interface {
	SetAgentRemediation(ctx context.Context, agentID string, r store.AgentRemediation) error
	NextRemediation(ctx context.Context, agentID string) (*store.Remediation, error)
	MarkRemediationSent(ctx context.Context, id int64, at time.Time) error
	MarkRemediationRunning(ctx context.Context, agentID string, id int64, at time.Time) (bool, error)
	FinishRemediation(ctx context.Context, agentID string, id int64, status, reason string,
		result *agentproto.RemediationResult, at time.Time, audit *store.AuditEntry) (bool, error)
	ExpireRemediations(ctx context.Context, agentID string, t store.RemediationTimeouts, now time.Time) (int64, error)
}

// remediationState is what the Manager remembers of each agent's
// remediation reports, so an unchanged report costs no write. In memory
// only; the zero value is ready.
type remediationState struct {
	mu      sync.Mutex
	reports map[string]store.AgentRemediation // agent id -> last stored report (UpdatedAt zero)
	running map[string]string                 // agent id -> the running id last recorded
}

// remediationPush handles the remediation part of a's push: the host
// report, the results (acknowledged in resp once recorded), the running
// request and the next order. Errors are logged and never fail the push.
// The caller holds a's lock.
func (m *Manager) remediationPush(ctx context.Context, cfg *config.Config, a store.Agent,
	rep *agentproto.RemediationReport, resp *agentproto.PushResponse, now time.Time) {
	if rep == nil {
		return // an agent before 0.10.0
	}
	rs, ok := m.st.(remediationStore)
	if !ok {
		return
	}
	host := store.AgentRemediation{Enabled: rep.Enabled, Supported: rep.Supported,
		Reason: truncate(check.CleanText(rep.Reason), maxUpgradeReason), AllowKernel: rep.AllowKernel}
	st := &m.rem
	st.mu.Lock()
	if st.reports == nil {
		st.reports, st.running = map[string]store.AgentRemediation{}, map[string]string{}
	}
	changed := st.reports[a.ID] != host
	st.mu.Unlock()
	if changed {
		stored := host
		stored.UpdatedAt = now
		if err := rs.SetAgentRemediation(ctx, a.ID, stored); err != nil {
			slog.Error("store the agent's remediation report", "agent", a.ID, "error", err)
		} else {
			st.mu.Lock()
			st.reports[a.ID] = host
			st.mu.Unlock()
		}
	}

	// Results: recorded, then acknowledged so the agent forgets them.
	for i, res := range rep.Results {
		if i >= agentproto.MaxRemediationResults {
			break
		}
		if !agentproto.ValidRemediationID(res.ID) {
			continue
		}
		clean, err := agentproto.SanitizeRemediationResult(res)
		id, isOurs := store.ParseRemediationID(res.ID)
		if err != nil || !isOurs {
			// Nothing to record; acknowledged so the agent stops sending it.
			resp.RemediationAck = append(resp.RemediationAck, res.ID)
			continue
		}
		status := map[string]string{agentproto.RemediationSucceeded: store.RemediationSucceeded,
			agentproto.RemediationFailed: store.RemediationFailed, agentproto.RemediationRefused: store.RemediationRefused}[clean.State]
		detail, _ := json.Marshal(map[string]any{"agent_id": a.ID, "host": a.DisplayHost, "status": status,
			"reason": clean.Reason, "reboot_required": clean.RebootRequired, "packages": clean.Packages})
		audit := &store.AuditEntry{At: now, Actor: "agent:" + a.DisplayHost, Action: "remediation." + status,
			TargetKind: RemediationAuditKind, Target: res.ID, Detail: detail}
		done, err := rs.FinishRemediation(ctx, a.ID, id, status, clean.Reason, &clean, now, audit)
		if err != nil {
			slog.Error("record a remediation result", "agent", a.ID, "id", res.ID, "error", err)
			continue // not acknowledged: the agent sends it again
		}
		if done {
			slog.Info("remediation finished", "agent", a.ID, "host", a.DisplayHost, "id", res.ID, "status", status,
				"reason", clean.Reason, "reboot_required", clean.RebootRequired)
		}
		resp.RemediationAck = append(resp.RemediationAck, res.ID)
	}

	// The running request.
	st.mu.Lock()
	last := st.running[a.ID]
	st.mu.Unlock()
	if rep.Running != last {
		if id, ok := store.ParseRemediationID(rep.Running); ok {
			if _, err := rs.MarkRemediationRunning(ctx, a.ID, id, now); err != nil {
				slog.Error("mark a remediation running", "agent", a.ID, "id", rep.Running, "error", err)
			}
		}
		st.mu.Lock()
		st.running[a.ID] = rep.Running
		st.mu.Unlock()
	}

	// The next order: only when both switches are on and nothing runs.
	if cfg == nil || !cfg.VulnerabilityRemediation.On() || !rep.Enabled || rep.Running != "" {
		return
	}
	if _, err := rs.ExpireRemediations(ctx, a.ID, RemediationTimeouts, now); err != nil {
		slog.Error("expire remediations", "agent", a.ID, "error", err)
		return
	}
	next, err := rs.NextRemediation(ctx, a.ID)
	if err != nil {
		slog.Error("read the next remediation", "agent", a.ID, "error", err)
		return
	}
	if next == nil {
		return
	}
	if !rep.Supported {
		// The host has remediation on but cannot run it: refuse here,
		// with its reason, instead of waiting for the expiry.
		reason := "remediation is not supported on this host: " + host.Reason
		detail, _ := json.Marshal(map[string]any{"agent_id": a.ID, "host": a.DisplayHost, "status": store.RemediationRefused,
			"reason": reason})
		if _, err := rs.FinishRemediation(ctx, a.ID, next.ID, store.RemediationRefused, reason, nil, now,
			&store.AuditEntry{At: now, Actor: "agent:" + a.DisplayHost, Action: "remediation.refused",
				TargetKind: RemediationAuditKind, Target: next.RequestID(), Detail: detail}); err != nil {
			slog.Error("refuse a remediation", "agent", a.ID, "id", next.ID, "error", err)
		}
		return
	}
	if err := agentproto.ValidateRemediationOrder(next.Order()); err != nil {
		slog.Error("a stored remediation is invalid; not sent", "agent", a.ID, "id", next.ID, "error", err)
		return
	}
	if next.Status == store.RemediationQueued {
		if err := rs.MarkRemediationSent(ctx, next.ID, now); err != nil {
			slog.Error("mark a remediation sent", "agent", a.ID, "id", next.ID, "error", err)
			return
		}
	}
	o := next.Order()
	resp.Remediation = &o
}
