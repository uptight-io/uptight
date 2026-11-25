package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// Remediation statuses (remediations.status).
const (
	RemediationQueued    = "queued"    // stored, not yet sent to the agent
	RemediationSent      = "sent"      // in a push response; the agent has not started it
	RemediationRunning   = "running"   // the agent's helper took it
	RemediationSucceeded = "succeeded" // every package at or above its target
	RemediationFailed    = "failed"    // apt failed, a package is still below its target, or no outcome in time
	RemediationRefused   = "refused"   // the host refused it (agent.yaml, lists, not installed, unsupported)
	RemediationCanceled  = "canceled"  // canceled before the agent took it
)

// RemediationOpen are the statuses of a remediation with no outcome yet.
var RemediationOpen = []string{RemediationQueued, RemediationSent, RemediationRunning}

// ErrRemediationNotFound is an unknown remediation id (or not one of the
// agent's).
var ErrRemediationNotFound = errors.New("remediation not found")

// Remediation is one remediations row. Host is the agent's display host
// (read only).
type Remediation struct {
	ID             int64                           `json:"id"`
	AgentID        string                          `json:"agent_id"`
	Host           string                          `json:"host"`
	CVEs           []string                        `json:"cves"`
	Packages       []agentproto.RemediationPackage `json:"packages"`
	RequestedBy    string                          `json:"requested_by"`
	RequestedAt    time.Time                       `json:"requested_at"`
	Auto           bool                            `json:"auto"`
	Status         string                          `json:"status"`
	SentAt         *time.Time                      `json:"sent_at"`
	StartedAt      *time.Time                      `json:"started_at"`
	FinishedAt     *time.Time                      `json:"finished_at"`
	Reason         string                          `json:"reason"`
	Result         *agentproto.RemediationResult   `json:"result"`
	RebootRequired bool                            `json:"reboot_required"`
}

// RequestID is the id the agent sees: the row id in decimal.
func (r Remediation) RequestID() string { return strconv.FormatInt(r.ID, 10) }

// ParseRemediationID parses a request id the agent reports back.
func ParseRemediationID(s string) (int64, bool) {
	id, err := strconv.ParseInt(s, 10, 64)
	return id, err == nil && id > 0 && strconv.FormatInt(id, 10) == s
}

// Order is the order sent to the agent.
func (r Remediation) Order() agentproto.RemediationOrder {
	return agentproto.RemediationOrder{ID: r.RequestID(), Packages: r.Packages}
}

const remediationCols = `r.id, r.agent_id, coalesce(nullif(a.display_host, ''), a.hostname), r.cves, r.packages,
	r.requested_by, r.requested_at, r.auto, r.status, r.sent_at, r.started_at, r.finished_at, r.reason, r.result,
	r.reboot_required`

// scanRemediation scans remediationCols, after the columns pre scans.
func scanRemediation(row pgx.Row, pre ...any) (Remediation, error) {
	var r Remediation
	var pkgs, result []byte
	if err := row.Scan(append(pre, &r.ID, &r.AgentID, &r.Host, &r.CVEs, &pkgs, &r.RequestedBy, &r.RequestedAt, &r.Auto,
		&r.Status, &r.SentAt, &r.StartedAt, &r.FinishedAt, &r.Reason, &result, &r.RebootRequired)...); err != nil {
		return r, err
	}
	if err := json.Unmarshal(pkgs, &r.Packages); err != nil {
		return r, err
	}
	if len(result) > 0 {
		var res agentproto.RemediationResult
		if err := json.Unmarshal(result, &res); err != nil {
			return r, err
		}
		r.Result = &res
	}
	if r.CVEs == nil {
		r.CVEs = []string{}
	}
	return r, nil
}

func collectRemediations(rows pgx.Rows, err error) ([]Remediation, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Remediation{}
	for rows.Next() {
		r, err := scanRemediation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// QueueRemediation stores a queued remediation (ID, Host, status and
// outcome fields are ignored) and its audit row, in one transaction. The
// order must pass agentproto.ValidateRemediationOrder (with any id).
func (s *Store) QueueRemediation(ctx context.Context, r Remediation, audit *AuditEntry) (Remediation, error) {
	if err := agentproto.ValidateRemediationOrder(agentproto.RemediationOrder{ID: "1", Packages: r.Packages}); err != nil {
		return r, err
	}
	if r.CVEs == nil {
		r.CVEs = []string{}
	}
	pkgs, err := json.Marshal(r.Packages)
	if err != nil {
		return r, err
	}
	r.RequestedBy = check.CleanText(r.RequestedBy)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO remediations (agent_id, cves, packages, requested_by, requested_at, auto, status)
			VALUES ($1, $2, $3, $4, $5, $6, 'queued') RETURNING id`,
			r.AgentID, r.CVEs, pkgs, r.RequestedBy, r.RequestedAt, r.Auto).Scan(&r.ID); err != nil {
			return err
		}
		if audit == nil {
			return nil
		}
		e := *audit
		if e.Target == "" {
			e.Target = r.RequestID()
		}
		return insertAudit(ctx, tx, e)
	})
	if err != nil {
		return Remediation{}, err
	}
	r.Status = RemediationQueued
	return r, nil
}

// Remediation returns one remediation.
func (s *Store) Remediation(ctx context.Context, id int64) (Remediation, error) {
	r, err := scanRemediation(s.pool.QueryRow(ctx, `SELECT `+remediationCols+`
		FROM remediations r JOIN agents a ON a.id = r.agent_id WHERE r.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrRemediationNotFound
	}
	return r, err
}

// RemediationFilter selects remediations, newest first. Empty fields match
// everything; BeforeID is a cursor; Open keeps queued, sent and running.
type RemediationFilter struct {
	AgentID, CVE, Status string
	Open                 bool
	BeforeID             int64
	Limit                int
}

// ListRemediations returns remediations newest first (by id).
func (s *Store) ListRemediations(ctx context.Context, f RemediationFilter) ([]Remediation, error) {
	if f.Limit <= 0 {
		f.Limit = 100
	}
	return collectRemediations(s.pool.Query(ctx, `SELECT `+remediationCols+`
		FROM remediations r JOIN agents a ON a.id = r.agent_id
		WHERE ($1 = '' OR r.agent_id = $1) AND ($2 = '' OR $2 = ANY(r.cves)) AND ($3 = '' OR r.status = $3)
		  AND (NOT $4 OR r.status IN ('queued','sent','running')) AND ($5 = 0 OR r.id < $5)
		ORDER BY r.id DESC LIMIT $6`, f.AgentID, f.CVE, f.Status, f.Open, f.BeforeID, f.Limit))
}

// RemediationKey is one agent and one CVE.
type RemediationKey struct{ AgentID, CVE string }

// LatestRemediations returns the newest remediation naming each (agent,
// CVE) of cves, of agentID only when it is not "". Pairs with none are
// absent.
func (s *Store) LatestRemediations(ctx context.Context, agentID string, cves []string) (map[RemediationKey]Remediation, error) {
	out := map[RemediationKey]Remediation{}
	if len(cves) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (r.agent_id, c.cve) c.cve, `+remediationCols+`
		FROM remediations r JOIN agents a ON a.id = r.agent_id, unnest(r.cves) AS c(cve)
		WHERE r.cves && $1::text[] AND c.cve = ANY($1) AND ($2 = '' OR r.agent_id = $2)
		ORDER BY r.agent_id, c.cve, r.id DESC`, cves, agentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var cve string
		r, err := scanRemediation(rows, &cve)
		if err != nil {
			return nil, err
		}
		out[RemediationKey{r.AgentID, cve}] = r
	}
	return out, rows.Err()
}

// OpenRemediationAgents returns the agents with a queued, sent or running
// remediation.
func (s *Store) OpenRemediationAgents(ctx context.Context) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT agent_id FROM remediations WHERE status IN ('queued','sent','running')`)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// NextRemediation is the agent's oldest queued or sent remediation, or nil.
func (s *Store) NextRemediation(ctx context.Context, agentID string) (*Remediation, error) {
	r, err := scanRemediation(s.pool.QueryRow(ctx, `SELECT `+remediationCols+`
		FROM remediations r JOIN agents a ON a.id = r.agent_id
		WHERE r.agent_id = $1 AND r.status IN ('queued','sent') ORDER BY r.id LIMIT 1`, agentID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// MarkRemediationSent moves a queued remediation to sent.
func (s *Store) MarkRemediationSent(ctx context.Context, id int64, at time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE remediations SET status = 'sent', sent_at = $2
		WHERE id = $1 AND status = 'queued'`, id, at)
	return err
}

// MarkRemediationRunning moves the agent's queued or sent remediation to
// running. It reports whether a row changed.
func (s *Store) MarkRemediationRunning(ctx context.Context, agentID string, id int64, at time.Time) (bool, error) {
	ct, err := s.pool.Exec(ctx, `UPDATE remediations SET status = 'running', started_at = $3,
			sent_at = coalesce(sent_at, $3)
		WHERE id = $1 AND agent_id = $2 AND status IN ('queued','sent')`, id, agentID, at)
	if err != nil {
		return false, err
	}
	return ct.RowsAffected() > 0, nil
}

// FinishRemediation records the outcome of the agent's open remediation id
// (status succeeded, failed or refused; result may be nil) and, when a row
// changed, the audit row, in one transaction. It reports whether a row
// changed: false for a remediation that is not the agent's or not open.
func (s *Store) FinishRemediation(ctx context.Context, agentID string, id int64, status, reason string,
	result *agentproto.RemediationResult, at time.Time, audit *AuditEntry) (bool, error) {
	var res []byte
	reboot := false
	if result != nil {
		b, err := json.Marshal(result)
		if err != nil {
			return false, err
		}
		res, reboot = b, result.RebootRequired
	}
	changed := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE remediations SET status = $3, reason = $4, result = $5, reboot_required = $6,
				finished_at = $7
			WHERE id = $1 AND agent_id = $2 AND status IN ('queued','sent','running')`,
			id, agentID, status, check.CleanText(reason), res, reboot, at)
		if err != nil {
			return err
		}
		changed = ct.RowsAffected() > 0
		if !changed || audit == nil {
			return nil
		}
		return insertAudit(ctx, tx, *audit)
	})
	return changed, err
}

// CancelRemediation cancels a queued remediation, with its audit row. A
// remediation already sent, running or finished is ErrRemediationNotFound.
func (s *Store) CancelRemediation(ctx context.Context, id int64, at time.Time, audit *AuditEntry) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE remediations SET status = 'canceled', finished_at = $2,
				reason = 'canceled before the agent took it'
			WHERE id = $1 AND status = 'queued'`, id, at)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return ErrRemediationNotFound
		}
		if audit == nil {
			return nil
		}
		return insertAudit(ctx, tx, *audit)
	})
}

// RemediationTimeouts are how long a remediation may stay in each open
// status before ExpireRemediations fails it.
type RemediationTimeouts struct {
	Queued, Sent, Running time.Duration
}

// ExpireRemediations fails the open remediations (of agentID, or every
// agent when it is "") that stayed queued, sent or running longer than t at
// now, and returns how many.
func (s *Store) ExpireRemediations(ctx context.Context, agentID string, t RemediationTimeouts, now time.Time) (int64, error) {
	ct, err := s.pool.Exec(ctx, `UPDATE remediations SET status = 'failed', finished_at = $1,
			reason = CASE status
				WHEN 'queued' THEN 'expired: the agent did not ask for it (offline, or remediation off on the host)'
				WHEN 'sent' THEN 'no report: the agent did not start it'
				ELSE 'no report: the agent did not report an outcome' END
		WHERE status IN ('queued','sent','running') AND ($2 = '' OR agent_id = $2) AND (
			(status = 'queued' AND requested_at < $1::timestamptz - $3::interval) OR
			(status = 'sent' AND sent_at < $1::timestamptz - $4::interval) OR
			(status = 'running' AND started_at < $1::timestamptz - $5::interval))`,
		now, agentID, t.Queued, t.Sent, t.Running)
	if err != nil {
		return 0, err
	}
	return ct.RowsAffected(), nil
}

// AgentRemediation is an agent's stored remediation report (without
// results and the running id).
type AgentRemediation struct {
	Enabled     bool      `json:"enabled"`
	Supported   bool      `json:"supported"`
	Reason      string    `json:"reason"`
	AllowKernel bool      `json:"allow_kernel"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// SetAgentRemediation stores the agent's remediation report.
func (s *Store) SetAgentRemediation(ctx context.Context, agentID string, r AgentRemediation) error {
	r.Reason = check.CleanText(r.Reason)
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO agent_remediation (agent_id, report, updated_at) VALUES ($1, $2, $3)
		ON CONFLICT (agent_id) DO UPDATE SET report = EXCLUDED.report, updated_at = EXCLUDED.updated_at`,
		agentID, b, r.UpdatedAt)
	return err
}

// AgentRemediations returns every agent's stored remediation report, by
// agent id (agents that never sent one are absent).
func (s *Store) AgentRemediations(ctx context.Context) (map[string]AgentRemediation, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, report FROM agent_remediation`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]AgentRemediation{}
	for rows.Next() {
		var id string
		var b []byte
		if err := rows.Scan(&id, &b); err != nil {
			return nil, err
		}
		var r AgentRemediation
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}
