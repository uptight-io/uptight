package agents

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/store"
)

// upgradeSince is the first uptight-agent release that upgrades itself on
// central's order. It must equal the release VERSION this feature ships in
// (0.8.0).
const upgradeSince = "0.8.0"

const (
	upgradeNoReport    = 15 * time.Minute // a request with no outcome by then failed: no_report
	upgradeBackoff     = time.Hour        // wait after a non-canary failure
	upgradeMaxAttempts = 3                // per target version
)

// Upgrade states of an agent.
const (
	UpgradeCurrent   = "current"
	UpgradeWaiting   = "waiting"
	UpgradeUpgrading = "upgrading"
	UpgradeFailed    = "failed"
	UpgradeGaveUp    = "gave_up"
	UpgradeDisabled  = "disabled"
	UpgradeUnmanaged = "unmanaged"
	UpgradeTooOld    = "too_old"
	UpgradeNone      = "none"
)

// Outcome states that are not a script state.
const (
	upgradeStateNoReport = "no_report" // central saw no outcome within upgradeNoReport
	upgradeStateHeld     = "held"      // apt-mark hold: never a failure
	upgradeStateLocked   = "locked"    // dpkg busy: a failure, but never halts a ring
	upgradeStateOK       = "ok"
	upgradeStateFailed   = "failed" // apt or the self-update failed
)

// RolloutAgent is what the rollout knows of one non-retired agent.
type RolloutAgent struct {
	ID, DisplayHost, Version string
	Tags                     map[string]string // effective tags
	Counted                  bool              // reporting: not revoked and not silent
	Revoked                  bool
	VersionSince             time.Time
	Report                   *store.UpgradeState
	Requested                *store.UpgradeRequest
}

// AgentUpgrade is one agent's place in the rollout (GET /api/v1/agents).
type AgentUpgrade struct {
	Ring      string `json:"ring"`
	Target    string `json:"target"`
	State     string `json:"state"`
	Reason    string `json:"reason"`
	Canary    bool   `json:"canary"`
	Auto      *bool  `json:"auto"`      // nil: no report
	Supported *bool  `json:"supported"` // nil: no report
	// Method is how the agent upgrades: "apt" (a deb install), "self"
	// (signed self-update), or "" (no report, an agent before 0.10.0, or
	// an install it never upgrades itself: Nix, containers).
	Method    string                     `json:"method"`
	Last      *agentproto.UpgradeOutcome `json:"last"`
	Requested *store.UpgradeRequest      `json:"requested"`
	// UpgradeNowVersion is central's version when Upgrade now is allowed
	// (ManualUpgradeRefusal == ""), else "". Set by Manager.RolloutOf.
	UpgradeNowVersion string `json:"upgrade_now_version"`
	// Send is the version for this push's order: the pending request's, or
	// Target when New. New: a new request must be recorded first.
	Send string `json:"-"`
	New  bool   `json:"-"`
}

// WindowStatus is a ring's upgrade window at the time of the rollout.
type WindowStatus struct {
	Open     bool       `json:"open"`
	Until    *time.Time `json:"until"`     // end of the open occurrence
	NextOpen *time.Time `json:"next_open"` // when closed
}

// AfterStatus is a ring's gate on an earlier ring.
type AfterStatus struct {
	Ring       string   `json:"ring"`
	SoakS      int64    `json:"soak_s"`
	Satisfied  bool     `json:"satisfied"`
	Ready      int      `json:"ready"`
	Counted    int      `json:"counted"`
	NotCounted []string `json:"not_counted"` // display hosts, sorted; never nil
	// OptedOut are the display hosts of reporting members that will never
	// upgrade by themselves (disabled, unmanaged: held, nix/docker; too_old)
	// and are below the target: left out of the gate like offline ones.
	// Sorted; never nil.
	OptedOut []string `json:"opted_out"`
	// NotReady are the display hosts of counted members that are not
	// ready (sorted by host then ID, at most 10; never nil); NotReadyMore
	// is how many more there are.
	NotReady     []string `json:"not_ready"`
	NotReadyMore int      `json:"not_ready_more"`
	Reason       string   `json:"reason"` // "" when satisfied
}

// CanaryStatus is a ring's canary stage.
type CanaryStatus struct {
	Count  int      `json:"count"`
	SoakS  int64    `json:"soak_s"`
	Hosts  []string `json:"hosts"` // the current canaries; never nil
	Done   bool     `json:"done"`
	Reason string   `json:"reason"` // "" when done
}

// RingStatus is one agent_upgrades ring at the time of the rollout.
type RingStatus struct {
	Name           string         `json:"name"`
	File           string         `json:"file"`
	VersionSetting string         `json:"version_setting"` // "latest" or x.y.z as configured
	Target         string         `json:"target"`          // "" when inactive
	Active         bool           `json:"active"`
	Reason         string         `json:"reason"` // why inactive
	Paused         bool           `json:"paused"`
	Halted         bool           `json:"halted"`
	HaltReason     string         `json:"halt_reason"`
	MaxParallel    int            `json:"max_parallel"`
	Window         *WindowStatus  `json:"window"` // nil: any time
	After          *AfterStatus   `json:"after"`  // nil: no gate
	Canary         CanaryStatus   `json:"canary"`
	Counts         map[string]int `json:"counts"` // state -> agents; never nil
}

// Rollout is the whole fleet's upgrade plan at one instant.
type Rollout struct {
	CentralVersion string                  `json:"central_version"`
	Rings          []RingStatus            `json:"rings"`     // config order; never nil
	Unmatched      int                     `json:"unmatched"` // agents in no ring
	Agents         map[string]AgentUpgrade `json:"-"`         // by agent id, every input agent
}

// supportsUpgrade reports whether an agent of version upgrades itself on
// central's order. A version that does not start with a number (a "dev"
// build, or none) does not: central never upgrades a dev agent.
func supportsUpgrade(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return false
	}
	since, _ := parseVersion(upgradeSince)
	return agentproto.CompareVersions(v, since) >= 0
}

// atLeast reports whether the agent's (lenient) version is >= the strict
// version t; false when the agent's version is not a release.
func atLeast(version string, t [3]int) bool {
	v, ok := parseVersion(version)
	return ok && agentproto.CompareVersions(v, t) >= 0
}

// hhmm formats t as "15:04" in UTC.
func hhmm(t time.Time) string { return t.UTC().Format("15:04") }

// byHost orders agents by display host, then ID (Judgment aa).
func byHost(a, b RolloutAgent) int {
	return cmp.Or(cmp.Compare(a.DisplayHost, b.DisplayHost), cmp.Compare(a.ID, b.ID))
}

type outcomeKind int

const (
	outcomeNone      outcomeKind = iota // no request
	outcomePending                      // requested, no outcome yet
	outcomeSucceeded                    // the agent runs the requested version (or later)
	outcomeFailed                       // a failed outcome, or none within upgradeNoReport
)

// reqOutcome is the outcome of an agent's last request.
type reqOutcome struct {
	kind  outcomeKind
	state string    // the failed state (script state or no_report)
	err   string    // the agent's error for a reported failure, or ""
	at    time.Time // when the failure was seen (central's clock)
}

// maxDetailError caps the agent's error in a failure's reason.
const maxDetailError = 300

// detail is a failed outcome for a reason: the agent's own error when it
// gave one (on one line, clipped), after the state unless that is just
// "failed"; else the state. A long error keeps its end, as the agent and
// sanitizeUpgradeReport do: apt prints package lists and Hit: lines first
// and the E: line or "no uptight-agent X in the apt sources" last.
func (oc reqOutcome) detail() string {
	e := strings.Join(strings.Fields(oc.err), " ")
	switch {
	case e == "":
		return oc.state
	case len(e) > maxDetailError:
		e = "…" + tail(e, maxDetailError)
	}
	if oc.state == upgradeStateFailed {
		return e
	}
	return oc.state + ": " + e
}

// outcome is the outcome of the agent's last request at now. A reported
// failure belongs to the request only when central first saw it at or after
// the request (Judgment e).
//
// An agent below the requested version that reported a failure for it is
// failed even when Done is set: a self-updating agent may have pushed once
// at the new version (setting Done) and then rolled back to the previous
// one (rolled_back), as when the new version's pushes kept failing on the
// agent's side. Done alone would hide that rollback.
func outcome(a RolloutAgent, now time.Time) reqOutcome {
	q := a.Requested
	if q == nil {
		return reqOutcome{}
	}
	t, ok := agentproto.ParseStrictVersion(q.Version)
	reached := ok && atLeast(a.Version, t)
	if r := a.Report; !reached && r != nil && r.Last != nil && r.Last.Version == q.Version && r.Last.State != upgradeStateOK &&
		r.LastSeenAt != nil && !r.LastSeenAt.Before(q.At) {
		return reqOutcome{kind: outcomeFailed, state: r.Last.State, err: r.Last.Error, at: *r.LastSeenAt}
	}
	if q.Done || reached {
		return reqOutcome{kind: outcomeSucceeded}
	}
	if deadline := q.At.Add(upgradeNoReport); !now.Before(deadline) {
		return reqOutcome{kind: outcomeFailed, state: upgradeStateNoReport, at: deadline}
	}
	return reqOutcome{kind: outcomePending}
}

// baseUpgrade is the agent's AgentUpgrade before any rule: its report and
// request.
func baseUpgrade(a RolloutAgent) AgentUpgrade {
	up := AgentUpgrade{Requested: a.Requested}
	if r := a.Report; r != nil {
		up.Auto, up.Supported, up.Method, up.Last = new(r.Auto), new(r.Supported), r.Method, r.Last
	}
	return up
}

// upgradingReason is the reason of an agent with a pending request.
func upgradingReason(q *store.UpgradeRequest) string {
	return fmt.Sprintf("upgrading to %s (requested %s UTC)", q.Version, hhmm(q.At))
}

// planUnmatched is the state of an agent in no ring (rules 1-3): only a
// manual request is ever followed (Judgment s). An agent that reported it
// will not upgrade by itself is disabled (auto_upgrade: false) or
// unmanaged (with the agent's reason), with the same reasons as in a ring
// (ringPlan.preGate in the Pro build), so Fleet shows *manual* and why.
func planUnmatched(a RolloutAgent, now time.Time) AgentUpgrade {
	up := baseUpgrade(a)
	oc := outcome(a, now)
	r := a.Report
	switch {
	case a.Revoked:
		up.State, up.Reason = UpgradeNone, "revoked"
	case oc.kind == outcomePending:
		up.State, up.Reason, up.Send = UpgradeUpgrading, upgradingReason(a.Requested), a.Requested.Version
	case r != nil && !r.Auto:
		up.State, up.Reason = UpgradeDisabled, upgradeDisabledReason
	case r != nil && !r.Supported:
		up.State, up.Reason = UpgradeUnmanaged, cmp.Or(r.Reason, upgradeUnsupportedReason)
	case oc.kind == outcomeFailed && a.Requested.Manual:
		up.State, up.Reason = UpgradeFailed, fmt.Sprintf("manual upgrade to %s failed: %s", a.Requested.Version, oc.detail())
	default:
		up.State, up.Reason = UpgradeNone, "in no agent_upgrades ring"
	}
	return up
}

// Reasons of an agent that reported it does not upgrade by itself.
const (
	upgradeDisabledReason    = "auto_upgrade: false in agent.yaml"
	upgradeUnsupportedReason = "upgrades are not supported on this host"
)

// nextRequest is the request central records before it sends up.Send to a
// (up.New): attempt 1 for a new target, the same attempt after a held
// outcome (Judgment w) or a canary's locked one, else one more than the
// failed request's.
func nextRequest(a RolloutAgent, up AgentUpgrade, now time.Time) store.UpgradeRequest {
	r := store.UpgradeRequest{Version: up.Send, At: now, Attempt: 1, Canary: up.Canary}
	if q := a.Requested; q != nil && q.Version == up.Send {
		switch oc := outcome(a, now); {
		case oc.kind == outcomeSucceeded:
		case oc.kind == outcomeFailed && (oc.state == upgradeStateHeld || q.Canary && oc.state == upgradeStateLocked):
			r.Attempt = max(q.Attempt, 1)
		default:
			r.Attempt = q.Attempt + 1
		}
	}
	return r
}

// ManualUpgradeRefusal is why Upgrade now may not ask agent a to install
// central's version at now, or "" when it may. It bypasses rings, windows,
// gates, canaries and max_parallel, never the agent's own limits (including
// its 1h backoff, Judgment h).
func ManualUpgradeRefusal(central string, a RolloutAgent, now time.Time) string {
	cv, ok := agentproto.ParseStrictVersion(central)
	if !ok {
		return "central is a dev build"
	}
	if a.Revoked {
		return "agent is revoked"
	}
	if _, ok := parseVersion(a.Version); !ok {
		return fmt.Sprintf("agent version %q is not a release", a.Version)
	}
	if !supportsUpgrade(a.Version) {
		return fmt.Sprintf("agent runs %s; install %s once by hand", a.Version, upgradeSince)
	}
	r := a.Report
	switch {
	case r == nil:
		return "agent has not reported its upgrade support yet"
	case !r.Auto:
		return "auto_upgrade is off in the agent's agent.yaml"
	case !r.Supported:
		return cmp.Or(r.Reason, "upgrades are not supported on this host")
	}
	if l := r.Last; l != nil && l.Version == central && l.State != upgradeStateOK && r.LastSeenAt != nil &&
		now.Before(r.LastSeenAt.Add(upgradeBackoff)) {
		return fmt.Sprintf("the agent's last attempt at %s failed at %s UTC; try again after %s UTC",
			central, hhmm(*r.LastSeenAt), hhmm(r.LastSeenAt.Add(upgradeBackoff)))
	}
	if atLeast(a.Version, cv) {
		return fmt.Sprintf("agent already runs %s (central is %s)", a.Version, central)
	}
	if outcome(a, now).kind == outcomePending {
		return fmt.Sprintf("an upgrade to %s is already in progress (requested %s UTC)",
			a.Requested.Version, hhmm(a.Requested.At))
	}
	return ""
}
