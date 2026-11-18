package agents

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/brandonmc21/uptight/internal/alert"
	"github.com/brandonmc21/uptight/internal/store"
)

// runNowSince is the first uptight-agent release that runs run_now
// requests. The controller sets the exact value at merge.
const runNowSince = "0.3.8"

// runNowTTL is how long a queued run request waits for its agent's push.
const runNowTTL = 2 * time.Minute

// RunNowTypes are the agent check types Run now accepts.
var RunNowTypes = []string{"pm2", "java", "node", "systemd", "disk", "agent-tcp", "agent-http",
	"cpu", "memory", "io"}

// NoLiveAgentMsg refuses Run now for an agent check no live agent runs.
const NoLiveAgentMsg = "this check is not assigned to a live agent (its agent was revoked or retired, or the check left its assignment); it cannot run now"

// RunNowError refuses a Run now; Msg is shown to the user (409).
type RunNowError struct{ Msg string }

func (e *RunNowError) Error() string { return e.Msg }

// RunNowTicket describes a queued run request.
type RunNowTicket struct {
	Host, AgentID  string
	QueuedAt       time.Time
	ExpectedWithin time.Duration // 2 × push interval + the check's timeout
	Since          string        // runNowSince
}

// supportsRunNow reports whether an agent of version runs run_now requests.
// A version that does not start with a number (a "dev" build, or none)
// counts as current.
func supportsRunNow(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	since, _ := parseVersion(runNowSince)
	return slices.Compare(v[:], since[:]) >= 0
}

// QueueRunNow queues a run request for the live agent check name, delivered
// in its agent's next successful push. A refusal is a *RunNowError; a
// Manager not loaded yet is ErrNotReady.
func (m *Manager) QueueRunNow(ctx context.Context, name string) (RunNowTicket, error) {
	if !m.Ready() {
		return RunNowTicket{}, ErrNotReady
	}
	ci, ok := m.Registry().Get(name)
	if !ok {
		return RunNowTicket{}, &RunNowError{NoLiveAgentMsg}
	}
	a, err := m.st.AgentByID(ctx, ci.AgentID)
	if errors.Is(err, store.ErrAgentNotFound) {
		return RunNowTicket{}, &RunNowError{NoLiveAgentMsg}
	}
	if err != nil {
		return RunNowTicket{}, fmt.Errorf("run now: %w", err)
	}
	host := a.DisplayHost
	now := m.now()
	switch {
	case ci.Source == "heartbeat" || ci.Check.Type == "agent":
		return RunNowTicket{}, &RunNowError{"the heartbeat check is updated by every push from agent " + host +
			"; there is nothing to run"}
	case !slices.Contains(RunNowTypes, ci.Check.Type):
		return RunNowTicket{}, &RunNowError{"checks of type " + ci.Check.Type + " cannot be run on the agent"}
	}
	if msg := m.runNowRefusal(a, now); msg != "" {
		return RunNowTicket{}, &RunNowError{msg}
	}
	if !supportsRunNow(a.Version) {
		return RunNowTicket{}, &RunNowError{"agent " + host + " runs " + a.Version + "; Run now needs " +
			runNowSince + " or newer"}
	}
	m.enqueueRunNow(ci.AgentID, name, now)

	return RunNowTicket{Host: host, AgentID: a.ID, QueuedAt: now,
		ExpectedWithin: 2*m.sc.PushInterval.Duration + ci.Settings.Timeout, Since: runNowSince}, nil
}

// runNowRefusal is why agent a cannot run checks now (revoked, retired or
// silent at now), or "" when it can. Each caller checks the version itself.
func (m *Manager) runNowRefusal(a store.Agent, now time.Time) string {
	host := a.DisplayHost
	switch {
	case a.RevokedAt != nil:
		return "agent " + host + " is revoked; it cannot run checks now"
	case a.RetiredAt != nil:
		return "agent " + host + " is retired; it cannot run checks now"
	case m.silent(a, now, m.loadTime()):
		seen := "never seen"
		if a.LastSeenAt != nil {
			seen = "last seen " + alert.FormatDuration(now.Sub(*a.LastSeenAt)) + " ago"
		}
		return "agent " + host + " is silent (" + seen + "); it cannot run checks now"
	}
	return ""
}

// enqueueRunNow queues a run request for check name on agent agentID at now,
// first dropping every expired request.
func (m *Manager) enqueueRunNow(agentID, name string, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, names := range m.runNow {
		maps.DeleteFunc(names, func(_ string, exp time.Time) bool { return !now.Before(exp) })
		if len(names) == 0 {
			delete(m.runNow, id)
		}
	}
	names := m.runNow[agentID]
	if names == nil {
		names = map[string]time.Time{}
		m.runNow[agentID] = names
	}
	names[name] = now.Add(runNowTTL)
}

// takeRunNow returns agent id's sorted unexpired run requests at now (nil if
// none) and clears its queue: each request is delivered at most once.
func (m *Manager) takeRunNow(id string, now time.Time) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for name, exp := range m.runNow[id] {
		if now.Before(exp) {
			out = append(out, name)
		}
	}
	delete(m.runNow, id)
	slices.Sort(out)
	return out
}

// DropRunNow drops every queued run request. A node that stops leading calls
// it: the queue lives only in the leader's memory, so a request queued in an
// earlier term must not be delivered if this node leads again; the new
// leader starts with an empty queue, and the UI times the request out.
func (m *Manager) DropRunNow() {
	m.mu.Lock()
	defer m.mu.Unlock()
	clear(m.runNow)
}
