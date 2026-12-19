package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/notify"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

const (
	defaultLeaseTTL   = 10 * time.Second
	defaultRenewEvery = 2 * time.Second
	// leaderStopWait bounds how long a demotion waits for the leader loops.
	leaderStopWait = 5 * time.Second
	// releaseTimeout bounds the lease release at shutdown.
	releaseTimeout = 2 * time.Second
)

// errLeadershipLost means the lease was lost, or Run stopped, while this node
// was promoting; it is a follower again.
var errLeadershipLost = errors.New("leadership lost during promotion")

// errNotLeading means a config change was refused because this node is not
// the leader.
var errNotLeading = errors.New("not leading")

// leaseTTL is the leader lease TTL: the LeaseTTL knob, then ha.lease_ttl,
// then 10s.
func (s *Server) leaseTTL() time.Duration {
	switch {
	case s.LeaseTTL > 0:
		return s.LeaseTTL
	case s.sc.HA.LeaseTTL.Duration > 0:
		return s.sc.HA.LeaseTTL.Duration
	}
	return defaultLeaseTTL
}

// renewEvery is how often the lease is renewed: the RenewInterval knob, then
// ha.renew_every, then 2s.
func (s *Server) renewEvery() time.Duration {
	switch {
	case s.RenewInterval > 0:
		return s.RenewInterval
	case s.sc.HA.RenewEvery.Duration > 0:
		return s.sc.HA.RenewEvery.Duration
	}
	return defaultRenewEvery
}

// nodeID is ha.node_id, then the host name.
func (s *Server) nodeID() string {
	if s.sc.HA.NodeID != "" {
		return s.sc.HA.NodeID
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	return "uptight"
}

// leaderFence returns the fence for notification writes. Without an elector
// (a server whose Run was never called) writes are unfenced: (nil, true).
// Otherwise it is this node's lease while it leads, and false when it does
// not.
func (s *Server) leaderFence() (*store.Fence, bool) {
	e := s.elector.Load()
	if e == nil {
		return nil, true
	}
	f, ok := e.Leader()
	return &f, ok
}

// serving reports whether this node leads and has finished promoting. Without
// an elector it is always true.
func (s *Server) serving() bool {
	e := s.elector.Load()
	if e == nil {
		return true
	}
	_, ok := e.Leader()
	return ok && s.ready.Load()
}

// Serving reports whether this node leads and has finished promoting.
func (s *Server) Serving() bool { return s.serving() }

// mayApply reports whether this node may change the live config: it is
// promoting or leading and its lease is still in hand. Without an elector it
// is always true. The caller holds applyMu.
func (s *Server) mayApply() bool {
	e := s.elector.Load()
	if e == nil {
		return true
	}
	if !s.leading {
		return false
	}
	_, ok := e.Leader()
	return ok
}

// loadConfig fetches the config and applies it, falling back to the last
// applied revision, as at startup. It fails when nothing could be applied or
// the agent Manager did not load. For the trigger promotion it first applies
// the last applied revision when the source can pin it, so a failover needs
// no git round trip and runs the revision the cluster was running; only when
// that does not apply does it go on as at startup.
func (s *Server) loadConfig(ctx context.Context) error {
	s.fetchMu.Lock()
	defer s.fetchMu.Unlock()
	if triggerFrom(ctx) == "promotion" {
		if done, err := s.loadApplied(ctx); done {
			return err
		}
	}
	dir, rev, ferr := s.src.Fetch(ctx)
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	res, why, err := s.reloadFetched(ctx, dir, rev, ferr, true)
	if err == nil && !s.mayApply() {
		return errNotLeading
	}
	if err == nil && !res.Applied {
		err = s.fallback(ctx, why)
	}
	if err != nil {
		return err
	}
	if !s.agentsLoaded {
		return errors.New("agent manager not loaded")
	}
	return nil
}

// loadApplied checks out the last applied revision and applies it. done is
// true when it applied (err then reports a Manager that did not load) or
// this node may no longer apply (err is errNotLeading); otherwise the caller
// goes on with the tip. The caller holds fetchMu.
func (s *Server) loadApplied(ctx context.Context) (done bool, err error) {
	p, ok := s.src.(configsrc.Pinner)
	if !ok {
		return false, nil
	}
	rev, found, err := s.st.LastAppliedRevision(ctx)
	if err != nil {
		slog.Warn("promotion: last applied revision; loading the tip", "error", err)
		return false, nil
	}
	if !found {
		return false, nil
	}
	dir, err := p.Checkout(ctx, rev)
	if err != nil {
		slog.Warn("promotion: checkout of the last applied revision failed; loading the tip",
			"revision", rev, "error", stripUserinfo(err.Error()))
		return false, nil
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	res, _, err := s.reloadFetched(ctx, dir, rev, nil, true)
	if err == nil && !s.mayApply() {
		return true, errNotLeading
	}
	if err != nil || !res.Applied {
		slog.Warn("promotion: the last applied revision did not apply; loading the tip", "revision", rev)
		return false, nil
	}
	if !s.agentsLoaded {
		return true, errors.New("agent manager not loaded")
	}
	return true, nil
}

// promote makes this node, holding fence f, the working leader: it loads the
// engine state, the mutes and the config (which reloads the agent Manager),
// releases the outbox claims of older epochs and starts the leader loops.
// trigger (startup or promotion) is the actor and trigger of the config load.
// When the lease is lost or ctx ends on the way, it demotes and returns
// errLeadershipLost.
func (s *Server) promote(ctx context.Context, f store.Fence, trigger string) error {
	s.leadMu.Lock()
	defer s.leadMu.Unlock()
	if s.lcancel != nil {
		// An earlier term's loops still run (its demotion was not seen):
		// stop them, so a term's loops never run twice.
		s.demoteLocked()
	}
	// A Run now queued while this node was demoting belongs to no term:
	// start every term with an empty queue.
	if s.manager != nil {
		s.manager.DropRunNow()
	}
	ctx = withTrigger(withActor(ctx, trigger), trigger)

	lost := func() bool {
		if ctx.Err() != nil {
			return true
		}
		_, ok := s.leaderFence()
		return !ok
	}
	fail := func(err error) error {
		if lost() {
			s.demoteLocked()
			return errLeadershipLost
		}
		return err
	}

	// The engine state goes first: apply resolves retired checks through
	// Engine.Resolve, which reads the engine's open incidents.
	if err := s.engine.Load(ctx); err != nil {
		return fail(fmt.Errorf("load state: %w", err))
	}
	if err := s.reloadMutes(ctx); err != nil {
		return fail(fmt.Errorf("load mutes: %w", err))
	}
	// Before the config load, whose orphan pass must find the live
	// vulnerability alert checks.
	if s.vulns != nil {
		if err := s.vulns.loadChecks(ctx); err != nil {
			return fail(fmt.Errorf("load vulnerability checks: %w", err))
		}
	} else if err := s.retireAllCentral(ctx); err != nil {
		return fail(fmt.Errorf("retire vulnerability checks: %w", err))
	}
	// Before the config load too: its orphan pass must find the live data
	// source checks, and its apply re-syncs them.
	if err := s.loadSourceChecks(ctx); err != nil {
		return fail(fmt.Errorf("load data source checks: %w", err))
	}
	s.applyMu.Lock()
	s.leading = true
	// apply loads the Manager again, which starts a fresh silent-agent grace.
	s.agentsLoaded = false
	s.applyMu.Unlock()
	if err := s.loadConfig(ctx); err != nil {
		return fail(err)
	}
	n, err := s.st.ResetStaleClaims(ctx, f.Epoch, time.Now())
	if err != nil {
		return fail(fmt.Errorf("reset stale outbox claims: %w", err))
	}
	if n > 0 {
		slog.Info("released outbox rows claimed by an earlier leader", "rows", n)
	}
	if lost() {
		s.demoteLocked()
		return errLeadershipLost
	}
	s.startLeaderLoops(f)
	if lost() {
		s.demoteLocked()
		return errLeadershipLost
	}
	s.ready.Store(true)
	slog.Info("leading", "node", s.nodeID(), "epoch", f.Epoch, "trigger", trigger)
	return nil
}

// startLeaderLoops starts the dispatcher, the sweep, the maintain loop,
// when deadman.url is set the dead-man heartbeat, when vulnerability
// detection is on its service, and the first admin's setup link, for the
// leadership term of f, on a fresh context and WaitGroup. The caller holds
// leadMu.
func (s *Server) startLeaderLoops(f store.Fence) {
	lctx, cancel := context.WithCancel(context.Background())
	wg := &sync.WaitGroup{}
	s.lcancel, s.lwg = cancel, wg
	disp := &notify.Dispatcher{
		Store: s.st,
		Senders: func() map[string]alert.Sender {
			if rt := s.runtime(); rt != nil {
				return rt.Senders
			}
			return nil
		},
		Scrubber: func() *secrets.Scrubber {
			if rt := s.runtime(); rt != nil {
				return rt.Scrubber
			}
			return nil
		},
		Interval:           s.DispatchInterval,
		ReminderInterval:   s.ReminderInterval,
		SkipReminder:       s.skipReminder,
		ReminderRoute:      s.reminderRoute,
		EscalationInterval: s.EscalationInterval,
		Escalate:           s.enqueueEscalations,
		Fence:              s.leaderFence,
	}
	wg.Go(func() { disp.Run(lctx) })
	wg.Go(func() { s.sweepLoop(lctx) })
	wg.Go(func() { s.maintainLoop(lctx) })
	wg.Go(func() { s.forecastLoop(lctx) })
	wg.Go(func() { s.pullSourcesLoop(lctx) })
	wg.Go(func() { s.digestLoop(lctx, f) })
	if s.sc.Deadman.URL != "" {
		wg.Go(func() { s.deadmanLoop(lctx, f) })
	}
	if s.vulns != nil {
		s.vulns.resetCounts()
		s.vulns.clearForced() // a request that raced the last demotion
		if !s.vulns.noLoop {
			wg.Go(func() { s.vulns.run(lctx) })
		}
	}
	if !noBootstrap {
		wg.Go(func() { s.bootstrapAdmin(lctx) })
	}
	slog.Debug("leader loops started", "epoch", f.Epoch)
}

// escalationPlan is the escalation sweep's view of rt.
func (s *Server) escalationPlan(rt *Runtime) store.EscalationPlan {
	return store.EscalationPlan{
		Escalations: rt.Escalations,
		OnCall:      rt.OnCall,
		Channels:    rt.ChannelSet,
		Link:        s.engine.incidentLink,
		GroupLink:   s.engine.groupLink(),
	}
}

func (s *Server) reminderRoute(name string, level check.Status) (alert.Route, bool) {
	rt := s.runtime()
	if rt == nil {
		return alert.Route{}, false
	}
	lc, ok := s.engine.lookup(rt, name)
	if !ok {
		return alert.Route{}, false
	}
	return rt.RouteCheck(lc.check, level), true
}

// enqueueEscalations is the dispatcher's escalation sweep: it advances the
// chains under the live runtime's plan, holding back muted checks as
// reminders do. Without a runtime it does nothing.
//
// Without the escalations feature it does nothing either: no chain starts
// or advances, while alert rules still notify their own channels (open,
// reminders, resolve) and ack and resolve still stop chains. The plan is
// never emptied instead, which would stop live chains as removed; skipping
// the sweep keeps them, so a license later resumes them one step per sweep.
// Escalation rows already queued still send. It is checked on every tick,
// and a change since the last load or tick is logged once.
func (s *Server) enqueueEscalations(ctx context.Context, now time.Time, f *store.Fence) (int, error) {
	rt := s.runtime()
	if rt == nil {
		return 0, nil
	}
	s.noteEscalationEdition(rt.Config, rt.Revision)
	if !edition.Has(edition.Escalations) {
		return 0, nil
	}
	return s.st.EnqueueEscalations(ctx, now, s.escalationPlan(rt), s.skipReminder, f)
}

// demote stops all leader work and drops the runtime.
func (s *Server) demote() {
	s.leadMu.Lock()
	defer s.leadMu.Unlock()
	s.demoteLocked()
}

// demoteLocked is demote's body. The caller holds leadMu.
func (s *Server) demoteLocked() {
	s.ready.Store(false)
	// A follower keeps no data source state: the next term reloads it.
	s.sources.mu.Lock()
	s.sources.loaded = false
	s.sources.mu.Unlock()
	if s.lcancel != nil {
		s.lcancel()
	}
	s.applyMu.Lock()
	s.leading = false
	s.sched.Update(nil)
	s.applyMu.Unlock()
	// Queued Run now requests live only in the leader's memory: they lapse
	// with its term (the new leader starts empty; the UI times them out).
	if s.manager != nil {
		s.manager.DropRunNow()
	}
	if wg := s.lwg; wg != nil {
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(leaderStopWait):
			slog.Warn("leader loops did not stop within 5s")
		}
	}
	// A WaitGroup still in a timed-out Wait is never reused by the next term.
	s.lwg, s.lcancel = nil, nil
	if s.vulns != nil {
		s.vulns.resetCounts()
		s.vulns.clearForced() // forced requests lapse with the term
	}
	s.applyMu.Lock()
	s.rt.Store(nil)
	s.applyMu.Unlock()
}
