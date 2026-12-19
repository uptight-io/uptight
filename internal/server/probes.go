package server

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/eval"
	"uptight.io/uptight/internal/store"
)

const (
	// reasonNoLocation resolves the open incident of a run_from check whose
	// last location went away (Judgment call ae).
	reasonNoLocation = "no location: run_from matches no live agent"
	msgPending       = "waiting for the first result"
	msgUnsettled     = "no steady status yet; latest: "
	msgNotLoaded     = "waiting for agents to load"
	noteNotLoaded    = "agents not loaded yet"
)

var _ agents.ProbeSink = (*Engine)(nil)

// probeLoc is one run_from location's state on the leader.
type probeLoc struct {
	name      string
	state     eval.State // debounced with the check's thresholds
	hold      certHoldEntry
	lastAt    time.Time // At of the newest result
	latency   time.Duration
	timing    *check.HTTPTiming
	message   string             // the latest result's message after the cert hold, scrubbed, without the [loc] prefix
	steps     []check.StepResult // the latest result's steps
	firstSeen time.Time          // when the location entered the set (engine clock)
	// win is the location's recent raw runs for intermittent detection,
	// seeded from the stored results once per term.
	win eval.Window
}

// probeState is a run_from check's locations and what was last committed
// for it this term.
type probeState struct {
	locs   map[string]*probeLoc // by Location.Key
	fed    bool                 // a combined status was committed this term
	fedSt  check.Status
	fedMsg string
	fedAt  time.Time
	// seeded is set once the intermittent windows were read from the stored
	// results this term (successfully or not); seedWins is what that read
	// gave, by location name, for each location created later, updated
	// with a location's live window when it leaves the set.
	seeded   bool
	seedWins map[string]eval.Window
}

// loc returns the entry for key, creating it with firstSeen = now when
// missing. A new entry takes the live window of an existing entry with the
// same name (an agent re-enrolled under a new key before combine dropped
// the old one), else seedWins[name].
func (ps *probeState) loc(key, name string, now time.Time) *probeLoc {
	l, ok := ps.locs[key]
	if !ok {
		l = &probeLoc{name: name, firstSeen: now, win: ps.seedWins[name]}
		var from *probeLoc
		var fromKey string
		for k, o := range ps.locs {
			if o.name != name {
				continue
			}
			// The most recently heard one; the key breaks ties so the
			// pick does not depend on map order.
			if from == nil || o.lastAt.After(from.lastAt) || (o.lastAt.Equal(from.lastAt) && k < fromKey) {
				from, fromKey = o, k
			}
		}
		if from != nil {
			l.win = from.win
		}
		ps.locs[key] = l
	}
	return l
}

// probeStateFor returns name's probe state, creating it when missing.
func (e *Engine) probeStateFor(name string) *probeState {
	e.mu.Lock()
	defer e.mu.Unlock()
	ps, ok := e.probes[name]
	if !ok {
		ps = &probeState{locs: map[string]*probeLoc{}}
		e.probes[name] = ps
	}
	return ps
}

// dropProbeState forgets name's probe state.
func (e *Engine) dropProbeState(name string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.probes, name)
}

// LocationView is one location on the check detail.
type LocationView struct {
	Name         string       `json:"name"`
	Status       check.Status `json:"status"`
	Since        *time.Time   `json:"since"`
	LastResultAt *time.Time   `json:"last_result_at"`
	LatencyMS    int64             `json:"latency_ms"`
	Timing       *check.HTTPTiming `json:"timing,omitempty"`
	Message      string            `json:"message"`
	Stale        bool         `json:"stale"`
	// Steps are the latest steps when the location is not up; [] otherwise.
	Steps []check.StepResult `json:"steps"`
}

// probeCheck returns the live run_from check name of rt.
func probeCheck(rt *Runtime, name string) (config.Check, bool) {
	if rt == nil {
		return config.Check{}, false
	}
	c, ok := rt.Checks[name]
	return c, ok && c.RunFrom != nil
}

// RecordProbeHistory stores a late result of the run_from check name from
// loc in its history without evaluating it.
func (e *Engine) RecordProbeHistory(ctx context.Context, name string, loc agents.Location, r check.Result) {
	rt := e.rt()
	if _, ok := probeCheck(rt, name); !ok {
		return
	}
	e.storeResult(ctx, rt, name, rt.CheckIDs[name], r, loc.Name)
}

// HandleProbeResult stores r, the result of the run_from check name from
// loc, advances loc's own state (cert hold and debounce with the check's
// thresholds) and commits the combined status of every location when it is
// decisive. Off the leader the result is stored but not evaluated.
func (e *Engine) HandleProbeResult(ctx context.Context, name string, loc agents.Location, r check.Result) {
	rt := e.rt()
	c, ok := probeCheck(rt, name)
	if !ok {
		return
	}
	set := rt.Settings[name]
	r = e.storeResult(ctx, rt, name, rt.CheckIDs[name], r, loc.Name)
	fence, ok := e.leaderFence()
	if !ok {
		slog.Debug("not leader; probe result not evaluated", "check", name, "location", loc.Name)
		return
	}
	lock := e.lockFor(name)
	lock.Lock()
	defer lock.Unlock()

	ps := e.probeStateFor(name)
	if !ps.seeded {
		e.seedProbeWindows(ctx, name, rt.CheckIDs[name], c, set, ps, r.At)
	}
	l := ps.loc(loc.Key, loc.Name, e.now())
	target := certTarget(c)
	prev := l.hold.hold
	if l.hold.target != target {
		prev = eval.CertHold{}
	}
	er, hold := eval.ApplyCertHold(prev, cleanCertHosts(rt, r), set.CertWarnDays,
		eval.CertHoldFor(set.Interval, set.Timeout))
	l.state, _ = eval.Step(l.state, er.Status, er.Message, er.At,
		eval.Thresholds{Fail: set.FailThreshold, Recovery: set.RecoveryThreshold})
	if l.state.Since.IsZero() && l.state.Status == check.StatusUnknown && er.Status == check.StatusUnknown {
		// Unknown is the zero Status, so Step never confirms it from a fresh
		// state. A location that can only say unknown (a secret missing on the
		// agent, a probes-policy refusal) is confirmed unknown at once: it
		// counts neither as failing nor as up, and must not stay pending.
		l.state.Since = er.At
	}
	l.hold = certHoldEntry{}
	if !hold.Until.IsZero() {
		l.hold = certHoldEntry{hold: hold, target: target}
	}
	l.name = loc.Name
	if r.At.After(l.lastAt) {
		l.lastAt = r.At
	}
	l.latency, l.timing, l.message, l.steps = r.Latency, r.Timing.Sanitized(), er.Message, er.Steps
	// The raw result (not the cert-held one): only a down run failed.
	l.win = l.win.Push(eval.RunOf(r.Status, r.Message, r.At))

	e.combine(ctx, rt, name, c, set, maxTime(r.At, ps.fedAt), true, fence)
}

// seedProbeWindows reads the run_from check name's stored results once per
// term into per-location windows (Judgment call d): from the combined
// state's epoch (the never-confirmed bound as for a plain check, never
// before a reset this term) to at, at most MaxIntermittentOf per location.
// Each existing location takes its name's window; seedWins keeps them for
// locations created later. The caller holds the check's lock.
func (e *Engine) seedProbeWindows(ctx context.Context, name string, id int64, c config.Check, set config.Settings,
	ps *probeState, at time.Time) {
	n := 1
	if e.locs != nil {
		if ls, ok, _ := e.locs(name); ok {
			n = max(n, len(withCentral(ls.Locations, c)))
		}
	}
	e.mu.Lock()
	st, reset := e.states[name], e.resetAt[name]
	e.mu.Unlock()
	spec := eval.IntermittentSpec(set.Intermittent)
	from := e.seedFrom(st, spec, set.Interval, at, reset)
	ps.seedWins = e.seedWindow(ctx, name, id, from, at, eval.MaxIntermittentOf*n, true)
	ps.seeded = true
	for _, l := range ps.locs {
		l.win = ps.seedWins[l.name]
	}
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// SweepProbes re-combines every run_from check at the engine clock, so
// staleness and silent agents change the combined status without results
// arriving. Leader only.
func (e *Engine) SweepProbes(ctx context.Context) {
	fence, ok := e.leaderFence()
	if !ok {
		return
	}
	rt := e.rt()
	if rt == nil {
		return
	}
	var names []string
	for name, c := range rt.Checks {
		if c.RunFrom != nil {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if ctx.Err() != nil {
			return
		}
		lock := e.lockFor(name)
		lock.Lock()
		e.combine(ctx, rt, name, rt.Checks[name], rt.Settings[name], e.now(), false, fence)
		lock.Unlock()
	}
}

// withCentral is locs plus the central location when c runs from central
// and it is missing.
func withCentral(locs []agents.Location, c config.Check) []agents.Location {
	if !c.RunFrom.Central || slices.ContainsFunc(locs, func(l agents.Location) bool {
		return l.Key == agents.CentralLocation
	}) {
		return locs
	}
	return append(slices.Clone(locs), agents.Location{Key: agents.CentralLocation, Name: agents.CentralLocation})
}

// combine commits the combined status of the run_from check name at at
// when it is decisive (Judgment call c). onResult is set on the result
// path (Judgment call af). The caller holds the check's lock.
func (e *Engine) combine(ctx context.Context, rt *Runtime, name string, c config.Check, set config.Settings,
	at time.Time, onResult bool, fence *store.Fence) {
	if e.locs == nil {
		return
	}
	ls, ok, ready := e.locs(name)
	if !ready || !ok {
		// Not loaded yet (Judgment call ad), or the Manager's config does
		// not have this run_from check yet: keep everything.
		return
	}
	locs := withCentral(ls.Locations, c)
	quorum := agents.Quorum(c.RunFrom.Quorum, len(locs))
	now := e.now()
	ps := e.probeStateFor(name)
	keep := make(map[string]bool, len(locs))
	for _, l := range locs {
		keep[l.Key] = true
	}
	// Drop the locations that left the set before creating the new ones,
	// so a location that re-enrolls under a new key in this same pass
	// takes the departing key's live window.
	for k, l := range ps.locs {
		if !keep[k] {
			// Keep its live window by name, so a location that comes back
			// this term (or re-enrolls under a new key) continues from its
			// real recent runs rather than the term-start seed.
			if ps.seeded {
				if ps.seedWins == nil {
					ps.seedWins = map[string]eval.Window{}
				}
				ps.seedWins[l.name] = l.win
			}
			delete(ps.locs, k)
		}
	}
	for _, l := range locs {
		ps.loc(l.Key, l.Name, now)
	}

	shown := make([]eval.LocStatus, len(locs))
	asUp := make([]eval.LocStatus, len(locs))
	asDown := make([]eval.LocStatus, len(locs))
	pendings := make([]bool, len(locs))
	for i, l := range locs {
		v, pending := e.classify(l, ps.locs[l.Key], set, now)
		shown[i] = eval.LocStatus{Name: v.Name, Status: v.Status, Message: v.Message, Stale: v.Stale}
		asUp[i], asDown[i] = shown[i], shown[i]
		pendings[i] = pending
		if pending {
			asUp[i].Status, asDown[i].Status = check.StatusUp, check.StatusDown
		}
	}
	st := eval.Combine(asUp, quorum)
	if st != eval.Combine(asDown, quorum) {
		return // the pending locations could still change it
	}
	msg := eval.CombinedMessage(st, shown, quorum)

	if len(locs) == 0 {
		e.mu.Lock()
		_, isOpen := e.open[name]
		e.mu.Unlock()
		if isOpen {
			if err := e.resolveLocked(ctx, name, reasonNoLocation, now, &c, fence); err != nil {
				slog.Error("resolve run_from check without locations", "check", name, "error", err)
			}
		}
	}

	if ps.fed && st == ps.fedSt && msg == ps.fedMsg && (!onResult || at.Sub(ps.fedAt) < set.Interval) {
		return
	}
	var steps []check.StepResult
	if st == check.StatusDown || st == check.StatusWarning {
		for i, l := range locs {
			if shown[i].Status == st {
				steps = slices.Clone(ps.locs[l.Key].steps)
				break
			}
		}
	}
	spec := eval.IntermittentSpec(set.Intermittent)
	im := func(cst eval.State) (eval.IntermittentInput, []check.StepResult) {
		in := probeIntermittent(ps, locs, shown, pendings, quorum, spec, cst)
		for _, l := range locs {
			pl := ps.locs[l.Key]
			if in.Location == "" || pl.name != in.Location {
				continue
			}
			// The reported location's steps, when its latest run is the
			// failure it reports.
			if n := len(pl.win.Runs); n > 0 && pl.win.Runs[n-1].Failed {
				return in, slices.Clone(pl.steps)
			}
			break
		}
		return in, nil
	}
	if _, _, ok := e.commit(ctx, rt, name, c, check.Result{Status: st, Message: msg, At: at, Steps: steps},
		eval.Thresholds{Fail: 1, Recovery: 1}, fence, true, im); ok {
		ps.fed, ps.fedSt, ps.fedMsg, ps.fedAt = true, st, msg, at
	}
}

// probeIntermittent is the IntermittentInput of a run_from check for its
// combined post-Step state st: each location's window tallied from st's
// epoch, combined with quorum (Judgment call e). A location reports when it
// is neither stale nor pending, and streaks while its own unconfirmed
// non-up streak builds (Judgment call s). With detection off or st not
// eligible it is just {Spec: spec}.
func probeIntermittent(ps *probeState, locs []agents.Location, shown []eval.LocStatus, pending []bool,
	quorum int, spec eval.IntermittentSpec, st eval.State) eval.IntermittentInput {
	if !spec.Enabled || !eval.IntermittentEligible(st) {
		return eval.IntermittentInput{Spec: spec}
	}
	tallies := make([]eval.LocTally, len(locs))
	for i, loc := range locs {
		l := ps.locs[loc.Key]
		tallies[i] = eval.LocTally{Name: l.name, Tally: l.win.Tally(st.Since, spec.Of), Recent: l.win.Tally(time.Time{}, spec.Of),
			Reporting: !shown[i].Stale && !pending[i],
			Streaking: l.state.Streak > 0 && l.state.Candidate != check.StatusUp}
	}
	return eval.CombineIntermittent(spec, tallies, quorum)
}

// classify is location l's view at now from its state pl, and whether it
// is pending (no confirmed status yet, but it may still report one). A
// location is pending only within its first window after it entered the
// set; one that still reports without settling after that (flapping under
// its thresholds) is unknown, so it cannot hold back the decisive commit
// forever.
func (e *Engine) classify(l agents.Location, pl *probeLoc, set config.Settings, now time.Time) (LocationView, bool) {
	staleAfter := 3*set.Interval + set.Timeout
	if l.AgentID != "" {
		staleAfter += 2 * e.pushInterval()
	}
	v := LocationView{Name: l.Name, Status: check.StatusUnknown, Steps: []check.StepResult{}}
	if !pl.lastAt.IsZero() {
		at := pl.lastAt.UTC()
		v.LastResultAt, v.LatencyMS, v.Timing = &at, pl.latency.Milliseconds(), pl.timing.Sanitized()
	}
	confirmed := !pl.state.Since.IsZero()
	fresh := !pl.lastAt.IsZero() && now.Sub(pl.lastAt) <= staleAfter
	window := staleAfter + time.Duration(max(set.FailThreshold, set.RecoveryThreshold))*set.Interval
	switch {
	case l.TooOld:
		v.Stale, v.Message = true, "agent "+l.Name+" runs "+l.Version+"; run_from needs "+agents.ProbeSince
	case l.AgentID != "" && e.silent != nil && e.silent(l.AgentID, now):
		v.Stale, v.Message = true, "agent "+l.Name+" is silent"
	case !confirmed && now.Before(pl.firstSeen.Add(window)):
		v.Message = msgPending
		return v, true
	case !confirmed && fresh:
		v.Message = msgUnsettled + pl.message
	case !confirmed || !fresh:
		v.Stale, v.Message = true, "no result yet"
		if !pl.lastAt.IsZero() {
			v.Message = "no result since " + pl.lastAt.UTC().Format(time.RFC3339)
		}
	default:
		since := pl.state.Since.UTC()
		v.Status, v.Message, v.Since = pl.state.Status, pl.message, &since
		if v.Status != check.StatusUp && pl.steps != nil {
			v.Steps = slices.Clone(pl.steps)
		}
	}
	return v, false
}

// Locations returns the location views of the run_from check name (c, with
// central's effective settings set) at the engine clock, its quorum and a
// note; ok is false for a check without run_from.
func (e *Engine) Locations(name string, c config.Check, set config.Settings) (views []LocationView, quorum int, note string, ok bool) {
	if c.RunFrom == nil {
		return nil, 0, "", false
	}
	views = []LocationView{}
	var ls agents.LocationSet
	found, ready := false, false
	if e.locs != nil {
		ls, found, ready = e.locs(name)
	}
	lock := e.lockFor(name)
	lock.Lock()
	defer lock.Unlock()
	e.mu.Lock()
	ps := e.probes[name]
	e.mu.Unlock()

	if !ready {
		if ps != nil {
			for _, l := range ps.locs {
				v := LocationView{Name: l.name, Status: check.StatusUnknown, Message: msgNotLoaded,
					Steps: []check.StepResult{}}
				if !l.lastAt.IsZero() {
					at := l.lastAt.UTC()
					v.LastResultAt, v.LatencyMS, v.Timing = &at, l.latency.Milliseconds(), l.timing.Sanitized()
				}
				views = append(views, v)
			}
			slices.SortFunc(views, func(a, b LocationView) int { return cmp.Compare(a.Name, b.Name) })
		}
		return views, agents.Quorum(c.RunFrom.Quorum, len(views)), noteNotLoaded, true
	}
	if !found {
		return views, 0, "", true
	}
	locs := withCentral(ls.Locations, c)
	quorum = agents.Quorum(c.RunFrom.Quorum, len(locs))
	now := e.now()
	reporting := 0
	for _, l := range locs {
		var pl *probeLoc
		if ps != nil {
			pl = ps.locs[l.Key]
		}
		if pl == nil {
			pl = &probeLoc{name: l.Name, firstSeen: now}
		}
		v, _ := e.classify(l, pl, set, now)
		if !v.Stale {
			reporting++
		}
		views = append(views, v)
	}
	var notes []string
	if ls.Matched > agents.MaxProbeAgents {
		notes = append(notes, strconv.Itoa(ls.Matched)+" agents match run_from; the first "+strconv.Itoa(agents.MaxProbeAgents)+
			" by host are used")
	}
	if len(locs) > 0 && reporting < quorum {
		notes = append(notes, "quorum "+strconv.Itoa(quorum)+" cannot be reached: only "+strconv.Itoa(reporting)+" of "+
			strconv.Itoa(len(locs))+" locations are reporting")
	}
	return views, quorum, strings.Join(notes, "; "), true
}
