package agent

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/secrets"
)

// startingTooLong: a container whose health check is still starting after
// this long is a warning.
const startingTooLong = 15 * time.Minute

// containersOff is why a container check cannot run on this host, or "".
func (w *containerWatch) containersOff() string {
	switch {
	case !w.supported:
		return "containers are watched on Linux only"
	case w.mode == ContainersOff:
		return "containers are off on this host (containers.enabled: false in agent.yaml)"
	}
	return ""
}

// containerChecker checks one container identity (spec.Target). While the
// engine cannot be used, the cache is stale, or the identity's containers
// have only just gone (removedGrace), it sends no result: the runtime
// check reports the engine, and the container check keeps its last status.
func containerChecker(w *containerWatch, spec agentproto.CheckSpec) check.Checker {
	removed := check.StatusWarning
	if spec.Container != nil && spec.Container.RemovedLevel != check.StatusUnknown {
		removed = spec.Container.RemovedLevel
	}
	var (
		mu sync.Mutex
		t  containerTrack
	)
	return checkerFunc(func(context.Context) check.Result {
		if why := w.containersOff(); why != "" {
			return unknown(why)
		}
		now := w.now()
		s := w.snapshot()
		if !s.started || !s.found || s.daemonErr != "" || s.stale(now) {
			return SilentResult()
		}
		v, ok := s.idents[spec.Target]
		if ok && len(v.replicas) == 0 && now.Sub(v.goneSince) < removedGrace {
			return SilentResult() // perhaps a recreate: the new container comes next
		}
		mu.Lock()
		defer mu.Unlock()
		return t.eval(now, v.replicas, removed)
	})
}

// containerTrack is one container check's memory between its runs: the
// restart count of each container ID it saw, and the crash loop.
type containerTrack struct {
	primed  bool
	removed bool           // the previous run found no container
	base    map[string]int // container ID → restart count already counted
	image   string         // the newest container's image at the previous run
	// failed holds the IDs seen at the previous run that were not running
	// cleanly: restarting, dead, created, or exited with a code other than
	// 0. A deploy that replaces one of them counts as a run.
	failed map[string]bool
	loop   restartLoop
	// unsureUntil: until then, runs from before this track's first run may
	// still be inside loopWindow (see eval).
	unsureUntil time.Time
}

// eval is the container check's result for reps, the identity's
// containers now (none: removed, reported at removedLevel).
//
//	down:    no container running, paused or restarting (exited, dead,
//	         created); a crash loop of loopDown runs; every container
//	         unhealthy.
//	warning: some containers unhealthy; a crash loop of loopWarn runs; some
//	         containers stopped or paused; restarted after an out-of-memory
//	         kill (within loopWindow); health starting for more than 15m.
//
// A restarting container is neither: its engine is bringing it back, and
// its restarts count towards the crash loop.
//
//	up:      otherwise.
//
// A run is a check run that saw a container's restart count go up or a
// new container ID for the identity, so a recreate loop counts and a
// recreate is otherwise quiet ("recreated: a -> b" in the message). A
// deploy (new containers of a new image, replacing none that had failed)
// is not a run at all, so frequent deploys never read as a crash loop.
func (t *containerTrack) eval(now time.Time, reps []ctrView, removedLevel check.Status) check.Result {
	info := &check.ContainerInfo{Kind: agentproto.ContainerKind, Runtime: agentproto.RuntimeDocker,
		RunsWindowS: int(loopWindow / time.Second)}
	if len(reps) == 0 {
		runs, _ := t.loop.note(now, 0)
		info.Removed, info.Runs = true, runs
		t.base, t.removed = nil, true
		return check.Result{Status: removedLevel, At: now, Container: info,
			Message: "removed: no container of this identity exists"}
	}

	// Count the runs since the previous check run.
	ups, fresh, gone := 0, 0, false
	base := make(map[string]int, len(reps))
	for _, r := range reps {
		b, known := t.base[r.id]
		switch {
		case known:
			b = max(b, r.restartBase)
			if r.restartCount > b {
				ups += r.restartCount - b
			}
		case t.primed:
			fresh++
		}
		base[r.id] = max(r.restartCount, r.restartBase, b)
	}
	goneFailed := false
	for id := range t.base {
		if _, ok := base[id]; !ok {
			gone = true
			goneFailed = goneFailed || t.failed[id]
		}
	}
	newest := reps[0]
	for _, r := range reps[1:] {
		if r.created.After(newest.created) {
			newest = r
		}
	}
	// A deploy is quiet: new containers of another image, replacing none
	// that had failed. The same image again (a recreate loop), or a
	// replacement for a failed container, counts as a run.
	counted := fresh
	if fresh > 0 && t.image != "" && newest.image != t.image && !goneFailed {
		counted = 0
	}
	runs, restarts := t.loop.note(now, ups+counted)
	if fresh > 0 && (gone || t.removed) {
		info.Recreated = newest.image
		if t.image != "" && t.image != newest.image {
			info.Recreated = t.image + " -> " + newest.image
		}
		info.Recreated = truncateUTF8(info.Recreated, agentproto.MaxContainerField)
	}
	if !t.primed {
		// The first run of this process (the agent just started, perhaps
		// upgraded or with the Docker socket back): the runs before it are
		// not known. A container that restarted inside loopWindow may be in
		// the middle of a crash loop the previous process had reported, and
		// reporting it up now would resolve that incident only to open it
		// again a few runs later. Until those runs would have aged out of
		// the window, up is held (no result: the check keeps its last
		// status); a crash loop counted again, or any other problem, is
		// reported. A first start cannot be told from a restart, so there
		// a recently restarted container's check waits as well.
		for _, r := range reps {
			if r.restartCount > r.restartBase && !r.startedAt.IsZero() && now.Sub(r.startedAt) < loopWindow {
				if u := r.startedAt.Add(loopWindow); u.After(t.unsureUntil) {
					t.unsureUntil = u
				}
			}
		}
	}
	t.base, t.primed, t.removed, t.image = base, true, false, newest.image
	t.failed = map[string]bool{}
	for _, r := range reps {
		if !r.running() && r.state != "paused" && (r.state != "exited" || r.exitCode != 0) {
			t.failed[r.id] = true
		}
	}

	// The state of the identity now. A paused or restarting container is
	// still there (Docker's State.Running): a paused one is a warning, and
	// a restarting one is up to the crash-loop counter.
	total, running, restarting, present, unhealthy := len(reps), 0, 0, 0, 0
	var youngest time.Time
	oomRecent, startingFor := false, time.Duration(0)
	for _, r := range reps {
		if r.present() {
			present++
		}
		if r.state == "restarting" {
			restarting++
		}
		if r.running() || r.state == "restarting" {
			if !r.oomAt.IsZero() && now.Sub(r.oomAt) < loopWindow {
				oomRecent = true
			}
		}
		if r.running() {
			running++
			if r.startedAt.After(youngest) {
				youngest = r.startedAt
			}
			if r.health == "starting" && !r.startedAt.IsZero() {
				startingFor = max(startingFor, now.Sub(r.startedAt))
			}
		}
		if r.health == "unhealthy" {
			unhealthy++
		}
	}
	health := worstHealth(reps)

	summary := []string{fmt.Sprintf("running %d/%d", running, total)}
	if restarting > 0 {
		summary = append(summary, fmt.Sprintf("%d restarting", restarting))
	}
	if health != "" {
		summary = append(summary, health)
	}
	if newest.image != "" {
		summary = append(summary, newest.image)
	}
	if running > 0 && !youngest.IsZero() {
		summary = append(summary, "up "+shortAge(now.Sub(youngest)))
	}

	st, problem := check.StatusUp, ""
	switch {
	case present == 0:
		st, problem = check.StatusDown, stoppedState(reps)
	case runs >= loopDown:
		st, problem = check.StatusDown, crashLoop(restarts)
	case unhealthy == total:
		st, problem = check.StatusDown, "unhealthy"
	case unhealthy > 0:
		st, problem = check.StatusWarning, fmt.Sprintf("unhealthy %d/%d", unhealthy, total)
	case runs >= loopWarn:
		st, problem = check.StatusWarning, crashLoop(restarts)
	case running+restarting < total:
		st, problem = check.StatusWarning, notRunning(reps)
	case oomRecent:
		st, problem = check.StatusWarning, "restarted after an out-of-memory kill"
	case startingFor > startingTooLong:
		st, problem = check.StatusWarning, "health check starting for "+shortAge(startingFor)
	}
	msg := strings.Join(summary, " · ")
	if problem != "" {
		msg = problem + " · " + msg
	}
	if info.Recreated != "" {
		msg += " · recreated: " + info.Recreated
	}
	if now.Before(t.unsureUntil) && st == check.StatusUp {
		return SilentResult()
	}

	info.Image, info.ImageVersion, info.ImageRevision = newest.image, newest.imageVersion, newest.imageRevision
	info.Project, info.Service = newest.project, newest.service
	info.Running, info.Total, info.Health, info.Runs = running, total, health, runs
	info.OOMKilled = oomRecent
	for _, r := range reps {
		if info.HealthOutput == "" && r.healthOutput != "" && (r.health == "unhealthy" || r.health == "starting") {
			info.HealthOutput = r.healthOutput
		}
		if r.oomKilled {
			info.OOMKilled = true
		}
		if len(info.Replicas) < agentproto.MaxContainerReplicas {
			info.Replicas = append(info.Replicas, replicaInfo(r))
		}
	}
	return check.Result{Status: st, Message: msg, At: now, Container: info}
}

// scrubContainerInfo returns a copy of ci with every text field scrubbed by
// sc: the health output a container printed, and the rest for good measure.
func scrubContainerInfo(ci *check.ContainerInfo, sc *secrets.Scrubber) *check.ContainerInfo {
	out := *ci
	for _, f := range []*string{&out.Image, &out.ImageVersion, &out.ImageRevision, &out.Project, &out.Service,
		&out.Health, &out.HealthOutput, &out.Recreated, &out.Version, &out.APIVersion, &out.Socket} {
		*f = sc.Scrub(*f)
	}
	out.Replicas = slices.Clone(ci.Replicas)
	for i := range out.Replicas {
		r := &out.Replicas[i]
		r.Name, r.Image, r.State, r.Health = sc.Scrub(r.Name), sc.Scrub(r.Image), sc.Scrub(r.State), sc.Scrub(r.Health)
	}
	return &out
}

func crashLoop(restarts int) string {
	return fmt.Sprintf("crash loop: %d restarts in the last %s", restarts, strings.TrimSuffix(loopWindow.String(), "0s"))
}

func replicaInfo(r ctrView) check.ContainerReplicaInfo {
	ri := check.ContainerReplicaInfo{Name: r.name, ID: r.id, Image: r.image, State: r.state, Health: r.health,
		OOMKilled: r.oomKilled, RestartCount: r.restartCount}
	if len(ri.ID) > 12 {
		ri.ID = ri.ID[:12]
	}
	if !r.running() && !r.finishedAt.IsZero() {
		ri.ExitCode = new(r.exitCode)
	}
	if !r.startedAt.IsZero() {
		ri.StartedAt = new(r.startedAt)
	}
	if !r.finishedAt.IsZero() {
		ri.FinishedAt = new(r.finishedAt)
	}
	return ri
}

// worstHealth is the worst health of reps: unhealthy, starting, healthy,
// or "" when none has a health check.
func worstHealth(reps []ctrView) string {
	rank := map[string]int{"": 0, "healthy": 1, "starting": 2, "unhealthy": 3}
	worst := ""
	for _, r := range reps {
		if rank[r.health] > rank[worst] {
			worst = r.health
		}
	}
	return worst
}

// stoppedState describes why no container runs, from the one that
// stopped last: "exited (code 1)", "exited (137, out of memory)",
// "restarting", "paused", "created, never started", "dead".
func stoppedState(reps []ctrView) string {
	last := reps[0]
	for _, r := range reps[1:] {
		if r.finishedAt.After(last.finishedAt) {
			last = r
		}
	}
	switch last.state {
	case "exited":
		if last.oomKilled {
			return fmt.Sprintf("exited (%d, out of memory)", last.exitCode)
		}
		return fmt.Sprintf("exited (code %d)", last.exitCode)
	case "created":
		return "created, never started"
	case "removing":
		return "being removed"
	case "":
		return "not running"
	}
	return last.state
}

// notRunning counts the containers that do not run, but for restarting
// ones, by state: "1 exited, 1 paused".
func notRunning(reps []ctrView) string {
	n := map[string]int{}
	for _, r := range reps {
		if !r.running() && r.state != "restarting" {
			n[r.state]++
		}
	}
	states := make([]string, 0, len(n))
	for s := range n {
		states = append(states, s)
	}
	sort.Strings(states)
	parts := make([]string, len(states))
	for i, s := range states {
		parts[i] = fmt.Sprintf("%d %s", n[s], s)
	}
	return strings.Join(parts, ", ")
}

// shortAge is d as "45s", "12m", "5h" or "2d".
func shortAge(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", max(int(d/time.Second), 0))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d/time.Minute))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dd", int(d/(24*time.Hour)))
}

// runtimeChecker checks the container runtime (spec.Target, "docker"):
// down while its socket is missing or refused, the engine does not answer,
// or the cache is stale; up with its version otherwise.
func runtimeChecker(w *containerWatch, spec agentproto.CheckSpec) check.Checker {
	return checkerFunc(func(context.Context) check.Result {
		if why := w.containersOff(); why != "" {
			return unknown(why)
		}
		if spec.Target != agentproto.RuntimeDocker {
			return unknown(fmt.Sprintf("unknown container runtime %q", spec.Target))
		}
		now := w.now()
		s := w.snapshot()
		if !s.started {
			return SilentResult()
		}
		return runtimeResult(s, w.socket, now)
	})
}

func runtimeResult(s containerSnapshot, socket string, now time.Time) check.Result {
	info := &check.ContainerInfo{Kind: agentproto.ContainerRuntimeKind, Runtime: agentproto.RuntimeDocker,
		Version: s.version, APIVersion: s.api, Socket: socket}
	down := func(msg string) check.Result {
		return check.Result{Status: check.StatusDown, Message: msg, At: now, Container: info}
	}
	switch {
	case !s.found:
		msg := s.socketErr
		if msg == "" {
			msg = "no Docker socket at " + socket
		}
		return down(msg)
	case s.daemonErr != "":
		return down(s.daemonErr + " (since " + s.errSince.UTC().Format(time.RFC3339) + ")")
	case s.passAt.IsZero():
		return down("no answer from the docker daemon at " + socket)
	case s.stale(now):
		return down("no answer from the docker daemon at " + socket + " since " + s.passAt.UTC().Format(time.RFC3339))
	}
	msg := fmt.Sprintf("docker %s · API %s · %d containers, %d running", s.version, s.api, s.total, s.running)
	return check.Result{Status: check.StatusUp, Message: msg, At: now, Container: info}
}
