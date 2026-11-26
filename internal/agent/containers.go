package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"uptight.io/uptight/internal/agent/discover"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
)

// Containers: the agent watches the host's Docker containers through the
// engine's socket, read-only (discover.EngineClient), in containersLoop's
// own goroutine with its own cache. Nothing here runs inside observe or
// takes the agent's locks, so a hung socket never makes the process checks
// stale; the inventory, the push and the checkers only read the cache.
//
// Each pass pings the engine, lists the running containers (every
// containersEvery) or all of them (every containersAllEvery), and inspects
// a container when it is new, its state or health changed, it started
// since its last inspect, or that inspect is older than inspectMaxAge.
// When a container started again, it reads the engine's oom events since
// (the inspect of a restarted container no longer says OOMKilled).
// Kubernetes, swarm, CI, dev-container, one-off, --rm, generated-name and
// the agent's own containers are never inspected for an item: they are
// only counted (PushRequest.BuiltinCounts).
//
// While the engine is unreachable (no socket, refused, permission, a
// timeout) the container-runtime check is down and every container check
// sends no result at all, so one incident says why and the container
// checks keep their last status; the inventory keeps the last containers.

const (
	containersEvery    = 10 * time.Second
	containersAllEvery = time.Minute
	inspectMaxAge      = time.Minute
	// containersStaleLoops: the cache goes stale after this many missed
	// passes.
	containersStaleLoops = 3
	// removedGrace is how long an identity without containers is held
	// before it counts as removed: a recreate removes the old container
	// before it creates the new one.
	removedGrace = 30 * time.Second
	// identityForget is how long the first-seen time of an identity that
	// left is kept, so one that comes back soon is not new again.
	identityForget = time.Hour
	// containersPassTimeout bounds one whole pass.
	containersPassTimeout = 30 * time.Second
	defaultDockerSocket   = "/var/run/docker.sock"
)

var (
	// containersSupported reports whether this system watches containers;
	// tests turn it on elsewhere than Linux.
	containersSupported = containersPlatform
	// engineTimeout bounds each request to the engine; tests lower it.
	engineTimeout = discover.EngineTimeout
	// lookupGroupGID resolves a group name (docker); tests replace it.
	lookupGroupGID = func(name string) (uint32, bool) {
		g, err := user.LookupGroup(name)
		if err != nil {
			return 0, false
		}
		n, err := strconv.ParseUint(g.Gid, 10, 32)
		return uint32(n), err == nil
	}
)

func init() {
	RegisterSubsystem("containers", func(env SubsystemEnv) Subsystem { return newContainerWatch(env) })
}

// containerWatch is the containers subsystem.
type containerWatch struct {
	BaseSubsystem

	mode        ContainersEnabled
	supported   bool
	socket      string
	trust       func(path string) error
	procRoot    string
	now         func() time.Time
	longRunning time.Duration

	// passMu serialises passes and guards the pass-owned state below.
	passMu   sync.Mutex
	client   *discover.EngineClient
	lastAll  time.Time
	selfID   string
	selfRead bool
	ctrs     map[string]*ctrEntry   // by container ID
	idents   map[string]*identEntry // by identity
	refused  map[string]bool        // uptight.name labels refused, logged once
	logged   string                 // the last logged engine problem

	mu  sync.RWMutex
	pub containerSnapshot // replaced whole by each pass; never mutated

	capMu     sync.Mutex
	capWarned bool
}

// ctrEntry is one container the pass tracks.
type ctrEntry struct {
	sum       discover.ContainerSummary
	in        discover.ContainerInspect
	inspected time.Time
	builtin   string // a builtin key known from the inspect (--rm)
	// restartBase is the restart count at a daemon restart: increments up
	// to it are the daemon's, not the container's.
	restartBase int
	// oomAt is when the container's last out-of-memory kill happened: an
	// inspect that caught OOMKilled, or the engine's oom event (the engine
	// clears OOMKilled when it restarts the container, often within a
	// fraction of a second, so an inspect rarely sees it).
	oomAt time.Time
	// prevInspected is when the container was inspected before it was
	// seen to have started again (zero otherwise).
	prevInspected time.Time
}

// identEntry is one identity the pass tracks.
type identEntry struct {
	firstSeen time.Time
	goneAt    time.Time // zero while it has containers
	item      *agentproto.InventoryItem
}

// containerSnapshot is what one pass published.
type containerSnapshot struct {
	started   bool   // a pass has run
	found     bool   // a qualifying socket was seen by this process
	socketErr string // why the socket does not qualify before one was found
	daemonErr string // why the engine cannot be used now
	errSince  time.Time
	passAt    time.Time // the last pass that listed the containers
	version   string
	api       string
	idents    map[string]identView
	items     []agentproto.InventoryItem
	builtin   map[string]int
	total     int
	running   int
}

// identView is one identity's containers as the checkers see them.
type identView struct {
	replicas  []ctrView // sorted by name
	goneSince time.Time // zero while it has containers
}

// ctrView is one container as the checkers see it.
type ctrView struct {
	id, name                    string
	image                       string
	imageVersion, imageRevision string
	project, service            string
	state                       string // State.Status
	health, healthOutput        string
	exitCode                    int
	oomKilled                   bool
	restartCount, restartBase   int
	created, startedAt          time.Time
	finishedAt, oomAt           time.Time
}

func (v ctrView) running() bool { return v.state == "running" }

// present reports whether the container is running, paused or restarting:
// what Docker's State.Running says, and what the inventory item's state
// counts as running.
func (v ctrView) present() bool {
	return v.state == "running" || v.state == "paused" || v.state == "restarting"
}

func newContainerWatch(env SubsystemEnv) *containerWatch {
	cfg := env.Config
	trust := env.Deps.SocketTrust
	if trust == nil {
		trust = qualifyDockerSocket
	}
	return &containerWatch{
		mode:        cfg.Containers.Enabled.mode(),
		supported:   containersSupported,
		socket:      env.Deps.DockerSocket,
		trust:       trust,
		procRoot:    env.Deps.ProcFS.Root, // where the agent's own container is told
		now:         env.Deps.Now,
		longRunning: positive(cfg.LongRunning.Duration, defaultLongRunning),
		ctrs:        map[string]*ctrEntry{},
		idents:      map[string]*identEntry{},
		refused:     map[string]bool{},
	}
}

// active reports whether containers are watched at all here.
func (w *containerWatch) active() bool {
	return w.supported && w.mode != ContainersOff
}

// Prime runs one pass.
func (w *containerWatch) Prime(ctx context.Context) { w.pass(ctx) }

// Run passes every containersEvery until ctx ends.
func (w *containerWatch) Run(ctx context.Context) {
	if !w.active() {
		return
	}
	t := time.NewTicker(containersEvery)
	defer t.Stop()
	defer w.closeClient()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.pass(ctx)
		}
	}
}

func (w *containerWatch) closeClient() {
	w.passMu.Lock()
	defer w.passMu.Unlock()
	if w.client != nil {
		w.client.Close()
	}
}

func (w *containerWatch) snapshot() containerSnapshot {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.pub
}

// publish replaces the snapshot with a copy of the current one changed by
// f.
func (w *containerWatch) publish(f func(s *containerSnapshot)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := w.pub
	s.started = true
	f(&s)
	w.pub = s
}

// errSocketMissing is checkSocket's error for a socket that does not
// exist.
var errSocketMissing = errors.New("socket not found")

// checkSocket reports whether the socket exists and qualifies.
func (w *containerWatch) checkSocket() error {
	if w.socket == "" {
		return errSocketMissing
	}
	if err := w.trust(w.socket); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return errSocketMissing
		}
		return err
	}
	return nil
}

// qualifyDockerSocket accepts a socket (not a symlink) owned by uid 0,
// whose group is root or docker, and that is not world-writable: anything
// else could be a fake engine planted by a local user.
func qualifyDockerSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	return socketQualifies(fi, lookupGroupGID)
}

func socketQualifies(fi os.FileInfo, groupGID func(string) (uint32, bool)) error {
	if fi.Mode()&os.ModeSocket == 0 {
		return errors.New("not a socket")
	}
	uid, gid, ok := statOwnerGroup(fi)
	if !ok {
		return errors.New("owner unknown")
	}
	if uid != 0 {
		return fmt.Errorf("owned by uid %d, not root", uid)
	}
	if gid != 0 {
		if dg, ok := groupGID("docker"); !ok || dg != gid {
			return fmt.Errorf("group %d is neither root nor docker", gid)
		}
	}
	if fi.Mode().Perm()&0o002 != 0 {
		return errors.New("world-writable")
	}
	return nil
}

// pass is one look at the engine.
func (w *containerWatch) pass(ctx context.Context) {
	w.passMu.Lock()
	defer w.passMu.Unlock()
	if !w.active() {
		// Off: the socket is looked at (never connected to), so a host that
		// has an engine reports its runtime disabled.
		found := w.supported && w.checkSocket() == nil
		w.publish(func(s *containerSnapshot) { s.found = found })
		return
	}
	ctx, cancel := context.WithTimeout(ctx, containersPassTimeout)
	defer cancel()
	now := w.now()
	found := w.snapshot().found
	if err := w.checkSocket(); err != nil {
		msg := "no Docker socket at " + w.socket
		if !errors.Is(err, errSocketMissing) {
			msg = fmt.Sprintf("Docker socket %s refused: %v", w.socket, err)
		}
		if w.socket == "" {
			msg = "no Docker socket configured"
		}
		if !found {
			// auto: no runtime here (nothing to log); true: the runtime is
			// down for this reason.
			if w.mode == ContainersOn {
				w.noteProblem(msg)
			}
			w.publish(func(s *containerSnapshot) { s.socketErr = msg })
			return
		}
		w.fail(now, msg)
		return
	}
	if w.client == nil {
		c, err := discover.NewEngineClient(w.socket, engineTimeout)
		if err != nil {
			w.fail(now, err.Error())
			return
		}
		w.client = c
	}
	w.publish(func(s *containerSnapshot) { s.found, s.socketErr = true, "" })

	api, err := w.client.Ping(ctx)
	if err != nil {
		w.failErr(now, err)
		return
	}
	prev := w.snapshot()
	recovered := prev.daemonErr != ""
	all := w.lastAll.IsZero() || now.Sub(w.lastAll) >= containersAllEvery || recovered
	version := prev.version
	if all {
		v, err := w.client.Version(ctx)
		if err != nil {
			w.failErr(now, err)
			return
		}
		version = v.Version
	}
	list, err := w.client.List(ctx, api, all)
	if err != nil {
		w.failErr(now, err)
		return
	}
	if !w.selfRead {
		w.selfID, w.selfRead = discover.SelfContainerID(w.procRoot), true
	}
	builtin, restarted, err := w.refresh(ctx, api, list, all, now)
	if err != nil {
		w.failErr(now, err)
		return
	}
	// After an outage, containers that started again were started by the
	// restarted daemon, not by their restart policy. Without an outage seen
	// a restart counts by its RestartCount alone: a daemon restart the
	// passes missed starts containers again without raising it, while
	// containers crash-looping together raise it (and must count, however
	// many of the host's containers they are).
	if len(restarted) > 0 && !recovered {
		w.noteOOMs(ctx, api, restarted, now)
	}
	if len(restarted) > 0 && recovered {
		for _, e := range restarted {
			e.restartBase = e.in.RestartCount
		}
		slog.Info("docker daemon restarted its containers; not counted as container restarts",
			"socket", w.socket, "containers", len(restarted))
	}
	if all {
		w.lastAll = now
	}
	views, items, total, running := w.collect(now)
	if w.logged != "" {
		slog.Info("docker daemon reachable again", "socket", w.socket)
		w.logged = ""
	}
	w.publish(func(s *containerSnapshot) {
		s.daemonErr, s.errSince = "", time.Time{}
		s.passAt, s.version, s.api = now, version, api
		s.idents, s.items, s.total, s.running = views, items, total, running
		if all {
			s.builtin = builtin
		}
	})
}

// refresh brings the tracked containers up to date with one listing and
// returns the builtin counts and the containers that started again with
// the same ID. A transport error stops it (the engine is unreachable).
func (w *containerWatch) refresh(ctx context.Context, api string, list []discover.ContainerSummary, all bool,
	now time.Time) (map[string]int, []*ctrEntry, error) {
	builtin := map[string]int{}
	var restarted []*ctrEntry
	seen := make(map[string]bool, len(list))
	update := func(e *ctrEntry, sum discover.ContainerSummary) (*ctrEntry, error) {
		in, err := w.client.Inspect(ctx, api, sum.ID)
		switch {
		case errors.Is(err, discover.ErrNoSuchContainer):
			delete(w.ctrs, sum.ID)
			return nil, nil
		case isHTTPError(err):
			return e, nil // keep what is known; retried next pass
		case err != nil:
			return nil, err
		}
		if r := discover.BuiltinInspectReason(in); r != "" {
			ne := &ctrEntry{sum: sum, builtin: r, inspected: now}
			w.ctrs[sum.ID] = ne
			return ne, nil
		}
		if e == nil {
			e = &ctrEntry{}
			w.ctrs[sum.ID] = e
		} else if !e.in.State.StartedAt.IsZero() && in.State.StartedAt.After(e.in.State.StartedAt) {
			e.prevInspected = e.inspected
			restarted = append(restarted, e)
		}
		if in.State.OOMKilled {
			// Exited or restarting after an OOM kill (FinishedAt is that
			// exit); engines clear the flag once the container runs again.
			e.oomAt = in.State.FinishedAt
			if e.oomAt.IsZero() {
				e.oomAt = now
			}
		}
		e.sum, e.in, e.inspected = sum, in, now
		return e, nil
	}
	for _, sum := range list {
		if !discover.IsContainerID(sum.ID) {
			continue
		}
		seen[sum.ID] = true
		if r := discover.BuiltinReason(sum, w.selfID); r != "" {
			builtin[r]++
			delete(w.ctrs, sum.ID)
			continue
		}
		e := w.ctrs[sum.ID]
		if e != nil && e.builtin != "" {
			builtin[e.builtin]++
			continue
		}
		if e != nil && !e.needsInspect(sum, now) {
			e.sum = sum
			continue
		}
		ne, err := update(e, sum)
		if err != nil {
			return nil, nil, err
		}
		if ne != nil && ne.builtin != "" {
			builtin[ne.builtin]++
		}
	}
	// Containers that left the listing: removed, or (from the running
	// listing) stopped.
	for _, id := range slices.Sorted(maps.Keys(w.ctrs)) {
		e := w.ctrs[id]
		if seen[id] {
			continue
		}
		if all || e.builtin != "" {
			delete(w.ctrs, id)
			continue
		}
		if !e.in.State.Running {
			continue // a stopped container is not in the running listing
		}
		sum := e.sum
		sum.ID = id
		if _, err := update(e, sum); err != nil {
			return nil, nil, err
		}
		if ne := w.ctrs[id]; ne != nil {
			ne.sum.State = ne.in.State.Status
		}
	}
	return builtin, restarted, nil
}

// needsInspect reports whether the inspect of e is out of date for sum.
func (e *ctrEntry) needsInspect(sum discover.ContainerSummary, now time.Time) bool {
	age := now.Sub(e.inspected)
	return e.sum.State != sum.State || e.sum.HealthStatus() != sum.HealthStatus() || age >= inspectMaxAge ||
		(sum.State == "running" && sum.StartedWithin(age))
}

// noteOOMs asks the engine for the oom events since the containers that
// started again were last inspected, and marks each container an event
// names with its time: what tells an out-of-memory restart from another
// one, the inspect having lost OOMKilled. A failure is logged and changes
// nothing (the engine answered the pass).
func (w *containerWatch) noteOOMs(ctx context.Context, api string, restarted []*ctrEntry, now time.Time) {
	since := now
	for _, e := range restarted {
		if !e.prevInspected.IsZero() && e.prevInspected.Before(since) {
			since = e.prevInspected
		}
	}
	evs, err := w.client.OOMEvents(ctx, api, since.Add(-time.Second), now)
	if err != nil {
		slog.Debug("containers: oom events", "socket", w.socket, "error", discover.DescribeEngineError(err))
		return
	}
	for _, ev := range evs {
		if e := w.ctrs[ev.ID]; e != nil && e.builtin == "" && ev.At.After(e.oomAt) {
			e.oomAt = ev.At
		}
	}
}

func isHTTPError(err error) bool {
	var ee *discover.EngineError
	return errors.As(err, &ee) && strings.HasPrefix(ee.Err.Error(), "HTTP ")
}

// collect groups the tracked containers by identity, updates the
// identities, and builds the checkers' views and the inventory items.
func (w *containerWatch) collect(now time.Time) (map[string]identView, []agentproto.InventoryItem, int, int) {
	groups := w.group()
	views := make(map[string]identView, len(groups))
	total, running := 0, 0
	for ident, es := range groups {
		ie := w.idents[ident]
		if ie == nil {
			// First seen now, or when its oldest container was created if
			// that is earlier: an agent restart does not hide containers
			// that have long been there, and a recreate never resets it.
			first := now
			for _, e := range es {
				if c := e.in.Created; !c.IsZero() && c.Before(first) {
					first = c
				}
			}
			ie = &identEntry{firstSeen: first}
			w.idents[ident] = ie
		}
		ie.goneAt = time.Time{}
		reps := make([]ctrView, len(es))
		for i, e := range es {
			reps[i] = viewOf(e)
			total++
			if reps[i].running() {
				running++
			}
		}
		views[ident] = identView{replicas: reps}
		if now.Sub(ie.firstSeen) >= w.longRunning {
			it := containerItem(ident, es)
			ie.item = &it
		} else {
			ie.item = nil
		}
	}
	var items []agentproto.InventoryItem
	for _, ident := range slices.Sorted(maps.Keys(w.idents)) {
		ie := w.idents[ident]
		if _, ok := groups[ident]; !ok {
			if ie.goneAt.IsZero() {
				ie.goneAt = now
			}
			if now.Sub(ie.goneAt) >= identityForget {
				delete(w.idents, ident)
				continue
			}
			views[ident] = identView{goneSince: ie.goneAt}
			if now.Sub(ie.goneAt) >= removedGrace {
				ie.item = nil
			}
		}
		if ie.item != nil {
			items = append(items, *ie.item)
		}
	}
	return views, items, total, running
}

// group returns the tracked containers by identity, each group sorted by
// name. An uptight.name label shared by containers of different compose
// projects is refused (logged once): those containers fall back to their
// compose or container name.
func (w *containerWatch) group() map[string][]*ctrEntry {
	projects := map[string]map[string]bool{}
	for _, e := range w.ctrs {
		if e.builtin != "" {
			continue
		}
		l := e.in.Config.Labels
		if n := discover.UptightName(l); n != "" {
			if projects[n] == nil {
				projects[n] = map[string]bool{}
			}
			projects[n][l.Get(discover.LabelComposeProject)] = true
		}
	}
	refused := map[string]bool{}
	for n, ps := range projects {
		if len(ps) > 1 {
			refused[n] = true
			if !w.refused[n] {
				slog.Warn("container label uptight.name is shared by different compose projects; ignoring it",
					"uptight_name", n, "projects", strings.Join(slices.Sorted(maps.Keys(ps)), ", "))
			}
		}
	}
	w.refused = refused
	groups := map[string][]*ctrEntry{}
	for _, e := range w.ctrs {
		if e.builtin != "" {
			continue
		}
		name, l := e.in.ContainerName(), e.in.Config.Labels
		ident := discover.ContainerIdentity(name, l)
		if refused[discover.UptightName(l)] {
			ident = discover.ComposeIdentity(name, l)
		}
		if ident == "" {
			continue
		}
		groups[ident] = append(groups[ident], e)
	}
	for _, es := range groups {
		sort.Slice(es, func(i, j int) bool {
			a, b := es[i].in.ContainerName(), es[j].in.ContainerName()
			if a != b {
				return a < b
			}
			return es[i].in.ID < es[j].in.ID
		})
	}
	return groups
}

func viewOf(e *ctrEntry) ctrView {
	in := e.in
	l := in.Config.Labels
	v := ctrView{
		id: in.ID, name: in.ContainerName(), image: discover.CleanImageRef(in.Config.Image),
		imageVersion: l.Get(discover.LabelImageVersion), imageRevision: l.Get(discover.LabelImageRevision),
		project: l.Get(discover.LabelComposeProject), service: l.Get(discover.LabelComposeService),
		state: in.State.Status, health: in.State.HealthStatus(),
		exitCode: in.State.ExitCode, oomKilled: in.State.OOMKilled,
		restartCount: in.RestartCount, restartBase: e.restartBase,
		created: in.Created, startedAt: in.State.StartedAt, finishedAt: in.State.FinishedAt, oomAt: e.oomAt,
	}
	if v.health == "unhealthy" || v.health == "starting" {
		v.healthOutput = in.State.HealthOutput()
	}
	return v
}

// containerItem is the inventory item of one identity's containers (es
// sorted by name). It holds only what stays put while nothing is
// deployed, so restarts, crash loops and a recreate of the same image keep
// the inventory hash.
func containerItem(ident string, es []*ctrEntry) agentproto.InventoryItem {
	first := es[0].in
	l := first.Config.Labels
	ci := &agentproto.ContainerItem{
		Runtime: agentproto.RuntimeDocker,
		Image:   discover.CleanImageRef(first.Config.Image),
		Project: l.Get(discover.LabelComposeProject),
		Service: l.Get(discover.LabelComposeService),
	}
	state := agentproto.ContainerStateStopped
	for _, e := range es {
		if e.in.State.Running { // running, paused or restarting
			state = agentproto.ContainerStateRunning
		}
		if ci.Watch == "" {
			switch w := strings.ToLower(strings.TrimSpace(e.in.Config.Labels.Get(discover.LabelUptightWatch))); w {
			case "true", "false":
				ci.Watch = w
			}
		}
		if len(ci.Replicas) < agentproto.MaxContainerReplicas {
			ci.Replicas = append(ci.Replicas, agentproto.ContainerReplica{
				Name: truncateUTF8(e.in.ContainerName(), agentproto.MaxContainerField), RestartPolicy: e.in.RestartPolicy()})
		}
	}
	desc := ci.Image
	if len(es) > 1 {
		desc = fmt.Sprintf("%s · %d containers", ci.Image, len(es))
	}
	return agentproto.InventoryItem{
		Kind: agentproto.ContainerKind, Identity: ident, Display: ident, State: state,
		Description: truncateUTF8(desc, agentproto.MaxContainerField), Container: ci,
	}
}

// failErr records an unreachable engine.
func (w *containerWatch) failErr(now time.Time, err error) {
	w.fail(now, fmt.Sprintf("docker daemon unreachable at %s: %s", w.socket, discover.DescribeEngineError(err)))
}

// fail records why the engine cannot be used now, keeping every
// container it knows.
func (w *containerWatch) fail(now time.Time, msg string) {
	w.noteProblem(msg)
	if w.client != nil {
		w.client.Close() // a fresh connection next pass
	}
	w.publish(func(s *containerSnapshot) {
		if s.daemonErr == "" {
			s.errSince = now
		}
		s.daemonErr = msg
	})
}

// noteProblem logs an engine problem when it changes.
func (w *containerWatch) noteProblem(msg string) {
	if msg != w.logged {
		slog.Warn("containers: "+msg, "socket", w.socket)
		w.logged = msg
	}
}

// Inventory is the runtime item (once a socket qualified, or always with
// containers.enabled: true) and the container items. With
// containers.enabled: false it is the runtime item alone, disabled, when
// the host has a qualifying socket: central then retires the host's
// container checks instead of keeping them silent.
func (w *containerWatch) Inventory() []agentproto.InventoryItem {
	if !w.active() {
		if !w.supported || !w.snapshot().found {
			return nil
		}
		return []agentproto.InventoryItem{{
			Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker, Display: "Docker",
			State: agentproto.ContainerStateDisabled, Description: "Docker Engine (containers.enabled: false)",
			Container: &agentproto.ContainerItem{Runtime: agentproto.RuntimeDocker, Socket: w.socket},
		}}
	}
	s := w.snapshot()
	if !s.started || (!s.found && w.mode != ContainersOn) {
		return nil
	}
	state := agentproto.ContainerStateStopped
	if s.found && s.daemonErr == "" && !s.passAt.IsZero() {
		state = agentproto.ContainerStateRunning
	}
	desc := "Docker Engine"
	if s.version != "" {
		desc += " " + s.version
	}
	out := []agentproto.InventoryItem{{
		Kind: agentproto.ContainerRuntimeKind, Identity: agentproto.RuntimeDocker, Display: "Docker",
		State: state, Description: desc,
		Container: &agentproto.ContainerItem{Runtime: agentproto.RuntimeDocker, Version: s.version,
			APIVersion: s.api, Socket: w.socket},
	}}
	return append(out, s.items...)
}

// Contribute sends the builtin counts of the last full listing.
func (w *containerWatch) Contribute(req *agentproto.PushRequest) {
	s := w.snapshot()
	if len(s.builtin) == 0 {
		return
	}
	if req.BuiltinCounts == nil {
		req.BuiltinCounts = make(map[string]int, len(s.builtin))
	}
	maps.Copy(req.BuiltinCounts, s.builtin)
}

// Accept logs, once until it changes, that central does not take
// container items: they are dropped until central is upgraded.
func (w *containerWatch) Accept(resp agentproto.PushResponse) {
	has := agentproto.HasCapability(resp.Capabilities, agentproto.CapContainers)
	w.capMu.Lock()
	defer w.capMu.Unlock()
	if has {
		w.capWarned = false
		return
	}
	if w.capWarned || !w.active() || len(w.Inventory()) == 0 {
		return
	}
	w.capWarned = true
	slog.Warn("central does not accept containers yet; upgrade central to watch this host's containers")
}

// Checker builds the container and container-runtime checkers.
func (w *containerWatch) Checker(spec agentproto.CheckSpec) (check.Checker, bool) {
	switch spec.Kind {
	case agentproto.ContainerKind:
		return containerChecker(w, spec), true
	case agentproto.ContainerRuntimeKind:
		return runtimeChecker(w, spec), true
	}
	return nil, false
}

// Summary is the Runtimes: line of uptight-agent test.
func (w *containerWatch) Summary() []string {
	s := w.snapshot()
	switch {
	case !w.supported:
		return []string{"Runtimes: none (containers are watched on Linux only)"}
	case w.mode == ContainersOff:
		return []string{"Runtimes: none (containers.enabled: false)"}
	case !s.found:
		why := s.socketErr
		if why == "" {
			why = "no Docker socket"
		}
		return []string{"Runtimes: none (" + why + ")"}
	case s.daemonErr != "":
		return []string{"Runtimes: " + s.daemonErr}
	}
	n := 0
	for _, it := range s.items {
		if it.Kind == agentproto.ContainerKind {
			n++
		}
	}
	line := fmt.Sprintf("Runtimes: docker %s (API %s) at %s · %d containers, %d running · %d items",
		s.version, s.api, w.socket, s.total, s.running, n)
	if len(s.builtin) > 0 {
		var parts []string
		for _, k := range slices.Sorted(maps.Keys(s.builtin)) {
			parts = append(parts, fmt.Sprintf("%s %d", strings.TrimPrefix(k, agentproto.ContainerKind+":"), s.builtin[k]))
		}
		line += " · not inventoried: " + strings.Join(parts, ", ")
	}
	return []string{line}
}

// stale reports whether the last listing is too old to trust.
func (s containerSnapshot) stale(now time.Time) bool {
	return now.Sub(s.passAt) > containersStaleLoops*containersEvery
}
