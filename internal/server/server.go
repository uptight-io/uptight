package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/check/factory"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/ha"
	"uptight.io/uptight/internal/scheduler"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

const (
	configCheck      = "uptight-config"
	maintainInterval = 10 * time.Minute
	shutdownTimeout  = 10 * time.Second
	defaultPoll      = 60 * time.Second
	defaultSweep     = 5 * time.Second
	// orphanEvery is how many sweep ticks pass between orphan passes (about
	// 60s at the default sweep interval).
	orphanEvery = 12
	// reasonConfigRemoved is the resolve reason of a check removed from config.
	reasonConfigRemoved = "check removed from config"
	// reasonUIDeleted is the resolve reason of a UI check that was deleted.
	reasonUIDeleted = "check deleted in UI"
	// fetchFailLimit is how many consecutive config fetch failures it takes
	// to report uptight-config down; earlier failures are only logged.
	fetchFailLimit = 3
)

// syntheticCheck is the reserved check that reports config load failures.
var syntheticCheck = config.Check{Name: configCheck, Type: "internal", Env: "uptight", Severity: "critical"}

// Server is the long-running Uptight process.
type Server struct {
	// DispatchInterval is how often the outbox is delivered; 0 means 2s.
	DispatchInterval time.Duration
	// SweepInterval is how often silent agents are swept and held
	// notifications of ended mutes released; 0 means 5s.
	SweepInterval time.Duration
	// MinWindow is the shortest deploy maintenance window (and the least
	// time a PATCH may leave); 0 means 1m.
	MinWindow time.Duration
	// ReminderInterval is how often reminders are enqueued; 0 means the
	// Dispatcher default (60s).
	ReminderInterval time.Duration
	// EscalationInterval is how often escalation chains are advanced; 0
	// means the Dispatcher default (10s).
	EscalationInterval time.Duration
	// LeaseTTL and RenewInterval override ha.lease_ttl and ha.renew_every; 0
	// means server.yaml, then 10s and 2s.
	LeaseTTL, RenewInterval time.Duration
	// DeadmanInterval overrides deadman.interval; 0 means server.yaml.
	DeadmanInterval time.Duration
	// DigestInterval overrides how often the leader checks whether the daily
	// digest is due; 0 means 15s. DigestGrace overrides how late after the
	// scheduled time a missed slot still fires; 0 means 1h.
	DigestInterval, DigestGrace time.Duration
	// Version is reported in cluster_nodes, /api/v1/cluster and the dead-man
	// User-Agent; "" means "dev".
	Version string
	// SkipLeaseRelease (tests only) makes Run return without releasing the
	// lease, as after a crash.
	SkipLeaseRelease bool
	// VulnTick is how often the leader checks which vulnerability feeds are
	// due; 0 means 1m.
	VulnTick time.Duration
	// VulnEvalInterval is how often the leader evaluates the vulnerability
	// alerts and counts; 0 means 5m.
	VulnEvalInterval time.Duration

	sc *config.ServerConfig
	// signinOnce builds signinState, the local sign-in state, on first use.
	signinOnce  sync.Once
	signinState *signin
	st          *store.Store
	src         configsrc.Source
	client      *http.Client
	engine      *Engine
	sched       *scheduler.Scheduler
	rt          atomic.Pointer[Runtime]
	manager     *agents.Manager
	// vulns is the vulnerability service; nil when vulnerabilities are
	// disabled or no feed URL is set.
	vulns *vulnService
	// vulnChecks is the set of live vulnerability alert checks, the
	// engine's third check source; nil (empty) until loaded.
	vulnChecks atomic.Pointer[vulnCheckSet]
	// sourceChecks is the set of live host data source checks, the
	// engine's fourth check source; sources is the leader's state behind
	// it (see sources.go).
	sourceChecks atomic.Pointer[sourceCheckSet]
	sources      sourceState
	// hostLimit is the host limit state the leader last logged.
	hostLimit hostLimitLog

	// mutes is the set of active mutes, reloaded on mute create and end.
	mutes atomic.Pointer[MuteSet]
	// windows is the set of active DB maintenance windows, reloaded with
	// the mutes.
	windows atomic.Pointer[WindowSet]
	// mutesStale is set when a reload failed, so the next sweep tick retries.
	mutesStale atomic.Bool
	// mutesMu serialises reloadMutes.
	mutesMu sync.Mutex
	// live caches liveChecks for one (Runtime, Registry) pair.
	live atomic.Pointer[liveChecksCache]

	// fetchMu serialises config fetches and is held for a whole reload, so a
	// second fetch cannot rewrite the checkout while the first one loads it.
	// Lock order is always fetchMu, then applyMu.
	fetchMu sync.Mutex
	// applyMu serialises every apply: Apply, the apply half of a reload, and
	// UI writes (which never take fetchMu).
	applyMu sync.Mutex
	// configDown means uptight-config may be down, so the next good fetch
	// re-applies even an unchanged revision and reports it up. Guarded by applyMu.
	configDown bool
	// fetchFailures counts consecutive config fetch failures. Guarded by applyMu.
	fetchFailures int
	// agentsLoaded is set once manager.Load has succeeded. Guarded by applyMu.
	agentsLoaded bool
	// lastFetchError is the error of the last fetch, "" once one succeeds.
	// Guarded by applyMu.
	lastFetchError string
	// lastRejected is the last rejected revision, "" after an apply, so a
	// poll or startup that rejects it again is not recorded twice. Guarded
	// by applyMu.
	lastRejected string
	// warnings are the validation warnings of the live config. Guarded by
	// applyMu. The edition warning is not among them: it depends on the
	// license, which can change at runtime, so the status view adds it when
	// read.
	warnings []string
	// escLogged is the escalations feature as last logged (escOn, escOff,
	// or 0 before any), so the sweep logs a runtime license change once.
	escLogged atomic.Int32
	// status is the outcome of the last reload, read without a lock.
	status atomic.Pointer[configStatus]
	// applyHook, when set (tests only), runs first in applyUI; a non-nil
	// error is returned at once.
	applyHook func() error
	// revertHook, when set (tests only), is called by the config handlers in
	// place of RevertUIObject; a non-nil error counts as a failed revert.
	// It is read under applyMu.
	revertHook func() error
	// loadUIHook, when set (tests only), runs first in loadUI; a non-nil
	// error is returned as a failure to read the UI objects. It is read
	// under applyMu.
	loadUIHook func() error
	// enrollWarn rate-limits the rejected-enrollment warning per remote host.
	enrollWarn *logLimiter

	// elector is set by Run; nil means a server that never runs (tests),
	// whose writes are unfenced.
	elector atomic.Pointer[ha.Elector]
	// ready is set once a promotion has finished, cleared on demotion.
	ready atomic.Bool
	// leading is set while this node promotes or leads; every config side
	// effect checks it. Guarded by applyMu.
	leading bool
	// ewg tracks the elector loop.
	ewg sync.WaitGroup
	// leadMu serialises promote and demote. Lock order is leadMu, fetchMu,
	// applyMu.
	leadMu sync.Mutex
	// lcancel stops the leader loops of the current term, which run on lwg.
	// Both are nil without a term and guarded by leadMu.
	lcancel context.CancelFunc
	lwg     *sync.WaitGroup

	// standby is the outcome of this node's last dry run as a follower; nil
	// before the first one.
	standby atomic.Pointer[standbyStatus]
	// standbyMu guards standbyCancel, the cancel func of the dry run in
	// progress (nil when none).
	standbyMu     sync.Mutex
	standbyCancel context.CancelFunc

	// deadman is the outcome of this node's dead-man heartbeats; nil before
	// the first one.
	deadman atomic.Pointer[deadmanStatus]

	// history caches the per-service histories of status pages.
	history historyCache

	// pkgItems wakes packageItemsLoop (packagesapi.go).
	pkgItems packageItemsSync

	// probeLocs returns a run_from check's locations (the Manager's
	// ProbeLocations); a field so tests can fake the location set.
	probeLocs func(name string) (agents.LocationSet, bool, bool)
}

// ReloadResult is the outcome of a config reload.
type ReloadResult struct {
	Revision  string   `json:"revision"`
	Applied   bool     `json:"applied"`
	Problems  []string `json:"problems,omitempty"`
	Unchanged bool     `json:"unchanged,omitempty"`
}

// New returns a Server. Nothing runs until Run (or Apply).
func New(sc *config.ServerConfig, st *store.Store, src configsrc.Source) *Server {
	s := &Server{sc: sc, st: st, src: src, client: &http.Client{Timeout: 30 * time.Second},
		enrollWarn: newLogLimiter(time.Minute)}
	// A closure, so an in-package test can replace s.manager before Run.
	reg := func() *agents.Registry { return s.manager.Registry() }
	s.engine = NewEngine(st, s.runtime, reg, strings.TrimRight(sc.PublicURL, "/"))
	s.engine.muted = s.muted
	s.engine.fence = s.leaderFence
	s.manager = agents.NewManager(st, s.rawConfig, sc.Agents, s.engine, time.Now)
	// Closures over s.manager and s.probeLocs, so in-package tests can
	// replace either.
	s.probeLocs = func(n string) (agents.LocationSet, bool, bool) { return s.manager.ProbeLocations(n) }
	s.engine.locs = func(n string) (agents.LocationSet, bool, bool) { return s.probeLocs(n) }
	s.engine.silent = func(id string, now time.Time) bool { return s.manager.AgentSilent(id, now) }
	s.engine.pushInterval = func() time.Duration { return s.manager.PushInterval() }
	s.engine.central = func(n string) (liveCheck, bool) {
		if vc, ok := s.vulnChecks.Load().Get(n); ok {
			return liveCheck{check: vc.Check, settings: vc.Settings, id: vc.ID}, true
		}
		sc, ok := s.sourceChecks.Load().Get(n)
		return liveCheck{check: sc.Check, settings: sc.Settings, id: sc.ID}, ok
	}
	s.engine.agentTags = s.manager.AgentTags
	s.engine.serviceGroup = s.serviceGroupSpec
	s.sched = scheduler.New(func(name string, r check.Result) {
		s.engine.HandleResult(context.Background(), name, r)
	}, sc.Concurrency)
	s.initVulns()
	return s
}

func (s *Server) runtime() *Runtime { return s.rt.Load() }

// rawConfig returns the raw config of the live runtime, or nil.
func (s *Server) rawConfig() *config.Config {
	if rt := s.runtime(); rt != nil {
		return rt.Config
	}
	return nil
}

func (s *Server) retention() store.Retention {
	return store.Retention{Raw: s.sc.Retention.Raw.Duration, Hourly: s.sc.Retention.Hourly.Duration}
}

// Apply makes cfg (raw, already validated) the live config. On error the
// previous runtime stays live.
func (s *Server) Apply(ctx context.Context, cfg *config.Config, revision string) error {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.apply(ctx, cfg, revision, cfg, &config.Config{})
}

// apply makes cfg, the raw merge of git and ui, the live config. It returns
// errNotLeading, changing nothing, unless this node may apply. The caller
// holds applyMu.
func (s *Server) apply(ctx context.Context, cfg *config.Config, revision string, git, ui *config.Config) error {
	if !s.mayApply() {
		return errNotLeading
	}
	res, err := secrets.NewResolver(s.sc.SecretsFile)
	if err != nil {
		return err
	}
	icfg, values, err := config.InterpolateCentral(cfg, res)
	if err != nil {
		return err
	}
	if g := s.sc.Config.Git; g != nil {
		if u, err := url.Parse(g.URL); err == nil && u.User != nil {
			if pw, ok := u.User.Password(); ok {
				values = append(values, pw)
			}
		}
	}
	values = append(values, channelLiterals(cfg.Channels)...)
	values = append(values, config.BasicAuthScrubValues(icfg.Checks)...)
	if u := s.sc.Deadman.URL; u != "" {
		values = append(values, u)
	}
	scrub := secrets.NewScrubber(values)

	rt := &Runtime{
		Config:              cfg,
		GitConfig:           git,
		UIConfig:            ui,
		Checks:              map[string]config.Check{configCheck: syntheticCheck},
		Settings:            map[string]config.Settings{configCheck: {FailThreshold: 1, RecoveryThreshold: 1}},
		Services:            agents.CompileServices(cfg.Services),
		Scrubber:            scrub,
		Revision:            revision,
		Maintenance:         cfg.Maintenance,
		MaintenanceAnnounce: slices.Clone(cfg.MaintenanceAnnounce),
		Fingerprints:        map[string]string{},
		Sources:             make(map[string]config.Source, len(icfg.Sources)),
	}
	for _, src := range icfg.Sources {
		rt.Sources[src.Name] = src
	}
	spec, err := json.Marshal(syntheticCheck)
	if err != nil {
		return err
	}
	rows := []store.CheckRow{{Name: configCheck, Type: syntheticCheck.Type, Env: syntheticCheck.Env,
		Severity: syntheticCheck.Severity, Spec: spec}}
	var jobs []scheduler.Job
	for i, raw := range cfg.Checks {
		if raw.Name == configCheck {
			continue
		}
		ic := icfg.Checks[i]
		set := config.Effective(icfg.Defaults, ic)
		spec, err := json.Marshal(raw)
		if err != nil {
			return fmt.Errorf("check %q: %w", raw.Name, err)
		}
		rt.Checks[raw.Name] = raw
		rt.Settings[raw.Name] = set
		rt.Fingerprints[raw.Name] = checkFingerprint(spec, set)
		owner := "git"
		if raw.File == config.UIFile {
			owner = "ui"
		}
		rows = append(rows, store.CheckRow{Name: raw.Name, Type: raw.Type, Env: raw.Env, Severity: raw.Severity,
			Owner: owner, Spec: spec})
		if raw.AgentsOnly() {
			// It runs only on its agents: central never interpolates it,
			// so it gets no checker and no scheduler job.
			continue
		}
		checker, err := factory.Build(ic, set, factory.Options{Scrubber: scrub, PingPrivileged: s.sc.PingPrivileged})
		if err != nil {
			return fmt.Errorf("check %q: %w", raw.Name, err)
		}
		version, err := jobVersion(ic, set)
		if err != nil {
			return fmt.Errorf("check %q: %w", raw.Name, err)
		}
		jobs = append(jobs, scheduler.Job{Name: raw.Name, Interval: set.Interval,
			RetryInterval: set.RetryInterval, Timeout: set.Timeout,
			Checker: checker, Version: version})
	}

	rt.Senders, err = alert.BuildSenders(icfg.Channels, s.client, s.sc.PublicURL)
	if err != nil {
		return err
	}
	channels := make([]string, 0, len(cfg.Channels))
	for _, ch := range cfg.Channels {
		channels = append(channels, ch.Name)
	}
	rt.Router = alert.NewRouter(cfg.AlertRules, channels)
	rt.ChannelSet = make(map[string]bool, len(channels))
	for _, ch := range channels {
		rt.ChannelSet[ch] = true
	}
	rt.Escalations = make(map[string]config.Escalation, len(cfg.Escalations))
	for _, e := range cfg.Escalations {
		rt.Escalations[e.Name] = e
	}
	rt.OnCall = make(map[string]config.OnCall, len(cfg.OnCall))
	for _, r := range cfg.OnCall {
		rt.OnCall[r.Name] = r
	}

	now := time.Now()
	synced, err := s.st.SyncChecks(ctx, rows, now)
	if err != nil {
		return err
	}
	rt.CheckIDs = synced.IDs
	// The caller holds applyMu, so the live runtime is the one this apply
	// replaces.
	prevThresholds := s.snapshotOpenThresholds(s.runtime())
	rt.ChangedAt = carryChanges(s.runtime(), rt.Fingerprints, now)

	old := s.rt.Swap(rt)
	// Update waits for in-flight runs of removed jobs, and HandleResult drops
	// results for checks missing from rt, so retired checks can't step after this.
	s.sched.Update(jobs)
	// Agent checks follow the new config before resolveRetired, which skips
	// every name the Manager owns.
	actx := context.WithoutCancel(ctx)
	bctx, flushQuiet := s.engine.WithResolveBatch(actx, alert.QuietCauseConfig, "", now)
	defer func() {
		if err := flushQuiet(); err != nil {
			slog.Error("flush quiet resolve notifications", "cause", alert.QuietCauseConfig, "error", err)
		}
	}()
	if !s.agentsLoaded {
		if err := s.manager.Load(bctx); err != nil {
			slog.Error("load agents", "error", err)
			return nil
		}
		s.agentsLoaded = true
	} else if err := s.manager.RecomputeAll(bctx); err != nil {
		slog.Error("recompute agents", "error", err)
	}
	// Sync live alert rules onto open incidents and active alert groups before
	// resolving retired checks so any retired/silenced flapping groups suppress
	// stale recovery notices.
	s.syncOpenIncidentRoutes(bctx, rt, now)
	s.resolveRetired(bctx, rt, old, synced.Retired, now)
	s.sourcesApplied(bctx, rt, old, now)
	s.resolveRelaxedThresholds(bctx, rt, prevThresholds, now)
	slog.Info("config applied", "revision", revision, "checks", len(jobs))
	return nil
}

// syncOpenIncidentRoutes refreshes open incidents and unresolved flapping/storm
// alert groups from the live routing rules in rt, stopping any escalation
// chains no longer matched.
func (s *Server) syncOpenIncidentRoutes(ctx context.Context, rt *Runtime, now time.Time) {
	if rt == nil {
		return
	}
	incs, err := s.st.OpenIncidents(ctx)
	if err != nil {
		slog.Error("load open incidents for route sync", "error", err)
		return
	}
	flaps, err := s.st.OpenFlapGroups(ctx)
	if err != nil {
		slog.Error("load open flapping groups for route sync", "error", err)
		return
	}
	if len(incs) == 0 && len(flaps) == 0 {
		return
	}
	checkConfig := func(name string) (config.Check, bool) {
		if lc, ok := s.engine.lookup(rt, name); ok {
			return lc.check, true
		}
		return s.engine.storedCheck(ctx, rt, name)
	}
	var updates []store.IncidentRouteUpdate
	for _, inc := range incs {
		c, ok := checkConfig(inc.Check)
		if !ok {
			continue
		}
		r := rt.RouteCheck(c, inc.Level)
		updates = append(updates, store.IncidentRouteUpdate{
			ID: inc.ID, Level: inc.Level, Channels: r.Channels,
			RemindEvery: r.RemindEvery, Escalations: r.Escalations,
		})
	}
	var flapUpdates []store.FlapGroupTarget
	for _, g := range flaps {
		c, ok := checkConfig(g.Check)
		if !ok {
			continue
		}
		r := rt.RouteCheck(c, g.Level)
		flapUpdates = append(flapUpdates, store.FlapGroupTarget{
			ID: g.ID, Check: g.Check, Level: g.Level, Channels: r.Channels,
		})
	}
	fence, ok := s.leaderFence()
	if !ok {
		return
	}
	if err := s.st.SyncIncidentRoutes(ctx, updates, flapUpdates, now, fence); err != nil && !errors.Is(err, store.ErrNotLeader) {
		slog.Error("sync open incident routes", "error", err)
	}
	specs := s.groupingServiceSpecs(rt)
	if len(specs) > 0 {
		if err := s.st.SyncServiceGroups(ctx, specs, fence); err != nil && !errors.Is(err, store.ErrNotLeader) {
			slog.Error("sync open service groups", "error", err)
		}
	}
}

func buildServiceGroupSpec(svc config.Service, total int) store.ServiceGroupSpec {
	return store.ServiceGroupSpec{
		Name:            svc.Name,
		Display:         svc.Display,
		Total:           max(total, 1),
		MinUp:           svc.MinUp,
		CriticalMembers: slices.Clone(svc.CriticalMembers),
	}
}

func (s *Server) groupingServiceSpecs(rt *Runtime) map[string]store.ServiceGroupSpec {
	if rt == nil || rt.Config == nil || len(rt.Config.Services) == 0 {
		return nil
	}
	counts := map[string]int{}
	for _, lc := range s.liveChecks() {
		for _, svc := range lc.Services {
			counts[svc]++
		}
	}
	out := map[string]store.ServiceGroupSpec{}
	for _, svc := range rt.Config.Services {
		if !svc.GroupAlerts {
			continue
		}
		out[svc.Name] = buildServiceGroupSpec(svc, counts[svc.Name])
	}
	return out
}

func (s *Server) serviceGroupSpec(c config.Check) *store.ServiceGroupSpec {
	rt := s.runtime()
	if rt == nil || rt.Services == nil {
		return nil
	}
	svc, ok := rt.Services.GroupingService(c)
	if !ok {
		return nil
	}
	total := 0
	for _, lc := range s.liveChecks() {
		if slices.Contains(lc.Services, svc.Name) {
			total++
		}
	}
	spec := buildServiceGroupSpec(svc, total)
	return &spec
}

// resolveRetired resolves the incidents of checks that are not in rt: every
// newly retired name, then the orphans (see resolveOrphans). Agent checks are
// skipped among the retired names: only the Manager retires them. The runtime
// is already swapped, so the resolves run under a context that ignores
// cancellation: a shutdown mid-apply must not leave an incident open.
func (s *Server) resolveRetired(ctx context.Context, rt, old *Runtime, retired []string, now time.Time) {
	ctx = context.WithoutCancel(ctx)
	var names []string
	for _, name := range retired {
		if !s.manager.Owns(name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		var oldCheck *config.Check
		reason := reasonConfigRemoved
		if old != nil {
			if c, ok := old.Checks[name]; ok {
				oldCheck = &c
				if c.File == config.UIFile {
					reason = reasonUIDeleted
				}
			}
		}
		if err := s.engine.Resolve(ctx, name, reason, now, oldCheck); err != nil {
			slog.Error("resolve retired check", "check", name, "error", err)
		}
	}
	s.resolveOrphans(ctx, rt, now)
}

// resolveOrphans resolves every open incident whose check is neither in rt
// nor live in the agent Registry: a check whose resolve failed when it was
// retired, by a config apply or by the Manager. It is the only retry path for
// those resolves, so it also runs periodically from sweepLoop. It does
// nothing until the Manager is loaded, since the Registry is empty before.
func (s *Server) resolveOrphans(ctx context.Context, rt *Runtime, now time.Time) {
	if rt == nil || !s.manager.Ready() {
		return
	}
	ctx = context.WithoutCancel(ctx)
	bctx, flush := s.engine.WithResolveBatch(ctx, alert.QuietCauseConfig, "", now)
	defer func() {
		if err := flush(); err != nil {
			slog.Error("flush quiet resolve notifications", "cause", alert.QuietCauseConfig, "error", err)
		}
	}()
	names := s.engine.OpenChecks()
	slices.Sort(names)
	for _, name := range names {
		if _, ok := rt.Checks[name]; ok {
			continue
		}
		if _, live := s.manager.Registry().Get(name); live {
			continue
		}
		if _, live := s.vulnChecks.Load().Get(name); live {
			continue
		}
		if _, live := s.sourceChecks.Load().Get(name); live {
			continue
		}
		if vulnCheckOf(name) && s.vulns != nil && !s.vulns.checksLoaded.Load() {
			continue // the vulnerability checks are not loaded yet
		}
		reason := reasonConfigRemoved
		if s.manager.Owns(name) {
			reason = agents.ReasonRemoved
		}
		if err := s.engine.Resolve(bctx, name, reason, now, nil); err != nil {
			slog.Error("resolve orphaned check", "check", name, "error", err)
		}
	}
}

// jobVersion is the hex sha256 of the interpolated check plus its settings,
// intermittent detection left out of both.
func jobVersion(c config.Check, set config.Settings) (string, error) {
	// Intermittent detection is evaluated on the leader, not by the job:
	// editing it never restarts the check (Judgment call l).
	c.Intermittent = nil
	set.Intermittent = config.Intermittent{}
	b, err := json.Marshal(struct {
		Check    config.Check
		Settings config.Settings
	}{c, set})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func shortRev(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}
	return rev
}

// Reload fetches the config source and applies it if it changed (or force).
// A failure to read the UI objects is only logged (see reload).
func (s *Server) Reload(ctx context.Context, force bool) ReloadResult {
	res, _ := s.reload(ctx, force)
	return res
}

// reload is Reload, returning a failure to read the UI objects as err: the
// revision is then neither applied nor rejected, and the next poll retries
// it. applyMu is not held across the fetch, so a slow fetch never delays a
// UI write; fetchMu keeps a second fetch out until this reload is done.
// Unless this node may apply, before or after the fetch, it returns
// store.ErrNotLeader and changes nothing; it does not fetch when it already
// may not apply.
func (s *Server) reload(ctx context.Context, force bool) (ReloadResult, error) {
	s.fetchMu.Lock()
	defer s.fetchMu.Unlock()
	s.applyMu.Lock()
	ok := s.mayApply()
	s.applyMu.Unlock()
	if !ok {
		return ReloadResult{}, store.ErrNotLeader
	}
	dir, rev, err := s.src.Fetch(ctx)
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if !s.mayApply() {
		return ReloadResult{}, store.ErrNotLeader
	}
	res, _, err := s.reloadFetched(ctx, dir, rev, err, force)
	return res, err
}

// userinfoRE matches the scheme and userinfo of a URL with credentials.
var userinfoRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/\s]*@`)

// stripUserinfo removes the userinfo of every URL in s, so
// scheme://user:pass@host becomes scheme://host.
func stripUserinfo(s string) string {
	return userinfoRE.ReplaceAllString(s, "$1")
}

// reloadFetched applies a fetched revision; fetchErr is the fetch's error.
// When nothing was applied it also returns the uptight-config message
// describing why. err is a failure to read the UI objects: it is logged, and
// nothing else changes, the published status included. Unless this node may
// apply it does nothing at all and returns an empty result. The caller holds
// fetchMu and applyMu.
func (s *Server) reloadFetched(ctx context.Context, dir, rev string, fetchErr error, force bool) (res ReloadResult, msg string, err error) {
	if !s.mayApply() {
		return ReloadResult{}, "", nil
	}
	defer func() {
		if err != nil {
			return
		}
		s.status.Store(&configStatus{LastReload: res, At: time.Now(), Trigger: triggerFrom(ctx),
			FetchFailures: s.fetchFailures, LastFetchError: s.lastFetchError, Warnings: s.warnings})
	}()
	if fetchErr != nil {
		s.fetchFailures++
		s.lastFetchError = stripUserinfo(fetchErr.Error())
		if rt := s.runtime(); rt != nil && rt.Scrubber != nil {
			s.lastFetchError = rt.Scrubber.Scrub(s.lastFetchError)
		}
		msg = "config fetch failed: " + s.lastFetchError
		slog.Error("config fetch failed", "error", s.lastFetchError, "consecutive", s.fetchFailures)
		if s.fetchFailures >= fetchFailLimit {
			s.reportConfig(check.StatusDown, msg)
		}
		return ReloadResult{Problems: []string{msg}}, msg, nil
	}
	s.fetchFailures = 0
	s.lastFetchError = ""
	// A down uptight-config with an unchanged revision means the last fetch
	// failed; re-apply so it recovers.
	if live := s.runtime(); live != nil && rev == live.Revision && !force && !s.configDown {
		return ReloadResult{Revision: rev, Unchanged: true}, "", nil
	}

	problems, warnings, err := s.load(ctx, dir, rev)
	if err != nil {
		slog.Error("config load failed; retrying on the next poll", "revision", rev, "error", err)
		return ReloadResult{Revision: rev}, "", err
	}
	now := time.Now()
	if len(problems) > 0 {
		// A poll or startup rejecting the same revision again records nothing.
		if rev != s.lastRejected || triggerFrom(ctx) == "api" {
			s.recordReload(ctx, rev, false, problems, now)
			s.lastRejected = rev
		}
		msg = fmt.Sprintf("config %s rejected: %s", shortRev(rev), problems[0])
		if len(problems) > 1 {
			msg += fmt.Sprintf(" (+%d more)", len(problems)-1)
		}
		slog.Error("config rejected", "revision", rev, "problems", problems)
		s.reportConfig(check.StatusDown, msg)
		return ReloadResult{Revision: rev, Problems: problems}, msg, nil
	}
	s.lastRejected = ""
	s.warnings = warnings
	s.recordReload(ctx, rev, true, nil, now)
	s.reportConfig(check.StatusUp, fmt.Sprintf("config %s applied", shortRev(rev)))
	return ReloadResult{Revision: rev, Applied: true}, "", nil
}

// recordReload records a revision attempt and its config.reload audit row,
// whose actor comes from ctx. Errors are only logged.
func (s *Server) recordReload(ctx context.Context, rev string, applied bool, problems []string, at time.Time) {
	if err := s.st.RecordRevision(ctx, rev, applied, problems, at); err != nil {
		slog.Error("record config revision", "revision", rev, "error", err)
	}
	if problems == nil {
		problems = []string{}
	}
	detail, err := json.Marshal(map[string]any{"applied": applied, "problems": problems})
	if err == nil {
		e := store.AuditEntry{At: at, Actor: actorFrom(ctx), Action: "config.reload", TargetKind: "config",
			Target: rev, Detail: detail, Auth: authz.KindSystem}
		if p, ok := authz.From(ctx); ok {
			e.ActorUserID, e.Auth = p.UserID, p.Auth()
		}
		err = s.st.RecordAudit(ctx, e)
	}
	if err != nil {
		slog.Error("record config reload audit", "revision", rev, "error", err)
	}
}

// load reads the git config in dir, merges it with the UI set, validates the
// result and applies it. It returns the problems and the warnings, or as err
// a failure to read the UI objects, which is not a problem of the revision.
// After a successful apply it retires the UI objects git now defines.
func (s *Server) load(ctx context.Context, dir, rev string) (problems, warnings []string, err error) {
	git, err := config.LoadDir(dir)
	if err != nil {
		return []string{err.Error()}, nil, nil
	}
	ui, problems, err := s.loadUI(ctx)
	if err != nil {
		return nil, nil, err
	}
	merged, sup := config.Merge(git, ui)
	vp, warnings, err := s.validate(merged)
	if err != nil {
		return []string{err.Error()}, nil, nil
	}
	for _, w := range warnings {
		slog.Warn("config warning", "revision", rev, "warning", w)
	}
	s.logEditionWarnings(merged, rev)
	if problems = append(problems, vp...); len(problems) > 0 {
		return problems, warnings, nil
	}
	if err := s.apply(ctx, merged, rev, git, ui); errors.Is(err, errNotLeading) {
		// Not a problem of the revision: nothing is recorded.
		return nil, nil, err
	} else if err != nil {
		return []string{err.Error()}, warnings, nil
	}
	s.retireSuperseded(ctx, sup, rev)
	return nil, warnings, nil
}

// reportConfig feeds a uptight-config result when a runtime is live.
func (s *Server) reportConfig(status check.Status, msg string) {
	if s.runtime() == nil {
		return
	}
	s.configDown = status != check.StatusUp
	s.engine.HandleResult(context.Background(), configCheck, check.Result{Status: status, Message: msg, At: time.Now()})
}

// fallback applies the last successfully applied revision after the tip
// could not be applied at startup, and reports why through uptight-config.
func (s *Server) fallback(ctx context.Context, why string) error {
	p, ok := s.src.(configsrc.Pinner)
	if !ok {
		return fmt.Errorf("no valid config: %s", why)
	}
	rev, found, err := s.st.LastAppliedRevision(ctx)
	if err != nil {
		return fmt.Errorf("no valid config: %s; last applied revision: %w", why, err)
	}
	if !found {
		return fmt.Errorf("no valid config: %s; no earlier revision was ever applied", why)
	}
	dir, err := p.Checkout(ctx, rev)
	if err != nil {
		return fmt.Errorf("no valid config: %s; checkout %s: %w", why, shortRev(rev), err)
	}
	problems, warnings, err := s.load(ctx, dir, rev)
	if err != nil {
		return fmt.Errorf("no valid config: %s; last applied revision %s: %w", why, shortRev(rev), err)
	}
	if len(problems) > 0 {
		return fmt.Errorf("no valid config: %s; last applied revision %s: %s", why, shortRev(rev), strings.Join(problems, "; "))
	}
	// The status keeps the rejected tip as the last reload, with the
	// warnings of the revision that is live.
	s.setWarnings(warnings)
	slog.Warn("running last applied config revision", "revision", rev, "reason", why)
	if s.fetchFailures > 0 && s.fetchFailures < fetchFailLimit {
		// A fetch failure at startup counts like any other; re-apply on the
		// next good fetch so a uptight-config left down earlier recovers.
		s.configDown = true
		return nil
	}
	s.reportConfig(check.StatusDown, why)
	return nil
}

// Run migrates the database, takes part in the leader election and serves
// until ctx is done. A node that wins the lease at startup loads the config
// before it serves, and fails as before when it cannot; a node that loses
// follows and loads nothing until it is elected.
func (s *Server) Run(ctx context.Context) error {
	// The version latest agent_upgrades rings resolve to.
	s.manager.SetCentralVersion(s.version())
	bg, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The elector's context.
	ectx, ecancel := context.WithCancel(bg)
	defer ecancel()
	var e *ha.Elector
	e = ha.New(ha.Config{
		Store: s.st, Node: s.nodeID(), Addr: s.sc.HA.AdvertiseURL, TTL: s.leaseTTL(), Renew: s.renewEvery(),
		OnElected: func(f store.Fence) { s.onElected(ectx, e, f) },
		OnDemoted: s.demote,
		OnTick:    s.onTick,
	})
	s.elector.Store(e)

	if len(s.sc.Agents.EnrollmentTokens) == 0 {
		slog.Warn("no agent enrollment tokens configured; agents cannot enroll")
	}
	if err := s.st.Migrate(ctx); err != nil {
		return err
	}
	s.logAuthWarnings(ctx)
	if err := s.st.Maintain(ctx, time.Now(), s.retention()); err != nil {
		return fmt.Errorf("maintain: %w", err)
	}

	// abort undoes a startup that fails after the elector started.
	abort := func(err error) error {
		ecancel()
		s.ewg.Wait()
		s.demote()
		s.releaseLease(e)
		s.sched.Stop()
		return err
	}
	f, won, err := e.TryAcquire(ctx)
	if err != nil {
		return err
	}
	// The elector runs first, so the lease is renewed during a slow load.
	s.ewg.Go(func() { e.Run(ectx) })
	if won {
		if err := s.promote(ctx, f, "startup"); errors.Is(err, errLeadershipLost) {
			s.promotionLost(ctx, e, "lost the leader lease during startup; following", f)
		} else if err != nil {
			return abort(err)
		}
	} else if standbyAllowed() {
		slog.Info("another node leads; following", "node", s.nodeID())
	} else if err := s.waitToLead(ctx, e); err != nil {
		return abort(err)
	}

	ln, err := net.Listen("tcp", s.sc.Listen)
	if err != nil {
		return abort(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() { s.pollLoop(bg) })
	wg.Go(func() { s.packageItemsLoop(bg) })

	// ReadTimeout bounds a slow upload of a 14 MiB agent push body.
	srv := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	slog.Info("uptight server started", "listen", ln.Addr().String(), "node", s.nodeID())

	var runErr error
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		runErr = fmt.Errorf("http server: %w", err)
	}

	// The elector and any callback in progress return first; queued ones
	// are dropped. Then the leader work stops before the lease is given up,
	// so a new leader never overlaps it.
	ecancel()
	s.ewg.Wait()
	s.demote()
	if !s.SkipLeaseRelease {
		s.releaseLease(e)
	}

	sctx, scancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer scancel()
	if err := srv.Shutdown(sctx); err != nil {
		slog.Warn("http shutdown", "error", err)
	}
	done := make(chan struct{})
	go func() {
		cancel()
		wg.Wait()
		s.sched.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-sctx.Done():
		slog.Warn("shutdown timed out")
	}
	slog.Info("uptight server stopped")
	return runErr
}

// ErrSecondNode is Run's error when another node already serves this
// database and this build or license runs one node only.
var ErrSecondNode = errors.New("another Uptight node holds the leader lease on this database; " +
	"running more than one node (high availability) needs the Pro edition")

// waitToLead waits for this node to win the lease when it may not run as a
// standby. A lease left behind by a node that just stopped expires within
// its TTL; one that is still held after twice that belongs to a live node,
// and the error is ErrSecondNode.
func (s *Server) waitToLead(ctx context.Context, e *ha.Elector) error {
	slog.Info("waiting for the leader lease", "node", s.nodeID())
	deadline := time.NewTimer(2*s.leaseTTL() + s.renewEvery())
	defer deadline.Stop()
	tick := time.NewTicker(min(s.renewEvery(), 250*time.Millisecond))
	defer tick.Stop()
	for {
		if _, ok := e.Leader(); ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return ErrSecondNode
		case <-tick.C:
		}
	}
}

// onElected promotes this node after the elector won the lease. When the
// promotion fails, it demotes and gives the lease up, so another node (or
// this one, on a later election) can take over.
func (s *Server) onElected(ctx context.Context, e *ha.Elector, f store.Fence) {
	// A dry run stuck in git would hold fetchMu, which the promotion needs.
	s.cancelStandby()
	err := s.promote(ctx, f, "promotion")
	switch {
	case err == nil:
	case errors.Is(err, errLeadershipLost):
		s.promotionLost(ctx, e, "lost the leader lease during promotion", f)
	default:
		slog.Error("promotion failed; giving up the leader lease", "epoch", f.Epoch, "error", err)
		s.demote()
		s.releaseFence(e, f)
	}
}

// promotionLost handles a promotion that ended in errLeadershipLost: promote
// has demoted, so the node is a follower. Unless Run is stopping, it also
// gives the lease up. Leader() lapses at TTL-Margin while the elector still
// holds the lease, and a later renew can succeed; without the release the
// node would keep the lease, never serve and never be elected again, and no
// other node could take over. Release matches holder and epoch, so it changes
// nothing in the database when the lease really was taken. Only the term of f
// is released: the elector may have demoted and won a newer term while the
// promotion ran, and that term's own onElected promotes it.
func (s *Server) promotionLost(ctx context.Context, e *ha.Elector, msg string, f store.Fence) {
	slog.Warn(msg, "epoch", f.Epoch)
	if ctx.Err() == nil {
		s.releaseFence(e, f)
	}
}

// releaseFence gives up e's lease if it is still the term of f, bounded by
// releaseTimeout.
func (s *Server) releaseFence(e *ha.Elector, f store.Fence) {
	rctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	if err := e.ReleaseFence(rctx, f); err != nil {
		slog.Warn("release leader lease", "error", err)
	}
}

// releaseLease gives up e's lease, if held, bounded by releaseTimeout.
func (s *Server) releaseLease(e *ha.Elector) {
	rctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	if err := e.Release(rctx); err != nil {
		slog.Warn("release leader lease", "error", err)
	}
}

// pollLoop reloads the config on every tick while this node serves. A
// follower instead dry-runs the last applied revision, at once and on every
// tick (see standbyCheck). A node that holds the lease but is still
// promoting does neither.
func (s *Server) pollLoop(ctx context.Context) {
	every := s.sc.Config.Poll.Duration
	if every <= 0 {
		every = defaultPoll
	}
	t := time.NewTicker(every)
	defer t.Stop()
	if !s.serving() {
		s.standbyCheck(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if s.serving() {
				s.Reload(ctx, false)
			} else {
				s.standbyCheck(ctx)
			}
		}
	}
}

func (s *Server) maintainLoop(ctx context.Context) {
	t := time.NewTicker(maintainInterval)
	defer t.Stop()
	// maintainLoop runs once per leadership term: forget the state the last
	// term logged, so the new leader's log says where the host count stands.
	s.hostLimit.swap("")
	s.maintainHostLimit(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.st.Maintain(ctx, time.Now(), s.retention()); err != nil && ctx.Err() == nil {
				slog.Error("maintain", "error", err)
			}
			s.maintainHostLimit(ctx)
		}
	}
}

// maintainHostLimit is checkHostLimit with its error logged.
func (s *Server) maintainHostLimit(ctx context.Context) {
	if err := s.checkHostLimit(ctx, time.Now()); err != nil && ctx.Err() == nil {
		slog.Error("host limit check", "error", err)
	}
}

func (s *Server) sweepLoop(ctx context.Context) {
	every := s.SweepInterval
	if every <= 0 {
		every = defaultSweep
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.manager.Sweep(ctx)
			// After the Manager's sweep, so silent agents are known.
			s.engine.SweepProbes(ctx)
			// Before the reload, so an expired window stops holding in
			// this tick.
			s.expireWindows(ctx, time.Now())
			// Every tick: a mute or window created through another node,
			// or just before a failover, is honoured within one sweep.
			if err := s.reloadMutes(ctx); err != nil && ctx.Err() == nil {
				slog.Error("reload mutes", "error", err)
			}
			s.releaseHeld(ctx, time.Now())
			s.sweepSources(ctx, time.Now())
			if n%orphanEvery == 0 {
				s.resolveOrphans(ctx, s.runtime(), time.Now())
			}
		}
	}
}
