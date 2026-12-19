package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"uptight.io/uptight/internal/agent/discover"
	"uptight.io/uptight/internal/agent/selfupdate"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/scheduler"
	"uptight.io/uptight/internal/secrets"
)

const (
	maxBatchResults          = 5000
	maxBatchBytes      int64 = 4 << 20
	pushSignalAt             = 500
	truncatedBodyBytes       = 512
	bufferMaxAge             = 24 * time.Hour
	bufferMaxBytes     int64 = 50 << 20
	pruneEvery               = time.Minute
	awsRefreshEvery          = time.Hour
	awsRetryEvery            = time.Minute // until the first successful read

	defaultPushInterval      = 15 * time.Second
	defaultObserveInterval   = 10 * time.Second
	defaultDiscoveryInterval = 60 * time.Second
	defaultLongRunning       = 5 * time.Minute
	defaultCheckInterval     = 30 * time.Second
	defaultCheckTimeout      = 10 * time.Second

	// runNowWaitTTL bounds how long a run-now check counts as waiting for
	// its early push.
	runNowWaitTTL = 2 * time.Minute
	// runNowMinPushGap is the least time between the start of a push cycle
	// and a signalled (early) one, so Run now in a loop cannot make the
	// agent push more than about once a second.
	runNowMinPushGap = time.Second

	assignmentFile = "assignment.json"
	passwdFile     = "/etc/passwd"
)

// Deps are the agent's ties to the host, replaceable in tests.
type Deps struct {
	ProcFS        discover.ProcFS
	Runner        discover.Runner
	LookPath      func(string) (string, error)
	MachineIDPath string
	IMDSBase      string
	Now           func() time.Time
	Hostname      func() (string, error)
	// MountInfoPath is the mount table disks are discovered from and
	// checked against. Empty means no disks are discovered and disk checks
	// report "mount table unavailable"; withDefaults leaves it empty.
	MountInfoPath string
	Statfs        func(path string) (FSStats, error)
	IsDir         func(path string) (bool, error) // a stat(2) of a mount point
	// FactsRoot is the filesystem root host facts are read under. Empty means
	// no facts are collected; withDefaults leaves it empty.
	FactsRoot string
	Uname     func() (string, error) // kernel release; withDefaults leaves it nil
	// Interfaces is the ip facts' interface list; withDefaults leaves it nil.
	Interfaces func(want func(name string) bool) ([]NetInterface, error)
	// PingPrivileged decides whether probe pings use raw ICMP. Nil means
	// os.Geteuid() == 0; withDefaults leaves it nil.
	PingPrivileged *bool
	// ResRoot is the filesystem root /proc and /sys are read under for the
	// cpu, memory and io checks. Empty means no host items are inventoried,
	// no samples are taken and host checks report "host measurements not
	// configured"; withDefaults leaves it empty.
	ResRoot string
	// HostClock stamps host samples; nil means Now. withDefaults leaves it
	// nil.
	HostClock func() time.Time
	// Upgrade is where self-upgrade support is detected and the request
	// and status files live. The zero value means unsupported;
	// withDefaults leaves it zero.
	Upgrade UpgradePaths
	// SelfUpdate updates a non-deb install with signed releases
	// (NewSelfUpdater). nil means a non-deb install never upgrades;
	// withDefaults leaves it nil. The caller runs its Boot before New.
	SelfUpdate *selfupdate.Updater
	// PackagesRoot is the filesystem root installed packages are read
	// under (packages.go). Empty means no packages are collected and no
	// packages_hash is sent; withDefaults leaves it empty.
	PackagesRoot string
	// Remediation is where remediation support is detected and its
	// request and result files live (remediate.go). The zero value means
	// unsupported; withDefaults leaves it zero.
	Remediation RemediationPaths
	// DockerSocket is the Docker Engine socket containers are watched
	// through (containers.go): /var/run/docker.sock on Linux. Empty means
	// no socket is probed; withDefaults leaves it empty.
	DockerSocket string
	// SocketTrust reports why DockerSocket does not qualify (nil when it
	// does); nil means qualifyDockerSocket: a socket owned by root, group
	// root or docker, not world-writable. Tests replace it.
	SocketTrust func(path string) error
}

// DefaultDeps returns the real host dependencies.
func DefaultDeps() Deps {
	return Deps{
		ProcFS:        discover.ProcFS{Root: "/proc"},
		Runner:        discover.ExecRunner{},
		LookPath:      exec.LookPath,
		MachineIDPath: defaultMachineID,
		IMDSBase:      defaultIMDSBase,
		Now:           time.Now,
		Hostname:      os.Hostname,
		MountInfoPath: defaultMountInfo,
		Statfs:        Statfs,
		IsDir:         statIsDir,
		FactsRoot:     "/",
		Uname:         KernelRelease,
		Interfaces:    HostInterfaces,
		ResRoot:       "/",
		Upgrade:       DefaultUpgradePaths(),
		PackagesRoot:  "/",
		Remediation:   DefaultRemediationPaths(),
		DockerSocket:  defaultDockerSocketPath(),
	}
}

// defaultDockerSocketPath is the socket containers are probed at: Docker's
// on Linux, none elsewhere.
func defaultDockerSocketPath() string {
	if containersPlatform {
		return defaultDockerSocket
	}
	return ""
}

// withDefaults fills every unset dependency from DefaultDeps.
func (d Deps) withDefaults() Deps {
	def := DefaultDeps()
	if d.Runner == nil {
		d.Runner = def.Runner
	}
	if d.LookPath == nil {
		d.LookPath = def.LookPath
	}
	if d.MachineIDPath == "" {
		d.MachineIDPath = def.MachineIDPath
	}
	if d.IMDSBase == "" {
		d.IMDSBase = def.IMDSBase
	}
	if d.Now == nil {
		d.Now = def.Now
	}
	if d.Hostname == nil {
		d.Hostname = def.Hostname
	}
	if d.Statfs == nil {
		d.Statfs = def.Statfs
	}
	if d.IsDir == nil {
		d.IsDir = def.IsDir
	}
	return d
}

// positive returns d, or def when d is not positive.
func positive(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}

// Agent observes the host, runs its assigned checks and pushes results.
type Agent struct {
	cfg     *Config
	version string
	deps    Deps
	id      string
	host    string
	session *Session
	buf     *Buffer
	obs     *Observer
	sched   *scheduler.Scheduler
	res     secrets.Resolver
	pushNow chan struct{}
	jitter  func() float64
	upg     *upgrader
	rem     *remediator
	pkgNow  chan struct{} // asks packagesLoop to read the packages now

	// obsMu is held for the whole of observe, so the scan loop's, discover's
	// and run-now's passes never interleave. discover must not hold it.
	obsMu sync.Mutex
	runs  sync.WaitGroup // run-now goroutines

	mu           sync.Mutex
	aws          map[string]string
	awsAt        time.Time
	facts        map[string]string // host facts, re-read on every discovery pass
	pendingIP    string            // a changed ip seen by one pass, not yet adopted
	pendingIPs   string            // the ips that came with pendingIP
	inventory    []agentproto.InventoryItem
	invHash      string
	ackedInvHash string // inventory hash of the last acknowledged push that carried it
	invTooLarge  string // inventory hash central refused as too large; not sent again
	needInv      bool

	pkgs          *agentproto.PackageReport // the last package report; never mutated
	pkgHash       string                    // PackagesHash of pkgs; "" before the first read
	ackedPkgHash  string                    // packages hash of the last acknowledged push that carried them
	pkgTooLarge   string                    // packages hash central refused as too large
	pkgTooLargeAt time.Time                 // when it refused it; retried after pkgTooLargeRetry
	needPkgs      bool

	assignVer string
	pushEvery time.Duration

	diskTargets map[string]bool     // mount points of the assigned disk checks
	lastDisks   []discover.Mount    // the disks of the last inventory
	diskSeen    map[string]diskSeen // by mount point: the settle delay
	diskPrimed  bool                // the first disk selection is done

	runNowWait   map[string]time.Time     // check name → when its run-now was started
	runNowKinds  map[string]string        // check name → kind, of the current assignment
	retrySpecs   map[string]time.Duration // check name → effective retry interval when shorter than interval
	retryingDown map[string]bool          // check name → last result was StatusDown while retry_interval is active

	// redetectHost asks the next observe pass to detect the host
	// measurement source again (set by every discovery pass).
	redetectHost atomic.Bool

	// restarting is set when Run stops so that the service manager starts
	// another binary (a self-update or its rollback); Run then returns
	// selfupdate.ErrRestart.
	restarting atomic.Bool

	// subs are the registered subsystems (subsystem.go), such as
	// containers.
	subs []Subsystem
}

// New prepares an agent: identity, client, local secrets and result buffer.
func New(cfg *Config, version string, deps Deps) (*Agent, error) {
	return prepare(cfg, version, deps, false)
}

// Selftest goes through New without side effects (`uptight-agent
// selftest`, the trial run of a self-update): the same steps and checks,
// except that it creates neither the state directory, nor an agent id, nor
// the result buffer. It contacts nothing and starts nothing.
func Selftest(cfg *Config, version string, deps Deps) error {
	_, err := prepare(cfg, version, deps, true)
	return err
}

// prepare is New; dry is Selftest: it writes nothing.
func prepare(cfg *Config, version string, deps Deps, dry bool) (*Agent, error) {
	deps = deps.withDefaults()
	if cfg.StateDir == "" {
		return nil, errors.New("state_dir is required")
	}
	host, err := deps.Hostname()
	if err != nil {
		return nil, fmt.Errorf("hostname: %w", err)
	}
	client, err := NewClient(cfg, version)
	if err != nil {
		return nil, err
	}
	res, err := secrets.NewResolver(cfg.SecretsFile)
	if err != nil {
		return nil, fmt.Errorf("secrets_file: %w", err)
	}
	var (
		id  string
		buf *Buffer
	)
	if dry {
		// New would create a missing state directory; anything else in
		// its way fails there too.
		if fi, err := os.Stat(cfg.StateDir); err == nil && !fi.IsDir() {
			return nil, fmt.Errorf("mkdir %s: not a directory", cfg.StateDir)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if id, err = PeekAgentID(deps.MachineIDPath, cfg.StateDir); err != nil {
			return nil, fmt.Errorf("agent id: %w", err)
		}
	} else {
		if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
			return nil, err
		}
		if id, err = AgentID(deps.MachineIDPath, cfg.StateDir); err != nil {
			return nil, fmt.Errorf("agent id: %w", err)
		}
		if buf, err = OpenBuffer(filepath.Join(cfg.StateDir, "buffer"), bufferMaxAge, bufferMaxBytes, deps.Now); err != nil {
			return nil, fmt.Errorf("result buffer: %w", err)
		}
	}
	a := &Agent{
		cfg: cfg, version: version, deps: deps, id: id, host: host,
		buf: buf, res: res,
		obs: &Observer{Runner: deps.Runner, Now: deps.Now, Statfs: deps.Statfs,
			StaleAfter: 3 * positive(cfg.ObserveInterval.Duration, defaultObserveInterval)},
		pushNow:   make(chan struct{}, 1),
		jitter:    func() float64 { return rand.Float64()*0.4 - 0.2 },
		pushEvery: defaultPushInterval,
		// Configs built in Go (tests) leave AutoUpgrade nil: on.
		upg:    newUpgrader(cfg.AutoUpgrade == nil || *cfg.AutoUpgrade, deps.Upgrade, version, deps.Now),
		rem:    newRemediator(cfg.Remediation, deps.Remediation, deps.Now),
		pkgNow: make(chan struct{}, 1),
	}
	// A remediation result changed the installed packages: report them
	// on the next push instead of after packages_interval.
	a.rem.onResult = func() {
		select {
		case a.pkgNow <- struct{}{}:
		default:
		}
	}
	a.upg.self = deps.SelfUpdate
	a.subs = newSubsystems(SubsystemEnv{Config: cfg, Deps: deps, Hostname: host})
	a.obs.subs = a.subs
	privileged := os.Geteuid() == 0
	if deps.PingPrivileged != nil {
		privileged = *deps.PingPrivileged
	}
	cfg.Probes.pingPrivileged = privileged
	a.sched = scheduler.New(a.handleResult, 0)
	a.session = &Session{
		Client: client, StateDir: cfg.StateDir, AgentID: id, Hostname: host,
		Version: version, Token: cfg.EnrollmentToken, Tags: a.tags, Now: deps.Now,
	}
	return a, nil
}

// ID is the agent id.
func (a *Agent) ID() string { return a.id }

// Run observes once, resumes the saved assignment, discovers and pushes, and
// then keeps observing, discovering and pushing until ctx is done. It
// returns selfupdate.ErrRestart when it stopped by itself so that the
// service manager starts another binary: after a self-update swapped in a
// new one, or after a rollback restored the previous one.
func (a *Agent) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	a.upg.bind(ctx, func() { a.stopForRestart(cancel) })

	// The first observe pass feeds the checkers before any saved check runs,
	// so checking resumes before central answers.
	a.observe(ctx)
	a.loadAssignment()
	// One pass of each subsystem, so the first inventory has its items.
	for _, s := range a.subs {
		s.Prime(ctx)
	}
	a.discover(ctx)

	var wg sync.WaitGroup
	for _, s := range a.subs {
		wg.Go(func() { s.Run(ctx) })
	}
	wg.Go(func() { a.scanLoop(ctx) })
	wg.Go(func() { a.packagesLoop(ctx) })
	wg.Go(func() { a.pruneLoop(ctx) })
	if su := a.deps.SelfUpdate; su != nil {
		wg.Go(func() { a.selfUpdateWatch(ctx, su, cancel) })
	}
	a.pushLoop(ctx)
	wg.Wait()
	a.runs.Wait()

	// Every result the scheduler hands over is already in the buffer; Stop
	// waits for in-flight runs.
	a.sched.Stop()
	if a.restarting.Load() {
		return selfupdate.ErrRestart
	}
	return nil
}

// stopForRestart stops Run so that it returns selfupdate.ErrRestart.
func (a *Agent) stopForRestart(cancel context.CancelFunc) {
	a.restarting.Store(true)
	cancel()
}

// selfUpdateWatch rolls back an unconfirmed self-update when its deadline
// passes without a push central accepted, and then stops Run for the
// restart into the previous binary. It returns at once when nothing is
// pending, and when ctx ends.
func (a *Agent) selfUpdateWatch(ctx context.Context, su *selfupdate.Updater, cancel context.CancelFunc) {
	deadline, ok := su.Deadline()
	if !ok {
		return
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
		if su.CheckDeadline() {
			a.stopForRestart(cancel)
		}
	}
}

func (a *Agent) scanLoop(ctx context.Context) {
	obs := time.NewTicker(positive(a.cfg.ObserveInterval.Duration, defaultObserveInterval))
	defer obs.Stop()
	disc := time.NewTicker(positive(a.cfg.DiscoveryInterval.Duration, defaultDiscoveryInterval))
	defer disc.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-obs.C:
			a.observe(ctx)
		case <-disc.C:
			a.discover(ctx)
		}
	}
}

func (a *Agent) pruneLoop(ctx context.Context) {
	t := time.NewTicker(pruneEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.pruneBuffer()
		}
	}
}

// pruneBuffer applies the buffer's age and size limits and logs any results
// they cost.
func (a *Agent) pruneBuffer() {
	n, err := a.buf.Prune()
	if err != nil {
		slog.Error("prune result buffer", "error", err)
	}
	if n > 0 {
		// Only happens while central is unreachable for longer than the
		// buffer holds: these results never reach central.
		slog.Warn("result buffer limit reached; dropped the oldest unsent results",
			"dropped", n, "buffered", a.buf.Len(),
			"max_age", a.buf.maxAge.String(), "max_bytes", a.buf.maxBytes)
	}
}

// observation is one mountinfo + procfs + pm2 pass.
type observation struct {
	mounts   []discover.Mount
	mountErr error                      // why mounts could not be read
	items    []agentproto.InventoryItem // java and node inventory
	procs    map[string][]discover.Process
	pm2      map[string]discover.PM2App
	// pm2Errs maps a daemon's PM2_HOME ("pid N" when unknown) to why its
	// apps could not be read: the daemon was skipped or pm2 jlist failed.
	pm2Errs map[string]string
}

func observeHost(ctx context.Context, cfg *Config, deps Deps) (observation, error) {
	// The mount table is read first and returned with every error, so a
	// procfs failure does not leave the disk checks without one.
	ms, merr := readMounts(deps.MountInfoPath)
	all, err := deps.ProcFS.List()
	if err != nil {
		return observation{mounts: ms, mountErr: merr}, fmt.Errorf("read procfs: %w", err)
	}
	// Every pm2 daemon's children are excluded from the scan, even when the
	// daemon is skipped for its app list.
	pids := discover.PM2DaemonPIDs(all)
	apps := map[string]discover.PM2App{}
	pm2Errs := map[string]string{}
	daemonKey := func(pid int, home string) string {
		if home == "" {
			return fmt.Sprintf("pid %d", pid)
		}
		return home
	}
	daemons, skipped := discover.FindPM2Daemons(all, deps.ProcFS.Environ, deps.LookPath)
	for _, sk := range skipped {
		pm2Errs[daemonKey(sk.PID, sk.Home)] = fmt.Sprintf("skipping pm2 daemon %d: %s", sk.PID, sk.Reason)
	}
	for _, d := range daemons {
		list, err := discover.PM2Apps(ctx, deps.Runner, d)
		if err != nil {
			pm2Errs[daemonKey(d.PID, d.Home)] = fmt.Sprintf("pm2 jlist failed for daemon %d: %v", d.PID, err)
			continue
		}
		for _, app := range list {
			apps[app.Name] = mergeApp(apps[app.Name], app)
		}
	}
	sc := discover.Scanner{
		FS: deps.ProcFS, LongRunning: positive(cfg.LongRunning.Duration, defaultLongRunning),
		Now: deps.Now, PM2Daemons: pids, PasswdPath: passwdFile,
	}
	items, procs, err := sc.Scan()
	if err != nil {
		return observation{mounts: ms, mountErr: merr}, fmt.Errorf("scan processes: %w", err)
	}
	return observation{mounts: ms, mountErr: merr, items: items, procs: procs, pm2: apps, pm2Errs: pm2Errs}, nil
}

// mergeApp combines apps of the same name run by different pm2 daemons.
func mergeApp(a, b discover.PM2App) discover.PM2App {
	if a.Name == "" {
		return b
	}
	a.Instances += b.Instances
	a.Online += b.Online
	a.Restarts += b.Restarts
	seen := map[string]bool{}
	var st []string
	for _, s := range append(append([]string(nil), a.Statuses...), b.Statuses...) {
		if !seen[s] {
			seen[s] = true
			st = append(st, s)
		}
	}
	sort.Strings(st)
	a.Statuses = st
	return a
}

// buildInventory joins the host resource, process, pm2, disk, subsystem
// (container) and systemd inventory. Host items come first and the
// systemd units last, so central's item limit cuts units first.
func buildInventory(o observation, units []discover.Unit, disks []discover.Mount, host, subs []agentproto.InventoryItem) []agentproto.InventoryItem {
	names := make([]string, 0, len(o.pm2))
	for n := range o.pm2 {
		names = append(names, n)
	}
	sort.Strings(names)
	apps := make([]discover.PM2App, len(names))
	for i, n := range names {
		apps[i] = o.pm2[n]
	}
	items := append([]agentproto.InventoryItem(nil), host...)
	items = append(items, o.items...)
	items = append(items, discover.PM2Inventory(apps)...)
	items = append(items, discover.DiskInventory(disks)...)
	items = append(items, subs...)
	return append(items, discover.SystemdInventory(units)...)
}

func awsTags(ctx context.Context, cfg *Config, deps Deps) map[string]string {
	if cfg.AWSMetadata != nil && !*cfg.AWSMetadata {
		return nil
	}
	return AWSTags(ctx, IMDSClient(), deps.IMDSBase)
}

// DiscoverResult is what one uptight-agent test pass found.
type DiscoverResult struct {
	Inventory []agentproto.InventoryItem
	AWS       map[string]string
	Facts     map[string]string
	// Packages is the package report; nil when Deps.PackagesRoot is empty.
	Packages *agentproto.PackageReport
	// Summary are the subsystems' lines (containers: "Runtimes: ...").
	Summary []string
}

// Discover runs one discovery pass and returns the inventory, the AWS tags
// and the host facts. It contacts no central server and writes no state.
func Discover(ctx context.Context, cfg *Config, deps Deps) (DiscoverResult, error) {
	deps = deps.withDefaults()
	o, err := observeHost(ctx, cfg, deps)
	if err != nil {
		return DiscoverResult{}, err
	}
	for _, e := range sortedValues(o.pm2Errs) {
		slog.Warn("pm2 daemon failed", "error", e)
	}
	var disks []discover.Mount
	switch {
	case o.mountErr == nil:
		disks = selectDisks(ctx, &bounded{}, deps.IsDir, o.mounts, nil)
	case !errors.Is(o.mountErr, errNoMountTable):
		slog.Warn("read mountinfo failed", "error", o.mountErr)
	}
	units, err := listUnits(ctx, deps.Runner)
	if err != nil {
		slog.Warn("systemctl list-units failed", "error", err)
	}
	aws := awsTags(ctx, cfg, deps)
	facts := HostFacts(FactSource{Root: deps.FactsRoot, Uname: deps.Uname, Arch: runtime.GOARCH, EC2: aws != nil,
		Interfaces: deps.Interfaces})
	host := discoverHost(ctx, deps)
	hostname, _ := deps.Hostname()
	subs := newSubsystems(SubsystemEnv{Config: cfg, Deps: deps, Hostname: hostname})
	for _, s := range subs {
		s.Prime(ctx)
	}
	res := DiscoverResult{Inventory: buildInventory(o, units, disks, host, subsystemInventory(subs)), AWS: aws, Facts: facts}
	for _, s := range subs {
		res.Summary = append(res.Summary, s.Summary()...)
	}
	if deps.PackagesRoot != "" {
		r, _ := packageReport(ctx, cfg, deps) // a read error is in r.Unsupported
		res.Packages = &r
	}
	return res, nil
}

// observe refreshes the checkers' mount, process and pm2 view and takes a
// host resource sample. The mount table and the host sample are updated
// even when procfs fails.
func (a *Agent) observe(ctx context.Context) (observation, bool) {
	a.obsMu.Lock()
	defer a.obsMu.Unlock()
	o, err := observeHost(ctx, a.cfg, a.deps)
	a.obs.updateMounts(o.mounts, o.mountErr)
	var merrs map[string]string
	if o.mountErr != nil && !errors.Is(o.mountErr, errNoMountTable) {
		merrs = map[string]string{a.deps.MountInfoPath: o.mountErr.Error()}
	}
	a.obs.noteErrs("mountinfo", merrs)
	a.sampleHostPass(ctx)
	if err != nil {
		slog.Warn("observe failed", "error", err)
		return o, false
	}
	a.obs.noteErrs("pm2 daemon", o.pm2Errs)
	a.obs.update(o.procs, o.pm2, o.pm2Errs)
	return o, true
}

func sortedValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// discover observes, lists units and rebuilds the inventory. AWS tags are
// refreshed hourly and host facts on every pass.
func (a *Agent) discover(ctx context.Context) {
	a.refreshAWS(ctx)
	a.refreshFacts()
	// observe detects the host measurement source again before sampling;
	// discover must not take obsMu itself.
	a.redetectHost.Store(true)
	o, ok := a.observe(ctx)
	if !ok {
		return // keep the previous inventory
	}
	host := a.hostInventory()
	units, err := listUnits(ctx, a.deps.Runner)
	unitErrs := map[string]string{}
	if err != nil {
		unitErrs["systemd"] = err.Error()
	}
	a.obs.noteErrs("systemctl list-units", unitErrs)
	var disks []discover.Mount
	if o.mountErr != nil {
		// An unreadable mount table keeps the previous disks, so the
		// inventory (and its hash) does not lose them all.
		a.mu.Lock()
		disks = a.lastDisks
		a.mu.Unlock()
	} else {
		disks = a.settleDisks(selectDisks(ctx, &a.obs.calls, a.deps.IsDir, o.mounts, a.preferDisk))
	}
	inv := buildInventory(o, units, disks, host, subsystemInventory(a.subs))
	h := agentproto.InventoryHash(inv)
	a.mu.Lock()
	a.inventory, a.invHash, a.lastDisks = inv, h, disks
	a.mu.Unlock()
}

func (a *Agent) refreshAWS(ctx context.Context) {
	now := a.deps.Now()
	a.mu.Lock()
	every := awsRefreshEvery
	if a.aws == nil {
		every = awsRetryEvery // no tags read yet: retry soon after a failed boot read
	}
	due := a.awsAt.IsZero() || now.Sub(a.awsAt) >= every
	a.mu.Unlock()
	if !due {
		return
	}
	tags := awsTags(ctx, a.cfg, a.deps)
	a.mu.Lock()
	a.awsAt = now
	if tags != nil { // nil: not on AWS or a read failed; keep the previous full set
		a.aws = tags
	}
	a.mu.Unlock()
}

// refreshFacts re-reads the host facts. They go out with the next push, as
// part of the tags. virt is ec2 while the last full AWS tag set is kept, so a
// failed IMDS refresh does not change it.
//
// ip and ips are sticky: a pass with no ip keeps the previous pair, and a
// changed pair is adopted only when two consecutive passes agree, so a
// netplan apply or DHCP rebind does not flap the tags (and the checks
// selected on them). A pair is adopted at once while there is none yet.
func (a *Agent) refreshFacts() {
	a.mu.Lock()
	ec2 := a.aws != nil
	a.mu.Unlock()
	facts := HostFacts(FactSource{Root: a.deps.FactsRoot, Uname: a.deps.Uname, Arch: runtime.GOARCH, EC2: ec2,
		Interfaces: a.deps.Interfaces})
	a.mu.Lock()
	defer a.mu.Unlock()
	if facts != nil {
		a.stickIP(facts)
	}
	a.facts = facts
}

// stickIP applies the ip/ips stickiness of refreshFacts to the new facts
// against a.facts. a.mu is held.
func (a *Agent) stickIP(facts map[string]string) {
	cur := a.facts
	keep := func() {
		for _, k := range []string{"ip", "ips"} {
			if v, ok := cur[k]; ok {
				facts[k] = v
			} else {
				delete(facts, k)
			}
		}
	}
	ip, ips := facts["ip"], facts["ips"]
	switch {
	case ip == "":
		keep()
		a.pendingIP, a.pendingIPs = "", ""
	case cur["ip"] == "", ip == cur["ip"] && ips == cur["ips"]:
		a.pendingIP, a.pendingIPs = "", ""
	case ip == a.pendingIP && ips == a.pendingIPs:
		a.pendingIP, a.pendingIPs = "", ""
	default:
		a.pendingIP, a.pendingIPs = ip, ips
		keep()
	}
}

// tags are the host facts, overlaid with the AWS tags and then with the
// static agent.yaml tags.
func (a *Agent) tags() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]string, len(a.facts)+len(a.aws)+len(a.cfg.Tags))
	maps.Copy(out, a.facts)
	maps.Copy(out, a.aws)
	maps.Copy(out, a.cfg.Tags)
	return out
}

func (a *Agent) handleResult(name string, r check.Result) {
	if isSilent(r) {
		// A subsystem check with nothing to say (a container check while
		// its runtime is down): no result, and no early push for it.
		a.takeRunNowWait(name)
		return
	}
	msg := agentproto.ResultMsg{
		Check: name, Status: r.Status, Message: r.Message,
		LatencyMS: int(r.Latency.Milliseconds()), At: r.At, Steps: r.Steps, Disk: r.Disk,
		Certs: r.Certs, Host: r.Host, Container: r.Container, Timing: r.Timing,
	}
	if err := a.buf.Add(msg); err != nil {
		slog.Error("buffer result", "check", name, "error", err)
		return
	}
	if a.buf.Len() >= pushSignalAt || a.takeRunNowWait(name) || a.shouldPushRetry(name, r.Status) {
		a.signalPush()
	}
}

func (a *Agent) shouldPushRetry(name string, status check.Status) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	retry, ok := a.retrySpecs[name]
	if !ok {
		return false
	}
	wasDown := a.retryingDown[name]
	isDown := status == check.StatusDown
	if isDown {
		if a.retryingDown == nil {
			a.retryingDown = map[string]bool{}
		}
		a.retryingDown[name] = true
	} else if wasDown {
		delete(a.retryingDown, name)
	}
	return (isDown && retry < a.pushEvery) || isDown != wasDown
}

// signalPush asks the push loop to push now (coalesced).
func (a *Agent) signalPush() {
	select {
	case a.pushNow <- struct{}{}:
	default:
	}
}

// runNowObserves are the check kinds that read the Observer's snapshot, so a
// run-now of one refreshes it first.
var runNowObserves = map[string]bool{"pm2": true, "java": true, "node": true, "disk": true}

// runNow runs central's run-now request: the named checks of the current
// assignment run at once, outside their schedule. Unknown names and checks
// whose run is in flight are skipped. Each started check's result is pushed
// early.
func (a *Agent) runNow(ctx context.Context, names []string) {
	names = dedupe(names)
	if len(names) == 0 || ctx.Err() != nil {
		return
	}
	a.mu.Lock()
	observe := false
	for _, n := range names {
		if runNowObserves[a.runNowKinds[n]] {
			observe = true
			break
		}
	}
	a.mu.Unlock()
	if observe {
		// The result must reflect the host now, not the last observe pass.
		a.observe(ctx)
	}
	// Marked after the pass and before the trigger: a fast result never
	// misses its early push, and a scheduled result landing during the pass
	// does not consume the mark.
	fresh := a.markRunNow(names)
	started := a.sched.RunNow(names)
	var skipped []string
	for _, n := range names {
		if !slices.Contains(started, n) {
			skipped = append(skipped, n)
		}
	}
	var unmark []string
	for _, n := range fresh {
		if !slices.Contains(started, n) {
			unmark = append(unmark, n)
		}
	}
	a.unmarkRunNow(unmark)
	// skipped: unknown names, or checks already running.
	slog.Info("running checks now at central's request", "checks", started, "skipped", skipped)
}

func dedupe(names []string) []string {
	out := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// markRunNow marks names as waiting for an early push, after dropping marks
// older than runNowWaitTTL. It returns the names that were not waiting
// already: a check in flight for an earlier request keeps that mark.
func (a *Agent) markRunNow(names []string) []string {
	now := a.deps.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runNowWait == nil {
		a.runNowWait = map[string]time.Time{}
	}
	for n, at := range a.runNowWait {
		if now.Sub(at) >= runNowWaitTTL {
			delete(a.runNowWait, n)
		}
	}
	var fresh []string
	for _, n := range names {
		if _, ok := a.runNowWait[n]; !ok {
			fresh = append(fresh, n)
		}
		a.runNowWait[n] = now
	}
	return fresh
}

func (a *Agent) unmarkRunNow(names []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range names {
		delete(a.runNowWait, n)
	}
}

// takeRunNowWait reports whether name is waiting for an early push (marked
// and not expired), and clears the mark.
func (a *Agent) takeRunNowWait(name string) bool {
	now := a.deps.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	at, ok := a.runNowWait[name]
	if !ok {
		return false
	}
	delete(a.runNowWait, name)
	return now.Sub(at) < runNowWaitTTL
}

// minCentralInterval is the shortest check or push interval the agent takes
// from central.
const minCentralInterval = time.Second

// centralInterval turns an interval from central into a duration: def when
// unset, and never below minCentralInterval.
func centralInterval(ms int, def time.Duration) time.Duration {
	if ms <= 0 {
		return def
	}
	return max(time.Duration(ms)*time.Millisecond, minCentralInterval)
}

// applyAssignment rebuilds the scheduled jobs from as.
func (a *Agent) applyAssignment(as agentproto.Assignment) {
	targets := map[string]bool{}
	kinds := make(map[string]string, len(as.Checks))
	for _, c := range as.Checks {
		if c.Kind == "disk" {
			targets[c.Target] = true
		}
		kinds[c.Name] = c.Kind
	}
	jobs := a.buildJobs(as)
	retrySpecs := map[string]time.Duration{}
	for _, j := range jobs {
		if j.RetryInterval > 0 && j.RetryInterval < j.Interval {
			retrySpecs[j.Name] = j.RetryInterval
		}
	}
	a.mu.Lock()
	if a.retrySpecs == nil {
		a.retrySpecs = map[string]time.Duration{}
	}
	maps.Copy(a.retrySpecs, retrySpecs)
	a.mu.Unlock()
	a.sched.Update(jobs)
	a.mu.Lock()
	a.assignVer = as.Version
	a.diskTargets = targets
	a.runNowKinds = kinds
	a.retrySpecs = retrySpecs
	for name := range a.retryingDown {
		if _, ok := retrySpecs[name]; !ok {
			delete(a.retryingDown, name)
		}
	}
	a.mu.Unlock()
}

// buildJobs builds the scheduler jobs for as, skipping specs it cannot build.
func (a *Agent) buildJobs(as agentproto.Assignment) []scheduler.Job {
	jobs := make([]scheduler.Job, 0, len(as.Checks))
	for _, spec := range as.Checks {
		c, err := BuildChecker(spec, a.obs, a.res, a.cfg.Probes)
		if err != nil {
			slog.Error("skipping assigned check", "check", spec.Name, "error", err)
			continue
		}
		raw, _ := json.Marshal(spec)
		sum := sha256.Sum256(raw)
		iv := centralInterval(spec.IntervalMS, defaultCheckInterval)
		var retry time.Duration
		if spec.RetryIntervalMS > 0 {
			retry = centralInterval(spec.RetryIntervalMS, 0)
		}
		jobs = append(jobs, scheduler.Job{
			Name:          spec.Name,
			Interval:      iv,
			RetryInterval: retry,
			Timeout:       positive(time.Duration(spec.TimeoutMS)*time.Millisecond, defaultCheckTimeout),
			Checker:       c,
			Version:       hex.EncodeToString(sum[:]),
		})
	}
	return jobs
}

func (a *Agent) loadAssignment() {
	raw, err := os.ReadFile(filepath.Join(a.cfg.StateDir, assignmentFile))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		slog.Warn("read saved assignment", "error", err)
		return
	}
	var as agentproto.Assignment
	if err := json.Unmarshal(raw, &as); err != nil {
		slog.Warn("ignoring unreadable saved assignment", "error", err)
		return
	}
	a.applyAssignment(as)
}

func (a *Agent) saveAssignment(as agentproto.Assignment) error {
	raw, err := json.Marshal(as)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(a.cfg.StateDir, assignmentFile), raw)
}

func (a *Agent) interval() time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pushEvery
}

type pushState struct {
	n         int    // batch size limit
	attempt   int    // consecutive failures of lastClass
	lastClass string // errClass of the last failure

	// The current outage: pushes failing since downSince (zero while
	// connected). Failures are logged when the error changes and otherwise
	// at most once per outageLogEvery, and recovery is logged once.
	downSince time.Time
	failures  int
	lastLog   time.Time
	lastErr   string
}

// outageLogEvery bounds how often an unchanged push failure is logged.
const outageLogEvery = time.Minute

// errClass groups push errors that share a backoff schedule. The attempt
// counter restarts when the class changes.
func errClass(err error) string {
	var he *HTTPError
	switch {
	case errors.Is(err, ErrRevoked), errors.Is(err, ErrRetired):
		return "403"
	case errors.Is(err, ErrAlreadyEnrolled):
		return "enroll-409"
	case errors.Is(err, ErrBadToken):
		return "enroll-401"
	case errors.As(err, &he) && he.Status >= 500:
		return "5xx"
	case errors.As(err, &he):
		return fmt.Sprintf("http-%d", he.Status)
	}
	return "transport"
}

// centralOverloaded reports whether err says central (or what fronts it) got
// the push but did not finish it: a 5xx answer or a timed-out request. A
// refused or reset connection says nothing about the batch.
func centralOverloaded(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status >= 500
	}
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
}

func (a *Agent) pushLoop(ctx context.Context) {
	st := pushState{n: maxBatchResults}
	for {
		last := time.Now()
		wait := a.pushCycle(ctx, &st)
		// While backing off, a full buffer does not cut the wait short.
		var signal <-chan struct{}
		if st.attempt == 0 {
			signal = a.pushNow
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-signal:
			t.Stop()
			// The early-push floor: a signalled push starts at least
			// runNowMinPushGap after the previous cycle started.
			if gap := runNowMinPushGap - time.Since(last); gap > 0 {
				t := time.NewTimer(gap)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
		}
	}
}

// pushCycle pushes until no full batch is left, and returns how long to wait
// before the next push.
func (a *Agent) pushCycle(ctx context.Context, st *pushState) time.Duration {
	for ctx.Err() == nil {
		pending := a.buf.Len()
		batch, cur, err := a.buf.Peek(st.n, maxBatchBytes)
		// Full: Peek stopped at the count or the byte cap.
		full := len(batch) >= st.n || len(batch) < pending
		if err != nil {
			// Still push, with no results, so central sees the heartbeat.
			slog.Error("read result buffer; pushing without results", "buffered", pending, "error", err)
			batch, cur, full = nil, Cursor{}, false
		}

		resp, sent, err := a.send(ctx, batch)
		if errors.Is(err, ErrTooLarge) && sent.withPkgs {
			// The package list may be what central refuses (a 0.8 central
			// allows 10 MiB): hold this list back and retry the same batch
			// without it. The inventory, if due, still goes.
			a.mu.Lock()
			a.pkgTooLarge, a.pkgTooLargeAt = sent.pkgHash, a.deps.Now()
			n := 0
			if a.pkgs != nil {
				n = len(a.pkgs.Packages)
			}
			a.mu.Unlock()
			slog.Error("central refused packages as too large; sending results without them",
				"packages", n, "packages_hash", sent.pkgHash)
			resp, sent, err = a.send(ctx, batch)
		}
		if errors.Is(err, ErrTooLarge) && sent.withInv {
			// The inventory alone may be what central refuses: stop sending
			// this inventory and retry the same batch without it.
			a.mu.Lock()
			a.invTooLarge = sent.invHash
			n := len(a.inventory)
			a.mu.Unlock()
			slog.Error("central refused inventory as too large; sending results without it",
				"inventory_items", n, "inventory_hash", sent.invHash)
			resp, sent, err = a.send(ctx, batch)
		}
		// Halving and dropping apply only to pushes without the inventory
		// and the packages.
		if errors.Is(err, ErrTooLarge) && len(batch) == 1 && !sent.withInv && !sent.withPkgs {
			resp, sent, err = a.send(ctx, truncateBodies(batch))
			if errors.Is(err, ErrTooLarge) {
				slog.Error("dropping result central refuses as too large", "check", batch[0].Check)
				a.ack(cur)
				continue
			}
		}
		switch {
		case err == nil:
			a.ack(cur)
			a.upg.pushed()
			a.apply(resp, sent)
			if len(resp.RunNow) > 0 {
				// After apply, so a new assignment in the same response is
				// what the names are looked up in.
				names := slices.Clone(resp.RunNow)
				a.runs.Go(func() { a.runNow(ctx, names) })
			}
			if resp.Upgrade != nil {
				a.upg.order(*resp.Upgrade)
			}
			a.rem.ack(resp.RemediationAck)
			if resp.Remediation != nil && a.rem.order(*resp.Remediation) {
				a.signalPush()
			}
			a.noteConnected(st)
			st.attempt, st.lastClass = 0, ""
			if !full {
				// Drained: the next backlog starts from full batches again.
				st.n = maxBatchResults
				return a.interval()
			}
		case errors.Is(err, ErrTooLarge) && len(batch) > 1 && !sent.withInv && !sent.withPkgs:
			st.n = len(batch) / 2
		case errors.Is(err, ErrBadRequest):
			slog.Error("central rejected a push; dropping its results", "results", len(batch), "error", err)
			a.ack(cur)
			if !full {
				return a.interval()
			}
		case ctx.Err() != nil:
			return 0
		default:
			if c := errClass(err); c != st.lastClass {
				st.attempt, st.lastClass = 0, c
			}
			st.attempt++
			a.noteFailure(st, err)
			if len(batch) > 1 && centralOverloaded(err) {
				// Central could not take this many results in one request:
				// resending the same batch would fail the same way forever.
				st.n = len(batch) / 2
			}
			return pushBackoff(err, st.attempt, a.jitter)
		}
	}
	return 0
}

// sentPush records what a push carried.
type sentPush struct {
	invHash  string
	withInv  bool
	pkgHash  string
	withPkgs bool
}

func (a *Agent) send(ctx context.Context, batch []agentproto.ResultMsg) (agentproto.PushResponse, sentPush, error) {
	if batch == nil {
		batch = []agentproto.ResultMsg{}
	}
	tags := a.tags()
	up := a.upg.report() // file reads: not under a.mu
	rem := a.rem.report()
	now := a.deps.Now()
	a.mu.Lock()
	req := agentproto.PushRequest{
		AgentID: a.id, Hostname: a.host, Version: a.version, Tags: tags,
		AssignmentVersion: a.assignVer, InventoryHash: a.invHash, Results: batch,
		Upgrade: up, Remediation: rem,
	}
	sent := sentPush{invHash: a.invHash, withInv: a.invHash != a.ackedInvHash || a.needInv}
	if a.invTooLarge != "" && a.invHash == a.invTooLarge {
		sent.withInv = false // refused as too large; wait for a new inventory
	}
	if sent.withInv {
		req.Inventory = a.inventory
	}
	req.PackagesHash = a.pkgHash
	sent.pkgHash = a.pkgHash
	heldBack := a.pkgHash == a.pkgTooLarge && now.Sub(a.pkgTooLargeAt) < pkgTooLargeRetry
	sent.withPkgs = a.pkgHash != "" && !heldBack && (a.pkgHash != a.ackedPkgHash || a.needPkgs)
	if sent.withPkgs {
		req.Packages = a.pkgs
	}
	a.mu.Unlock()
	for _, s := range a.subs {
		s.Contribute(&req)
	}
	resp, err := a.session.Push(ctx, req)
	return resp, sent, err
}

func (a *Agent) ack(cur Cursor) {
	if len(cur.Segs) == 0 {
		return // nothing was read
	}
	if err := a.buf.Ack(cur); err != nil {
		slog.Error("remove pushed results from the buffer", "error", err)
	}
}

// apply takes in a successful push response.
func (a *Agent) apply(resp agentproto.PushResponse, sent sentPush) {
	a.mu.Lock()
	if sent.withInv {
		a.ackedInvHash = sent.invHash
	}
	a.needInv = resp.NeedInventory
	if sent.withPkgs {
		a.ackedPkgHash = sent.pkgHash
	}
	a.needPkgs = resp.NeedPackages
	if resp.PushIntervalMS > 0 {
		a.pushEvery = centralInterval(resp.PushIntervalMS, defaultPushInterval)
	}
	a.mu.Unlock()
	for _, s := range a.subs {
		s.Accept(resp)
	}
	if resp.Assignment == nil {
		return
	}
	a.applyAssignment(*resp.Assignment)
	if err := a.saveAssignment(*resp.Assignment); err != nil {
		slog.Error("save assignment", "error", err)
	}
}

// noteFailure records a failed push and logs it: always at the start of an
// outage or when the error changes, otherwise at most once per
// outageLogEvery.
func (a *Agent) noteFailure(st *pushState, err error) {
	now := a.deps.Now()
	first := st.downSince.IsZero()
	if first {
		st.downSince = now
		st.failures = 0
	}
	st.failures++
	msg := errKey(err)
	if !first && msg == st.lastErr && now.Sub(st.lastLog) < outageLogEvery {
		return
	}
	st.lastLog, st.lastErr = now, msg
	a.logPushError(err, st, first, now.Sub(st.downSince))
}

// errKey is err without the addresses that can change on every attempt
// (a reset connection names its new local port), so an unchanged failure is
// recognised as unchanged. The logged error keeps them.
func errKey(err error) string {
	var oe *net.OpError
	if errors.As(err, &oe) && oe.Err != nil {
		return "net " + oe.Op + ": " + oe.Err.Error()
	}
	return err.Error()
}

// noteConnected logs the end of an outage, if there was one.
func (a *Agent) noteConnected(st *pushState) {
	if st.downSince.IsZero() {
		return
	}
	slog.Info("connection to central restored; sending buffered results",
		"central_url", a.cfg.CentralURL, "down_for", a.deps.Now().Sub(st.downSince).Round(time.Second).String(),
		"failed_pushes", st.failures, "buffered", a.buf.Len())
	st.downSince, st.failures, st.lastLog, st.lastErr = time.Time{}, 0, time.Time{}, ""
}

func (a *Agent) logPushError(err error, st *pushState, first bool, downFor time.Duration) {
	attrs := []any{"central_url", a.cfg.CentralURL, "agent_id", a.id, "failed_pushes", st.failures,
		"down_for", downFor.Round(time.Second).String(), "buffered", a.buf.Len(), "error", err}
	switch {
	case errors.Is(err, ErrAlreadyEnrolled):
		slog.Error("central refuses enrollment: this agent_id is already enrolled; give this host a unique /etc/machine-id, or run reset-key for this agent on central", attrs...)
	case errors.Is(err, ErrRevoked), errors.Is(err, ErrRetired):
		slog.Error("central refuses this agent; retrying every 5m", attrs...)
	case errors.Is(err, ErrBadToken):
		slog.Error("enrollment token rejected by central; check enrollment_token", attrs...)
	case first:
		slog.Warn("cannot reach central; results are buffered on disk until it is back", append(attrs,
			"buffer_max_age", a.buf.maxAge.String(), "buffer_max_bytes", a.buf.maxBytes)...)
	default:
		slog.Warn("central still unreachable; results stay buffered", attrs...)
	}
}

// pushBackoff is the wait after the attempt-th consecutive failed push.
// jitter returns a value in [-0.2, 0.2] and applies only to transport errors,
// 5xx and 409.
func pushBackoff(err error, attempt int, jitter func() float64) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	switch {
	case errors.Is(err, ErrRevoked), errors.Is(err, ErrRetired):
		return 5 * time.Minute
	case errors.Is(err, ErrAlreadyEnrolled):
		return doubling(15*time.Second, attempt, 5*time.Minute)
	}
	d := doubling(2*time.Second, attempt, 15*time.Second)
	if jitter != nil {
		d = time.Duration(float64(d) * (1 + jitter()))
	}
	return d
}

func doubling(base time.Duration, attempt int, limit time.Duration) time.Duration {
	d := base
	for i := 1; i < attempt && d < limit; i++ {
		d *= 2
	}
	return min(d, limit)
}

// truncateBodies returns a copy of batch with every step body cut to 512
// bytes.
func truncateBodies(batch []agentproto.ResultMsg) []agentproto.ResultMsg {
	out := make([]agentproto.ResultMsg, len(batch))
	for i, r := range batch {
		if len(r.Steps) > 0 {
			steps := make([]check.StepResult, len(r.Steps))
			for j, s := range r.Steps {
				s.Body = truncateUTF8(s.Body, truncatedBodyBytes)
				steps[j] = s
			}
			r.Steps = steps
		}
		out[i] = r
	}
	return out
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// listUnits lists the systemd services, on Linux only: systemd does not
// exist elsewhere, so there is nothing to list and nothing to warn about.
func listUnits(ctx context.Context, r discover.Runner) ([]discover.Unit, error) {
	if _, real := r.(discover.ExecRunner); real && !systemdPlatform {
		return nil, nil // a test's own runner still answers
	}
	return discover.ListUnits(ctx, r)
}
