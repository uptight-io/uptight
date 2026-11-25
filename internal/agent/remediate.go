package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/debversion"
)

// Vulnerability remediation. Central may ask this agent to upgrade
// installed packages to at least a version (agentproto.RemediationOrder).
// The agent acts only when agent.yaml sets remediation.enabled, and only
// when every package passes the host's own lists (remediation.packages,
// .deny, .allow_kernel) and is installed. It never runs apt itself: it
// writes the validated order to a root-only request file, and the deb's
// uptight-agent-remediate.path starts uptight-agent-remediate.service,
// which runs `uptight-agent remediate-apply` (remediate_apply.go) as root.
// That helper trusts nothing in the file: it checks the order, agent.yaml
// and dpkg again, installs only newer candidate versions from the host's
// own signed apt sources with --only-upgrade --no-remove, honours apt-mark
// hold, never reboots, and writes a result the agent reports to central
// until central acknowledges it.

const (
	remRequestFile = "request"
	remRunningFile = "running"
	remResultsDir  = "results"

	// maxRemRequestBytes caps the request file (50 packages fit in 16 KiB).
	maxRemRequestBytes = 16 << 10
	// maxRemResultBytes caps one result file.
	maxRemResultBytes = 64 << 10
	// remResultMaxAge is how long an unacknowledged result is kept.
	remResultMaxAge = 7 * 24 * time.Hour
	// remRequestStale is how long a request file may wait for the path
	// unit before the agent gives up on it.
	remRequestStale = 15 * time.Minute
	// remRunningStale is how long the helper may run (its unit's timeout
	// is 1h) before the agent reports it failed.
	remRunningStale = 2 * time.Hour
	// remHandledFor is how long an order id is remembered as handled, so
	// a resent order is not run twice.
	remHandledFor = 24 * time.Hour
	// remMaxHandled caps the handled ids kept in memory (the oldest go).
	remMaxHandled = 1024
	// remMinInterval is the least time between two requests handed to the
	// helper: an order that comes sooner waits (central resends it), so a
	// central cannot make the host run apt-get update in a loop.
	remMinInterval = 5 * time.Minute

	reasonRemNotLinux = "remediation is supported on Debian and Ubuntu only (os: %s)"
	reasonRemNoUnit   = "uptight-agent-remediate.service is not installed"
	reasonRemPathOff  = "uptight-agent-remediate.path is disabled"
	reasonRemNoDpkg   = "no dpkg on this host (remediation is supported on Debian and Ubuntu only)"
)

// RemediationPaths are what remediation support is detected from and where
// the request, running and result files live. A zero value (Dir == "")
// means unsupported.
type RemediationPaths struct {
	Dir         string                 // /var/lib/uptight-agent/remediate
	Executable  func() (string, error) // os.Executable
	DebBinary   string                 // /usr/bin/uptight-agent
	DpkgList    string                 // /var/lib/dpkg/info/uptight-agent.list
	Unit        string                 // /lib/systemd/system/uptight-agent-remediate.service
	PathEnabled string                 // /etc/systemd/system/paths.target.wants/uptight-agent-remediate.path
	DpkgStatus  string                 // /var/lib/dpkg/status
	// RebootRequired is the file Debian and Ubuntu packages create when
	// the host needs a reboot (read by the helper only).
	RebootRequired string // /run/reboot-required
}

// DefaultRemediationPaths returns the paths of a deb install on Linux, and
// the zero value (unsupported) elsewhere. The directory is fixed (the units
// hard-code it), independent of agent.yaml state_dir.
func DefaultRemediationPaths() RemediationPaths {
	if runtime.GOOS != "linux" {
		return RemediationPaths{}
	}
	return RemediationPaths{
		Dir:            "/var/lib/uptight-agent/remediate",
		Executable:     os.Executable,
		DebBinary:      "/usr/bin/uptight-agent",
		DpkgList:       "/var/lib/dpkg/info/uptight-agent.list",
		Unit:           "/lib/systemd/system/uptight-agent-remediate.service",
		PathEnabled:    "/etc/systemd/system/paths.target.wants/uptight-agent-remediate.path",
		DpkgStatus:     "/var/lib/dpkg/status",
		RebootRequired: "/run/reboot-required",
	}
}

// RemediationSupport is what `uptight-agent test` prints.
func RemediationSupport(cfg *Config, deps Deps) (enabled, supported bool, reason string) {
	ok, reason := remediationSupported(deps.Remediation)
	return cfg.Remediation.Enabled, ok, reason
}

// remediationSupported reports whether this host can remediate, and why
// not: a deb install of the agent with the remediation units.
func remediationSupported(p RemediationPaths) (bool, string) {
	if p.Dir == "" {
		if runtime.GOOS != "linux" {
			return false, fmt.Sprintf(reasonRemNotLinux, runtime.GOOS)
		}
		return false, reasonNotDeb
	}
	if p.DpkgStatus == "" {
		return false, reasonRemNoDpkg
	}
	if _, err := os.Stat(p.DpkgStatus); err != nil {
		return false, reasonRemNoDpkg
	}
	if p.Executable == nil || p.DebBinary == "" || p.DpkgList == "" {
		return false, reasonNotDeb
	}
	exe, err := p.Executable()
	if err != nil {
		return false, reasonNotDeb
	}
	exe = strings.TrimSuffix(exe, " (deleted)")
	realExe, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return false, reasonNotDeb
	}
	if realDeb, err := filepath.EvalSymlinks(p.DebBinary); err != nil || realExe != realDeb {
		return false, reasonNotDeb
	}
	if _, err := os.Stat(p.DpkgList); err != nil {
		return false, reasonNotDeb
	}
	if _, err := os.Stat(p.Unit); p.Unit == "" || err != nil {
		return false, reasonRemNoUnit
	}
	if _, err := os.Lstat(p.PathEnabled); p.PathEnabled == "" || err != nil {
		return false, reasonRemPathOff
	}
	return true, ""
}

// remediator writes central's remediation orders and reports the host's
// remediation state. Safe for concurrent use.
type remediator struct {
	cfg   RemediationConfig
	paths RemediationPaths
	now   func() time.Time
	// onResult is called (outside the lock) when a result is first seen:
	// the agent then reads its packages again.
	onResult func()

	mu      sync.Mutex
	handled map[string]time.Time // order id -> when it was handled
	seen    map[string]bool      // result ids already seen
	lastBad string               // the last unreadable file logged
	// memResults are refusals kept in memory only, oldest first, at most
	// MaxRemediationResults: every refusal while remediation is off or
	// unsupported (such a host never writes a file for central), and any
	// refusal once MaxRemediationResults result files wait for central.
	memResults []agentproto.RemediationResult
	// lastAccepted is when a request was last handed to the helper.
	lastAccepted time.Time
	// lastDeferred is the order id last deferred by remMinInterval (logged once).
	lastDeferred string
}

func newRemediator(cfg RemediationConfig, paths RemediationPaths, now func() time.Time) *remediator {
	if now == nil {
		now = time.Now
	}
	return &remediator{cfg: cfg, paths: paths, now: now, handled: map[string]time.Time{}, seen: map[string]bool{}}
}

// report is what the agent tells central on every push: the switch, the
// support, the running request and the unacknowledged results.
func (r *remediator) report() *agentproto.RemediationReport {
	r.mu.Lock()
	ok, reason := remediationSupported(r.paths)
	rep := &agentproto.RemediationReport{Enabled: r.cfg.Enabled, Supported: ok, Reason: reason,
		AllowKernel: r.cfg.AllowKernel}
	if r.paths.Dir != "" {
		r.expireLocked()
		rep.Running = r.runningLocked()
		rep.Results = r.resultsLocked()
	}
	for _, res := range r.memResults {
		if len(rep.Results) >= agentproto.MaxRemediationResults {
			break
		}
		rep.Results = append(rep.Results, res)
	}
	fresh := false
	seen := make(map[string]bool, len(rep.Results))
	for _, res := range rep.Results {
		// A refusal changed nothing: no need to read the packages again.
		if !r.seen[res.ID] && res.State != agentproto.RemediationRefused {
			fresh = true
		}
		seen[res.ID] = true
	}
	r.seen = seen // only the ids still reported: bounded
	r.mu.Unlock()
	if fresh && r.onResult != nil {
		r.onResult()
	}
	return rep
}

// runningLocked is the id of the request handed to the helper with no
// result yet: the request file's (waiting for the path unit) or the
// running file's (the helper is at work), else "".
func (r *remediator) runningLocked() string {
	if o, err := readRemRequest(filepath.Join(r.paths.Dir, remRequestFile)); err == nil {
		return o.ID
	}
	if id, err := readRemRunning(filepath.Join(r.paths.Dir, remRunningFile)); err == nil {
		return id
	}
	return ""
}

// expireLocked turns a request the path unit never picked up, or a helper
// that never finished, into a failed result.
func (r *remediator) expireLocked() {
	now := r.now()
	for _, f := range []struct {
		name  string
		after time.Duration
		why   string
	}{
		{remRequestFile, remRequestStale, "uptight-agent-remediate.path did not start the helper within 15 minutes; check systemctl status uptight-agent-remediate.path"},
		{remRunningFile, remRunningStale, "the remediation helper did not finish; check journalctl -u uptight-agent-remediate"},
	} {
		p := filepath.Join(r.paths.Dir, f.name)
		fi, err := os.Lstat(p)
		if err != nil || now.Sub(fi.ModTime()) < f.after {
			continue
		}
		id := ""
		if f.name == remRequestFile {
			if o, err := readRemRequest(p); err == nil {
				id = o.ID
			}
		} else if v, err := readRemRunning(p); err == nil {
			id = v
		}
		_ = os.Remove(p)
		if id == "" {
			continue
		}
		res := agentproto.RemediationResult{ID: id, State: agentproto.RemediationFailed, Reason: f.why,
			Packages: []agentproto.RemediationPackageResult{}, At: now}
		if err := writeRemResult(r.paths.Dir, res); err != nil {
			slog.Error("write the remediation result", "id", id, "error", err)
		}
		slog.Warn("remediation request expired", "id", id, "reason", f.why)
	}
}

// resultFiles lists the result files (dir/results/*.json), oldest first
// by modification time; files older than remResultMaxAge are deleted.
func (r *remediator) resultFilesLocked() []os.DirEntry {
	dir := filepath.Join(r.paths.Dir, remResultsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	now := r.now()
	type file struct {
		e   os.DirEntry
		mod time.Time
	}
	var files []file
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if now.Sub(fi.ModTime()) > remResultMaxAge {
			_ = os.Remove(filepath.Join(dir, name))
			continue
		}
		files = append(files, file{e, fi.ModTime()})
	}
	sort.SliceStable(files, func(i, j int) bool {
		if !files[i].mod.Equal(files[j].mod) {
			return files[i].mod.Before(files[j].mod)
		}
		return files[i].e.Name() < files[j].e.Name()
	})
	out := make([]os.DirEntry, len(files))
	for i, f := range files {
		out[i] = f.e
	}
	return out
}

// resultsLocked reads the oldest result files, at most
// MaxRemediationResults readable ones (never every file); an unreadable one
// is logged once and deleted.
func (r *remediator) resultsLocked() []agentproto.RemediationResult {
	dir := filepath.Join(r.paths.Dir, remResultsDir)
	var out []agentproto.RemediationResult
	for _, e := range r.resultFilesLocked() {
		if len(out) >= agentproto.MaxRemediationResults {
			break
		}
		name := e.Name()
		p := filepath.Join(dir, name)
		res, err := readRemResult(p)
		if err != nil || res.ID+".json" != name {
			if err == nil {
				err = errors.New("the file name is not the request id")
			}
			if msg := p + ": " + err.Error(); msg != r.lastBad {
				r.lastBad = msg
				slog.Warn("removing an unreadable remediation result", "file", p, "error", err)
			}
			_ = os.Remove(p)
			continue
		}
		out = append(out, res)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.Before(out[j].At)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ack deletes the results central recorded.
func (r *remediator) ack(ids []string) {
	if len(ids) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		if !agentproto.ValidRemediationID(id) {
			continue
		}
		r.memResults = slices.DeleteFunc(r.memResults, func(res agentproto.RemediationResult) bool { return res.ID == id })
		if r.paths.Dir == "" {
			continue
		}
		if err := os.Remove(filepath.Join(r.paths.Dir, remResultsDir, id+".json")); err == nil {
			slog.Info("remediation result recorded by central", "id", id)
		}
	}
}

// order acts on central's order: it writes the request file when every
// check passes, or a refused result (reported on the next push) when one
// does not. A resent or concurrent order is ignored, and an acceptable
// order that comes within remMinInterval of the last one waits for central
// to send it again. It reports whether the request file was written.
//
// A host with remediation off or unsupported writes nothing to disk: its
// refusals are kept in memory (at most MaxRemediationResults). So are
// refusals while MaxRemediationResults result files wait for central, and
// no new request is accepted then: a central that never acknowledges
// cannot fill the disk.
func (r *remediator) order(o agentproto.RemediationOrder) bool {
	if !agentproto.ValidRemediationID(o.ID) {
		slog.Warn("ignoring a remediation order with an invalid id")
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	r.pruneHandledLocked(now)
	if _, ok := r.handled[o.ID]; ok {
		return false
	}
	if slices.ContainsFunc(r.memResults, func(res agentproto.RemediationResult) bool { return res.ID == o.ID }) {
		r.handled[o.ID] = now
		return false
	}
	if r.paths.Dir != "" {
		if running := r.runningLocked(); running != "" {
			if running != o.ID {
				slog.Info("a remediation is running; central's order waits", "running", running, "id", o.ID)
			}
			return false
		}
		if _, err := os.Lstat(filepath.Join(r.paths.Dir, remResultsDir, o.ID+".json")); err == nil {
			r.handled[o.ID] = now
			return false
		}
	}
	reason, pkgs := r.refusalLocked(o)
	pending := 0
	if r.paths.Dir != "" {
		pending = len(r.resultFilesLocked())
	}
	if reason == "" && pending >= agentproto.MaxRemediationResults {
		reason = fmt.Sprintf("%d remediation results wait for central to record them; no new request until it does", pending)
		pkgs = nil
	}
	if reason == "" && !r.lastAccepted.IsZero() && now.Sub(r.lastAccepted) < remMinInterval {
		if r.lastDeferred != o.ID {
			r.lastDeferred = o.ID
			slog.Info("a remediation ran less than 5 minutes ago; central's order waits", "id", o.ID)
		}
		return false // not handled: accepted when central sends it again
	}
	r.handled[o.ID] = now
	if reason != "" {
		slog.Info("refusing central's remediation order", "id", o.ID, "reason", reason)
		if pkgs == nil {
			pkgs = []agentproto.RemediationPackageResult{}
		}
		res := agentproto.RemediationResult{ID: o.ID, State: agentproto.RemediationRefused, Reason: reason,
			Packages: pkgs, At: now}
		ok, _ := remediationSupported(r.paths)
		if !r.cfg.Enabled || !ok || pending >= agentproto.MaxRemediationResults {
			r.rememberLocked(res)
			return false
		}
		if err := writeRemResult(r.paths.Dir, res); err != nil {
			slog.Error("write the remediation result", "id", o.ID, "error", err)
			r.rememberLocked(res)
		}
		return false
	}
	if err := writeRemRequest(r.paths.Dir, o); err != nil {
		slog.Error("write the remediation request", "id", o.ID, "error", err)
		delete(r.handled, o.ID) // retried when central sends it again
		return false
	}
	r.lastAccepted = now
	names := make([]string, len(o.Packages))
	for i, p := range o.Packages {
		names[i] = p.Name + ">=" + p.Version
	}
	slog.Info("remediation requested by central; uptight-agent-remediate installs it", "id", o.ID,
		"packages", strings.Join(names, " "))
	return true
}

// pruneHandledLocked forgets handled ids older than remHandledFor, and the
// oldest ones beyond remMaxHandled.
func (r *remediator) pruneHandledLocked(now time.Time) {
	for id, at := range r.handled {
		if now.Sub(at) > remHandledFor {
			delete(r.handled, id)
		}
	}
	for len(r.handled) >= remMaxHandled {
		oldest, at := "", time.Time{}
		for id, t := range r.handled {
			if oldest == "" || t.Before(at) {
				oldest, at = id, t
			}
		}
		delete(r.handled, oldest)
	}
}

// rememberLocked keeps a refusal in memory, dropping the oldest beyond
// MaxRemediationResults.
func (r *remediator) rememberLocked(res agentproto.RemediationResult) {
	r.memResults = append(r.memResults, res)
	if n := len(r.memResults) - agentproto.MaxRemediationResults; n > 0 {
		r.memResults = slices.Delete(r.memResults, 0, n)
	}
}

// refusalLocked is why the order is refused, or "", with each package's
// result when it is: remediation off or unsupported, an invalid order, or a
// package the lists refuse or that is not installed. A package already at
// or above its target is not a refusal: the helper reports it up_to_date.
func (r *remediator) refusalLocked(o agentproto.RemediationOrder) (string, []agentproto.RemediationPackageResult) {
	pkgs := make([]agentproto.RemediationPackageResult, 0, len(o.Packages))
	// refuseAll names every package of the order the result can carry
	// (a malformed name or version is left out of it; the reason says why).
	refuseAll := func(reason string) (string, []agentproto.RemediationPackageResult) {
		for _, p := range o.Packages[:min(len(o.Packages), agentproto.MaxRemediationPackages)] {
			if !agentproto.ValidDebPackage(p.Name) {
				continue
			}
			target := p.Version
			if !debversion.Valid(target) {
				target = ""
			}
			pkgs = append(pkgs, agentproto.RemediationPackageResult{Name: p.Name, Target: target,
				State: agentproto.PkgRefused, Reason: reason})
		}
		return reason, pkgs
	}
	if !r.cfg.Enabled {
		return refuseAll(errRemediationOff.Error())
	}
	if ok, reason := remediationSupported(r.paths); !ok {
		return refuseAll(reason)
	}
	if err := agentproto.ValidateRemediationOrder(o); err != nil {
		return refuseAll("invalid order: " + err.Error())
	}
	installed, err := installedVersions(r.paths.DpkgStatus)
	if err != nil {
		return refuseAll("cannot read the dpkg status: " + err.Error())
	}
	refused := 0
	for _, p := range o.Packages {
		res := agentproto.RemediationPackageResult{Name: p.Name, Target: p.Version}
		v, ok := installed[p.Name]
		res.From = v
		switch why := r.cfg.packageRefusal(p.Name, false); {
		case why != "":
			res.State, res.Reason = agentproto.PkgRefused, why
		case !ok:
			res.State, res.Reason = agentproto.PkgRefused, "not installed"
		}
		if res.State != "" {
			refused++
		}
		pkgs = append(pkgs, res)
	}
	if refused == 0 {
		return "", nil
	}
	for i := range pkgs {
		if pkgs[i].State == "" {
			pkgs[i].State, pkgs[i].Reason = agentproto.PkgRefused, "not attempted: another package of the request was refused"
		}
	}
	return fmt.Sprintf("%d of %d packages refused by this host", refused, len(o.Packages)), pkgs
}

// installedVersions reads the dpkg status file: each installed package's
// lowest version across architectures.
func installedVersions(statusPath string) (map[string]string, error) {
	pkgs, _, err := readDpkgStatus(statusPath)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(pkgs))
	for _, p := range pkgs {
		if v, ok := out[p.Name]; !ok || debversion.Compare(p.Version, v) < 0 {
			out[p.Name] = p.Version
		}
	}
	return out, nil
}

// readCappedFile reads at most limit bytes of a regular file (not a
// symlink); more is an error.
func readCappedFile(path string, limit int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	return raw, nil
}

// decodeStrictJSON decodes exactly one JSON value with no unknown fields.
func decodeStrictJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("data after the JSON value")
	}
	return nil
}

// readRemRequest reads and validates a request file.
func readRemRequest(path string) (agentproto.RemediationOrder, error) {
	var o agentproto.RemediationOrder
	raw, err := readCappedFile(path, maxRemRequestBytes)
	if err != nil {
		return o, err
	}
	if err := decodeStrictJSON(raw, &o); err != nil {
		return o, err
	}
	return o, agentproto.ValidateRemediationOrder(o)
}

// readRemRunning reads the running file: one request id.
func readRemRunning(path string) (string, error) {
	raw, err := readCappedFile(path, 128)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if !agentproto.ValidRemediationID(id) {
		return "", errors.New("invalid request id")
	}
	return id, nil
}

// readRemResult reads, strictly decodes and sanitises a result file.
func readRemResult(path string) (agentproto.RemediationResult, error) {
	var res agentproto.RemediationResult
	raw, err := readCappedFile(path, maxRemResultBytes)
	if err != nil {
		return res, err
	}
	if err := decodeStrictJSON(raw, &res); err != nil {
		return res, err
	}
	return agentproto.SanitizeRemediationResult(res)
}

// mkdirPrivate creates dir (and missing parents) and makes it 0700.
func mkdirPrivate(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// writeRemRequest writes the order to dir/request (dir 0700, file 0600).
func writeRemRequest(dir string, o agentproto.RemediationOrder) error {
	if err := mkdirPrivate(dir); err != nil {
		return err
	}
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, remRequestFile), append(b, '\n'))
}

// writeRemResult writes a result to dir/results/<id>.json.
func writeRemResult(dir string, res agentproto.RemediationResult) error {
	if !agentproto.ValidRemediationID(res.ID) {
		return errors.New("invalid request id")
	}
	rd := filepath.Join(dir, remResultsDir)
	if err := mkdirPrivate(dir); err != nil {
		return err
	}
	if err := mkdirPrivate(rd); err != nil {
		return err
	}
	if res.Packages == nil {
		res.Packages = []agentproto.RemediationPackageResult{}
	}
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(rd, res.ID+".json"), append(b, '\n'))
}
