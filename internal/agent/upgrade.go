package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/agent/selfupdate"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// Self-upgrade. Central's agent_upgrades rings decide when this agent
// upgrades, and central's order carries only a version. How the agent
// installs it depends on how it was installed:
//
//   - a deb install (method apt): the agent only writes the ordered version
//     string to a root-only request file. The deb's uptight-agent-upgrade.path
//     unit sees the file and starts uptight-agent-upgrade.service, which
//     installs exactly that version from the host's own apt sources and
//     writes status.json, which the agent reports on every push. The agent
//     never runs apt (it runs under ProtectSystem=full and executes only its
//     fixed built-in commands).
//   - any other install (method self, package selfupdate): the agent
//     downloads that version's release binary and replaces itself with it
//     only when its signature verifies with the release key compiled into
//     the agent; it then exits so its service manager starts the new
//     binary, which is rolled back unless it reaches central in time.
//
// Either way the agent never takes a URL, path, binary, key or command
// from central.

const (
	// upgradeLocalBackoff is how long a version that failed on this host is
	// refused (mirrors central's retry backoff; Upgrade now included).
	upgradeLocalBackoff = time.Hour
	// upgradePendingGuard is how long a written request with no outcome
	// stops the same version from being written again.
	upgradePendingGuard = 20 * time.Minute
	// maxStatusBytes caps how much of status.json is read.
	maxStatusBytes = 16 << 10
	// maxUpgradeError caps the reported error (the tail of the apt output).
	maxUpgradeError = 2048

	upgradeRequestFile = "request"
	upgradeStatusFile  = "status.json"

	reasonNotDeb  = "not installed from the deb (nix/docker/binary)"
	reasonNoUnit  = "uptight-agent-upgrade.service is not installed"
	reasonPathOff = "uptight-agent-upgrade.path is disabled"
	reasonHeld    = "apt-mark hold is set for uptight-agent"

	// maxLoggedVersion caps how much of a refused order's version is logged.
	maxLoggedVersion = 64
	// dpkgStatusMaxLine is the longest dpkg status line scanned.
	dpkgStatusMaxLine = 1 << 20
)

// UpgradePaths are what self-upgrade support is detected from and where
// the request and status files live. A zero value (Dir == "") means
// unsupported; withDefaults leaves it zero.
type UpgradePaths struct {
	Dir         string                 // /var/lib/uptight-agent/upgrade
	Executable  func() (string, error) // os.Executable
	DebBinary   string                 // /usr/bin/uptight-agent
	DpkgList    string                 // /var/lib/dpkg/info/uptight-agent.list
	Unit        string                 // /lib/systemd/system/uptight-agent-upgrade.service (via the /lib symlink on merged-/usr)
	PathEnabled string                 // /etc/systemd/system/paths.target.wants/uptight-agent-upgrade.path
	DpkgStatus  string                 // /var/lib/dpkg/status (read as data, for apt-mark hold)
}

// DefaultUpgradePaths returns the paths of a deb install. The directory is
// fixed (the units hard-code it), independent of agent.yaml state_dir.
func DefaultUpgradePaths() UpgradePaths {
	return UpgradePaths{
		Dir:         "/var/lib/uptight-agent/upgrade",
		Executable:  os.Executable,
		DebBinary:   "/usr/bin/uptight-agent",
		DpkgList:    "/var/lib/dpkg/info/uptight-agent.list",
		Unit:        "/lib/systemd/system/uptight-agent-upgrade.service",
		PathEnabled: "/etc/systemd/system/paths.target.wants/uptight-agent-upgrade.path",
		DpkgStatus:  "/var/lib/dpkg/status",
	}
}

// UpgradeSupport is what `uptight-agent test` prints: it builds an upgrader
// from deps.Upgrade and deps.SelfUpdate (never creating Dir) and treats a
// nil AutoUpgrade as true. method is agentproto.UpgradeMethodApt,
// UpgradeMethodSelf or "".
func UpgradeSupport(cfg *Config, deps Deps) (auto, supported bool, method, reason string) {
	auto = cfg.AutoUpgrade == nil || *cfg.AutoUpgrade
	u := newUpgrader(auto, deps.Upgrade, "", time.Now)
	u.self = deps.SelfUpdate
	u.mu.Lock()
	defer u.mu.Unlock()
	method, supported, reason = u.statusLocked()
	return auto, supported, method, reason
}

// upgrader writes central's upgrade orders and reports the host's upgrade
// state. Safe for concurrent use.
type upgrader struct {
	auto    bool
	paths   UpgradePaths
	version string // the agent's own version
	now     func() time.Time
	// self updates a non-deb install (nil: off, as for an agent built in
	// tests). ctx and restart are bound by Agent.Run: the context a
	// self-update downloads under, and how it asks Run to stop and exit
	// with selfupdate.ExitRestart.
	self    *selfupdate.Updater
	ctx     context.Context
	restart func()

	mu          sync.Mutex
	selfBusy    bool      // a self-update is being applied
	wroteV      string    // the last version written to the request file
	wroteAt     time.Time // when
	lastBad     string    // the last status.json problem logged
	lastRefusal string    // the last (version, reason) refusal logged
	holdMtime   time.Time // DpkgStatus mtime and size the held result is for
	holdSize    int64
	held        bool
}

func newUpgrader(auto bool, paths UpgradePaths, version string, now func() time.Time) *upgrader {
	if now == nil {
		now = time.Now
	}
	return &upgrader{auto: auto, paths: paths, version: version, now: now}
}

// supported reports whether this host can upgrade the agent, and why not.
func (u *upgrader) supported() (bool, string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	_, ok, reason := u.statusLocked()
	return ok, reason
}

// statusLocked is the upgrade method of this install, whether it works now
// and why not: apt for a deb install; else self-update when the agent has
// an Updater; else unsupported, reasonNotDeb.
func (u *upgrader) statusLocked() (method string, ok bool, reason string) {
	if u.debLocked() {
		ok, reason = u.aptSupportedLocked()
		return agentproto.UpgradeMethodApt, ok, reason
	}
	if u.self != nil {
		st := u.self.Status()
		return st.Method, st.OK, st.Reason
	}
	return "", false, reasonNotDeb
}

// debLocked reports whether the running binary is the deb's.
func (u *upgrader) debLocked() bool {
	p := u.paths
	if p.Dir == "" || p.Executable == nil || p.DebBinary == "" || p.DpkgList == "" {
		return false
	}
	exe, err := p.Executable()
	if err != nil {
		return false
	}
	// While dpkg replaces the running binary, /proc/self/exe names the old
	// inode " (deleted)"; the postinst restarts the agent right after.
	exe = strings.TrimSuffix(exe, " (deleted)")
	realExe, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return false
	}
	realDeb, err := filepath.EvalSymlinks(p.DebBinary)
	if err != nil || realExe != realDeb {
		return false
	}
	_, err = os.Stat(p.DpkgList)
	return err == nil
}

// aptSupportedLocked reports whether a deb install's upgrade units are in
// place and the package is not held.
func (u *upgrader) aptSupportedLocked() (bool, string) {
	p := u.paths
	if p.Unit == "" {
		return false, reasonNoUnit
	}
	if _, err := os.Stat(p.Unit); err != nil {
		return false, reasonNoUnit
	}
	if p.PathEnabled == "" {
		return false, reasonPathOff
	}
	if _, err := os.Lstat(p.PathEnabled); err != nil {
		return false, reasonPathOff
	}
	if u.heldLocked() {
		return false, reasonHeld
	}
	return true, ""
}

// heldLocked reports whether uptight-agent is on apt-mark hold, from the
// Status: line of its stanza in the dpkg status file. The answer is cached
// while the file's mtime and size are unchanged; an unreadable file means
// not held.
func (u *upgrader) heldLocked() bool {
	if u.paths.DpkgStatus == "" {
		return false
	}
	fi, err := os.Stat(u.paths.DpkgStatus)
	if err != nil {
		u.holdMtime, u.holdSize, u.held = time.Time{}, 0, false
		return false
	}
	if !u.holdMtime.IsZero() && fi.ModTime().Equal(u.holdMtime) && fi.Size() == u.holdSize {
		return u.held
	}
	held, err := dpkgHeld(u.paths.DpkgStatus, "uptight-agent")
	if err != nil {
		held = false
	}
	u.holdMtime, u.holdSize, u.held = fi.ModTime(), fi.Size(), held
	return held
}

// dpkgHeld scans a dpkg status file for pkg's stanza and reports whether
// its Status: want-word is "hold". It stops at the end of that stanza.
func dpkgHeld(path, pkg string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), dpkgStatusMaxLine)
	in := false
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if in {
				return false, nil
			}
		case strings.HasPrefix(line, "Package:"):
			in = strings.TrimSpace(strings.TrimPrefix(line, "Package:")) == pkg
		case in && strings.HasPrefix(line, "Status:"):
			f := strings.Fields(strings.TrimPrefix(line, "Status:"))
			return len(f) > 0 && f[0] == "hold", nil
		}
	}
	return false, sc.Err()
}

// report is what the agent tells central on every push.
func (u *upgrader) report() *agentproto.UpgradeReport {
	u.mu.Lock()
	defer u.mu.Unlock()
	method, ok, reason := u.statusLocked()
	return &agentproto.UpgradeReport{Auto: u.auto, Supported: ok, Reason: reason, Method: method,
		Last: u.lastLocked(method)}
}

// lastLocked is the last outcome of method: the self-update's status file,
// or else the deb's status.json. nil when missing or invalid (an invalid
// file is logged once per change).
func (u *upgrader) lastLocked(method string) *agentproto.UpgradeOutcome {
	var (
		o    *agentproto.UpgradeOutcome
		err  error
		file string
	)
	switch {
	case method == agentproto.UpgradeMethodSelf && u.self != nil:
		file = u.self.StatusFile()
		o, err = u.self.LastOutcome()
		if o == nil && err == nil {
			err = os.ErrNotExist
		}
	case u.paths.Dir != "":
		file = filepath.Join(u.paths.Dir, upgradeStatusFile)
		o, err = readUpgradeStatus(file)
	default:
		return nil
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			if msg := err.Error(); msg != u.lastBad {
				u.lastBad = msg
				slog.Warn("ignoring the upgrade status file", "file", file, "error", err)
			}
		}
		return nil
	}
	u.lastBad = ""
	return o
}

// bind gives the upgrader the context self-updates run under and the
// function that stops the agent for a restart (Agent.Run).
func (u *upgrader) bind(ctx context.Context, restart func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.ctx, u.restart = ctx, restart
}

// pushed is called after every push central accepted: it confirms a
// self-update the running binary is the result of.
func (u *upgrader) pushed() {
	if u.self != nil {
		u.self.Confirm()
	}
}

// readUpgradeStatus reads, strictly decodes and sanitises status.json.
func readUpgradeStatus(path string) (*agentproto.UpgradeOutcome, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxStatusBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxStatusBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxStatusBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var o agentproto.UpgradeOutcome
	if err := dec.Decode(&o); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("data after the JSON object")
	}
	if _, ok := agentproto.ParseStrictVersion(o.Version); !ok {
		return nil, errors.New("version is not x.y.z")
	}
	if !slices.Contains(agentproto.UpgradeStates, o.State) {
		return nil, errors.New("unknown state")
	}
	// CleanText makes it valid UTF-8 and drops control characters other
	// than tab and newlines.
	o.Error = tailUTF8(check.CleanText(o.Error), maxUpgradeError)
	return &o, nil
}

// tailUTF8 returns the last at most n bytes of s, starting on a rune
// boundary.
func tailUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[len(s)-n:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}

// order acts on central's order; it returns whether the request file was
// written and logs every refusal at Info once per (version, reason).
func (u *upgrader) order(o agentproto.UpgradeOrder) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if reason := u.refusalLocked(o.Version); reason != "" {
		logged := o.Version
		if len(logged) > maxLoggedVersion {
			logged = logged[:maxLoggedVersion] + "…"
		}
		if key := logged + "\x00" + reason; key != u.lastRefusal {
			u.lastRefusal = key
			slog.Info("not acting on central's upgrade order", "version", logged, "reason", reason)
		}
		return false
	}
	if method, _, _ := u.statusLocked(); method == agentproto.UpgradeMethodSelf {
		u.startSelfUpdateLocked(o.Version)
		return true
	}
	if err := writeUpgradeRequest(u.paths.Dir, o.Version); err != nil {
		slog.Error("write the upgrade request", "version", o.Version, "error", err)
		return false
	}
	u.wroteV, u.wroteAt, u.lastRefusal = o.Version, u.now(), ""
	slog.Info("upgrade requested by central; uptight-agent-upgrade installs it", "version", o.Version, "from", u.version)
	return true
}

// startSelfUpdateLocked applies version in the background: download,
// verify and swap (selfupdate.Updater.Apply, which records a failure as
// the last outcome), then asks Run to stop so the agent exits with
// selfupdate.ExitRestart and its service manager starts the new binary.
func (u *upgrader) startSelfUpdateLocked(version string) {
	ctx, restart, self := u.ctx, u.restart, u.self
	u.selfBusy = true
	slog.Info("upgrade ordered by central; downloading the signed release", "version", version, "from", u.version)
	go func() {
		err := self.Apply(ctx, version)
		u.mu.Lock()
		u.selfBusy = false
		u.mu.Unlock()
		if err != nil {
			if ctx.Err() == nil {
				slog.Error("self-update failed; this version keeps running", "version", version, "error", err)
			}
			return
		}
		restart()
	}()
}

// refusalLocked returns why the order for v is not acted on, or "".
func (u *upgrader) refusalLocked(v string) string {
	if !u.auto {
		return "auto_upgrade is false"
	}
	method, ok, reason := u.statusLocked()
	if !ok {
		return reason
	}
	want, ok := agentproto.ParseStrictVersion(v)
	if !ok {
		return "the version is not x.y.z"
	}
	own, ok := agentproto.ParseStrictVersion(u.version)
	if !ok {
		return "this agent's version " + u.version + " is not a release"
	}
	if agentproto.CompareVersions(want, own) <= 0 {
		return "not newer than this agent (" + u.version + ")"
	}
	now := u.now()
	last := u.lastLocked(method)
	if last != nil && last.Version == v && last.State != "ok" && now.Sub(last.At) < upgradeLocalBackoff {
		return "it failed here at " + last.At.UTC().Format(time.RFC3339) + " (" + last.State + "); retried after an hour"
	}
	if method == agentproto.UpgradeMethodSelf {
		if u.ctx == nil || u.restart == nil {
			return "the agent is not running"
		}
		if u.selfBusy {
			return "a self-update is already being applied"
		}
		return u.self.Busy()
	}
	if _, err := os.Lstat(filepath.Join(u.paths.Dir, upgradeRequestFile)); err == nil {
		return "a request is already pending"
	}
	if u.wroteV == v && now.Sub(u.wroteAt) < upgradePendingGuard {
		outcome := last != nil && last.Version == v && !last.At.Before(u.wroteAt.Truncate(time.Second))
		if !outcome {
			return "requested at " + u.wroteAt.UTC().Format(time.RFC3339) + "; waiting for its outcome"
		}
	}
	return ""
}

// writeUpgradeRequest writes v and a newline to dir/request, atomically:
// dir 0700, file 0600, a temp file renamed into place.
func writeUpgradeRequest(dir, v string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".request-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = func() error {
		if err := f.Chmod(0o600); err != nil {
			return err
		}
		if _, err := f.WriteString(v + "\n"); err != nil {
			return err
		}
		return f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, filepath.Join(dir, upgradeRequestFile))
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
