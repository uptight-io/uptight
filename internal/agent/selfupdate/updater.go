package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"uptight.io/uptight/internal/agentproto"
)

const (
	// DefaultConfirmWindow is how long a new binary has, from its first
	// start, to reach central before it is rolled back.
	DefaultConfirmWindow = 10 * time.Minute
	// DefaultMaxStarts is how many starts of a new binary may end without
	// reaching central; the next start rolls back (a crash loop).
	DefaultMaxStarts = 3

	// downloadTimeout bounds one download, headers to last byte.
	downloadTimeout = 10 * time.Minute
	// maxRedirects is how many redirects a download follows.
	maxRedirects = 5
)

// Reasons self-update is unavailable, as reported to central.
const (
	ReasonNoKey        = "this build has no release key"
	ReasonBadKey       = "this build's release key is malformed"
	ReasonNoURL        = "no upgrade_url is set and this build has none built in"
	ReasonContainer    = "running in a container: rebuild or pull the image to upgrade"
	ReasonNix          = "installed by Nix: upgrade it with Nix"
	ReasonUnsupervised = "not run by a service manager that restarts it (systemd, launchd, daemon(8) or the Windows service)"
)

// Status is what self-update support looks like on this host.
type Status struct {
	// Method is agentproto.UpgradeMethodSelf, or "" when this kind of
	// install is never upgraded by the agent (Nix, containers).
	Method string
	OK     bool
	Reason string // why not, when !OK
}

// Updater replaces the running agent binary with a signed newer release,
// and confirms or rolls back the result on the next starts. The zero value
// is not usable; every field without a "nil:" or "0:" default is required.
// Safe for concurrent use.
type Updater struct {
	Version  string // the running agent's version
	StateDir string // where self-update.json and self-update-status.json live
	// BaseURL is agent.yaml upgrade_url, or DefaultBaseURL; validated on use.
	BaseURL   string
	AllowHTTP bool // agent.yaml allow_insecure_http
	// Key is ReleaseKey: one to MaxReleaseKeys base64 Ed25519 public keys,
	// separated by commas; a release signed with any of them is accepted.
	Key string
	// Executable returns the running binary's path (os.Executable);
	// symlinks are resolved.
	Executable func() (string, error)
	Now        func() time.Time // nil: time.Now
	Client     *http.Client     // nil: NewHTTPClient(nil)
	FS         FS               // nil: the real file system
	GOOS       string           // "": runtime.GOOS
	GOARCH     string           // "": runtime.GOARCH
	// Container is true when the agent runs in a container.
	Container bool
	// Supervised reports whether a service manager restarts the agent when
	// it exits with ExitRestart. nil: never.
	Supervised func() bool
	// Writable reports whether the agent can create files in dir.
	// nil: DirWritable.
	Writable      func(dir string) error
	ConfirmWindow time.Duration // 0: DefaultConfirmWindow
	MaxStarts     int           // 0: DefaultMaxStarts
	// ConfigPath is the agent.yaml the running agent was started with: the
	// default Probe runs the new binary's selftest against it.
	ConfigPath string
	// WorkDir is the running agent's working directory, where the default
	// Probe runs the selftest so that relative paths in agent.yaml resolve
	// as they do for the running agent. "": the new binary's directory.
	WorkDir string
	// Probe runs the verified download once before the swap and fails
	// when it does not start here as the expected version. nil:
	// RunSelftest with ConfigPath and WorkDir.
	Probe ProbeFunc

	maxBinary int64 // 0: MaxBinaryBytes (tests set less)

	applying atomic.Bool // an Apply is running

	mu      sync.Mutex
	pending *Pending // the unconfirmed swap this binary runs, from Boot
}

// NewHTTPClient is the download client: proxies from the environment,
// bounded connect, TLS and header waits, a 10 minute overall timeout, and
// pool (nil: the system roots) as the trusted CAs.
func NewHTTPClient(pool *x509.CertPool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	tr.TLSHandshakeTimeout = 15 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second
	if pool != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Timeout: downloadTimeout, Transport: tr}
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) fs() FS {
	if u.FS != nil {
		return u.FS
	}
	return osFS{}
}

func (u *Updater) goos() string {
	if u.GOOS != "" {
		return u.GOOS
	}
	return runtime.GOOS
}

func (u *Updater) goarch() string {
	if u.GOARCH != "" {
		return u.GOARCH
	}
	return runtime.GOARCH
}

func (u *Updater) windows() bool { return u.goos() == "windows" }

func (u *Updater) confirmWindow() time.Duration {
	if u.ConfirmWindow > 0 {
		return u.ConfirmWindow
	}
	return DefaultConfirmWindow
}

func (u *Updater) maxStarts() int {
	if u.MaxStarts > 0 {
		return u.MaxStarts
	}
	return DefaultMaxStarts
}

// exePath is the running binary's absolute path, symlinks resolved, so the
// download and the swap happen in the directory that really holds it.
func (u *Updater) exePath() (string, error) {
	if u.Executable == nil {
		return "", errors.New("no executable path")
	}
	exe, err := u.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	return filepath.Abs(exe)
}

// Status reports whether this host can update the agent by itself, and why
// not. It checks, in order: the kind of install (container, Nix), the
// compiled-in release key, the release URL, a service manager that
// restarts the agent, and that the binary's directory is writable.
func (u *Updater) Status() Status {
	if u.Container {
		return Status{Reason: ReasonContainer}
	}
	if u.Executable != nil {
		if raw, err := u.Executable(); err == nil && inNixStore(raw) {
			return Status{Reason: ReasonNix}
		}
	}
	exe, err := u.exePath()
	if err != nil {
		return Status{Reason: "cannot find the agent's executable: " + err.Error()}
	}
	if inNixStore(exe) {
		return Status{Reason: ReasonNix}
	}
	st := Status{Method: agentproto.UpgradeMethodSelf}
	if u.Key == "" {
		st.Reason = ReasonNoKey
		return st
	}
	if _, err := ParsePublicKeys(u.Key); err != nil {
		st.Reason = ReasonBadKey
		return st
	}
	if u.BaseURL == "" {
		st.Reason = ReasonNoURL
		return st
	}
	if _, err := ValidateBaseURL(u.BaseURL, u.AllowHTTP); err != nil {
		st.Reason = err.Error()
		return st
	}
	if u.Supervised == nil || !u.Supervised() {
		st.Reason = ReasonUnsupervised
		return st
	}
	writable := u.Writable
	if writable == nil {
		writable = DirWritable
	}
	if err := writable(filepath.Dir(exe)); err != nil {
		st.Reason = "cannot write " + filepath.Dir(exe) + ": " + err.Error()
		return st
	}
	st.OK = true
	return st
}

// inNixStore reports whether path is in the (read-only) Nix store.
func inNixStore(path string) bool { return strings.HasPrefix(filepath.ToSlash(path), "/nix/store/") }

// Busy reports why a new Apply would be refused right now, or "".
func (u *Updater) Busy() string {
	if u.applying.Load() {
		return "a self-update is already being applied"
	}
	return u.pendingReason()
}

// pendingReason is why the running binary may not be replaced yet: it is
// itself an unconfirmed new version. "" otherwise.
func (u *Updater) pendingReason() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if p := u.pending; p != nil {
		return "waiting for " + p.To + " to reach central (until " + p.Deadline.UTC().Format(time.RFC3339) + ")"
	}
	return ""
}

// notPublishedError is a 404 for a release file.
type notPublishedError struct{ url string }

func (e *notPublishedError) Error() string {
	return e.url + ": 404 Not Found (the release is not published there)"
}

// get downloads url into w, at most limit bytes, following up to
// maxRedirects redirects that stay on https (or http when AllowHTTP).
func (u *Updater) get(ctx context.Context, rawURL string, w io.Writer, limit int64) (int64, error) {
	base := u.Client
	if base == nil {
		base = NewHTTPClient(nil)
	}
	c := *base
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("more than %d redirects", maxRedirects)
		}
		if s := req.URL.Scheme; s != "https" && !(s == "http" && u.AllowHTTP) {
			return fmt.Errorf("refusing a redirect to %s (not https)", req.URL.Redacted())
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "uptight-agent/"+u.Version)
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return 0, &notPublishedError{url: rawURL}
	case resp.StatusCode != http.StatusOK:
		return 0, fmt.Errorf("%s: %s", rawURL, resp.Status)
	case resp.ContentLength > limit:
		return 0, fmt.Errorf("%s: %d bytes, larger than the %d byte limit", rawURL, resp.ContentLength, limit)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return n, fmt.Errorf("%s: %w", rawURL, err)
	}
	if n > limit {
		return n, fmt.Errorf("%s: larger than the %d byte limit", rawURL, limit)
	}
	return n, nil
}

// Apply downloads, verifies and swaps in version, which must be strictly
// newer than the running one, and records the swap in self-update.json.
// On success the caller must exit with ExitRestart so the service manager
// starts the new binary. On failure the running binary is unchanged and
// the failure is recorded as the last outcome (unless ctx ended, which is
// a shutdown, not a failure).
//
// Order: the signature file is fetched and checked first (format, version,
// OS, architecture, and the signature under one of the compiled-in keys),
// so a bad release is refused before 100 MiB are fetched. The binary is then
// written to a temp file in the executable's own directory (so the swap is
// a rename on one file system) while its SHA-256 is computed, and must
// match the signed one before it is made executable.
func (u *Updater) Apply(ctx context.Context, version string) error {
	if !u.applying.CompareAndSwap(false, true) {
		return errors.New("a self-update is already being applied")
	}
	defer u.applying.Store(false)
	state, err := u.apply(ctx, version)
	if err != nil && ctx.Err() == nil && state != "" {
		u.record(version, state, err.Error())
	}
	return err
}

// apply is Apply; it returns the outcome state of a failure ("" when it
// is not to be recorded: a refusal before anything was tried).
func (u *Updater) apply(ctx context.Context, version string) (state string, err error) {
	if st := u.Status(); !st.OK {
		return "", errors.New("self-update is not available: " + st.Reason)
	}
	if busy := u.pendingReason(); busy != "" {
		return "", errors.New(busy)
	}
	want, ok := agentproto.ParseStrictVersion(version)
	if !ok {
		// Not recorded: an outcome names a valid version.
		return "", fmt.Errorf("version %q is not x.y.z", clip(version))
	}
	own, ok := agentproto.ParseStrictVersion(u.Version)
	if !ok {
		return "invalid", fmt.Errorf("this agent's version %q is not a release", clip(u.Version))
	}
	if agentproto.CompareVersions(want, own) <= 0 {
		return "invalid", fmt.Errorf("%s is not newer than this agent (%s)", version, u.Version)
	}
	keys, err := ParsePublicKeys(u.Key)
	if err != nil {
		return "", errors.New(ReasonBadKey)
	}
	baseURL, err := ValidateBaseURL(u.BaseURL, u.AllowHTTP)
	if err != nil {
		return "", err
	}
	exe, err := u.exePath()
	if err != nil {
		return "failed", err
	}
	rel := Release{Version: version, GOOS: u.goos(), GOARCH: u.goarch()}
	fileURL := baseURL + "/" + version + "/" + BinaryName(version, rel.GOOS, rel.GOARCH)

	failState := func(err error) string {
		if _, ok := errors.AsType[*notPublishedError](err); ok {
			return "not_in_repo"
		}
		return "failed"
	}
	var sigBuf bytes.Buffer
	if _, err := u.get(ctx, fileURL+".sig", &sigBuf, MaxSigBytes); err != nil {
		return failState(err), err
	}
	sig, err := ParseSig(sigBuf.Bytes())
	if err != nil {
		return "invalid", fmt.Errorf("%s.sig: %w", fileURL, err)
	}
	if err := sig.Check(keys, rel); err != nil {
		return "invalid", fmt.Errorf("%s.sig: %w", fileURL, err)
	}

	// On Windows the download ends in .exe, so that it can be run (Probe).
	pattern := tempPrefix + "*"
	if u.windows() {
		pattern += ".exe"
	}
	f, err := os.CreateTemp(filepath.Dir(exe), pattern)
	if err != nil {
		return "failed", fmt.Errorf("create the download file next to %s: %w", exe, err)
	}
	tmp := f.Name()
	keep := false
	defer func() {
		if !keep {
			_ = f.Close()
			_ = u.fs().Remove(tmp)
		}
	}()
	h := sha256.New()
	limit := int64(MaxBinaryBytes)
	if u.maxBinary > 0 {
		limit = u.maxBinary
	}
	if _, err := u.get(ctx, fileURL, io.MultiWriter(f, h), limit); err != nil {
		return failState(err), err
	}
	rel.SHA256 = hex.EncodeToString(h.Sum(nil))
	if err := sig.Check(keys, rel); err != nil {
		return "invalid", fmt.Errorf("%s: %w", fileURL, err)
	}
	if !u.windows() {
		if err := f.Chmod(0o755); err != nil {
			return "failed", err
		}
	}
	if err := f.Sync(); err != nil {
		return "failed", err
	}
	if err := f.Close(); err != nil {
		return "failed", err
	}
	// A signed release that cannot even start here (a toolchain that
	// dropped this OS version, a newer CPU baseline, a panic at start, a
	// wrong version stamp, an agent.yaml it refuses) might die before it
	// could roll itself back.
	probe := u.Probe
	if probe == nil {
		probe = func(ctx context.Context, path, version string) error {
			return RunSelftest(ctx, path, version, u.ConfigPath, u.WorkDir)
		}
	}
	if err := probe(ctx, tmp, version); err != nil {
		return "failed", fmt.Errorf("%s was not installed: %w", version, err)
	}

	now := u.now()
	p := Pending{From: u.Version, To: version, At: now, Deadline: now.Add(u.confirmWindow())}
	if err := writeAtomic(filepath.Join(u.StateDir, pendingFile), p); err != nil {
		return "failed", fmt.Errorf("write %s: %w", pendingFile, err)
	}
	// The new binary may refuse agent.yaml before it knows state_dir; the
	// pointer next to the executable tells FailStart where the swap is
	// recorded.
	if err := writePointer(exe, u.StateDir); err != nil {
		_ = removeIfExists(osFS{}, filepath.Join(u.StateDir, pendingFile))
		return "failed", fmt.Errorf("write %s: %w", filepath.Base(exe+pointerSuffix), err)
	}
	if err := swap(u.fs(), u.windows(), exe, tmp); err != nil {
		u.clearPending(exe)
		return "failed", err
	}
	keep = true
	slog.Info("self-update: new binary verified and in place; restarting into it",
		"from", u.Version, "to", version, "executable", exe, "sha256", rel.SHA256)
	return "", nil
}

// record writes the last outcome; an error is logged.
func (u *Updater) record(version, state, msg string) {
	o := agentproto.UpgradeOutcome{Version: version, State: state, Error: cleanError(msg), At: u.now().UTC()}
	if err := writeAtomic(filepath.Join(u.StateDir, statusFile), o); err != nil {
		slog.Error("self-update: write the outcome", "file", filepath.Join(u.StateDir, statusFile), "error", err)
	}
	if state != "ok" {
		slog.Error("self-update failed", "version", version, "state", state, "error", msg)
	}
}

// StatusFile is the file the last outcome is kept in.
func (u *Updater) StatusFile() string { return filepath.Join(u.StateDir, statusFile) }

// LastOutcome is the last recorded outcome, nil when none (or unreadable:
// an invalid file is reported as an error).
func (u *Updater) LastOutcome() (*agentproto.UpgradeOutcome, error) {
	o, err := readOutcome(u.StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return o, err
}

// Boot is called once at startup, before the agent runs. It removes
// leftovers of earlier runs and handles a pending swap:
//
//   - this binary is the new version: the start is counted. Past
//     MaxStarts unconfirmed starts, or past the deadline, the previous
//     binary is restored and Boot returns true: exit with ExitRestart.
//     Otherwise the swap waits for Confirm (or CheckDeadline).
//   - this binary is the old version: the new one never reached central
//     (the swap failed after self-update.json was written, the service
//     manager started the old binary, or the previous binary was put back
//     by hand after the new one kept dying before Boot): recorded as
//     rolled_back, since the previous version runs again.
//   - any other version (installed by hand since): the file is dropped.
func (u *Updater) Boot() (restart bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	exe, exeErr := u.exePath()
	if exeErr == nil {
		removeLeftovers(u.fs(), exe)
	}
	p, err := readPending(u.StateDir)
	if errors.Is(err, fs.ErrNotExist) {
		if exeErr == nil {
			dropStalePointer(exe)
		}
		return false
	}
	file := filepath.Join(u.StateDir, pendingFile)
	if err != nil {
		slog.Warn("self-update: ignoring an invalid state file", "file", file, "error", err)
		u.clearPending(exe)
		return false
	}
	switch u.Version {
	case p.To:
		p.Starts++
		now := u.now()
		switch {
		case p.Starts > u.maxStarts():
			return u.rollbackLocked(p, fmt.Sprintf("%s started %d times without reaching central", p.To, p.Starts-1))
		case p.Starts == 1:
			p.Deadline = now.Add(u.confirmWindow())
		case !now.Before(p.Deadline):
			return u.rollbackLocked(p, fmt.Sprintf("%s did not reach central by %s", p.To, p.Deadline.UTC().Format(time.RFC3339)))
		}
		if err := writeAtomic(file, p); err != nil {
			slog.Error("self-update: update the state file", "file", file, "error", err)
		}
		u.pending = &p
		slog.Info("self-update: running the new version; it is kept once it reaches central",
			"from", p.From, "to", p.To, "start", p.Starts, "deadline", p.Deadline.UTC().Format(time.RFC3339))
		return false
	case p.From:
		// The previous binary runs again although the new one never
		// reached central: the swap's last step failed, the service
		// manager started the old file, or someone put it back by hand
		// (say after the new one died on every start before Boot).
		u.clearPending(exe)
		if o, _ := readOutcome(u.StateDir); o == nil || o.Version != p.To || o.State != StateRolledBack {
			why := fmt.Sprintf("%s never reached central (it did not start, or exited before start-up)", p.To)
			if p.Starts > 0 {
				why = fmt.Sprintf("%s started %s without reaching central", p.To, times(p.Starts))
			}
			u.record(p.To, StateRolledBack, why+"; back on "+p.From)
		}
		return false
	default:
		slog.Info("self-update: dropping the state of a swap to another version", "from", p.From, "to", p.To, "running", u.Version)
		u.clearPending(exe)
		return false
	}
}

// times is "once" or "<n> times".
func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprintf("%d times", n)
}

// StateRolledBack is the outcome state of a rolled back self-update.
const StateRolledBack = "rolled_back"

// FailStart is called when the agent cannot start at all (a config error
// the new version refuses): when this binary is an unconfirmed new version
// it rolls back at once and returns true (exit with ExitRestart).
//
// The agent may not have been able to read state_dir from agent.yaml, so
// when StateDir holds no swap of this version, FailStart also looks in the
// state directory recorded next to the executable by the swap (and from
// then on uses that directory as StateDir).
func (u *Updater) FailStart(reason string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	p, err := readPending(u.StateDir)
	if err != nil || p.To != u.Version {
		exe, xerr := u.exePath()
		if xerr != nil {
			return false
		}
		dir, perr := readPointer(exe)
		if perr != nil || filepath.Clean(dir) == filepath.Clean(u.StateDir) {
			return false
		}
		if p, err = readPending(dir); err != nil || p.To != u.Version {
			return false
		}
		slog.Info("self-update: found the swap through the state directory recorded next to the executable", "state_dir", dir)
		u.StateDir = dir
	}
	return u.rollbackLocked(p, fmt.Sprintf("%s could not start: %s", p.To, reason))
}

// Deadline is when the running unconfirmed version is rolled back; ok is
// false when nothing is pending.
func (u *Updater) Deadline() (deadline time.Time, ok bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pending == nil {
		return time.Time{}, false
	}
	return u.pending.Deadline, true
}

// Confirm keeps the running new version: called after each push central
// accepted, it removes the previous binary and self-update.json and records
// "ok" the first time. Without a pending swap it does nothing.
func (u *Updater) Confirm() {
	u.mu.Lock()
	defer u.mu.Unlock()
	p := u.pending
	if p == nil {
		return
	}
	exe, err := u.exePath()
	if err == nil {
		if err := removeIfExists(u.fs(), exe+previousSuffix); err != nil {
			slog.Warn("self-update: remove the previous binary", "file", exe+previousSuffix, "error", err)
		}
	}
	u.record(p.To, "ok", "")
	u.clearPending(exe)
	u.pending = nil
	slog.Info("self-update: confirmed; the new version reached central", "from", p.From, "to", p.To)
}

// CheckDeadline rolls back the running unconfirmed version once its
// deadline has passed, and then returns true: exit with ExitRestart.
func (u *Updater) CheckDeadline() (restart bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	p := u.pending
	if p == nil || u.now().Before(p.Deadline) {
		return false
	}
	return u.rollbackLocked(*p, fmt.Sprintf("%s did not reach central within %s", p.To, u.confirmWindow()))
}

// rollbackLocked restores the previous binary, records rolled_back with
// reason and removes self-update.json. It returns true when the previous
// binary is back (exit with ExitRestart); when it cannot be restored the
// new version keeps running and the failure is recorded.
func (u *Updater) rollbackLocked(p Pending, reason string) bool {
	u.pending = nil
	exe, err := u.exePath()
	if err == nil {
		err = restore(u.fs(), u.windows(), exe)
	}
	if err != nil {
		u.clearPending(exe)
		u.record(p.To, "failed", reason+"; the rollback to "+p.From+" failed: "+err.Error())
		return false
	}
	u.record(p.To, StateRolledBack, reason+"; rolled back to "+p.From)
	u.clearPending(exe)
	return true
}

// clearPending removes self-update.json and, when exe is known (not ""),
// the state directory pointer next to it. Errors are logged.
func (u *Updater) clearPending(exe string) {
	if err := removeIfExists(osFS{}, filepath.Join(u.StateDir, pendingFile)); err != nil {
		slog.Error("self-update: remove the state file", "file", filepath.Join(u.StateDir, pendingFile), "error", err)
	}
	if exe != "" {
		if err := removeIfExists(osFS{}, exe+pointerSuffix); err != nil {
			slog.Warn("self-update: remove the state directory pointer", "file", exe+pointerSuffix, "error", err)
		}
	}
}
