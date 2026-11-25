package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agent/rootsafe"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/debversion"
)

// The root helper: `uptight-agent remediate-apply`, run as root by
// uptight-agent-remediate.service when uptight-agent-remediate.path sees
// the request file. It is a subcommand of the agent binary rather than a
// shell script so that it validates the request with exactly the agent's
// code (agentproto.ValidateRemediationOrder, the agent.yaml lists,
// debversion), re-reads agent.yaml itself, and runs apt with an argv
// (exec, never a shell): nothing from the request is ever parsed by a
// shell, and every package name and version passed to apt has been
// validated against the Debian character sets first.
//
// It trusts nothing in the request file. In order, it:
//   - reads the request (a root-owned regular file, at most 16 KiB),
//     records its id in the running file and deletes it;
//   - refuses unless agent.yaml enables remediation and every package
//     passes the lists, is installed and is valid;
//   - skips held packages (apt-mark hold) and packages already at or above
//     their target;
//   - runs apt-get update (bounded), takes each package's apt candidate
//     (the host's own sources and pins) and keeps it only when it is newer
//     than the installed version and at or above the target;
//   - simulates the install and refuses when apt would remove a package or
//     touch a denied or (without allow_kernel) kernel package;
//   - installs exactly pkg=candidate with --only-upgrade --no-remove,
//     keeping changed conffiles, and never reboots;
//   - writes the result (per package, plus /run/reboot-required) for the
//     agent to report, and removes the running file.

const (
	// remUpdateTimeout bounds apt-get update; the install is never killed.
	remUpdateTimeout = 5 * time.Minute
	// remQueryTimeout bounds each dpkg-query, apt-mark, apt-cache and
	// simulation run.
	remQueryTimeout = 2 * time.Minute
	// remOutputKeep is how much of each command's output is kept.
	remOutputKeep = 64 << 10
	// remPATH is the PATH apt runs with.
	remPATH = "/usr/sbin:/usr/bin:/sbin:/bin"
)

// RemediationExec runs one command of the helper: name with args, with
// stdin closed and env added to a fixed environment. It returns the
// combined output (its tail when long), the exit code, and an error only
// when the command could not be run (or was stopped by ctx). Tests replace
// it.
type RemediationExec func(ctx context.Context, env []string, name string, args ...string) ([]byte, int, error)

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	b   []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = append([]byte(nil), t.b[len(t.b)-t.max:]...)
	}
	return len(p), nil
}

// ExecRemediation is the real RemediationExec: PATH is remPATH and LC_ALL
// is C. A nil ctx runs the command to completion (the install: dpkg is
// never killed midway).
func ExecRemediation(ctx context.Context, env []string, name string, args ...string) ([]byte, int, error) {
	var cmd *exec.Cmd
	if ctx == nil {
		cmd = exec.Command(name, args...)
	} else {
		cmd = exec.CommandContext(ctx, name, args...)
	}
	cmd.Env = append([]string{"PATH=" + remPATH, "LC_ALL=C"}, env...)
	out := &tailBuffer{max: remOutputKeep}
	cmd.Stdout, cmd.Stderr = out, out
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return out.b, 0, nil
	case errors.As(err, &ee) && (ctx == nil || ctx.Err() == nil):
		return out.b, ee.ExitCode(), nil
	case ctx != nil && ctx.Err() != nil:
		return out.b, -1, ctx.Err()
	}
	return out.b, -1, err
}

// remApply is one run of the helper.
type remApply struct {
	paths   RemediationPaths
	cfgPath string
	run     RemediationExec
	now     func() time.Time
	// rootChecks makes the request file and agent.yaml checks of a root
	// run (root-owned, not group- or world-writable).
	rootChecks bool

	out bytes.Buffer // apt output kept for the result
	// staleLists is why apt-get update did not refresh the package lists
	// ("" when it did): a candidate below the target may then be stale.
	staleLists string
	// retryable marks the result as worth retrying soon (Retryable).
	retryable bool
}

// RemediateApply runs the helper once with the real paths and commands:
// what `uptight-agent remediate-apply` does. It returns the exit code: 0
// once a result is written (or there was no request), 1 when it could not
// be.
func RemediateApply(cfgPath string, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "uptight-agent remediate-apply: must run as root (uptight-agent-remediate.service runs it)")
		return 1
	}
	p := DefaultRemediationPaths()
	if p.Dir == "" {
		fmt.Fprintln(stderr, "uptight-agent remediate-apply: remediation is supported on Debian and Ubuntu only")
		return 1
	}
	r := &remApply{paths: p, cfgPath: cfgPath, run: ExecRemediation, now: time.Now, rootChecks: true}
	return r.apply()
}

// apply runs the helper; see RemediateApply.
func (r *remApply) apply() int {
	dir := r.paths.Dir
	reqPath := filepath.Join(dir, remRequestFile)
	if _, err := os.Lstat(reqPath); errors.Is(err, os.ErrNotExist) {
		return 0 // a spurious start
	}
	if r.rootChecks {
		if bad := rootsafe.Unsafe(dir, reqPath); bad != "" {
			_ = os.Remove(reqPath)
			slog.Error("refusing the remediation request: not root-owned or writable by others", "path", bad)
			return 1
		}
	}
	o, err := readRemRequest(reqPath)
	if err != nil {
		// No id can be trusted: nothing to report against. The path unit
		// must not start again for the same file.
		_ = os.Remove(reqPath)
		slog.Error("invalid remediation request; removed", "error", err)
		return 1
	}
	// The running file first, then the request goes: while the helper
	// works the agent always sees one of them (and reports it running).
	if err := writeFileAtomic(filepath.Join(dir, remRunningFile), []byte(o.ID+"\n")); err != nil {
		_ = os.Remove(reqPath)
		slog.Error("write the running file", "error", err)
		return 1
	}
	_ = os.Remove(reqPath)
	defer os.Remove(filepath.Join(dir, remRunningFile))

	res := r.remediate(o)
	res.ID, res.At = o.ID, r.now()
	res.Output = string(bytes.ToValidUTF8(r.out.Bytes(), nil))
	if res.Packages == nil {
		res.Packages = []agentproto.RemediationPackageResult{}
	}
	if s, err := agentproto.SanitizeRemediationResult(res); err == nil {
		res = s
	}
	if err := writeRemResult(dir, res); err != nil {
		slog.Error("write the remediation result", "id", o.ID, "error", err)
		return 1
	}
	slog.Info("remediation finished", "id", o.ID, "state", res.State, "reason", res.Reason,
		"reboot_required", res.RebootRequired)
	return 0
}

// note appends a labelled command output to the result's output.
func (r *remApply) note(label string, b []byte) {
	if len(b) == 0 {
		return
	}
	fmt.Fprintf(&r.out, "$ %s\n", label)
	// Progress lines redraw with \r: keep what a terminal would show.
	for _, line := range strings.SplitAfter(string(b), "\n") {
		nl := strings.HasSuffix(line, "\n")
		line = strings.TrimRight(line, "\r\n")
		if i := strings.LastIndexByte(line, '\r'); i >= 0 {
			line = line[i+1:]
		}
		if line != "" || nl {
			r.out.WriteString(line + "\n")
		}
	}
}

// refuseAll is a refused result naming every package with reason, unless
// the package already has a more specific one in pkgs.
func refuseAll(o agentproto.RemediationOrder, reason string, pkgs map[string]agentproto.RemediationPackageResult) agentproto.RemediationResult {
	res := agentproto.RemediationResult{State: agentproto.RemediationRefused, Reason: reason}
	for _, p := range o.Packages {
		pr, ok := pkgs[p.Name]
		if !ok || pr.State == "" {
			pr = agentproto.RemediationPackageResult{Name: p.Name, Target: p.Version, From: pr.From,
				State: agentproto.PkgRefused, Reason: reason}
		}
		res.Packages = append(res.Packages, pr)
	}
	return res
}

// remediate decides and applies; the caller sets ID, At and Output.
func (r *remApply) remediate(o agentproto.RemediationOrder) agentproto.RemediationResult {
	if r.rootChecks {
		if bad := rootsafe.Unsafe(r.cfgPath); bad != "" {
			return refuseAll(o, bad+" must be root-owned and not group- or world-writable", nil)
		}
	}
	cfg, err := LoadConfig(r.cfgPath)
	if err != nil {
		return refuseAll(o, "agent.yaml: "+err.Error(), nil)
	}
	rc := cfg.Remediation
	if !rc.Enabled {
		return refuseAll(o, errRemediationOff.Error(), nil)
	}

	// The host's lists and dpkg's view of every package.
	pkgs := map[string]agentproto.RemediationPackageResult{}
	refused := 0
	for _, p := range o.Packages {
		pr := agentproto.RemediationPackageResult{Name: p.Name, Target: p.Version}
		if why := rc.packageRefusal(p.Name, false); why != "" {
			pr.State, pr.Reason = agentproto.PkgRefused, why
		} else if v, err := r.installed(p.Name); err != nil {
			pr.State, pr.Reason = agentproto.PkgRefused, err.Error()
		} else {
			pr.From = v
		}
		if pr.State != "" {
			refused++
		}
		pkgs[p.Name] = pr
	}
	if refused > 0 {
		return refuseAll(o, fmt.Sprintf("%d of %d packages refused by this host", refused, len(o.Packages)), pkgs)
	}

	held, err := r.holds()
	if err != nil {
		return r.failAll(o, pkgs, "apt-mark showhold failed: "+err.Error())
	}
	var todo []agentproto.RemediationPackage
	for _, p := range o.Packages {
		pr := pkgs[p.Name]
		switch ge, err := r.dpkgCompare(pr.From, "ge", p.Version); {
		case err != nil:
			pr.State, pr.Reason = agentproto.PkgFailed, err.Error()
		case ge:
			pr.State, pr.To = agentproto.PkgUpToDate, pr.From
		case held[p.Name]:
			pr.State, pr.Reason = agentproto.PkgHeld, "apt-mark hold is set for "+p.Name
		default:
			todo = append(todo, p)
		}
		pkgs[p.Name] = pr
	}
	if len(todo) == 0 {
		return r.finish(o, pkgs, "")
	}

	// Refresh the lists. Its status is kept, not acted on: one
	// unreachable third-party repository must not stop a security fix.
	ctx, cancel := context.WithTimeout(context.Background(), remUpdateTimeout)
	out, code, err := r.run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", "update", "-q",
		"-o", "DPkg::Lock::Timeout=120")
	cancel()
	r.note("apt-get update", out)
	if err != nil || code != 0 {
		fmt.Fprintf(&r.out, "apt-get update did not succeed (exit %d); using the package lists as they are\n", code)
		r.staleLists = fmt.Sprintf("apt-get update failed (exit %d)", code)
		if errors.Is(err, context.DeadlineExceeded) {
			r.staleLists = "apt-get update timed out"
		}
		if aptLocked(out) {
			r.staleLists = "apt is locked by another process (apt-daily or unattended-upgrades?)"
		}
	}
	// notAvailable is a package's not_available reason: with stale lists,
	// the fixed version may well be in the archive, so the result is
	// worth retrying soon instead of a verdict on the host's sources.
	notAvailable := func(why string) string {
		if r.staleLists == "" {
			return why
		}
		r.retryable = true
		return why + "; but " + r.staleLists + ", so the package lists may be stale: try again later"
	}

	// Each package's candidate: newer than installed, at or above the target.
	var args []string
	var install []string
	for _, p := range todo {
		pr := pkgs[p.Name]
		cand, err := r.candidate(p.Name)
		switch {
		case err != nil:
			pr.State, pr.Reason = agentproto.PkgFailed, err.Error()
		case cand == "":
			pr.State, pr.Reason = agentproto.PkgNotAvailable, notAvailable("no installation candidate in this host's apt sources")
		default:
			newer, err1 := r.dpkgCompare(cand, "gt", pr.From)
			enough, err2 := r.dpkgCompare(cand, "ge", p.Version)
			switch {
			case err1 != nil || err2 != nil:
				pr.State, pr.Reason = agentproto.PkgFailed, errors.Join(err1, err2).Error()
			case !newer:
				pr.State, pr.Reason = agentproto.PkgNotAvailable, notAvailable("the apt candidate "+cand+
					" is not newer than the installed version (never downgraded)")
			case !enough:
				pr.State, pr.Reason = agentproto.PkgNotAvailable, notAvailable("the apt candidate "+cand+
					" is below the target; the fixed version is not in this host's apt sources")
			default:
				pr.To = cand
				args = append(args, p.Name+"="+cand)
				install = append(install, p.Name)
			}
		}
		pkgs[p.Name] = pr
	}
	if len(args) == 0 {
		return r.finish(o, pkgs, "")
	}

	// Simulate first: what apt would remove, install or upgrade.
	base := []string{"install", "-q", "--only-upgrade", "--no-remove", "--no-install-recommends",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	ctx, cancel = context.WithTimeout(context.Background(), remQueryTimeout)
	out, code, err = r.run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get",
		slices.Concat([]string{"-s"}, base, args)...)
	cancel()
	if err != nil || code != 0 {
		r.note("apt-get -s install", out)
		if gone := removedInPlan(out); len(gone) > 0 {
			// --no-remove made apt stop: the upgrade needs a removal.
			return refuseAll(o, "apt would remove "+strings.Join(gone, ", ")+"; nothing was installed", nil)
		}
		return r.failSome(o, pkgs, install, "apt cannot install these versions (simulation failed)")
	}
	if why := simulationRefusal(out, rc); why != "" {
		r.note("apt-get -s install", out)
		return refuseAll(o, why, nil)
	}

	// Install. No timeout: the unit stops only this process on timeout
	// (KillMode=process), so apt-get and dpkg always run to completion.
	out, code, err = r.run(nil, []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1",
		"APT_LISTCHANGES_FRONTEND=none"}, "apt-get",
		slices.Concat([]string{"-y"}, base, []string{"-o", "DPkg::Lock::Timeout=240"}, args)...)
	r.note("apt-get install "+strings.Join(args, " "), out)
	installErr := ""
	switch {
	case err != nil:
		installErr = "apt-get install could not run: " + err.Error()
	case code != 0:
		installErr = fmt.Sprintf("apt-get install failed (exit %d)", code)
		if aptLocked(out) {
			installErr += ": dpkg is locked by another process"
			r.retryable = true
		}
	}
	// What is installed now decides each package's outcome.
	for _, name := range install {
		pr := pkgs[name]
		now, err := r.installed(name)
		switch ok, cerr := r.dpkgCompare(now, "ge", pr.Target); {
		case err != nil || cerr != nil:
			pr.State, pr.Reason, pr.To = agentproto.PkgFailed, cmpOr(installErr, "cannot read the installed version"), ""
		case ok && now != pr.From:
			pr.State, pr.To, pr.Reason = agentproto.PkgUpgraded, now, ""
		default:
			pr.State, pr.To, pr.Reason = agentproto.PkgFailed, now, cmpOr(installErr, "still below the target after apt-get install")
		}
		pkgs[name] = pr
	}
	return r.finish(o, pkgs, installErr)
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// finish is the result from every package's outcome: succeeded when all
// are upgraded or up to date, else failed. The reboot flag comes from the
// host's reboot-required file.
func (r *remApply) finish(o agentproto.RemediationOrder, pkgs map[string]agentproto.RemediationPackageResult, reason string) agentproto.RemediationResult {
	res := agentproto.RemediationResult{State: agentproto.RemediationSucceeded}
	bad := 0
	for _, p := range o.Packages {
		pr := pkgs[p.Name]
		if pr.State != agentproto.PkgUpgraded && pr.State != agentproto.PkgUpToDate {
			bad++
		}
		res.Packages = append(res.Packages, pr)
	}
	if bad > 0 {
		res.State = agentproto.RemediationFailed
		why := fmt.Sprintf("%d of %d packages not upgraded", bad, len(o.Packages))
		if r.retryable && r.staleLists != "" {
			why += " (" + r.staleLists + ": the package lists may be stale; worth retrying)"
		}
		res.Reason = cmpOr(reason, why)
		res.Retryable = r.retryable
	}
	if r.paths.RebootRequired != "" {
		if _, err := os.Stat(r.paths.RebootRequired); err == nil {
			res.RebootRequired = true
		}
	}
	return res
}

// aptLocked reports whether apt's output says another process holds its
// lists or dpkg lock.
func aptLocked(out []byte) bool {
	for _, m := range []string{"Could not get lock", "Unable to lock directory", "Unable to acquire the dpkg frontend lock"} {
		if bytes.Contains(out, []byte(m)) {
			return true
		}
	}
	return false
}

// failAll fails every package that has no outcome yet with reason.
func (r *remApply) failAll(o agentproto.RemediationOrder, pkgs map[string]agentproto.RemediationPackageResult, reason string) agentproto.RemediationResult {
	names := make([]string, 0, len(o.Packages))
	for _, p := range o.Packages {
		names = append(names, p.Name)
	}
	return r.failSome(o, pkgs, names, reason)
}

// failSome fails the named packages with reason.
func (r *remApply) failSome(o agentproto.RemediationOrder, pkgs map[string]agentproto.RemediationPackageResult, names []string, reason string) agentproto.RemediationResult {
	for _, n := range names {
		pr := pkgs[n]
		pr.State, pr.Reason, pr.To = agentproto.PkgFailed, reason, ""
		pkgs[n] = pr
	}
	return r.finish(o, pkgs, reason)
}

// installed is name's installed version per dpkg-query: the lowest across
// architectures, of the instances that are fully installed with no error
// (db:Status-Abbrev "?i " whatever the selection: "ii", or "hi" when held).
func (r *remApply) installed(name string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), remQueryTimeout)
	defer cancel()
	out, code, err := r.run(ctx, nil, "dpkg-query", "-W", "-f=${db:Status-Abbrev}|${Version}\n", name)
	if err != nil {
		return "", fmt.Errorf("dpkg-query: %w", err)
	}
	v := ""
	if code == 0 {
		for _, line := range strings.Split(string(out), "\n") {
			st, ver, ok := strings.Cut(line, "|")
			if !ok || len(st) < 2 || st[1] != 'i' || strings.TrimSpace(st[2:]) != "" || !debversion.Valid(ver) {
				continue
			}
			if v == "" || debversion.Compare(ver, v) < 0 {
				v = ver
			}
		}
	}
	if v == "" {
		return "", errors.New("not installed")
	}
	return v, nil
}

// holds is the set of packages on apt-mark hold (any architecture).
func (r *remApply) holds() (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), remQueryTimeout)
	defer cancel()
	out, code, err := r.run(ctx, nil, "apt-mark", "showhold")
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("exit %d", code)
	}
	held := map[string]bool{}
	for _, line := range strings.Fields(string(out)) {
		name, _, _ := strings.Cut(line, ":")
		held[name] = true
	}
	return held, nil
}

// candidate is name's apt candidate version (apt-cache policy), "" when it
// has none.
func (r *remApply) candidate(name string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), remQueryTimeout)
	defer cancel()
	out, code, err := r.run(ctx, nil, "apt-cache", "policy", name)
	if err != nil {
		return "", fmt.Errorf("apt-cache policy: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("apt-cache policy: exit %d", code)
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[0] == "Candidate:" {
			if f[1] == "(none)" {
				return "", nil
			}
			if !debversion.Valid(f[1]) {
				return "", errors.New("apt-cache policy: invalid candidate version")
			}
			return f[1], nil
		}
	}
	return "", nil
}

// dpkgCompare asks dpkg whether a <op> b (op: gt, ge, lt, le, eq): dpkg
// itself is the authority on the host's version order. Both must be valid
// versions; debversion.Compare must agree, or it is an error.
func (r *remApply) dpkgCompare(a, op, b string) (bool, error) {
	if !debversion.Valid(a) || !debversion.Valid(b) {
		return false, errors.New("invalid version")
	}
	ctx, cancel := context.WithTimeout(context.Background(), remQueryTimeout)
	defer cancel()
	_, code, err := r.run(ctx, nil, "dpkg", "--compare-versions", a, op, b)
	if err != nil {
		return false, fmt.Errorf("dpkg --compare-versions: %w", err)
	}
	if code != 0 && code != 1 {
		return false, fmt.Errorf("dpkg --compare-versions: exit %d", code)
	}
	got := code == 0
	c := debversion.Compare(a, b)
	want := map[string]bool{"gt": c > 0, "ge": c >= 0, "lt": c < 0, "le": c <= 0, "eq": c == 0}[op]
	if got != want {
		return false, fmt.Errorf("dpkg and Uptight disagree on %s %s %s", a, op, b)
	}
	return got, nil
}

// removedInPlan is the packages apt's plan lists under "The following
// packages will be REMOVED:" (apt prints the plan before --no-remove stops
// it), at most 10.
func removedInPlan(out []byte) []string {
	var names []string
	in := false
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(line, "The following packages will be REMOVED"):
			in = true
		case in && strings.HasPrefix(line, " "):
			for _, f := range strings.Fields(line) {
				name, _, _ := strings.Cut(strings.TrimSuffix(f, "*"), ":")
				if agentproto.ValidDebPackage(name) && len(names) < 10 {
					names = append(names, name)
				}
			}
		default:
			in = false
		}
	}
	return names
}

// simulationRefusal reads apt-get -s output: any removal, or an install
// or upgrade of a package the host's lists refuse (deny, kernel without
// allow_kernel, Uptight's own) refuses the whole request.
func simulationRefusal(out []byte, rc RemediationConfig) string {
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		name, _, _ := strings.Cut(f[1], ":")
		switch f[0] {
		case "Remv", "Purg":
			return "apt would remove " + name + "; nothing was installed"
		case "Inst":
			if why := rc.packageRefusal(name, true); why != "" {
				return "apt would also upgrade or install " + name + " (" + why + "); nothing was installed"
			}
		}
	}
	return ""
}
