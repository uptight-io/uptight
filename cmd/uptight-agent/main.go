// Command uptight-agent is the Uptight host agent.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"

	"uptight.io/uptight/internal/agent"
	"uptight.io/uptight/internal/agent/selfupdate"
	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/logging"
	"uptight.io/uptight/internal/secrets"
)

// Version is set at build time via -ldflags.
var Version = "dev"

// exitConfig is EX_CONFIG from sysexits.h. The units set
// RestartPreventExitStatus=78, so systemd does not restart an agent whose
// agent.yaml needs editing.
const exitConfig = 78

// testDeps, when set by a test, replaces the real host dependencies.
var testDeps *agent.Deps

// usage is the command line help; %[1]s is the platform's agent.yaml.
const usage = `usage: uptight-agent <command>

commands:
  version           print the version
  run [-c %[1]s]   run the agent
  test [-c %[1]s]  run discovery once and print the inventory (contacts no central server)
  service install|uninstall|start|stop [-c agent.yaml] [-log-file path]
                    manage the agent's Windows service (elsewhere: systemd, launchd or rc.d; see the docs)
  remediate-apply [-c agent.yaml]
                    root helper of uptight-agent-remediate.service: apply central's
                    remediation request (Debian/Ubuntu deb installs; see the docs)`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Fprintln(stdout, "uptight-agent "+Version)
			return 0
		case "run":
			return runAgent(args[1:], stdout, stderr)
		case "test":
			return runTest(args[1:], stdout, stderr)
		case "service":
			return runService(args[1:], stdout, stderr)
		case "remediate-apply":
			return runRemediateApply(args[1:], stderr)
		case "selftest":
			// Not in the usage: run by a self-update on a new release
			// before it is swapped in (selfupdate.RunSelftest).
			return runSelftest(args[1:], stdout, stderr)
		}
	}
	fmt.Fprintf(stderr, usage+"\n", agent.DefaultConfigPath)
	return 2
}

func deps() agent.Deps {
	if testDeps != nil {
		return *testDeps
	}
	return agent.DefaultDeps()
}

// configFlag parses `[-c agent.yaml]` for the named subcommand.
// configFlag parses -c and, for run, -log-file.
func configFlag(name string, args []string, stderr io.Writer) (path, logFile string, ok bool) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	p := fs.String("c", agent.DefaultConfigPath, "path to agent.yaml")
	usage := fmt.Sprintf("usage: uptight-agent %s [-c agent.yaml]", name)
	var lf *string
	if name == "run" {
		lf = fs.String("log-file", "", "also append logs to this file (e.g. "+agent.DefaultLogFile+")")
		usage += " [-log-file path]"
	}
	if err := fs.Parse(args); err != nil {
		return "", "", false
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, usage)
		return "", "", false
	}
	if lf != nil {
		logFile = *lf
	}
	return *p, logFile, true
}

// runAgent implements `uptight-agent run`.
func runAgent(args []string, stdout, stderr io.Writer) int {
	path, logFile, ok := configFlag("run", args, stderr)
	if !ok {
		return 2
	}
	// Under the Windows service manager the whole run, config errors
	// included, happens inside the service; elsewhere the context ends on
	// SIGINT or SIGTERM.
	return withStopContext(func(ctx context.Context) int { return runAgentCtx(ctx, path, logFile, stdout) })
}

// runAgentCtx runs the agent until ctx ends and returns the exit code.
func runAgentCtx(ctx context.Context, path, logFile string, stdout io.Writer) int {
	closeLog, err := logging.Setup(stdout, logFile)
	defer closeLog()
	if err != nil {
		slog.Error("logging to stdout only", "error", err)
	}
	cfg, err := loadRunConfig(path)
	if err != nil {
		// A new version that a self-update just put in place and that
		// refuses this agent.yaml rolls back instead of staying stopped.
		if testDeps == nil && failStart(cfg, "agent.yaml: "+err.Error()) {
			return selfupdate.ExitRestart
		}
		slog.Error("agent config error: "+err.Error()+"; fix "+path+", then restart uptight-agent", "file", path)
		return exitConfig
	}
	d := deps()
	if testDeps == nil {
		d.SelfUpdate = agent.NewSelfUpdater(cfg, Version, path)
		if d.SelfUpdate.Boot() {
			slog.Warn("uptight-agent exiting so its service manager starts the previous version", "exit_status", selfupdate.ExitRestart)
			return selfupdate.ExitRestart
		}
	}
	a, err := agent.New(cfg, Version, d)
	if err != nil {
		if d.SelfUpdate != nil && d.SelfUpdate.FailStart(err.Error()) {
			return selfupdate.ExitRestart
		}
		slog.Error("start agent", "error", err)
		return 1
	}
	slog.Info("uptight-agent starting", "version", Version, "agent_id", a.ID(), "central_url", cfg.CentralURL)
	if err := a.Run(ctx); errors.Is(err, selfupdate.ErrRestart) {
		slog.Info("uptight-agent exiting so its service manager starts the other binary", "exit_status", selfupdate.ExitRestart)
		return selfupdate.ExitRestart
	} else if err != nil {
		slog.Error("agent failed", "error", err)
		return 1
	}
	slog.Info("uptight-agent stopped")
	return 0
}

// loadRunConfig loads agent.yaml for `run` and checks what makes it a
// config error (exit 78) rather than a failure to start: cfg is nil when
// the file itself is refused.
func loadRunConfig(path string) (*agent.Config, error) {
	cfg, err := agent.LoadConfig(path)
	if err == nil && cfg.EnrollmentToken == "" {
		// Central refuses an empty token, so without a saved key the agent
		// could never enroll.
		if _, serr := os.Stat(filepath.Join(cfg.StateDir, "agent.key")); serr != nil {
			err = errors.New("enrollment_token is required until the agent has enrolled")
		}
	}
	if err == nil {
		// agent.New would fail on these as well; checked here so a bad
		// ca_file or secrets_file is a config error too.
		if _, cerr := agent.NewClient(cfg, Version); cerr != nil {
			err = cerr
		} else if _, serr := secrets.NewResolver(cfg.SecretsFile); serr != nil {
			err = fmt.Errorf("secrets_file: %w", serr)
		}
	}
	return cfg, err
}

// runSelftest implements the hidden `uptight-agent selftest [-c
// agent.yaml]`: the start-up of `run` as far as it goes without side
// effects (flags, agent.yaml with this version's rules, the enrollment,
// ca_file and secrets_file checks, the self-updater, and the agent built
// by agent.Selftest), then "uptight-agent <version>" on stdout and exit 0.
// It writes no file, opens no log file and contacts nothing. A refused
// agent.yaml exits 78, any other failure 1; the reason is on stderr.
//
// A self-updating agent runs it on a verified download, against its own
// agent.yaml, before swapping it in (selfupdate.RunSelftest).
func runSelftest(args []string, stdout, stderr io.Writer) int {
	path, _, ok := configFlag("selftest", args, stderr)
	if !ok {
		return 2
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, nil)))
	cfg, err := loadRunConfig(path)
	if err != nil {
		fmt.Fprintln(stderr, "agent config error: "+err.Error())
		return exitConfig
	}
	d := deps()
	if testDeps == nil {
		// Built as run builds it, never booted or applied.
		d.SelfUpdate = agent.NewSelfUpdater(cfg, Version, path)
	}
	if err := agent.Selftest(cfg, Version, d); err != nil {
		fmt.Fprintln(stderr, "start agent: "+err.Error())
		return 1
	}
	fmt.Fprintln(stdout, "uptight-agent "+Version)
	return 0
}

// failStart rolls back an unconfirmed self-update when the new version
// cannot start (reason): it reports whether it did, so the agent exits
// with selfupdate.ExitRestart. Without a loaded config the state is looked
// for in the default state directory and then in the one the swap recorded
// next to the executable (a custom state_dir in an agent.yaml this version
// refuses).
func failStart(cfg *agent.Config, reason string) bool {
	if cfg == nil {
		cfg = &agent.Config{StateDir: agent.DefaultStateDir}
	}
	return agent.NewSelfUpdater(cfg, Version, "").FailStart(reason)
}

// runTest implements `uptight-agent test`: one discovery pass, printed. It
// contacts no central server.
func runTest(args []string, stdout, stderr io.Writer) int {
	path, _, ok := configFlag("test", args, stderr)
	if !ok {
		return 2
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, nil)))
	cfg, err := agent.LoadConfig(path)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	d := deps()
	if d.MachineIDPath == "" {
		d.MachineIDPath = agent.DefaultDeps().MachineIDPath
	}
	id, err := agent.PeekAgentID(d.MachineIDPath, cfg.StateDir)
	if err != nil {
		fmt.Fprintln(stderr, "agent id:", err)
		return 1
	}
	if id == "" {
		id = "none yet (generated and saved by the first run)"
	}
	fmt.Fprintf(stdout, "Agent ID: %s\n\n", id)
	res, err := agent.Discover(ctx, cfg, d)
	if err != nil {
		fmt.Fprintln(stderr, "discovery failed:", err)
		return 1
	}
	items := res.Inventory
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Kind != items[j].Kind {
			return items[i].Kind < items[j].Kind
		}
		return items[i].Identity < items[j].Identity
	})
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KIND\tIDENTITY\tSTATE\tDESCRIPTION")
	for _, it := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.Kind, it.Identity, it.State, itemDescription(it))
	}
	if err := tw.Flush(); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout)
	printTags(stdout, "AWS tags", res.AWS)
	fmt.Fprintln(stdout)
	printTags(stdout, "Facts", res.Facts)
	fmt.Fprintln(stdout)
	if res.Packages != nil {
		fmt.Fprintln(stdout, packagesLine(*res.Packages))
	}
	for _, line := range res.Summary {
		fmt.Fprintln(stdout, line)
	}
	fmt.Fprintln(stdout, remediationLine(agent.RemediationSupport(cfg, d)))
	if testDeps == nil {
		d.SelfUpdate = shellSelfUpdater(cfg)
	}
	auto, ok, method, reason := agent.UpgradeSupport(cfg, d)
	fmt.Fprintln(stdout, upgradeLine(auto, ok, method, reason))
	if note := supervisorNote(auto, ok, method); note != "" {
		fmt.Fprintln(stdout, note)
	}
	return 0
}

// itemDescription is an item's description for uptight-agent test, with
// a java item's runtime appended when known: "pid 812 · Eclipse Temurin
// 17.0.9 (from release)".
func itemDescription(it agentproto.InventoryItem) string {
	if it.Vendor == "" && it.Version == "" {
		return it.Description
	}
	rt := strings.TrimSpace(it.Vendor + " " + it.Version)
	if it.VendorSource != "" {
		rt += " (from " + it.VendorSource + ")"
	}
	if it.Description == "" {
		return rt
	}
	return it.Description + " · " + rt
}

// shellSelfUpdater is the self-updater `test` reports on. `test` is run
// from a shell, never by the service manager, so the check that a service
// manager restarts the agent would always fail here: it is skipped, and
// supervisorNote says so. The running agent checks it and reports it to
// central (Fleet).
func shellSelfUpdater(cfg *agent.Config) *selfupdate.Updater {
	su := agent.NewSelfUpdater(cfg, Version, "")
	su.Supervised = func() bool { return true }
	return su
}

// supervisorNote is the line `test` adds when signed self-update is
// otherwise supported: what it could not check from a shell.
func supervisorNote(auto, ok bool, method string) string {
	if !auto || !ok || method != agentproto.UpgradeMethodSelf {
		return ""
	}
	return "  (not checked from a shell: that the agent runs under its service manager, systemd, launchd, daemon(8) or the Windows service, which starts the new version; Fleet shows the running agent's answer)"
}

// upgradeLine describes the agent's upgrade support for `test`.
func upgradeLine(auto, ok bool, method, reason string) string {
	how := map[string]string{agentproto.UpgradeMethodApt: " (apt, through uptight-agent-upgrade)",
		agentproto.UpgradeMethodSelf: " (signed self-update)"}[method]
	switch {
	case !auto:
		return "Auto-upgrade: off (auto_upgrade: false)"
	case ok:
		return "Auto-upgrade: on, supported" + how
	default:
		return "Auto-upgrade: on, not supported" + how + ": " + reason
	}
}

// packagesLine describes a package report: "Packages: 10 dpkg packages
// (ubuntu 22.04 jammy, kernel 5.15.0-1050-aws)", or "Packages: not
// reported: <reason>". A truncated report appends ", truncated".
func packagesLine(r agentproto.PackageReport) string {
	if r.Unsupported != "" {
		return "Packages: not reported: " + r.Unsupported
	}
	host := strings.Join(slices.DeleteFunc([]string{r.OS, r.Release, r.Codename}, func(s string) bool { return s == "" }), " ")
	line := fmt.Sprintf("Packages: %d %s packages (%s, kernel %s)", len(r.Packages), r.Format, host, r.Kernel)
	if r.Truncated {
		line += ", truncated"
	}
	return line
}

// printTags prints "<title>: none", or "<title>:" and one "  k=v" line per
// tag, sorted by key.
func printTags(w io.Writer, title string, tags map[string]string) {
	if len(tags) == 0 {
		fmt.Fprintf(w, "%s: none\n", title)
		return
	}
	fmt.Fprintf(w, "%s:\n", title)
	for _, k := range slices.Sorted(maps.Keys(tags)) {
		fmt.Fprintf(w, "  %s=%s\n", k, tags[k])
	}
}

// remediationLine describes the host's remediation switch and support.
func remediationLine(enabled, supported bool, reason string) string {
	switch {
	case !enabled && supported:
		return "Remediation: off (remediation.enabled: false), supported"
	case !enabled:
		return "Remediation: off (remediation.enabled: false), not supported: " + reason
	case supported:
		return "Remediation: on, supported"
	}
	return "Remediation: on, not supported: " + reason
}

// runRemediateApply implements `uptight-agent remediate-apply`, the root
// helper uptight-agent-remediate.service runs (internal/agent/remediate_apply.go).
func runRemediateApply(args []string, stderr io.Writer) int {
	path, _, ok := configFlag("remediate-apply", args, stderr)
	if !ok {
		return 2
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(stderr, nil)))
	return agent.RemediateApply(path, stderr)
}
