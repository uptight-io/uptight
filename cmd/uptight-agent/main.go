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

	"github.com/brandonmc21/uptight/internal/agent"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/logging"
	"github.com/brandonmc21/uptight/internal/secrets"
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
	if err != nil {
		slog.Error("agent config error: "+err.Error()+"; fix "+path+", then restart uptight-agent", "file", path)
		return exitConfig
	}
	a, err := agent.New(cfg, Version, deps())
	if err != nil {
		slog.Error("start agent", "error", err)
		return 1
	}
	slog.Info("uptight-agent starting", "version", Version, "agent_id", a.ID(), "central_url", cfg.CentralURL)
	if err := a.Run(ctx); err != nil {
		slog.Error("agent failed", "error", err)
		return 1
	}
	slog.Info("uptight-agent stopped")
	return 0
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
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", it.Kind, it.Identity, it.State, it.Description)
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
	fmt.Fprintln(stdout, remediationLine(agent.RemediationSupport(cfg, d)))
	switch auto, ok, reason := agent.UpgradeSupport(cfg, d); {
	case !auto:
		fmt.Fprintln(stdout, "Auto-upgrade: off (auto_upgrade: false)")
	case ok:
		fmt.Fprintln(stdout, "Auto-upgrade: on, supported")
	default:
		fmt.Fprintln(stdout, "Auto-upgrade: on, not supported: "+reason)
	}
	return 0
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
