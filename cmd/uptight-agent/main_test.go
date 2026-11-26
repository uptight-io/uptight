package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agent"
	"uptight.io/uptight/internal/agent/discover"
	"uptight.io/uptight/internal/agent/discover/proctest"
	"uptight.io/uptight/internal/agent/selfupdate"
	"uptight.io/uptight/internal/agentproto"
)

type fixtureRunner struct{}

func (fixtureRunner) Run(_ context.Context, cmd discover.Cmd) ([]byte, error) {
	switch {
	case filepath.Base(cmd.Name) == "pm2" && len(cmd.Args) == 1 && cmd.Args[0] == "jlist":
		return []byte(`[{"name":"worker","pm2_env":{"status":"online","restart_time":2}}]`), nil
	case cmd.Name == "systemctl" && len(cmd.Args) > 0 && cmd.Args[0] == "list-units":
		return []byte("app-api.service loaded active running Orders API\n"), nil
	}
	return nil, fmt.Errorf("unexpected command %s %v", cmd.Name, cmd.Args)
}

func TestAgentTestCommand(t *testing.T) {
	var centralHits atomic.Int32
	central := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		centralHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer central.Close()
	imds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			_, _ = w.Write([]byte("tok"))
		case "/latest/meta-data/instance-id":
			_, _ = w.Write([]byte("i-0abc"))
		case "/latest/meta-data/placement/region":
			_, _ = w.Write([]byte("us-east-1"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer imds.Close()

	root := t.TempDir()
	bin := filepath.Join(t.TempDir(), "bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "pm2"), []byte("#!/bin/sh\n"), 0o755))
	node := filepath.Join(bin, "node")
	home := proctest.PM2Home(t, 100)
	proctest.WriteProc(t, root, 100, 1, "PM2 v5.3.1: God", node, "/home/deploy", "PM2 v5.3.1: God Daemon ("+home+")\x00", 1000, 1000, 0, 0)
	proctest.WriteProc(t, root, 200, 1, "java", "/usr/bin/java", "/opt/billing", "java\x00-jar\x00/opt/billing/billing-svc-2.3.1.jar\x00", 1001, 1001, 0, 0)

	state := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(fmt.Sprintf(
		"central_url: %s\nallow_insecure_http: true\nenrollment_token: tok\nstate_dir: %s\n", central.URL, state)), 0o600))

	factsRoot := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(factsRoot, "etc"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(factsRoot, "etc", "os-release"), []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(factsRoot, "proc", "net"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(factsRoot, "proc", "net", "route"),
		[]byte("Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"+
			"eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"), 0o644))

	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte("0123456789abcdef\n"), 0o644))
	sum := sha256.Sum256([]byte("uptight-agent:0123456789abcdef"))
	wantID := hex.EncodeToString(sum[:])[:32]
	testDeps = &agent.Deps{
		ProcFS: discover.ProcFS{Root: root, ClockTicks: 100,
			BootTime: func() (time.Time, error) { return time.Now().Add(-time.Hour), nil }},
		Runner:        fixtureRunner{},
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		MachineIDPath: machineID,
		IMDSBase:      imds.URL,
		Now:           time.Now,
		Hostname:      func() (string, error) { return "web-1", nil },
		FactsRoot:     factsRoot,
		Interfaces: func(func(string) bool) ([]agent.NetInterface, error) {
			return []agent.NetInterface{{Index: 2, Name: "eth0", Up: true, Running: true,
				Addrs: []netip.Prefix{netip.MustParsePrefix("10.0.0.5/24")}}}, nil
		},
	}
	t.Cleanup(func() { testDeps = nil })

	var stdout, stderr bytes.Buffer
	code := run([]string{"test", "-c", cfgPath}, &stdout, &stderr)
	require.Equal(t, 0, code, stderr.String())
	out := stdout.String()
	require.Regexp(t, regexp.MustCompile(`(?m)^KIND\s+IDENTITY\s+STATE\s+DESCRIPTION$`), out)
	require.Contains(t, out, "Agent ID: "+wantID+"\n")
	require.Regexp(t, regexp.MustCompile(`(?m)^pm2\s+worker\s+online\s+2 restarts$`), out)
	require.Regexp(t, regexp.MustCompile(`(?m)^java\s+billing-svc\.jar\s+running\s+pid 200$`), out)
	require.Regexp(t, regexp.MustCompile(`(?m)^systemd\s+app-api\.service\s+active \(running\)\s+Orders API$`), out)
	require.Contains(t, out, "cloud=aws")
	require.Contains(t, out, "instance_id=i-0abc")
	require.Contains(t, out, "region=us-east-1")
	require.Contains(t, out, "\nFacts:\n")
	require.Contains(t, out, "  os=ubuntu\n")
	require.Contains(t, out, "  os_version=24.04\n")
	require.Contains(t, out, "  virt=ec2\n", "the IMDS lookup succeeded")
	require.Contains(t, out, "  ip=10.0.0.5\n")
	require.Contains(t, out, "  ips=10.0.0.5\n")
	if runtime.GOOS == "linux" {
		require.Contains(t, out, "\nRuntimes: none (no Docker socket configured)\n")
	} else {
		require.Contains(t, out, "\nRuntimes: none (containers are watched on Linux only)\n")
	}
	require.Zero(t, centralHits.Load(), "uptight-agent test must not contact central")
	entries, err := os.ReadDir(state)
	require.NoError(t, err)
	require.Empty(t, entries, "uptight-agent test writes no state")

	// no facts root: no facts
	testDeps.FactsRoot = ""
	stdout.Reset()
	require.Equal(t, 0, run([]string{"test", "-c", cfgPath}, &stdout, &stderr), stderr.String())
	require.Contains(t, stdout.String(), "\nFacts: none\n")
	testDeps.FactsRoot = factsRoot

	// no AWS tags: the facts still print
	noAWS := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(noAWS, []byte(fmt.Sprintf(
		"central_url: %s\nallow_insecure_http: true\nenrollment_token: tok\nstate_dir: %s\naws_metadata: false\n", central.URL, state)), 0o600))
	stdout.Reset()
	require.Equal(t, 0, run([]string{"test", "-c", noAWS}, &stdout, &stderr), stderr.String())
	require.Contains(t, stdout.String(), "AWS tags: none\n\nFacts:\n")
	require.Contains(t, stdout.String(), "  os=ubuntu\n")
	require.NotContains(t, stdout.String(), "virt=")

	// without /etc/machine-id the id is generated on the first run, not here
	require.NoError(t, os.Remove(machineID))
	stdout.Reset()
	require.Equal(t, 0, run([]string{"test", "-c", cfgPath}, &stdout, &stderr), stderr.String())
	require.Contains(t, stdout.String(), "Agent ID: none yet (generated and saved by the first run)\n")
	entries, err = os.ReadDir(state)
	require.NoError(t, err)
	require.Empty(t, entries, "uptight-agent test writes no state")
}

func TestVersionAndUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	require.Equal(t, 0, run([]string{"version"}, &stdout, &stderr))
	require.Equal(t, "uptight-agent "+Version+"\n", stdout.String())

	stdout.Reset()
	require.Equal(t, 2, run(nil, &stdout, &stderr))
	require.Contains(t, stderr.String(), "usage: uptight-agent")
}

// TestAgentExampleConfig keeps deploy/agent.example.yaml (the packaged
// /etc/uptight/agent.yaml) loadable with its placeholder central_url and
// enrollment token, and mentioning every agent.yaml key.
func TestAgentExampleConfig(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	path := filepath.Join("..", "..", "deploy", "agent.example.yaml")
	shipped, err := agent.LoadConfig(path)
	require.NoError(t, err)
	require.Equal(t, "https://uptight.example.com", shipped.CentralURL)
	require.Equal(t, "REPLACE-WITH-ENROLLMENT-TOKEN", shipped.EnrollmentToken, "the packaged agent.yaml carries a placeholder token")
	require.False(t, shipped.AllowInsecureHTTP)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	typ := reflect.TypeOf(agent.Config{})
	for i := 0; i < typ.NumField(); i++ {
		key := strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]
		require.Contains(t, string(raw), key+":", "agent.example.yaml must document %s", key)
	}
}

// TestRunConfigErrorsExit78 checks that `run` exits with EX_CONFIG, which
// the units list in RestartPreventExitStatus, and names the file and key.
func TestRunConfigErrorsExit78(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	dir := t.TempDir()
	state := t.TempDir()
	for _, tc := range []struct{ name, yaml, want string }{
		{"missing file", "", "no such file"},
		{"empty central_url", "central_url: \"\"\nenrollment_token: \"\"\n", "central_url is required"},
		{"empty token, not enrolled", "central_url: https://c.example.com\nenrollment_token: \"\"\nstate_dir: " + state + "\n",
			"enrollment_token is required until the agent has enrolled"},
		{"missing secrets_file", "central_url: https://c.example.com\nenrollment_token: t\nstate_dir: " + state + "\nsecrets_file: " + filepath.Join(dir, "nope.yaml") + "\n",
			"secrets_file: "},
		{"bad ca_file", "central_url: https://c.example.com\nenrollment_token: t\nstate_dir: " + state + "\nca_file: " + filepath.Join(dir, "nope.pem") + "\n",
			"ca_file: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".yaml")
			if tc.yaml != "" {
				require.NoError(t, os.WriteFile(path, []byte(tc.yaml), 0o600))
			}
			var stdout, stderr bytes.Buffer
			require.Equal(t, 78, run([]string{"run", "-c", path}, &stdout, &stderr))
			require.Contains(t, stdout.String(), tc.want)
			require.Contains(t, stdout.String(), "fix "+path+", then restart uptight-agent")
			require.Equal(t, 1, strings.Count(strings.TrimSpace(stdout.String()), "\n")+1, "one log line")
		})
	}
}

// TestSelftest: the hidden `selftest` a self-update runs on a new release
// before the swap goes through start-up without side effects, prints the
// version and exits 0; an agent.yaml it refuses exits non-zero with the
// reason on stderr.
func TestSelftest(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	dir := t.TempDir()
	write := func(name, yaml string) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, []byte(yaml), 0o600))
		return p
	}
	selftest := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"selftest"}, args...), &stdout, &stderr)
		return code, stdout.String(), stderr.String()
	}

	// Enrolled (agent.key) without a token, as a self-updating agent is.
	enrolled := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(enrolled, "agent.key"), []byte("k"), 0o600))
	good := write("good.yaml", "central_url: https://c.example.com\nstate_dir: "+enrolled+"\n")
	code, out, errOut := selftest("-c", good)
	require.Equal(t, 0, code, errOut)
	require.Equal(t, "uptight-agent "+Version+"\n", out)
	entries, err := os.ReadDir(enrolled)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no agent-id, buffer or self-update state is written")

	fresh := filepath.Join(t.TempDir(), "state")
	code, out, errOut = selftest("-c", write("fresh.yaml", "central_url: https://c.example.com\nenrollment_token: t\nstate_dir: "+fresh+"\n"))
	require.Equal(t, 0, code, errOut)
	require.Equal(t, "uptight-agent "+Version+"\n", out)
	require.NoDirExists(t, fresh, "run would create it; selftest does not")

	for _, tc := range []struct{ name, yaml, want string }{
		{"unknown key", "central_url: https://c.example.com\nenrollment_token: t\nstate_dir: " + enrolled + "\nnew_key: 1\n", "new_key"},
		{"http central", "central_url: http://c.example.com\nenrollment_token: t\n", "central_url must use https"},
		{"not enrolled", "central_url: https://c.example.com\nstate_dir: " + t.TempDir() + "\n", "enrollment_token is required until the agent has enrolled"},
		{"bad ca_file", "central_url: https://c.example.com\nstate_dir: " + enrolled + "\nca_file: " + filepath.Join(dir, "nope.pem") + "\n", "ca_file: "},
	} {
		code, out, errOut := selftest("-c", write(strings.ReplaceAll(tc.name, " ", "-")+".yaml", tc.yaml))
		require.Equal(t, exitConfig, code, tc.name)
		require.Empty(t, out, tc.name)
		require.Contains(t, errOut, "agent config error: ", tc.name)
		require.Contains(t, errOut, tc.want, tc.name)
	}
	code, _, errOut = selftest("-c", filepath.Join(dir, "missing.yaml"))
	require.Equal(t, exitConfig, code)
	require.Contains(t, errOut, "no such file")

	// agent.New would fail: the state directory is a file.
	notDir := filepath.Join(dir, "state-file")
	require.NoError(t, os.WriteFile(notDir, nil, 0o600))
	code, out, errOut = selftest("-c", write("statefile.yaml", "central_url: https://c.example.com\nenrollment_token: t\nstate_dir: "+notDir+"\n"))
	require.Equal(t, 1, code)
	require.Empty(t, out)
	require.Contains(t, errOut, "start agent: mkdir "+notDir+": not a directory")

	code, _, errOut = selftest("-c", good, "extra")
	require.Equal(t, 2, code)
	require.Contains(t, errOut, "usage: uptight-agent selftest [-c agent.yaml]")
	code, _, _ = selftest("-log-file", "x")
	require.Equal(t, 2, code, "only -c")

	var stdout, stderr bytes.Buffer
	run(nil, &stdout, &stderr)
	require.NotContains(t, stderr.String(), "selftest", "hidden from the usage")
}

// Every commented-out setting in the packaged agent.yaml is written as
// "#key:" (nested lines "#  key:"), so deleting only the "#" gives a valid
// line: the QA lines uncommented that way load with the token intact.
func TestAgentExampleUncommentsCleanly(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "agent.example.yaml"))
	require.NoError(t, err)
	keys := map[string]bool{}
	typ := reflect.TypeOf(agent.Config{})
	for i := 0; i < typ.NumField(); i++ {
		keys[strings.Split(typ.Field(i).Tag.Get("yaml"), ",")[0]] = true
	}
	for n, line := range strings.Split(string(raw), "\n") {
		rest, ok := strings.CutPrefix(line, "#")
		if !ok {
			continue
		}
		key, _, found := strings.Cut(strings.TrimSpace(rest), ":")
		if found && keys[key] && strings.HasPrefix(rest, " ") {
			t.Errorf("line %d: commented setting %q must be written as #%s: (no space after #)", n+1, line, key)
		}
	}
	// The plain-http swap the template describes: uncomment the two lines,
	// drop the https central_url.
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		switch {
		case strings.HasPrefix(line, "central_url: https://uptight.example.com"):
			continue
		case strings.HasPrefix(line, "#central_url: http://uptight.qa"), strings.HasPrefix(line, "#allow_insecure_http: true"):
			line = line[1:]
		}
		out = append(out, line)
	}
	p := filepath.Join(t.TempDir(), "agent.yaml")
	require.NoError(t, os.WriteFile(p, []byte(strings.Join(out, "\n")), 0o600))
	cfg, err := agent.LoadConfig(p)
	require.NoError(t, err)
	require.Equal(t, "http://uptight.qa.example.com", cfg.CentralURL)
	require.True(t, cfg.AllowInsecureHTTP)
	require.Equal(t, "REPLACE-WITH-ENROLLMENT-TOKEN", cfg.EnrollmentToken, "the token after the QA lines is still read")
}

func TestRunTestPrintsAutoUpgrade(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte("0123456789abcdef\n"), 0o644))
	testDeps = &agent.Deps{
		ProcFS:        discover.ProcFS{Root: t.TempDir(), ClockTicks: 100, BootTime: func() (time.Time, error) { return time.Now().Add(-time.Hour), nil }},
		Runner:        fixtureRunner{},
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		MachineIDPath: machineID,
		IMDSBase:      "http://127.0.0.1:1",
		Now:           time.Now,
		Hostname:      func() (string, error) { return "web-1", nil },
	}
	t.Cleanup(func() { testDeps = nil })
	for _, tc := range []struct{ extra, want string }{
		{"", "Auto-upgrade: on, not supported: not installed from the deb (nix/docker/binary)\n"},
		{"auto_upgrade: false\n", "Auto-upgrade: off (auto_upgrade: false)\n"},
	} {
		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		require.NoError(t, os.WriteFile(cfgPath, []byte(fmt.Sprintf(
			"central_url: https://c.example.com\nenrollment_token: tok\nstate_dir: %s\naws_metadata: false\n%s", t.TempDir(), tc.extra)), 0o600))
		var stdout, stderr bytes.Buffer
		require.Equal(t, 0, run([]string{"test", "-c", cfgPath}, &stdout, &stderr), stderr.String())
		require.Contains(t, stdout.String(), tc.want)
	}
}

func TestRunTestPrintsPackages(t *testing.T) {
	t.Setenv("UPTIGHT_ENROLLMENT_TOKEN", "")
	machineID := filepath.Join(t.TempDir(), "machine-id")
	require.NoError(t, os.WriteFile(machineID, []byte("0123456789abcdef\n"), 0o644))
	status, err := os.ReadFile(filepath.Join("..", "..", "internal", "agent", "discover", "testdata", "dpkg", "status"))
	require.NoError(t, err)
	root := t.TempDir()
	for rel, data := range map[string]string{
		"etc/os-release":            "ID=ubuntu\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\n",
		"var/lib/dpkg/status":       string(status),
		"proc/sys/kernel/osrelease": "5.15.0-1050-aws\n",
	} {
		p := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(data), 0o644))
	}
	testDeps = &agent.Deps{
		ProcFS:        discover.ProcFS{Root: t.TempDir(), ClockTicks: 100, BootTime: func() (time.Time, error) { return time.Now().Add(-time.Hour), nil }},
		Runner:        fixtureRunner{},
		LookPath:      func(string) (string, error) { return "", errors.New("not found") },
		MachineIDPath: machineID,
		IMDSBase:      "http://127.0.0.1:1",
		Now:           time.Now,
		Hostname:      func() (string, error) { return "web-1", nil },
		PackagesRoot:  root,
	}
	t.Cleanup(func() { testDeps = nil })
	for _, tc := range []struct{ extra, want string }{
		{"", "Packages: 10 dpkg packages (ubuntu 22.04 jammy, kernel 5.15.0-1050-aws)\n"},
		{"report_packages: false\n", "Packages: not reported: report_packages is false in agent.yaml\n"},
	} {
		cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
		require.NoError(t, os.WriteFile(cfgPath, []byte(fmt.Sprintf(
			"central_url: https://c.example.com\nenrollment_token: tok\nstate_dir: %s\naws_metadata: false\n%s", t.TempDir(), tc.extra)), 0o600))
		var stdout, stderr bytes.Buffer
		require.Equal(t, 0, run([]string{"test", "-c", cfgPath}, &stdout, &stderr), stderr.String())
		require.Contains(t, stdout.String(), tc.want)
	}
}

func TestUpgradeLine(t *testing.T) {
	require.Equal(t, "Auto-upgrade: off (auto_upgrade: false)", upgradeLine(false, true, "self", ""))
	require.Equal(t, "Auto-upgrade: on, supported (apt, through uptight-agent-upgrade)", upgradeLine(true, true, "apt", ""))
	require.Equal(t, "Auto-upgrade: on, supported (signed self-update)", upgradeLine(true, true, "self", ""))
	require.Equal(t, "Auto-upgrade: on, not supported (signed self-update): this build has no release key",
		upgradeLine(true, false, "self", "this build has no release key"))
	require.Equal(t, "Auto-upgrade: on, not supported: installed by Nix: upgrade it with Nix",
		upgradeLine(true, false, "", "installed by Nix: upgrade it with Nix"))
}

// TestTestSkipsTheSupervisorCheck: `test` runs from a shell, where the
// supervisor check always fails; it is skipped there and a note says so.
func TestTestSkipsTheSupervisorCheck(t *testing.T) {
	selfupdate.ReleaseKey = base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
	selfupdate.DefaultBaseURL = "https://downloads.example.com/uptight-agent"
	t.Cleanup(func() { selfupdate.ReleaseKey, selfupdate.DefaultBaseURL = "", "" })
	cfg := &agent.Config{StateDir: t.TempDir()}
	if !selfupdate.Supervised() {
		st := agent.NewSelfUpdater(cfg, "0.10.0", "").Status()
		require.Equal(t, selfupdate.ReasonUnsupervised, st.Reason, "what the shell sees")
	}
	auto, ok, method, reason := agent.UpgradeSupport(cfg, agent.Deps{SelfUpdate: shellSelfUpdater(cfg)})
	require.True(t, ok, reason)
	require.Equal(t, "Auto-upgrade: on, supported (signed self-update)", upgradeLine(auto, ok, method, reason))
	require.Contains(t, supervisorNote(auto, ok, method), "not checked from a shell: that the agent runs under its service manager")

	require.Empty(t, supervisorNote(true, true, agentproto.UpgradeMethodApt))
	require.Empty(t, supervisorNote(true, false, agentproto.UpgradeMethodSelf), "the reason line says enough")
	require.Empty(t, supervisorNote(false, true, agentproto.UpgradeMethodSelf))
}

// TestRestartStatusIsNotConfigError: the self-update restart status must
// differ from 78, which the units and the plist treat as "do not restart".
func TestRestartStatusIsNotConfigError(t *testing.T) {
	require.Equal(t, 75, selfupdate.ExitRestart)
	require.NotEqual(t, exitConfig, selfupdate.ExitRestart)
	unit, err := os.ReadFile(filepath.Join("..", "..", "deploy", "uptight-agent.service"))
	require.NoError(t, err)
	require.Contains(t, string(unit), "Restart=always", "systemd restarts the agent after exit 75")
	require.Contains(t, string(unit), "RestartPreventExitStatus=78\n")
	require.Contains(t, string(unit), "ReadWritePaths=-/usr/local/bin", "the self-update may replace /usr/local/bin/uptight-agent")
	plist, err := os.ReadFile(filepath.Join("..", "..", "deploy", "macos", "com.uptight.agent.plist"))
	require.NoError(t, err)
	require.Contains(t, string(plist), "<key>SuccessfulExit</key>\n    <false/>", "launchd restarts the agent after a non-zero exit")
	rc, err := os.ReadFile(filepath.Join("..", "..", "deploy", "freebsd", "uptight_agent"))
	require.NoError(t, err)
	require.Contains(t, string(rc), "daemon(8)")
	require.Contains(t, string(rc), `command_args="-r `, "daemon -r restarts the agent after any exit")
}

func TestPackagesLine(t *testing.T) {
	require.Equal(t, "Packages: 2 nix packages (nixos 24.05, kernel 6.6.30), truncated", packagesLine(agentproto.PackageReport{
		Format: "nix", OS: "nixos", Release: "24.05", Kernel: "6.6.30", Truncated: true,
		Packages: []agentproto.Package{{Name: "a", Version: "1"}, {Name: "b", Version: "2"}}}))
	require.Equal(t, "Packages: not reported: nix-store: not found", packagesLine(agentproto.PackageReport{OS: "nixos", Unsupported: "nix-store: not found"}))
}

func TestItemDescription(t *testing.T) {
	require.Equal(t, "pid 7", itemDescription(agentproto.InventoryItem{Kind: "java", Description: "pid 7"}))
	require.Equal(t, "pid 7 · Eclipse Temurin 17.0.9 (from release)", itemDescription(agentproto.InventoryItem{
		Kind: "java", Description: "pid 7", Vendor: "Eclipse Temurin", Version: "17.0.9", VendorSource: "release"}))
	require.Equal(t, "pid 7 · 17", itemDescription(agentproto.InventoryItem{Kind: "java", Description: "pid 7", Version: "17"}))
	require.Equal(t, "Azul Zulu (from path)", itemDescription(agentproto.InventoryItem{Kind: "java", Vendor: "Azul Zulu", VendorSource: "path"}))
}
