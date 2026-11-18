package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// These tests run dist/ubuntu-*/debian/uptight-agent-upgrade, the root script
// uptight-agent-upgrade.service runs, against fake apt-get, apt-cache,
// apt-mark, dpkg, dpkg-query and timeout on PATH, and the upgrade-unit
// blocks of the uptight-agent maintainer scripts against fake systemd helpers.

const upgradeScript = debDir + "/uptight-agent-upgrade"

// fakeApt is what the fake tools answer.
type fakeApt struct {
	installed  string // dpkg-query ${Version}; "" = not installed
	hold       string // apt-mark showhold output
	updateRC   int
	updateOut  string
	madison    []string // Debian versions apt-cache madison lists
	installRC  int
	installOut string
	timeoutRC  int // non-zero: the fake timeout exits with it and runs nothing
}

// fakeTool logs its name, argv and whether the request file exists, then
// runs body.
const fakeToolHead = `#!/bin/sh
p=no
[ -e "$UPTIGHT_UPGRADE_DIR/request" ] && p=yes
echo "$(basename "$0") $* request-present=$p" >> "$FAKE_LOG"
`

var fakeTools = map[string]string{
	"dpkg-query": `[ -n "$FAKE_INSTALLED" ] || exit 1
printf '%s' "$FAKE_INSTALLED"
`,
	"apt-mark": `[ "$1" = showhold ] || exit 2
[ -z "$FAKE_HOLD" ] || printf '%s\n' "$FAKE_HOLD"
`,
	"apt-get": `case "$1" in
update) printf '%s' "$FAKE_UPDATE_OUT"; exit "${FAKE_UPDATE_RC:-0}" ;;
install) printf '%s' "$FAKE_INSTALL_OUT"; exit "${FAKE_INSTALL_RC:-0}" ;;
esac
exit 2
`,
	"apt-cache": `[ "$1" = madison ] || exit 2
printf '%s' "$FAKE_MADISON"
`,
	// Fixtures are chosen so that string order is Debian order.
	"dpkg": `[ "$1" = --compare-versions ] && [ "$3" = gt ] || exit 2
expr "$2" \> "$4" >/dev/null
`,
	"timeout": `if [ -n "$FAKE_TIMEOUT_RC" ]; then exit "$FAKE_TIMEOUT_RC"; fi
shift
exec "$@"
`,
}

type scriptRun struct {
	status map[string]string // nil when no status.json
	calls  []string
	dir    string
	code   int
}

func runUpgradeScript(t *testing.T, env fakeApt, request *string) scriptRun {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	bin := t.TempDir()
	for name, body := range fakeTools {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(fakeToolHead+body), 0o755))
	}
	dir := filepath.Join(t.TempDir(), "upgrade")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	if request != nil {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "request"), []byte(*request), 0o600))
	}
	logf := filepath.Join(t.TempDir(), "log")
	var madison strings.Builder
	for _, v := range env.madison {
		madison.WriteString(" uptight-agent | " + v + " | http://apt.example.com/ubuntu noble/main amd64 Packages\n")
	}
	timeoutRC := ""
	if env.timeoutRC != 0 {
		timeoutRC = strconv.Itoa(env.timeoutRC)
	}
	cmd := exec.Command("sh", upgradeScript)
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"UPTIGHT_UPGRADE_DIR="+dir,
		"FAKE_LOG="+logf,
		"FAKE_INSTALLED="+env.installed,
		"FAKE_HOLD="+env.hold,
		"FAKE_UPDATE_RC="+strconv.Itoa(env.updateRC),
		"FAKE_UPDATE_OUT="+env.updateOut,
		"FAKE_MADISON="+madison.String(),
		"FAKE_INSTALL_RC="+strconv.Itoa(env.installRC),
		"FAKE_INSTALL_OUT="+env.installOut,
		"FAKE_TIMEOUT_RC="+timeoutRC,
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	r := scriptRun{dir: dir}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else {
		require.NoError(t, err)
	}
	require.Empty(t, stderr.String())
	if raw, err := os.ReadFile(logf); err == nil {
		r.calls = strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "status.json")); err == nil {
		var m map[string]string
		require.NoError(t, json.Unmarshal(raw, &m), "status.json: %q", raw)
		r.status = m
	}
	// The request is always gone, and was gone before any tool ran.
	require.NoFileExists(t, filepath.Join(dir, "request"))
	for _, c := range r.calls {
		require.True(t, strings.HasSuffix(c, " request-present=no"), "a tool ran while the request existed: %s", c)
	}
	return r
}

func calls(r scriptRun, prefix string) []string {
	var out []string
	for _, c := range r.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, strings.TrimSuffix(c, " request-present=no"))
		}
	}
	return out
}

func req(s string) *string { return &s }

const installCall = "apt-get install -y -q --no-install-recommends --no-remove -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o DPkg::Lock::Timeout=240 uptight-agent="

func TestUpgradeScriptInstallsHighestRevision(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{
		installed: "0.8.0-0uptight1~24.04",
		madison: []string{"0.8.1-0uptight1~24.04", "0.8.1-0uptight2~24.04",
			"0.8.10-0uptight1~24.04", "0.8.0-0uptight1~24.04"},
	}, req("0.8.1\n"))
	require.Zero(t, r.code)
	require.Equal(t, []string{"timeout 300 apt-get update -q -o DPkg::Lock::Timeout=120"}, calls(r, "timeout "))
	require.Equal(t, []string{"apt-get update -q -o DPkg::Lock::Timeout=120"}, calls(r, "apt-get update"))
	require.Equal(t, []string{installCall + "0.8.1-0uptight2~24.04"}, calls(r, "apt-get install"))
	require.Equal(t, "0.8.1", r.status["version"])
	require.Equal(t, "ok", r.status["state"])
	_, err := time.Parse(time.RFC3339, r.status["at"])
	require.NoError(t, err)
	require.Regexp(t, `^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`, r.status["at"])
	fi, err := os.Stat(filepath.Join(r.dir, "status.json"))
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o600), fi.Mode().Perm())
	entries, err := os.ReadDir(r.dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "status.json", entries[0].Name())
}

func TestUpgradeScriptDeletesRequestFirst(t *testing.T) {
	// runUpgradeScript checks every call ran after the request was gone;
	// here: the first tool call is dpkg-query.
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.1-1"}}, req("0.8.1\n"))
	require.NotEmpty(t, r.calls)
	require.True(t, strings.HasPrefix(r.calls[0], "dpkg-query "), r.calls[0])
}

func TestUpgradeScriptInvalidRequest(t *testing.T) {
	for _, v := range []string{"0.8", "0.8.1; rm -rf /", "../x", "01.8.1", "", strings.Repeat("9", 70), "0.8.1-1", " 0.8.1"} {
		t.Run(v, func(t *testing.T) {
			r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.1-1"}}, req(v+"\n"))
			require.Zero(t, r.code)
			require.Equal(t, "invalid", r.status["state"])
			require.Equal(t, "", r.status["version"])
			require.Equal(t, "request is not x.y.z", r.status["error"])
			require.Empty(t, calls(r, "apt-get"))
		})
	}
	t.Run("crlf is tolerated", func(t *testing.T) {
		r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.1-1"}}, req("0.8.1\r\n"))
		require.Equal(t, "ok", r.status["state"])
		require.Equal(t, []string{installCall + "0.8.1-1"}, calls(r, "apt-get install"))
	})
}

func TestUpgradeScriptVersionGuards(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.1-0uptight1~24.04", madison: []string{"0.8.1-0uptight1~24.04"}}, req("0.8.1\n"))
	require.Equal(t, "ok", r.status["state"])
	require.Equal(t, "already installed", r.status["error"])
	require.Empty(t, calls(r, "apt"))
	require.Empty(t, calls(r, "timeout"))

	r = runUpgradeScript(t, fakeApt{installed: "0.8.2-0uptight1~24.04", madison: []string{"0.8.1-0uptight1~24.04"}}, req("0.8.1\n"))
	require.Equal(t, "invalid", r.status["state"])
	require.Equal(t, "0.8.1", r.status["version"])
	require.Equal(t, "would downgrade from 0.8.2", r.status["error"])
	require.Empty(t, calls(r, "apt"))

	r = runUpgradeScript(t, fakeApt{installed: "0.10.0-1", madison: []string{"0.9.0-1"}}, req("0.9.0\n"))
	require.Equal(t, "invalid", r.status["state"], "numeric, not string, comparison")

	r = runUpgradeScript(t, fakeApt{installed: "", madison: []string{"0.8.1-1"}}, req("0.8.1\n"))
	require.Equal(t, "ok", r.status["state"], "not installed (dpkg-query fails): installs")
	require.Equal(t, []string{installCall + "0.8.1-1"}, calls(r, "apt-get install"))
}

func TestUpgradeScriptHeld(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", hold: "uptight-agent", madison: []string{"0.8.1-1"}}, req("0.8.1\n"))
	require.Equal(t, "held", r.status["state"])
	require.Equal(t, "apt-mark hold is set for uptight-agent", r.status["error"])
	require.Empty(t, calls(r, "apt-get"))

	r = runUpgradeScript(t, fakeApt{installed: "0.8.0-1", hold: "uptight-agent-tools\nnginx", madison: []string{"0.8.1-1"}}, req("0.8.1\n"))
	require.Equal(t, "ok", r.status["state"])
	require.Len(t, calls(r, "apt-get install"), 1)
}

func TestUpgradeScriptNotInRepo(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.10-0uptight1~24.04"}}, req("0.8.1\n"))
	require.Equal(t, "not_in_repo", r.status["state"])
	require.True(t, strings.HasSuffix(r.status["error"], "no uptight-agent 0.8.1 in the apt sources"), r.status["error"])
	require.Empty(t, calls(r, "apt-get install"))
}

func TestUpgradeScriptToleratesUpdateFailure(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", updateRC: 100,
		updateOut: "E: Failed to fetch http://other.example/dists/x", madison: []string{"0.8.1-1"}}, req("0.8.1\n"))
	require.Equal(t, "ok", r.status["state"])
	require.Len(t, calls(r, "apt-get install"), 1)
}

func TestUpgradeScriptLocked(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.1-1"}, installRC: 100,
		installOut: "E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1234 (unattended-upgr)"}, req("0.8.1\n"))
	require.Equal(t, "locked", r.status["state"])
	require.Contains(t, r.status["error"], "Could not get lock")

	r = runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.1-1"}, installRC: 100,
		installOut: "E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), is another process using it?"}, req("0.8.1\n"))
	require.Equal(t, "locked", r.status["state"])
}

func TestUpgradeScriptUpdateLockedIsLocked(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", updateRC: 100,
		updateOut: "E: Could not get lock /var/lib/apt/lists/lock. It is held by process 99 (apt-get)",
		madison:   []string{"0.8.0-1"}}, req("0.8.1\n"))
	require.Equal(t, "locked", r.status["state"])
	require.Empty(t, calls(r, "apt-get install"))
}

func TestUpgradeScriptUpdateTimeout(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", timeoutRC: 124, madison: []string{"0.8.0-1"}}, req("0.8.1\n"))
	require.Equal(t, "locked", r.status["state"])
	require.Empty(t, calls(r, "apt-get"), "the update never ran")

	r = runUpgradeScript(t, fakeApt{installed: "0.8.0-1", timeoutRC: 124, madison: []string{"0.8.1-1"}}, req("0.8.1\n"))
	require.Equal(t, "ok", r.status["state"], "a hung update does not block a version already in the lists")
	require.Equal(t, []string{installCall + "0.8.1-1"}, calls(r, "apt-get install"))
}

func TestUpgradeScriptFailedErrorTail(t *testing.T) {
	tail := "line one\x01 with a\ttab\nand \"quoted\" back\\slash end"
	out := strings.Repeat("x", 5000-len(tail)) + tail
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.1-1"}, installRC: 100, installOut: out}, req("0.8.1\n"))
	require.Equal(t, "failed", r.status["state"])
	want := strings.ReplaceAll(out[len(out)-2048:], "\x01", "")
	require.Equal(t, want, r.status["error"])
}

func TestUpgradeScriptNoRequest(t *testing.T) {
	r := runUpgradeScript(t, fakeApt{installed: "0.8.0-1", madison: []string{"0.8.1-1"}}, nil)
	require.Zero(t, r.code)
	require.Nil(t, r.status)
	require.Empty(t, r.calls)
}

var debDirs = []string{"../../dist/ubuntu-18.04/debian", "../../dist/ubuntu-20.04/debian",
	"../../dist/ubuntu-22.04/debian", "../../dist/ubuntu-24.04/debian"}

func TestUpgradeScriptMode(t *testing.T) {
	for _, d := range debDirs {
		fi, err := os.Stat(filepath.Join(d, "uptight-agent-upgrade"))
		require.NoError(t, err)
		require.Equal(t, fs.FileMode(0o111), fi.Mode().Perm()&0o111, "%s/uptight-agent-upgrade must be executable", d)
	}
}

// noComments drops comment lines of a unit file.
func noComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

func readDeb(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(debDir, name))
	require.NoError(t, err)
	return string(raw)
}

func TestUpgradeUnits(t *testing.T) {
	svc := readDeb(t, "uptight-agent-upgrade.service")
	for _, want := range []string{"Type=oneshot", "User=root", "ExecStart=/usr/lib/uptight-agent/uptight-agent-upgrade",
		"TimeoutStartSec=15min", "KillMode=process", "NEEDRESTART_SUSPEND=1", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive"} {
		require.Contains(t, svc, want)
	}
	code := noComments(svc)
	for _, bad := range []string{"[Install]", "PartOf=", "BindsTo=", "Requires=", "Requisite=", "uptight-agent.service"} {
		require.NotContains(t, code, bad)
	}

	path := readDeb(t, "uptight-agent-upgrade.path")
	for _, want := range []string{"PathExists=/var/lib/uptight-agent/upgrade/request",
		"Unit=uptight-agent-upgrade.service", "[Install]", "WantedBy=paths.target"} {
		require.Contains(t, path, want)
	}

	require.NotContains(t, readDeb(t, "uptight-agent.service"), "uptight-agent-upgrade")

	rules := readDeb(t, "rules")
	for _, want := range []string{
		"override_dh_installdeb:",
		"[ -e debian/uptight-agent/usr/lib/systemd/system/uptight-agent.service ] && d=debian/uptight-agent/usr/lib/systemd/system",
		"install -D -m 0644 debian/uptight-agent-upgrade.service $$d/uptight-agent-upgrade.service",
		"install -D -m 0644 debian/uptight-agent-upgrade.path $$d/uptight-agent-upgrade.path",
		"\tdh_installdeb\n",
	} {
		require.Contains(t, rules, want)
	}
	require.Contains(t, readDeb(t, "uptight-agent.install"), "debian/uptight-agent-upgrade usr/lib/uptight-agent/\n")
}

func TestUpgradeUnitsMaintainerBlocks(t *testing.T) {
	bin := t.TempDir()
	logf := filepath.Join(t.TempDir(), "log")
	for _, name := range []string{"deb-systemd-helper", "deb-systemd-invoke", "systemctl"} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name),
			[]byte("#!/bin/sh\necho \"$(basename \"$0\") $*\" >> \""+logf+"\"\nexit 0\n"), 0o755))
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	logged := func() []string {
		raw, err := os.ReadFile(logf)
		if os.IsNotExist(err) {
			return nil
		}
		require.NoError(t, err)
		require.NoError(t, os.Remove(logf))
		return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	var all []string

	postinst := shellBlock(t, filepath.Join(debDir, "uptight-agent.postinst"), "upgrade_units_postinst")
	run := t.TempDir()
	up := filepath.Join(t.TempDir(), "uptight-agent", "upgrade")
	_, err := runShell(t, postinst, `upgrade_units_postinst "$1" "$2"`, run, up)
	require.NoError(t, err)
	fi, err := os.Stat(up)
	require.NoError(t, err)
	require.True(t, fi.IsDir())
	require.Equal(t, fs.FileMode(0o700), fi.Mode().Perm())
	got := logged()
	require.Equal(t, []string{
		"deb-systemd-helper unmask uptight-agent-upgrade.path",
		"deb-systemd-helper --quiet was-enabled uptight-agent-upgrade.path",
		"deb-systemd-helper enable uptight-agent-upgrade.path",
		"systemctl --system daemon-reload",
		"deb-systemd-invoke start uptight-agent-upgrade.path",
	}, got)
	all = append(all, got...)

	_, err = runShell(t, postinst, `upgrade_units_postinst "$1" "$2"`, filepath.Join(run, "missing"), up)
	require.NoError(t, err)
	got = logged()
	for _, l := range got {
		require.False(t, strings.HasPrefix(l, "systemctl") || strings.HasPrefix(l, "deb-systemd-invoke"), l)
	}
	all = append(all, got...)

	prerm := shellBlock(t, filepath.Join(debDir, "uptight-agent.prerm"), "upgrade_units_prerm")
	_, err = runShell(t, "set -e\n"+prerm, `upgrade_units_prerm "$1" "$2"`, "remove", run)
	require.NoError(t, err)
	got = logged()
	require.Equal(t, []string{"deb-systemd-invoke stop uptight-agent-upgrade.path"}, got)
	all = append(all, got...)
	_, err = runShell(t, "set -e\n"+prerm, `upgrade_units_prerm "$1" "$2"`, "upgrade", run)
	require.NoError(t, err, "returns 0 under set -e")
	require.Empty(t, logged())

	postrm := shellBlock(t, filepath.Join(debDir, "uptight-agent.postrm"), "upgrade_units_postrm")
	_, err = runShell(t, "set -e\n"+postrm, `upgrade_units_postrm "$1" "$2" "$3"`, "remove", run, up)
	require.NoError(t, err)
	got = logged()
	require.Contains(t, got, "deb-systemd-helper mask uptight-agent-upgrade.path")
	require.DirExists(t, up)
	all = append(all, got...)
	_, err = runShell(t, "set -e\n"+postrm, `upgrade_units_postrm "$1" "$2" "$3"`, "upgrade", run, up)
	require.NoError(t, err, "returns 0 under set -e")
	all = append(all, logged()...)
	_, err = runShell(t, "set -e\n"+postrm, `upgrade_units_postrm "$1" "$2" "$3"`, "purge", run, up)
	require.NoError(t, err)
	got = logged()
	require.Contains(t, got, "deb-systemd-helper purge uptight-agent-upgrade.path")
	require.Contains(t, got, "deb-systemd-helper unmask uptight-agent-upgrade.path")
	require.NoDirExists(t, up)
	all = append(all, got...)

	for _, l := range all {
		require.NotContains(t, l, "uptight-agent-upgrade.service")
	}

	for script, call := range map[string]string{
		"uptight-agent.postinst": "\tupgrade_units_postinst /run/systemd/system /var/lib/uptight-agent/upgrade\n",
		"uptight-agent.prerm":    "\nupgrade_units_prerm \"$1\" /run/systemd/system\n",
		"uptight-agent.postrm":   "\nupgrade_units_postrm \"$1\" /run/systemd/system /var/lib/uptight-agent/upgrade\n",
	} {
		s := readDeb(t, script)
		require.Equal(t, 1, strings.Count(s, call), "%s must call its block once: %q", script, call)
		require.NotContains(t, s, "uptight-agent-upgrade.service", "%s must never touch the upgrade service", script)
		require.Regexp(t, regexp.MustCompile(`(?m)^#DEBHELPER#$`), s)
	}
}
