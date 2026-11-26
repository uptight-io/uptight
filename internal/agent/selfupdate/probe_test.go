//go:build !windows

package selfupdate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// script writes an executable script to a temp directory. The kernel runs
// it through its #! line, as it would run a real binary: RunVersion itself
// never starts a shell.
func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), tempPrefix+"1")
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return p
}

func TestRunVersion(t *testing.T) {
	ctx := context.Background()
	t.Setenv("UPTIGHT_PROBE_MARK", "inherited")
	require.NoError(t, RunVersion(ctx, script(t, `[ $# -eq 1 ] && [ "$1" = version ] && [ -z "$UPTIGHT_PROBE_MARK$HOME" ] && echo "uptight-agent 1.0.1"`), "1.0.1"),
		"argv is exactly [version] and the environment is empty")
	require.NoError(t, RunVersion(ctx, script(t, `printf 'uptight-agent 1.0.1\r\n'`), "1.0.1"))

	err := RunVersion(ctx, script(t, `echo "uptight-agent 1.0.0"`), "1.0.1")
	require.ErrorContains(t, err, `the new binary says "uptight-agent 1.0.0", not "uptight-agent 1.0.1"`)

	err = RunVersion(ctx, script(t, `echo "dyld: Symbol not found: _foo" >&2; exit 134`), "1.0.1")
	require.ErrorContains(t, err, "the new binary does not run on this host: exit status 134: dyld: Symbol not found: _foo")

	err = RunVersion(ctx, script(t, `kill -ILL $$`), "1.0.1")
	require.ErrorContains(t, err, "the new binary does not run on this host: signal: illegal instruction")

	notExec := filepath.Join(t.TempDir(), "x")
	require.NoError(t, os.WriteFile(notExec, []byte("not a binary"), 0o755))
	require.ErrorContains(t, RunVersion(ctx, notExec, "1.0.1"), "the new binary does not run on this host")

	start := time.Now()
	err = runVersion(ctx, script(t, `exec sleep 30`), "1.0.1", 200*time.Millisecond)
	require.ErrorContains(t, err, "the new binary did not finish `version` within 200ms")
	require.Less(t, time.Since(start), 5*time.Second)

	big := script(t, `i=0; while [ $i -lt 2000 ]; do echo "uptight-agent 1.0.1 xxxxxxxx"; i=$((i+1)); done`)
	err = RunVersion(ctx, big, "1.0.1")
	require.Error(t, err)
	require.Less(t, len(err.Error()), 200, "the output in the message is clipped")
	require.True(t, strings.HasPrefix(err.Error(), "the new binary says"))
}

// TestRunVersionRelativePath: uptight-release signs `bin/agents/<name>`, a
// path relative to the working directory whose directory is not ".". The
// probe runs the binary in its own directory, so the path must be made
// absolute first, not resolved a second time against that directory.
func TestRunVersionRelativePath(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	require.NoError(t, os.MkdirAll(filepath.Join("bin", "agents"), 0o755))
	rel := filepath.Join("bin", "agents", "uptight-agent-1.0.1-test")
	require.NoError(t, os.WriteFile(rel, []byte("#!/bin/sh\n[ \"$(pwd -P)\" = \"$(cd \"$(dirname \"$0\")\" && pwd -P)\" ] && echo \"uptight-agent 1.0.1\"\n"), 0o755))
	require.NoError(t, RunVersion(context.Background(), rel, "1.0.1"), "run from its own directory")
	require.NoError(t, RunSelftest(context.Background(), rel, "1.0.1", "agent.yaml", ""), "no working directory: its own")
}

func TestRunSelftest(t *testing.T) {
	ctx := context.Background()
	work := t.TempDir()
	t.Chdir(work)
	cfg := filepath.Join(work, "agent.yaml")

	// argv is exactly [selftest -c <absolute agent.yaml>], the environment
	// is empty, and only standard output is compared: start-up logs on
	// standard error do not matter.
	t.Setenv("UPTIGHT_PROBE_MARK", "inherited")
	ok := script(t, `[ $# -eq 3 ] && [ "$1" = selftest ] && [ "$2" = -c ] && [ "$3" = "`+cfg+`" ] && [ -z "$UPTIGHT_PROBE_MARK$HOME" ] || exit 9
echo "level=WARN msg=machine-id is blank" >&2
echo "uptight-agent 1.0.1"`)
	require.NoError(t, RunSelftest(ctx, ok, "1.0.1", "agent.yaml", work), "a relative agent.yaml is made absolute against the agent's working directory")

	// A release that refuses this agent.yaml fails, with its reason.
	err := RunSelftest(ctx, script(t, `echo "agent.yaml: unknown key \"new_key\"" >&2; exit 78`), "1.0.1", cfg, work)
	require.ErrorContains(t, err, "the new binary failed `selftest` (it would not start here): exit status 78: agent.yaml: unknown key \"new_key\"")

	// A release without selftest (it prints its usage and exits 2).
	err = RunSelftest(ctx, script(t, `echo "usage: uptight-agent <command>" >&2; exit 2`), "1.0.1", cfg, work)
	require.ErrorContains(t, err, "the new binary failed `selftest` (it would not start here): exit status 2: usage: uptight-agent <command>")

	err = RunSelftest(ctx, script(t, `echo "uptight-agent 1.0.0"`), "1.0.1", cfg, work)
	require.ErrorContains(t, err, `the new binary says "uptight-agent 1.0.0", not "uptight-agent 1.0.1"`)

	err = RunSelftest(ctx, script(t, `kill -SEGV $$`), "1.0.1", cfg, work)
	require.ErrorContains(t, err, "the new binary failed `selftest` (it would not start here): signal: segmentation fault")

	start := time.Now()
	err = runSelftest(ctx, script(t, `exec sleep 30`), "1.0.1", cfg, work, 200*time.Millisecond)
	require.ErrorContains(t, err, "the new binary did not finish `selftest` within 200ms")
	require.Less(t, time.Since(start), 5*time.Second)

	require.ErrorContains(t, RunSelftest(ctx, ok, "1.0.1", "", work), "no agent.yaml path")
}

// TestRunSelftestWorkDir: the selftest runs in the agent's working
// directory, not the new binary's, so that an agent.yaml with a relative
// state_dir (here: state/agent.key) is checked as the running agent reads
// it.
func TestRunSelftestWorkDir(t *testing.T) {
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Join(work, "state"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(work, "state", "agent.key"), []byte("k"), 0o600))
	bin := script(t, `[ -f state/agent.key ] || { echo "enrollment_token is required until the agent has enrolled" >&2; exit 78; }
echo "uptight-agent 1.0.1"`)
	ctx := context.Background()
	require.NoError(t, RunSelftest(ctx, bin, "1.0.1", filepath.Join(work, "agent.yaml"), work))
	err = RunSelftest(ctx, bin, "1.0.1", filepath.Join(work, "agent.yaml"), "")
	require.ErrorContains(t, err, "enrollment_token is required", "in the binary's directory the relative state_dir is elsewhere")
}

// TestApplyRunsTheSelftest: the default probe runs the verified download
// as `selftest -c <agent.yaml>`; a release whose selftest fails (here: it
// refuses agent.yaml) is never swapped in, and one that passes is.
func TestApplyRunsTheSelftest(t *testing.T) {
	f := newFixture(t)
	cfg := filepath.Join(t.TempDir(), "agent.yaml")
	f.publish("1.0.1", []byte("#!/bin/sh\n[ \"$1 $2 $3\" = \"selftest -c "+cfg+"\" ] || exit 9\necho 'agent.yaml: unknown key \"new_key\"' >&2\nexit 78\n"))
	u := f.updater("1.0.0")
	u.Probe, u.ConfigPath = nil, cfg
	err := u.Apply(context.Background(), "1.0.1")
	require.ErrorContains(t, err, "1.0.1 was not installed: the new binary failed `selftest` (it would not start here): exit status 78: agent.yaml: unknown key \"new_key\"")
	require.Equal(t, "old binary 1.0.0", f.read(f.exe))
	require.NoFileExists(t, f.exe+previousSuffix)
	require.NoFileExists(t, filepath.Join(f.state, pendingFile))
	f.noTemps()
	require.Equal(t, "failed", f.outcome().State)

	good := "#!/bin/sh\n[ \"$1 $2 $3\" = \"selftest -c " + cfg + "\" ] && echo 'uptight-agent 1.0.2'\n"
	f.publish("1.0.2", []byte(good))
	require.NoError(t, u.Apply(context.Background(), "1.0.2"))
	require.Equal(t, good, f.read(f.exe))

	u = f.updater("1.0.0")
	u.Probe, u.ConfigPath = nil, ""
	require.NoError(t, os.Remove(filepath.Join(f.state, pendingFile)))
	f.publish("1.0.3", []byte(good))
	require.ErrorContains(t, u.Apply(context.Background(), "1.0.3"), "no agent.yaml path to run the new binary's selftest with")
}
