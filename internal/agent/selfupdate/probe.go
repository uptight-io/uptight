package selfupdate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// probeTimeout bounds the trial run of a downloaded release.
	probeTimeout = 10 * time.Second
	// maxProbeOutput caps how much of the trial run's output is kept.
	maxProbeOutput = 4 << 10
)

// ProbeFunc runs the verified release at path once, before it replaces the
// running binary, and returns an error unless it starts on this host and
// says it is version. See RunSelftest.
type ProbeFunc func(ctx context.Context, path, version string) error

// RunSelftest is the trial run the Updater makes of a downloaded release
// before the swap. It executes path directly (no shell) with the fixed
// argument list ["selftest", "-c", <configPath made absolute>], an empty
// environment (Windows adds SYSTEMROOT by itself), no input, workDir (the
// running agent's working directory, so that relative state_dir, ca_file
// and secrets_file in agent.yaml resolve as they do for the running agent;
// "": the binary's own directory) as the working directory, and a 10
// second limit; and requires it to exit 0 with its standard output exactly
// "uptight-agent <version>".
//
// `selftest` (cmd/uptight-agent) goes through the new binary's start-up as
// far as it can without side effects: it parses its flags, loads and
// validates agent.yaml with the new version's own rules, checks the
// enrollment, the ca_file and the secrets_file, and builds the agent
// (agent.Selftest: agent.New with the real dependencies, but no network
// and no writes). So, beyond what `version` catches (a Go toolchain that
// dropped this OS version, a newer CPU baseline, a panic at start, a wrong
// version stamp), it refuses a release that would refuse this host's
// agent.yaml or fail to build the agent. Once swapped in, such a binary
// might die before it could roll itself back, and the service manager
// would restart it for ever.
//
// Only the file whose signature and SHA-256 were just verified under the
// compiled-in release key is run, so this keeps the guarantee that central
// cannot make the host run anything but a signed release.
//
// Every release a self-updating agent can install has `selftest`: the
// subcommand ships in the same release as this probe, and an agent only
// installs releases strictly newer than itself.
func RunSelftest(ctx context.Context, path, version, configPath, workDir string) error {
	return runSelftest(ctx, path, version, configPath, workDir, probeTimeout)
}

// runSelftest is RunSelftest with the time limit as a parameter (tests).
func runSelftest(ctx context.Context, path, version, configPath, workDir string, timeout time.Duration) error {
	if configPath == "" {
		return errors.New("no agent.yaml path to run the new binary's selftest with")
	}
	cfg, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("agent.yaml path %q: %w", configPath, err)
	}
	return runProbe(ctx, path, []string{"selftest", "-c", cfg}, workDir, version, timeout)
}

// RunVersion runs path as `<path> version`, otherwise like RunSelftest (in
// the binary's own directory), and requires it to print exactly "uptight-agent <version>". uptight-release
// runs it on a binary for the signing host's own platform before it signs
// it (there is no agent.yaml to run selftest with there).
func RunVersion(ctx context.Context, path, version string) error {
	return runVersion(ctx, path, version, probeTimeout)
}

// runVersion is RunVersion with the time limit as a parameter (tests).
func runVersion(ctx context.Context, path, version string, timeout time.Duration) error {
	return runProbe(ctx, path, []string{"version"}, "", version, timeout)
}

// runProbe runs path with args (see RunSelftest) in dir ("": the binary's
// own directory) within timeout. Standard output must be exactly "uptight-agent <version>"; standard error (or,
// when it is empty, standard output) explains a failure.
func runProbe(ctx context.Context, path string, args []string, dir, version string, timeout time.Duration) error {
	// os/exec resolves a relative path against cmd.Dir, which is not the
	// caller's working directory: a relative path would be resolved twice.
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("the new binary's path %q: %w", path, err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, abs, args...)
	cmd.Env = []string{}
	cmd.Dir = dir
	if dir == "" {
		cmd.Dir = filepath.Dir(abs)
	}
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	got := strings.TrimRight(stdout.String(), "\r\n")
	note := outputNote(stderr.String())
	if note == "" {
		note = outputNote(got)
	}
	switch {
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("the new binary did not finish `%s` within %s", args[0], timeout)
	case err != nil && args[0] == "version":
		return fmt.Errorf("the new binary does not run on this host: %w%s", err, note)
	case err != nil:
		return fmt.Errorf("the new binary failed `%s` (it would not start here): %w%s", args[0], err, note)
	case got != "uptight-agent "+version:
		return fmt.Errorf("the new binary says %q, not %q", clip(got), "uptight-agent "+version)
	}
	return nil
}

// outputNote is ": <output>" for an error message, or "" when empty.
func outputNote(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return ""
	}
	return ": " + cleanError(s)
}

// capped keeps the first max bytes written to it (maxProbeOutput when max
// is 0) and drops the rest.
type capped struct {
	bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	limit := c.max
	if limit == 0 {
		limit = maxProbeOutput
	}
	if room := limit - c.Len(); room > 0 {
		c.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
