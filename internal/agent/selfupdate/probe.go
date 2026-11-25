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
// says it is version. See RunVersion.
type ProbeFunc func(ctx context.Context, path, version string) error

// RunVersion is the default ProbeFunc. It executes path directly (no shell)
// with the fixed argument list ["version"], an empty environment (Windows
// adds SYSTEMROOT by itself), no input, its own directory as the working
// directory, and a 10 second limit; and requires its output to be exactly
// "uptight-agent <version>".
//
// It catches a release that is correctly signed for this OS and
// architecture but cannot run here: built by a Go toolchain that no longer
// supports this OS version, for a newer CPU than this one, panicking at
// start, or stamped with a version other than the one it was signed as.
// Once swapped in, such a binary would die before it could roll itself
// back, and the service manager would restart it for ever.
//
// Only the file whose signature and SHA-256 were just verified under the
// compiled-in release key is run, so this keeps the guarantee that central
// cannot make the host run anything but a signed release.
func RunVersion(ctx context.Context, path, version string) error {
	return runVersion(ctx, path, version, probeTimeout)
}

// runVersion is RunVersion with the time limit as a parameter (tests).
func runVersion(ctx context.Context, path, version string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version")
	cmd.Env = []string{}
	cmd.Dir = filepath.Dir(path)
	var out capped
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	got := strings.TrimRight(out.String(), "\r\n")
	switch {
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("the new binary did not finish `version` within %s", timeout)
	case err != nil:
		return fmt.Errorf("the new binary does not run on this host: %w%s", err, outputNote(got))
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

// capped keeps the first maxProbeOutput bytes written to it.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := maxProbeOutput - c.Len(); room > 0 {
		c.Buffer.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}
