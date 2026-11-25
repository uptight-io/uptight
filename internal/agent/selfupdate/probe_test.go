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
