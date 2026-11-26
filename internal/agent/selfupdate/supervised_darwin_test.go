//go:build darwin

package selfupdate

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLaunchctlPrint asks the real launchd about a label it does not know,
// and about this process (a test binary, never a launchd job).
func TestLaunchctlPrint(t *testing.T) {
	_, err := launchctlPrint("gui/" + strconv.Itoa(os.Getuid()) + "/com.uptight.no-such-job.test")
	require.Error(t, err)
	require.False(t, Supervised())
}

// TestLaunchctlOutputKeepsAPidAfterALargeEnvironment: the job's pid line
// follows its environment blocks, so a plist with a long NO_PROXY must not
// push it out of what launchctlPrint keeps (the trial-run cap would).
func TestLaunchctlOutputKeepsAPidAfterALargeEnvironment(t *testing.T) {
	env := "\tenvironment = {\n\t\tNO_PROXY => " + strings.Repeat("host.internal.example.com,", 300) + "\n\t}\n"
	out := "system/com.uptight.agent = {\n\tactive count = 1\n" + env + "\tpid = 326\n}\n"
	require.Greater(t, strings.Index(out, "\tpid = "), maxProbeOutput)

	kept := capped{max: maxLaunchctlOutput}
	_, _ = kept.Write([]byte(out))
	pid, ok := launchctlPID(kept.String())
	require.True(t, ok)
	require.Equal(t, 326, pid)

	var probe capped // the trial run's 4 KiB cap
	_, _ = probe.Write([]byte(out))
	_, ok = launchctlPID(probe.String())
	require.False(t, ok)
}
