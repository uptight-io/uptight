//go:build darwin

package selfupdate

import (
	"os"
	"strconv"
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
