package main

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRemediationLine(t *testing.T) {
	require.Equal(t, "Remediation: off (remediation.enabled: false), supported", remediationLine(false, true, ""))
	require.Equal(t, "Remediation: off (remediation.enabled: false), not supported: x", remediationLine(false, false, "x"))
	require.Equal(t, "Remediation: on, supported", remediationLine(true, true, ""))
	require.Equal(t, "Remediation: on, not supported: y", remediationLine(true, false, "y"))
}

func TestRemediateApplyNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	var stderr bytes.Buffer
	require.Equal(t, 1, run([]string{"remediate-apply", "-c", "/nonexistent/agent.yaml"}, &bytes.Buffer{}, &stderr))
	require.Contains(t, stderr.String(), "must run as root")
	require.Equal(t, 2, run([]string{"remediate-apply", "extra"}, &bytes.Buffer{}, &stderr))
}
