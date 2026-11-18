package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestAgentHasNoServerDeps keeps central-only packages out of the agent
// binary.
func TestAgentHasNoServerDeps(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go is not in PATH")
	}
	dir, err := os.Getwd()
	require.NoError(t, err)

	modCmd := exec.Command(goBin, "list", "-m")
	modCmd.Dir = dir
	modOut, err := modCmd.Output()
	require.NoError(t, err)
	module := strings.TrimSpace(string(modOut))
	require.Equal(t, "github.com/brandonmc21/uptight", module)

	depsCmd := exec.Command(goBin, "list", "-deps", ".")
	depsCmd.Dir = dir
	depsOut, err := depsCmd.Output()
	require.NoError(t, err)
	deps := strings.Fields(string(depsOut))

	forbidden := []string{
		module + "/internal/store",
		module + "/internal/alert",
		module + "/internal/server",
		module + "/internal/notify",
		module + "/internal/agents",
		"github.com/jackc/pgx",
		"github.com/pressly/goose",
	}
	sawProto := false
	for _, d := range deps {
		if d == module+"/internal/agentproto" {
			sawProto = true
		}
		for _, f := range forbidden {
			if d == f || strings.HasPrefix(d, f+"/") {
				t.Errorf("uptight-agent depends on %s", d)
			}
		}
	}
	require.True(t, sawProto, "positive control: %s/internal/agentproto must be a dependency", module)
}
