package selfupdate

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLaunchdJob(t *testing.T) {
	const pid = 4242
	for _, tc := range []struct {
		name       string
		ppid, pgrp int
		xpc        string
		want       bool
	}{
		{"the LaunchDaemon", 1, pid, "com.uptight.agent", true},
		{"a user LaunchAgent", 1, pid, "com.example.uptight-agent", true},
		{"nohup from Terminal, terminal closed", 1, pid, "0", false},
		{"orphan of a GUI app's child", 1, pid, "application.com.apple.Terminal.12345.12346", false},
		{"orphan without the variable", 1, pid, "", false},
		{"orphan in its parent's process group", 1, 4000, "com.uptight.agent", false},
		{"run from a shell", 812, pid, "0", false},
		{"child of another launchd job", 812, 812, "com.uptight.agent", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, launchdJob(tc.ppid, tc.pgrp, pid, tc.xpc))
		})
	}
}
