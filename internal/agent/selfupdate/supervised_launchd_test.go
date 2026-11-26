package selfupdate

import (
	"errors"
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

// launchctlOut is `launchctl print` output for a job whose process is pid.
func launchctlOut(label, pid string) string {
	return label + " = {\n\tactive count = 1\n\ttype = LaunchAgent\n\tstate = running\n\n" +
		"\tenvironment = {\n\t\tpid => 1\n\t\tXPC_SERVICE_NAME => " + label + "\n\t}\n\n" +
		"\truns = 2\n\tpid = " + pid + "\n\timmediate reason = speculative\n}\n"
}

func TestLaunchdSupervised(t *testing.T) {
	const pid = 4242
	// jobs maps a launchctl print target to its output.
	run := func(jobs map[string]string, asked *[]string) func(string) (string, error) {
		return func(target string) (string, error) {
			*asked = append(*asked, target)
			if out, ok := jobs[target]; ok {
				return out, nil
			}
			return "", errors.New("exit status 113")
		}
	}
	for _, tc := range []struct {
		name      string
		label     string
		euid      int
		jobs      map[string]string
		want      bool
		wantAsked []string
	}{
		{"the LaunchDaemon as root", "com.uptight.agent", 0,
			map[string]string{"system/com.uptight.agent": launchctlOut("system/com.uptight.agent", "4242")}, true,
			[]string{"system/com.uptight.agent"}},
		{"a user LaunchAgent", "com.example.uptight-agent", 501,
			map[string]string{"gui/501/com.example.uptight-agent": launchctlOut("gui/501/com.example.uptight-agent", "4242")}, true,
			[]string{"gui/501/com.example.uptight-agent"}},
		{"a LaunchAgent in the background domain", "com.example.agent", 501,
			map[string]string{"user/501/com.example.agent": launchctlOut("user/501/com.example.agent", "4242")}, true,
			[]string{"gui/501/com.example.agent", "user/501/com.example.agent"}},
		{"a LaunchDaemon with a UserName", "com.uptight.agent", 501,
			map[string]string{"system/com.uptight.agent": launchctlOut("system/com.uptight.agent", "4242")}, true,
			[]string{"gui/501/com.uptight.agent", "user/501/com.uptight.agent", "system/com.uptight.agent"}},
		{"an orphan with another job's label", "com.example.someservice", 501,
			map[string]string{"gui/501/com.example.someservice": launchctlOut("gui/501/com.example.someservice", "777")}, false,
			[]string{"gui/501/com.example.someservice", "user/501/com.example.someservice", "system/com.example.someservice"}},
		{"an orphan with a label launchd does not know", "com.example.gone", 0, nil, false,
			[]string{"system/com.example.gone"}},
		{"the job is not running", "com.uptight.agent", 0,
			map[string]string{"system/com.uptight.agent": "system/com.uptight.agent = {\n\tstate = not running\n}\n"}, false,
			[]string{"system/com.uptight.agent"}},
		{"a label that is not one path element", "gui/501/com.x", 501, nil, false, nil},
		{"Terminal's 0 is not asked about", "0", 501, nil, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			require.Equal(t, tc.want, launchdSupervised(1, pid, pid, tc.label, 501, tc.euid, run(tc.jobs, &asked)))
			require.Equal(t, tc.wantAsked, asked)
		})
	}

	// The pre-filter comes first: launchd is not asked about a process
	// whose parent is not launchd.
	var asked []string
	jobs := map[string]string{"gui/501/com.uptight.agent": launchctlOut("gui/501/com.uptight.agent", "4242")}
	require.False(t, launchdSupervised(812, pid, pid, "com.uptight.agent", 501, 501, run(jobs, &asked)))
	require.Empty(t, asked)
}

func TestLaunchctlPID(t *testing.T) {
	pid, ok := launchctlPID(launchctlOut("gui/501/x", "602"))
	require.True(t, ok)
	require.Equal(t, 602, pid)
	_, ok = launchctlPID("gui/501/x = {\n\t\tpid = 12\n\tpid = -1\n}\n")
	require.False(t, ok, "a nested pid line is not the job's; a negative one is not a process")
	_, ok = launchctlPID("")
	require.False(t, ok)
}
