//go:build darwin

package selfupdate

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// launchctlTimeout bounds each `launchctl print` Supervised runs.
const launchctlTimeout = 3 * time.Second

// maxLaunchctlOutput is how much of `launchctl print` is kept. The job's
// pid line comes after its environment blocks, which a plist's
// EnvironmentVariables (a long NO_PROXY, say) can grow past the 4 KiB kept
// of a trial run's output.
const maxLaunchctlOutput = 64 << 10

// Supervised reports whether launchd runs the agent as a job
// (launchdSupervised): the plist's KeepAlive (SuccessfulExit false) starts
// it again after any non-zero exit, ExitRestart included.
func Supervised() bool {
	return launchdSupervised(os.Getppid(), syscall.Getpgrp(), os.Getpid(), os.Getenv("XPC_SERVICE_NAME"),
		os.Getuid(), os.Geteuid(), launchctlPrint)
}

// launchctlPrint runs `/bin/launchctl print <target>` (fixed path, no
// shell, an empty environment, a short time limit) and returns its output.
func launchctlPrint(target string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), launchctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/launchctl", "print", target)
	cmd.Env = []string{}
	cmd.Dir = "/"
	out := capped{max: maxLaunchctlOutput}
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}
