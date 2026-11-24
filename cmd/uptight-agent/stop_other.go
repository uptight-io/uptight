//go:build !windows

package main

import (
	"context"
	"fmt"
	"io"
	"os/signal"
	"runtime"
	"syscall"
)

// withStopContext runs fn with a context that ends on SIGINT or SIGTERM.
func withStopContext(fn func(context.Context) int) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return fn(ctx)
}

// serviceHelp is where each platform's service setup is documented.
var serviceHelp = map[string]string{
	"linux":   "use the uptight-agent.service systemd unit (installed by the deb; deploy/uptight-agent.service)",
	"darwin":  "use the launchd daemon: copy deploy/macos/com.uptight.agent.plist to /Library/LaunchDaemons, then sudo launchctl bootstrap system /Library/LaunchDaemons/com.uptight.agent.plist",
	"freebsd": "use the rc.d script: copy deploy/freebsd/uptight_agent to /usr/local/etc/rc.d, then sysrc uptight_agent_enable=YES && service uptight_agent start",
}

// runService explains how to run the agent as a service where the agent
// does not manage it itself (only Windows has `service install`).
func runService(_ []string, _, stderr io.Writer) int {
	help := serviceHelp[runtime.GOOS]
	if help == "" {
		help = "run `uptight-agent run` from your init system"
	}
	fmt.Fprintf(stderr, "uptight-agent service manages the Windows service only. On %s, %s.\n", runtime.GOOS, help)
	return 2
}
