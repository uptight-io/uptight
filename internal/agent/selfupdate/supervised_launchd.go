package selfupdate

import "strings"

// launchdJob reports whether the process looks like a launchd job (a
// LaunchDaemon such as com.uptight.agent, or a user LaunchAgent), from:
//
//   - ppid == 1: launchd is the parent. Alone this is also true of an
//     orphan, say one started with nohup from a terminal that has since
//     closed: a self-update would then exit with nobody to restart it.
//   - pgrp == pid: launchd makes every job the leader of its own process
//     group.
//   - XPC_SERVICE_NAME is the job's label: launchd sets it for its jobs.
//     Terminal shells have "0", and processes started by a GUI app inherit
//     "application.<bundle id>…"; both are refused.
//
// A shell job started with nohup also leads its own process group, so the
// three are needed together. Darwin only (Supervised); untagged so the
// decision is tested everywhere.
func launchdJob(ppid, pgrp, pid int, xpcServiceName string) bool {
	return ppid == 1 && pgrp == pid &&
		xpcServiceName != "" && xpcServiceName != "0" && !strings.HasPrefix(xpcServiceName, "application.")
}
