package selfupdate

import (
	"strconv"
	"strings"
)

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
// three are needed together. They are only a cheap pre-filter: an orphan
// that inherited another job's label (a descendant of some LaunchAgent or
// LaunchDaemon, started with nohup) passes them too, so launchdSupervised
// then asks launchd itself. Darwin only (Supervised); untagged so the
// decision is tested everywhere.
func launchdJob(ppid, pgrp, pid int, xpcServiceName string) bool {
	return ppid == 1 && pgrp == pid &&
		xpcServiceName != "" && xpcServiceName != "0" && !strings.HasPrefix(xpcServiceName, "application.")
}

// launchdSupervised is launchdJob confirmed by launchd: the job labelled
// xpcServiceName, looked up with print (`launchctl print <domain>/<label>`)
// in the domains the agent can run in (launchdDomains), must have pid as
// its running process. A label launchd does not know, a job whose process
// is another one (the orphan only inherited the label), or a launchctl
// that fails, means not supervised.
func launchdSupervised(ppid, pgrp, pid int, xpcServiceName string, uid, euid int, print func(target string) (string, error)) bool {
	if !launchdJob(ppid, pgrp, pid, xpcServiceName) || !launchdLabel(xpcServiceName) {
		return false
	}
	for _, domain := range launchdDomains(uid, euid) {
		out, err := print(domain + "/" + xpcServiceName)
		if err != nil {
			continue
		}
		if got, ok := launchctlPID(out); ok && got == pid {
			return true
		}
	}
	return false
}

// launchdDomains are the launchd domains a job running as uid/euid can be
// in: the system domain for root (a LaunchDaemon); otherwise the user's GUI
// and background domains (a LaunchAgent) and then the system domain (a
// LaunchDaemon with a UserName).
func launchdDomains(uid, euid int) []string {
	if euid == 0 {
		return []string{"system"}
	}
	u := strconv.Itoa(uid)
	return []string{"gui/" + u, "user/" + u, "system"}
}

// launchdLabel reports whether s is a label launchctl print can be asked
// about as one path element: letters, digits, '.', '_' and '-'.
func launchdLabel(s string) bool {
	if s == "" || len(s) > 255 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		default:
			return false
		}
	}
	return true
}

// launchctlPID is the job's "pid = N" from `launchctl print` output: a
// line of the service's own block (one tab deep, not a nested one such as
// its environment). ok is false when the job has no running process.
func launchctlPID(out string) (pid int, ok bool) {
	for _, line := range strings.Split(out, "\n") {
		v, found := strings.CutPrefix(strings.TrimRight(line, "\r"), "\tpid = ")
		if !found {
			continue
		}
		n, err := strconv.Atoi(v)
		return n, err == nil && n > 0
	}
	return 0, false
}
