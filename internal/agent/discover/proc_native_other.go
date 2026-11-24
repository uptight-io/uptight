//go:build !linux

package discover

import (
	"context"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

// nativeListTimeout bounds one native process listing.
const nativeListTimeout = 20 * time.Second

// listNative lists the processes from the OS (gopsutil) on macOS, Windows
// and the BSDs, shaped like /proc entries: pid, parent, name, executable,
// working directory, arguments, owner, start time and whether it has a
// terminal. A field the OS will not give (another user's process without
// the rights to read it) stays empty; a process that vanished mid-read is
// skipped.
func listNative() ([]Process, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nativeListTimeout)
	defer cancel()
	ps, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, true, err
	}
	out := make([]Process, 0, len(ps))
	for _, p := range ps {
		name, err := p.NameWithContext(ctx)
		if err != nil {
			continue // gone, or not readable at all
		}
		q := Process{PID: int(p.Pid), Comm: name}
		if ppid, err := p.PpidWithContext(ctx); err == nil {
			q.PPID = int(ppid)
		}
		q.Exe, _ = p.ExeWithContext(ctx)
		q.Cwd, _ = p.CwdWithContext(ctx)
		if args, err := p.CmdlineSliceWithContext(ctx); err == nil {
			q.Args = args
			q.Cmdline = strings.Join(args, " ")
		}
		if uids, err := p.UidsWithContext(ctx); err == nil && len(uids) > 0 {
			q.UID = int(uids[0])
		}
		if gids, err := p.GidsWithContext(ctx); err == nil && len(gids) > 0 {
			q.GID = int(gids[0])
		}
		if ms, err := p.CreateTimeWithContext(ctx); err == nil && ms > 0 {
			q.StartedAt = time.UnixMilli(ms)
		}
		if tty, err := p.TerminalWithContext(ctx); err == nil && tty != "" {
			q.HasTTY = true
		}
		out = append(out, q)
	}
	return out, true, nil
}

// environNative reads process pid's environment from the OS, where it
// allows it (gopsutil supports Windows and the BSDs, not macOS).
func environNative(pid int) (map[string]string, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nativeListTimeout)
	defer cancel()
	p, err := process.NewProcessWithContext(ctx, int32(pid))
	if err != nil {
		return nil, true, err
	}
	vars, err := p.EnvironWithContext(ctx)
	if err != nil {
		return nil, true, err
	}
	env := map[string]string{}
	for _, kv := range vars {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			env[k] = v
		}
	}
	return env, true, nil
}
