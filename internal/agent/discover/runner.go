package discover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Cmd is one fixed command. UID and GID of -1 mean the current user.
type Cmd struct {
	Name     string
	Args     []string
	UID, GID int
	Env      []string // replaces the whole environment
	// Timeout bounds the run; 0 means defaultRunTimeout.
	Timeout time.Duration
}

// defaultRunTimeout bounds a Cmd without its own Timeout.
const defaultRunTimeout = 15 * time.Second

// runTimeout is how long Run lets c run.
func runTimeout(c Cmd) time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return defaultRunTimeout
}

// Runner runs a Cmd and returns its stdout.
type Runner interface {
	Run(ctx context.Context, cmd Cmd) ([]byte, error)
}

// ExecRunner is the only way the agent builds a command. It runs exactly
// these, nothing else:
//   - <absolute path>/pm2 jlist, with the environment the caller sets;
//   - systemctl list-units <flags...>;
//   - systemctl show <flags...> -- <unit...>;
//   - nix-store --query --requisites /run/current-system (NixStoreCmd).
//
// systemctl runs from the path found once at first use, and nix-store from
// the first of nixStorePaths that exists, each with only PATH and LANG set,
// so the agent's secrets and token never reach a child.
type ExecRunner struct{}

// systemctlPath resolves systemctl once. Tests replace it.
var systemctlPath = sync.OnceValues(func() (string, error) { return exec.LookPath("systemctl") })

// waitDelay is how long Run waits, after the child exits or is killed, for
// other processes that inherited its stdout or stderr to close them.
// maxOutput caps the stdout Run keeps. Tests shorten both.
var (
	waitDelay = 2 * time.Second
	maxOutput = 16 << 20
)

var systemctlEnv = []string{"PATH=/usr/bin:/bin", "LANG=C"}

// nixStorePaths are where nix-store is looked for, in order: the system
// profile, then the default profile. Never PATH. Tests replace it.
var nixStorePaths = []string{"/run/current-system/sw/bin/nix-store", "/nix/var/nix/profiles/default/bin/nix-store"}

var nixStoreEnv = []string{"PATH=/run/current-system/sw/bin:/usr/bin:/bin", "LANG=C"}

// findNixStore returns the first existing nixStorePaths entry.
func findNixStore() (string, error) {
	for _, p := range nixStorePaths {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p, nil
		}
	}
	return "", errors.New("nix-store: not found")
}

func allFlags(args []string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return false
		}
	}
	return true
}

// allowed reports whether cmd is one of the fixed commands.
func allowed(cmd Cmd) bool {
	if cmd.Name == "nix-store" {
		return slices.Equal(cmd.Args, NixStoreCmd.Args)
	}
	if cmd.Name != "systemctl" {
		return slices.Equal(cmd.Args, []string{"jlist"})
	}
	if len(cmd.Args) == 0 {
		return false
	}
	switch cmd.Args[0] {
	case "list-units":
		return allFlags(cmd.Args[1:])
	case "show":
		i := slices.Index(cmd.Args, "--")
		if i < 0 || !allFlags(cmd.Args[1:i]) || len(cmd.Args) == i+1 {
			return false
		}
		for _, u := range cmd.Args[i+1:] {
			if strings.HasPrefix(u, "-") {
				return false
			}
		}
		return true
	}
	return false
}

// command validates cmd and builds it without starting it.
func (ExecRunner) command(ctx context.Context, cmd Cmd) (*exec.Cmd, error) {
	if cmd.Name != "systemctl" && cmd.Name != "nix-store" && !(filepath.IsAbs(cmd.Name) && filepath.Base(cmd.Name) == "pm2") {
		return nil, fmt.Errorf("refusing to run %q", cmd.Name)
	}
	if (cmd.UID >= 0) != (cmd.GID >= 0) {
		return nil, fmt.Errorf("refusing to run %q: uid and gid must both be set or both be -1", cmd.Name)
	}
	if !allowed(cmd) {
		return nil, fmt.Errorf("refusing to run %q with arguments %q", cmd.Name, cmd.Args)
	}
	name, env := cmd.Name, append([]string{}, cmd.Env...) // never nil: nil inherits the agent's environment
	if cmd.Name == "systemctl" {
		p, err := systemctlPath()
		if err != nil {
			return nil, fmt.Errorf("systemctl: %w", err)
		}
		name, env = p, append([]string(nil), systemctlEnv...)
	}
	if cmd.Name == "nix-store" {
		p, err := findNixStore()
		if err != nil {
			return nil, err
		}
		name, env = p, append([]string(nil), nixStoreEnv...)
	}
	c := exec.CommandContext(ctx, name, cmd.Args...)
	c.Env = env
	if cmd.UID >= 0 && runtime.GOOS == "linux" {
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(cmd.UID), Gid: uint32(cmd.GID)}}
	}
	return c, nil
}

func (r ExecRunner) Run(ctx context.Context, cmd Cmd) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, runTimeout(cmd))
	defer cancel()
	c, err := r.command(ctx, cmd)
	if err != nil {
		return nil, err
	}
	// Without WaitDelay, Run would wait for every process that inherited the
	// child's stdout (a daemon it started, say), long after the child is gone.
	c.WaitDelay = waitDelay
	out := &cappedBuffer{max: maxOutput}
	stderr := &cappedBuffer{max: 64 << 10}
	c.Stdout, c.Stderr = out, stderr
	err = c.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		// The child exited 0; only a pipe holder was abandoned.
		err = nil
	}
	if err == nil && out.over {
		err = fmt.Errorf("output exceeds %d bytes", maxOutput)
	}
	if err != nil {
		if line := firstLine(stderr.buf.String(), 200); line != "" {
			return out.buf.Bytes(), fmt.Errorf("%s: %w: %s", filepath.Base(cmd.Name), err, line)
		}
		return out.buf.Bytes(), fmt.Errorf("%s: %w", filepath.Base(cmd.Name), err)
	}
	return out.buf.Bytes(), nil
}

// cappedBuffer keeps the first max bytes written and drops the rest,
// remembering that it did. It never fails a write, so the child is not
// killed by a closed pipe.
type cappedBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); len(p) > room {
		b.over = true
		b.buf.Write(p[:max(room, 0)])
	} else {
		b.buf.Write(p)
	}
	return len(p), nil
}

// firstLine returns the first non-blank line of s, cut to n bytes.
func firstLine(s string, n int) string {
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			if len(line) > n {
				line = line[:n]
			}
			return line
		}
	}
	return ""
}
