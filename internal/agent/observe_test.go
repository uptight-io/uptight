package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agent/discover"
	"github.com/brandonmc21/uptight/internal/agent/discover/proctest"
	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
)

// pm2FailRunner fails pm2 jlist the way ExecRunner reports a non-zero exit.
type pm2FailRunner struct{ hostRunner }

func (r *pm2FailRunner) Run(ctx context.Context, cmd discover.Cmd) ([]byte, error) {
	if filepath.Base(cmd.Name) == "pm2" {
		return nil, errors.New("pm2: exit status 1: boom")
	}
	return r.hostRunner.Run(ctx, cmd)
}

func pm2Check(t *testing.T, o *Observer) check.Result {
	t.Helper()
	return build(t, agentproto.CheckSpec{Name: "web-1:pm2:worker", Kind: "pm2", Target: "worker"}, o, nil).Run(context.Background())
}

// F8: a failed pm2 query makes a missing pm2 app Unknown, not Down.
func TestPM2QueryFailedIsUnknown(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	fx.deps.Runner = &pm2FailRunner{}
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	_, ok := a.observe(context.Background())
	require.True(t, ok)
	r := pm2Check(t, a.obs)
	require.Equal(t, check.StatusUnknown, r.Status, r.Message)
	require.True(t, strings.HasPrefix(r.Message, "pm2 query failed: "), r.Message)
	require.Contains(t, r.Message, "boom")
}

// F8: a pm2 daemon skipped as unsafe makes a missing pm2 app Unknown.
func TestPM2SkippedDaemonIsUnknown(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	root := fx.deps.ProcFS.Root
	base := t.TempDir()
	bin := filepath.Join(base, "node/bin")
	require.NoError(t, os.MkdirAll(bin, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "pm2"), []byte("#!/bin/sh\n"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(bin, "node"), []byte("node"), 0o755))
	require.NoError(t, os.Chmod(bin, 0o777))
	home := proctest.PM2Home(t, 400)
	proctest.WriteProc(t, root, 400, 1, "PM2 v5.3.1: God", filepath.Join(bin, "node"), "/root", "PM2 v5.3.1: God Daemon ("+home+")\x00", 0, 0, 0, 0)
	// the user daemon's own home is gone, so only the root daemon could know
	require.NoError(t, os.Remove(filepath.Join(fx.deps.ProcFS.Root, "100", "cmdline")))

	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	_, ok := a.observe(context.Background())
	require.True(t, ok)
	r := pm2Check(t, a.obs)
	require.Equal(t, check.StatusUnknown, r.Status, r.Message)
	require.Contains(t, r.Message, "pm2 query failed: skipping pm2 daemon 400: ")
	require.Contains(t, r.Message, "is not root-owned or is group/world-writable")
}

// F8: checks that read the observation report Unknown once it is older than
// 3 observe intervals.
func TestStaleObservationIsUnknown(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	o := &Observer{StaleAfter: 30 * time.Second, Now: func() time.Time { return now }}
	o.Update(map[string][]discover.Process{"java|a.jar": {{PID: 7}}},
		map[string]discover.PM2App{"worker": {Name: "worker", Instances: 1, Online: 1}})
	proc := build(t, agentproto.CheckSpec{Kind: "java", Target: "a.jar"}, o, nil)
	pm2 := build(t, agentproto.CheckSpec{Kind: "pm2", Target: "worker"}, o, nil)

	now = now.Add(30 * time.Second)
	require.Equal(t, check.StatusUp, proc.Run(context.Background()).Status)
	require.Equal(t, check.StatusUp, pm2.Run(context.Background()).Status)

	now = now.Add(time.Second)
	want := fmt.Sprintf("observation stale since %s", now.Add(-31*time.Second).Format(time.RFC3339))
	for _, c := range []check.Checker{proc, pm2} {
		r := c.Run(context.Background())
		require.Equal(t, check.StatusUnknown, r.Status)
		require.Equal(t, want, r.Message)
	}
}

// toggleRunner fails pm2 jlist and systemctl list-units while failing is set.
type toggleRunner struct {
	hostRunner
	failing atomic.Bool
}

func (r *toggleRunner) Run(ctx context.Context, cmd discover.Cmd) ([]byte, error) {
	if r.failing.Load() {
		switch {
		case filepath.Base(cmd.Name) == "pm2":
			return nil, errors.New("pm2: exit status 1: boom")
		case len(cmd.Args) > 0 && cmd.Args[0] == "list-units":
			return nil, errors.New("systemctl: exit status 1: bus error")
		}
	}
	return r.hostRunner.Run(ctx, cmd)
}

// F29: a repeated failure is logged once, and its recovery once.
func TestObserveLogsOnStateChange(t *testing.T) {
	logs := captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	tr := &toggleRunner{}
	tr.failing.Store(true)
	fx.deps.Runner = tr
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	for i := 0; i < 3; i++ {
		a.discover(context.Background()) // observes and lists units
	}
	out := logs.String()
	require.Equal(t, 1, strings.Count(out, "pm2 daemon failed"), out)
	require.Equal(t, 1, strings.Count(out, "systemctl list-units failed"), out)

	tr.failing.Store(false)
	a.discover(context.Background())
	a.discover(context.Background())
	out = logs.String()
	require.Equal(t, 1, strings.Count(out, "pm2 daemon recovered"), out)
	require.Equal(t, 1, strings.Count(out, "systemctl list-units recovered"), out)
	require.Equal(t, 1, strings.Count(out, "pm2 daemon failed"), out)
}
