package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

// TestContainerLatestInfo: a container check keeps its latest detail, up
// results included, with central's secrets scrubbed and text cleaned, in
// a copy of its own.
func TestContainerLatestInfo(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	ctx := context.Background()
	name := "app-01:container:shop-web"
	res, err := st.SyncAgentChecks(ctx, "A", []store.AgentCheckRow{
		{Name: name, Type: "container", Env: "prod", Severity: "critical", Spec: json.RawMessage(`{}`)},
	}, time.Now())
	require.NoError(t, err)
	reg := agents.NewRegistry(map[string]agents.CheckInfo{name: {
		Check:    config.Check{Name: name, Type: "container", Env: "prod", Severity: "critical"},
		Settings: config.Settings{Interval: time.Minute, Timeout: 10 * time.Second, FailThreshold: 2, RecoveryThreshold: 2},
		ID:       res.IDs[name], AgentID: "A", Source: "discovered", Kind: "container", Identity: "shop/web",
	}})
	rt := engineRuntime(t, st, secrets.NewScrubber([]string{"hunter22"}))
	e := NewEngine(st, func() *Runtime { return rt }, func() *agents.Registry { return reg }, "")
	require.NoError(t, e.Load(ctx))

	exit := 1
	in := &check.ContainerInfo{Kind: "container", Runtime: "docker", Image: "nginx\x00", Running: 1, Total: 1,
		Health: "starting", HealthOutput: "login with hunter22 failed", CPUPct: new(12),
		Replicas: []check.ContainerReplicaInfo{{Name: "web-1", ID: "0123456789ab", State: "running", ExitCode: &exit}}}
	e.HandleResult(ctx, name, check.Result{Status: check.StatusUp, Message: "running 1/1", At: time.Now(), Container: in})
	ci, ok := LatestInfoOf[check.ContainerInfo](e, name)
	require.True(t, ok)
	require.Equal(t, "login with [redacted] failed", ci.HealthOutput)
	require.Equal(t, "nginx�", ci.Image)
	require.Equal(t, 12, *ci.CPUPct)
	require.NotSame(t, in.CPUPct, ci.CPUPct)
	require.NotSame(t, in.Replicas[0].ExitCode, ci.Replicas[0].ExitCode)
	require.Equal(t, "login with hunter22 failed", in.HealthOutput, "the input is not modified")

	in.Replicas[0].Name = "changed"
	again, _ := LatestInfoOf[check.ContainerInfo](e, name)
	require.Equal(t, "web-1", again.Replicas[0].Name, "the cache holds its own copy")
	require.Nil(t, cleanContainerInfo(nil, func(s string) string { return s }))
}
