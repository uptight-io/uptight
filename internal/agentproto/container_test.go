package agentproto

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

// golden marshals v (indented) and compares it with testdata/<name>.json,
// rewriting the file under -update; then it decodes the file into a new
// value of v's type and requires it to equal v, so the wire form both ways
// is pinned.
func golden(t *testing.T, name string, v any) {
	t.Helper()
	got, err := json.MarshalIndent(v, "", "  ")
	require.NoError(t, err)
	got = append(got, '\n')
	path := filepath.Join("testdata", name+".json")
	if *update {
		require.NoError(t, os.MkdirAll("testdata", 0o755))
		require.NoError(t, os.WriteFile(path, got, 0o644))
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err, "run go test ./internal/agentproto -run Golden -update")
	require.Equal(t, string(want), string(got), name)

	back := reflect.New(reflect.TypeOf(v))
	require.NoError(t, json.Unmarshal(want, back.Interface()))
	require.Equal(t, v, back.Elem().Interface(), name+" round trip")
}

var goldenAt = time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)

func goldenContainerItem() InventoryItem {
	return InventoryItem{Kind: ContainerKind, Identity: "shop/web", Display: "shop/web", State: ContainerStateRunning,
		Container: &ContainerItem{Runtime: RuntimeDocker, Image: "registry.example.com/shop/web:1.4.2",
			Project: "shop", Service: "web", Watch: "true",
			Replicas: []ContainerReplica{
				{Name: "shop-web-1", RestartPolicy: RestartUnlessStopped},
				{Name: "shop-web-2", RestartPolicy: RestartUnlessStopped},
			}}}
}

func goldenRuntimeItem() InventoryItem {
	return InventoryItem{Kind: ContainerRuntimeKind, Identity: RuntimeDocker, Display: "Docker Engine",
		State: ContainerStateRunning, Container: &ContainerItem{Runtime: RuntimeDocker, Version: "29.5.2",
			APIVersion: "1.54", Socket: "/var/run/docker.sock"}}
}

func TestGoldenContainerItem(t *testing.T) {
	golden(t, "inventory_container", goldenContainerItem())
	golden(t, "inventory_container_runtime", goldenRuntimeItem())
	golden(t, "inventory_container_minimal", InventoryItem{Kind: ContainerKind, Identity: "cron", Display: "cron",
		State: ContainerStateStopped, Container: &ContainerItem{Runtime: RuntimeDocker}})
}

func TestGoldenContainerSpec(t *testing.T) {
	golden(t, "spec_container", CheckSpec{Name: "app-01:container:shop-web", Kind: ContainerKind, Target: "shop/web",
		IntervalMS: 60000, TimeoutMS: 10000, Container: &ContainerSpec{RemovedLevel: check.StatusDown}})
	golden(t, "spec_container_default", CheckSpec{Name: "app-01:container:cron", Kind: ContainerKind, Target: "cron",
		IntervalMS: 60000, TimeoutMS: 10000, Container: &ContainerSpec{}})
	golden(t, "spec_container_runtime", CheckSpec{Name: "app-01:docker-daemon", Kind: ContainerRuntimeKind,
		Target: RuntimeDocker, IntervalMS: 30000, TimeoutMS: 10000})
}

func TestGoldenContainerResult(t *testing.T) {
	started := goldenAt.Add(-49 * time.Hour)
	finished := goldenAt.Add(-time.Minute)
	golden(t, "result_container", ResultMsg{Check: "app-01:container:shop-web", Status: check.StatusWarning,
		Message: "running 1/2 · healthy · registry.example.com/shop/web:1.4.2 · up 2d", LatencyMS: 3, At: goldenAt,
		Container: &check.ContainerInfo{Kind: ContainerKind, Runtime: RuntimeDocker,
			Image: "registry.example.com/shop/web:1.4.2", ImageVersion: "1.4.2", ImageRevision: "0f3c9a1",
			Project: "shop", Service: "web", Running: 1, Total: 2, Health: "healthy", Runs: 1, RunsWindowS: 600,
			OOMKilled: true, Recreated: "registry.example.com/shop/web:1.4.1 -> 1.4.2",
			Replicas: []check.ContainerReplicaInfo{
				{Name: "shop-web-1", ID: "4f1d2c3b4a59", Image: "registry.example.com/shop/web:1.4.2", State: "running",
					Health: "healthy", RestartCount: 0, StartedAt: &started},
				{Name: "shop-web-2", ID: "9e8d7c6b5a43", Image: "registry.example.com/shop/web:1.4.2", State: "exited",
					ExitCode: new(137), OOMKilled: true, RestartCount: 4, StartedAt: &started, FinishedAt: &finished},
			},
			CPUPct: new(12), MemPct: new(64), MemOfHost: true}})
	golden(t, "result_container_unhealthy", ResultMsg{Check: "app-01:container:api", Status: check.StatusDown,
		Message: "running 1/1 · unhealthy · api:2.0.0", At: goldenAt,
		Container: &check.ContainerInfo{Kind: ContainerKind, Runtime: RuntimeDocker, Image: "api:2.0.0",
			Running: 1, Total: 1, Health: "unhealthy", HealthOutput: "curl: (7) Failed to connect to localhost port 8080",
			Replicas: []check.ContainerReplicaInfo{{Name: "api", ID: "0123456789ab", State: "running", Health: "unhealthy"}}}})
	golden(t, "result_container_removed", ResultMsg{Check: "app-01:container:shop-old", Status: check.StatusDown,
		Message: "removed", At: goldenAt,
		Container: &check.ContainerInfo{Kind: ContainerKind, Runtime: RuntimeDocker, Removed: true}})
	golden(t, "result_container_runtime", ResultMsg{Check: "app-01:docker-daemon", Status: check.StatusUp,
		Message: "Docker 29.5.2 (API 1.54)", LatencyMS: 2, At: goldenAt,
		Container: &check.ContainerInfo{Kind: ContainerRuntimeKind, Runtime: RuntimeDocker, Version: "29.5.2",
			APIVersion: "1.54", Socket: "/var/run/docker.sock"}})
}

func TestGoldenPushContainers(t *testing.T) {
	inv := []InventoryItem{goldenRuntimeItem(), goldenContainerItem()}
	golden(t, "push_request_containers", PushRequest{AgentID: "0123456789abcdef0123456789abcdef", Hostname: "app-01",
		Version: "0.10.0", AssignmentVersion: "v1", InventoryHash: InventoryHash(inv), Inventory: inv,
		Results: []ResultMsg{}, SentAt: goldenAt,
		BuiltinCounts: map[string]int{BuiltinContainerAutoRemove: 3, BuiltinContainerKubernetes: 41, BuiltinContainerCI: 2}})
	golden(t, "push_response_capabilities", PushResponse{AssignmentVersion: "v1", PushIntervalMS: 15000,
		Capabilities: []string{CapabilityContainers}})
	golden(t, "enroll_response_capabilities", EnrollResponse{AgentKey: "k", DisplayHost: "app-01",
		Capabilities: []string{CapabilityContainers}})
}

// TestContainerFieldsOmitted pins that every new field is left out when
// unset, so a message without containers is byte for byte what it was.
func TestContainerFieldsOmitted(t *testing.T) {
	for _, v := range []any{
		InventoryItem{Kind: "pm2", Identity: "api"}, CheckSpec{Name: "a"}, ResultMsg{Check: "a"},
		PushRequest{AgentID: "a"}, PushResponse{}, EnrollResponse{},
	} {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		for _, f := range []string{`"container"`, `"builtin_counts"`, `"capabilities"`} {
			require.NotContains(t, string(b), f, "%T", v)
		}
	}
	b, err := json.Marshal(ContainerSpec{})
	require.NoError(t, err)
	require.Equal(t, `{}`, string(b), "a default RemovedLevel is omitted")
}

// TestInventoryHashStable pins the InventoryHash and assignment version of
// inventories and specs without containers to the values they had before
// the container fields existed: adding omitempty fields must not make
// every agent resend its inventory or central reassign every check.
func TestInventoryHashStable(t *testing.T) {
	inv := []InventoryItem{
		{Kind: "pm2", Identity: "api", Display: "api", User: "app", State: "online", Description: "API"},
		{Kind: "java", Identity: "com.example.Main", Display: "Main", State: "running", Vendor: "Eclipse Temurin",
			Version: "21.0.2", VendorSource: VendorSourceRelease},
		{Kind: "systemd", Identity: "nginx.service", Display: "nginx", State: "active",
			Description: "A high performance web server"},
		{Kind: "disk", Identity: "/var", Display: "/var", State: "mounted"},
		{Kind: "cpu", Identity: "cpu", Display: "CPU", State: "ok"},
		{Kind: "node", Identity: "/srv/x/current/app.js", Display: "x", State: "running"},
	}
	require.Equal(t, "bc8b5b284abd1385", InventoryHash(inv))
	require.Equal(t, "2dc9630345999e55", InventoryHash(inv[:1]))
	a := Assignment{Checks: []CheckSpec{
		{Name: "h:pm2:api", Kind: "pm2", Target: "api", IntervalMS: 30000, TimeoutMS: 10000,
			HealthURL: "http://127.0.0.1:3000/health", Expect: &Expect{Status: []string{"2xx"}, MaxMS: 2000}, CertWarnDays: 14},
		{Name: "h:disk:var", Kind: "disk", Target: "/var", IntervalMS: 60000, TimeoutMS: 10000, Disk: &DiskSpec{85, 95, 85, 95}},
		{Name: "h:cpu", Kind: "cpu", Target: "cpu", IntervalMS: 60000, TimeoutMS: 10000, Host: &HostSpec{90, 95, 300, 40}},
	}}
	require.Equal(t, "29968b77daf0995e", a.ComputeVersion())
}

// TestContainerInventoryHash pins what moves a container inventory's hash:
// nothing that churns while nothing is deployed (the item carries no IDs,
// restart counts or times, and BuiltinCounts is outside it), but a new
// image, replica or restart policy does.
func TestContainerInventoryHash(t *testing.T) {
	base := []InventoryItem{goldenRuntimeItem(), goldenContainerItem()}
	h := InventoryHash(base)
	require.Equal(t, h, InventoryHash([]InventoryItem{goldenContainerItem(), goldenRuntimeItem()}))

	for name, mod := range map[string]func(it *InventoryItem){
		"image":   func(it *InventoryItem) { it.Container.Image = "registry.example.com/shop/web:1.4.3" },
		"replica": func(it *InventoryItem) { it.Container.Replicas = it.Container.Replicas[:1] },
		"policy":  func(it *InventoryItem) { it.Container.Replicas[0].RestartPolicy = RestartNo },
		"watch":   func(it *InventoryItem) { it.Container.Watch = "" },
		"state":   func(it *InventoryItem) { it.State = ContainerStateStopped },
	} {
		it := goldenContainerItem()
		mod(&it)
		require.NotEqual(t, h, InventoryHash([]InventoryItem{goldenRuntimeItem(), it}), name)
	}
	// Two items that differ only in Container hash apart, and an item
	// with an empty Container differs from one without.
	plain := InventoryItem{Kind: ContainerKind, Identity: "x", Display: "x", State: ContainerStateRunning}
	withC := plain
	withC.Container = &ContainerItem{}
	require.NotEqual(t, InventoryHash([]InventoryItem{plain}), InventoryHash([]InventoryItem{withC}))

	var buf bytes.Buffer
	require.NoError(t, json.NewEncoder(&buf).Encode(goldenContainerItem()))
	for _, f := range []string{"id", "restart_count", "started_at", "created"} {
		require.NotContains(t, buf.String(), `"`+f+`"`, "an inventory item carries no churning field")
	}
}

// TestOldPeersIgnoreContainers pins that an agent or central that predates
// containers decodes the new messages without error, ignoring the fields.
func TestOldPeersIgnoreContainers(t *testing.T) {
	type inventoryItem092 struct {
		Kind, Identity, Display, User, State, Description string
	}
	type pushRequest092 struct {
		AgentID   string             `json:"agent_id"`
		Inventory []inventoryItem092 `json:"inventory"`
	}
	b, err := json.Marshal(PushRequest{AgentID: "a", Inventory: []InventoryItem{goldenContainerItem()},
		BuiltinCounts: map[string]int{BuiltinContainerSwarm: 1}})
	require.NoError(t, err)
	var old pushRequest092
	require.NoError(t, json.Unmarshal(b, &old))
	require.Equal(t, "shop/web", old.Inventory[0].Identity)

	type enrollResponse092 struct {
		AgentKey    string `json:"agent_key"`
		DisplayHost string `json:"display_host"`
	}
	b, err = json.Marshal(EnrollResponse{AgentKey: "k", DisplayHost: "h", Capabilities: []string{CapabilityContainers}})
	require.NoError(t, err)
	var oldEnroll enrollResponse092
	require.NoError(t, json.Unmarshal(b, &oldEnroll))
	require.Equal(t, enrollResponse092{"k", "h"}, oldEnroll)

	type checkSpec092 struct {
		Name, Kind, Target string
	}
	b, err = json.Marshal(CheckSpec{Name: "n", Kind: ContainerKind, Target: "t",
		Container: &ContainerSpec{RemovedLevel: check.StatusDown}})
	require.NoError(t, err)
	var oldSpec checkSpec092
	require.NoError(t, json.Unmarshal(b, &oldSpec))
	require.Equal(t, checkSpec092{"n", ContainerKind, "t"}, oldSpec)
}

func TestContainerItemHelpers(t *testing.T) {
	var nilItem *ContainerItem
	require.Empty(t, nilItem.WatchVerdict())
	require.False(t, nilItem.RunsUntilStopped())
	for label, want := range map[string]string{"true": "watch", "false": "ignore", "": "", "yes": "", "TRUE": ""} {
		require.Equal(t, want, (&ContainerItem{Watch: label}).WatchVerdict(), label)
	}
	for policy, want := range map[string]bool{RestartAlways: true, RestartUnlessStopped: true, RestartOnFailure: false,
		RestartNo: false, "": false} {
		c := &ContainerItem{Replicas: []ContainerReplica{{Name: "a", RestartPolicy: RestartNo}, {Name: "b", RestartPolicy: policy}}}
		require.Equal(t, want, c.RunsUntilStopped(), policy)
	}
	require.True(t, HasCapability([]string{"x", CapabilityContainers}, CapabilityContainers))
	require.False(t, HasCapability(nil, CapabilityContainers))
	require.Equal(t, "containers", CapabilityContainers)
}
