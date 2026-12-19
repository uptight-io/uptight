package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/hostsource"
	"uptight.io/uptight/internal/store"
	"uptight.io/uptight/internal/testutil"
)

func quietOutboxRows(t *testing.T, st *store.Store, channel string) []alert.Notification {
	t.Helper()
	rows, err := st.Pool().Query(context.Background(),
		`SELECT payload FROM outbox WHERE channel = $1 AND event = 'resolved' ORDER BY id`, channel)
	require.NoError(t, err)
	defer rows.Close()
	var out []alert.Notification
	for rows.Next() {
		var p []byte
		require.NoError(t, rows.Scan(&p))
		var n alert.Notification
		require.NoError(t, json.Unmarshal(p, &n))
		out = append(out, n)
	}
	require.NoError(t, rows.Err())
	return out
}

func TestQuietResolveOnConfigRemoval(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	bad := newTarget(t, http.StatusInternalServerError)
	ok := newTarget(t, http.StatusOK)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()

	with := loadConfig(t, noQuiet+`
checks:
  - name: a
    type: http
    env: prod
    severity: critical
    interval: 50ms
    fail_threshold: 1
    recovery_threshold: 1
    url: `+bad.URL+`
  - name: b
    type: http
    env: prod
    severity: critical
    interval: 50ms
    fail_threshold: 1
    recovery_threshold: 1
    url: `+bad.URL+`
  - name: c
    type: http
    env: prod
    severity: critical
    interval: 50ms
    fail_threshold: 1
    recovery_threshold: 1
    url: `+ok.URL+`
channels:
  - name: slack
    type: webhook
    url: http://127.0.0.1:1/slack
  - name: pager
    type: webhook
    url: http://127.0.0.1:1/pager
alert_rules:
  - name: all-slack
    match: {}
    channels: [slack]
  - name: a-pager
    match: { check: [a] }
    channels: [pager]
`)
	without := loadConfig(t, noQuiet+`
checks:
  - name: c
    type: http
    env: prod
    severity: critical
    interval: 50ms
    fail_threshold: 1
    recovery_threshold: 1
    url: `+ok.URL+`
channels:
  - name: slack
    type: webhook
    url: http://127.0.0.1:1/slack
  - name: pager
    type: webhook
    url: http://127.0.0.1:1/pager
alert_rules:
  - name: all-slack
    match: {}
    channels: [slack]
  - name: a-pager
    match: { check: [a] }
    channels: [pager]
`)

	require.NoError(t, s.Apply(ctx, with, "rev1"))
	require.Eventually(t, func() bool {
		_, openA := openIncidentMessage(t, st, "a")
		_, openB := openIncidentMessage(t, st, "b")
		return openA && openB
	}, waitFor, tick)

	require.NoError(t, s.Apply(ctx, without, "rev2"))

	// slack got 2 resolves -> 1 quiet summary; pager got 1 resolve -> normal EventResolved.
	slackRes := quietOutboxRows(t, st, "slack")
	require.Len(t, slackRes, 1)
	require.NotNil(t, slackRes[0].QuietResolve)
	require.Equal(t, alert.QuietCauseConfig, slackRes[0].QuietResolve.Cause)
	require.Equal(t, 2, slackRes[0].QuietResolve.Count)
	require.Equal(t, "check removed from config", slackRes[0].QuietResolve.Reason)
	require.Equal(t, []string{"a", "b"}, []string{
		slackRes[0].QuietResolve.Items[0].Check,
		slackRes[0].QuietResolve.Items[1].Check,
	})

	pagerRes := quietOutboxRows(t, st, "pager")
	require.Len(t, pagerRes, 1)
	require.Nil(t, pagerRes[0].QuietResolve)
	require.Equal(t, "a", pagerRes[0].Check)
}

func TestQuietResolveOnIgnoreRetireAndRevoke(t *testing.T) {
	t.Run("ignore mount across two agents sends one quiet resolve", func(t *testing.T) {
		e := newAgentEnv(t)
		varItems := []agentproto.InventoryItem{{Kind: "disk", Identity: "/var/tmp", Display: "/var/tmp", State: "mounted"}}
		now := time.Now()
		for i, host := range []string{"web1", "web2"} {
			id := agentID(i + 1)
			key := e.enroll(t, id, host)
			e.push(t, key, pushReq(id, host, varItems))
			chk := fmt.Sprintf("%s:disk:var-tmp", host)
			e.push(t, key, pushReq(id, host, varItems,
				agentproto.ResultMsg{Check: chk, Status: check.StatusDown, Message: "/var/tmp 97% used",
					Disk: &check.DiskInfo{Mount: "/var/tmp", UsedPct: 97}, At: now.Add(-2 * time.Second)},
				agentproto.ResultMsg{Check: chk, Status: check.StatusDown, Message: "/var/tmp 97% used",
					Disk: &check.DiskInfo{Mount: "/var/tmp", UsedPct: 97}, At: now},
			))
		}
		require.Eventually(t, func() bool {
			_, o1 := openIncidentMessage(t, e.st, "web1:disk:var-tmp")
			_, o2 := openIncidentMessage(t, e.st, "web2:disk:var-tmp")
			return o1 && o2
		}, waitFor, tick)

		code, body := admin(t, http.MethodPost, e.url+"/api/v1/discovery/decisions",
			`{"kind":"disk","identity":"/var/tmp","action":"ignore","clear_server_watches":true}`)
		require.Equal(t, http.StatusCreated, code, body)

		res := quietOutboxRows(t, e.st, "hook")
		require.Len(t, res, 1)
		require.NotNil(t, res[0].QuietResolve)
		require.Equal(t, alert.QuietCauseIgnore, res[0].QuietResolve.Cause)
		require.Equal(t, "/var/tmp", res[0].QuietResolve.Target)
		require.Equal(t, 2, res[0].QuietResolve.Count)
	})

	t.Run("retire server with multiple open checks sends one quiet resolve", func(t *testing.T) {
		e := newAgentEnv(t)
		items := []agentproto.InventoryItem{
			pm2("worker"),
			{Kind: "disk", Identity: "/data", Display: "/data", State: "mounted"},
		}
		key := e.enroll(t, agentID(1), "web1")
		e.push(t, key, pushReq(agentID(1), "web1", items))
		now := time.Now()
		e.push(t, key, pushReq(agentID(1), "web1", items,
			down("web1:pm2:worker", now.Add(-3*time.Second)),
			down("web1:pm2:worker", now.Add(-2*time.Second)),
			down("web1:pm2:worker", now),
			agentproto.ResultMsg{Check: "web1:disk:data", Status: check.StatusDown, Message: "/data 97% used",
				Disk: &check.DiskInfo{Mount: "/data", UsedPct: 97}, At: now.Add(-2 * time.Second)},
			agentproto.ResultMsg{Check: "web1:disk:data", Status: check.StatusDown, Message: "/data 97% used",
				Disk: &check.DiskInfo{Mount: "/data", UsedPct: 97}, At: now},
		))
		require.Eventually(t, func() bool {
			_, o1 := openIncidentMessage(t, e.st, "web1:pm2:worker")
			_, o2 := openIncidentMessage(t, e.st, "web1:disk:data")
			return o1 && o2
		}, waitFor, tick)

		code, body := admin(t, http.MethodDelete, e.url+"/api/v1/agents/"+agentID(1), "")
		require.Equal(t, http.StatusNoContent, code, body)

		res := quietOutboxRows(t, e.st, "hook")
		require.Len(t, res, 1)
		require.NotNil(t, res[0].QuietResolve)
		require.Equal(t, alert.QuietCauseRetire, res[0].QuietResolve.Cause)
		require.Equal(t, "web1", res[0].QuietResolve.Target)
		require.Equal(t, 2, res[0].QuietResolve.Count)
		require.Equal(t, "agent retired", res[0].QuietResolve.Reason)
	})

	t.Run("revoke server with multiple open checks sends one quiet resolve", func(t *testing.T) {
		e := newAgentEnv(t)
		items := []agentproto.InventoryItem{
			pm2("worker"),
			{Kind: "disk", Identity: "/data", Display: "/data", State: "mounted"},
		}
		key := e.enroll(t, agentID(1), "web1")
		e.push(t, key, pushReq(agentID(1), "web1", items))
		now := time.Now()
		e.push(t, key, pushReq(agentID(1), "web1", items,
			down("web1:pm2:worker", now.Add(-3*time.Second)),
			down("web1:pm2:worker", now.Add(-2*time.Second)),
			down("web1:pm2:worker", now),
			agentproto.ResultMsg{Check: "web1:disk:data", Status: check.StatusDown, Message: "/data 97% used",
				Disk: &check.DiskInfo{Mount: "/data", UsedPct: 97}, At: now.Add(-2 * time.Second)},
			agentproto.ResultMsg{Check: "web1:disk:data", Status: check.StatusDown, Message: "/data 97% used",
				Disk: &check.DiskInfo{Mount: "/data", UsedPct: 97}, At: now},
		))
		require.Eventually(t, func() bool {
			_, o1 := openIncidentMessage(t, e.st, "web1:pm2:worker")
			_, o2 := openIncidentMessage(t, e.st, "web1:disk:data")
			return o1 && o2
		}, waitFor, tick)

		code, body := admin(t, http.MethodPost, e.url+"/api/v1/agents/"+agentID(1)+"/revoke", "")
		require.Equal(t, http.StatusNoContent, code, body)

		res := quietOutboxRows(t, e.st, "hook")
		require.Len(t, res, 1)
		require.NotNil(t, res[0].QuietResolve)
		require.Equal(t, alert.QuietCauseRevoke, res[0].QuietResolve.Cause)
		require.Equal(t, "web1", res[0].QuietResolve.Target)
		require.Equal(t, 2, res[0].QuietResolve.Count)
		require.Equal(t, "agent revoked", res[0].QuietResolve.Reason)
	})
}

func TestQuietResolveOnRaisedDiskAndHostThresholds(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	dir := t.TempDir()
	base := func(diskWarn, diskCrit, cpuWarn, cpuCrit, memWarn, memCrit int) string {
		return fmt.Sprintf(`%s
discovery:
  disk:   { warn_pct: %d, crit_pct: %d }
  cpu:    { warn_pct: %d, crit_pct: %d }
  memory: { warn_pct: %d, crit_pct: %d }
channels:
  - name: hook
    type: webhook
    url: %s
alert_rules:
  - name: all
    match: {}
    channels: [hook]
`, noQuiet, diskWarn, diskCrit, cpuWarn, cpuCrit, memWarn, memCrit, rc.URL)
	}
	writeConfig(t, dir, base(80, 90, 80, 90, 80, 90))
	e := startAgentServerClock(t, st, dir, nil)

	items := []agentproto.InventoryItem{
		{Kind: "disk", Identity: "/var", Display: "/var", State: "mounted"},
		{Kind: "disk", Identity: "/home", Display: "/home", State: "mounted"},
		{Kind: "disk", Identity: "/tmp", Display: "/tmp", State: "mounted"},
		{Kind: "cpu", Identity: "cpu", Display: "cpu", State: "ok"},
		{Kind: "memory", Identity: "memory", Display: "memory", State: "ok"},
	}
	key := e.enroll(t, agentID(1), "web1")
	first := e.push(t, key, pushReq(agentID(1), "web1", items))
	now := time.Now()
	r1 := pushReq(agentID(1), "web1", items,
		// /var at 85% -> resolves when diskWarn rises to 90.
		agentproto.ResultMsg{Check: "web1:disk:var", Status: check.StatusWarning, Message: "/var 85% used",
			Disk: &check.DiskInfo{Mount: "/var", UsedPct: 85}, At: now.Add(-2 * time.Second)},
		agentproto.ResultMsg{Check: "web1:disk:var", Status: check.StatusWarning, Message: "/var 85% used",
			Disk: &check.DiskInfo{Mount: "/var", UsedPct: 85}, At: now},
		// /home at 91% -> stays open when diskWarn rises to 90.
		agentproto.ResultMsg{Check: "web1:disk:home", Status: check.StatusDown, Message: "/home 91% used",
			Disk: &check.DiskInfo{Mount: "/home", UsedPct: 91}, At: now.Add(-2 * time.Second)},
		agentproto.ResultMsg{Check: "web1:disk:home", Status: check.StatusDown, Message: "/home 91% used",
			Disk: &check.DiskInfo{Mount: "/home", UsedPct: 91}, At: now},
		// /tmp unknown ("no data") -> must not resolve when thresholds rise.
		agentproto.ResultMsg{Check: "web1:disk:tmp", Status: check.StatusUnknown, Message: "statfs timeout",
			At: now.Add(-2 * time.Second)},
		agentproto.ResultMsg{Check: "web1:disk:tmp", Status: check.StatusUnknown, Message: "statfs timeout",
			At: now},
		// cpu at 84% -> resolves when cpuWarn rises to 90.
		agentproto.ResultMsg{Check: "web1:cpu", Status: check.StatusWarning, Message: "cpu 84% busy",
			Host: &check.HostInfo{Kind: "cpu", Pct: new(84)}, At: now.Add(-2 * time.Second)},
		agentproto.ResultMsg{Check: "web1:cpu", Status: check.StatusWarning, Message: "cpu 84% busy",
			Host: &check.HostInfo{Kind: "cpu", Pct: new(84)}, At: now},
		// memory has OOMKills > 0 -> must not resolve even when memWarn rises.
		agentproto.ResultMsg{Check: "web1:memory", Status: check.StatusWarning, Message: "memory 50% used; OOM killer ran 1 time",
			Host: &check.HostInfo{Kind: "memory", Pct: new(50), OOMKills: new(1)}, At: now.Add(-2 * time.Second)},
		agentproto.ResultMsg{Check: "web1:memory", Status: check.StatusWarning, Message: "memory 50% used; OOM killer ran 1 time",
			Host: &check.HostInfo{Kind: "memory", Pct: new(50), OOMKills: new(1)}, At: now},
	)
	r1.AssignmentVersion = first.AssignmentVersion
	e.push(t, key, r1)

	require.Eventually(t, func() bool {
		_, o1 := openIncidentMessage(t, st, "web1:disk:var")
		_, o2 := openIncidentMessage(t, st, "web1:disk:home")
		_, o3 := openIncidentMessage(t, st, "web1:disk:tmp")
		_, o4 := openIncidentMessage(t, st, "web1:cpu")
		_, o5 := openIncidentMessage(t, st, "web1:memory")
		return o1 && o2 && o3 && o4 && o5
	}, waitFor, tick)

	// Raise thresholds across disk, cpu, and memory.
	require.NoError(t, e.s.Apply(context.Background(), loadConfig(t, base(90, 95, 90, 95, 90, 95)), "rev2"))

	// web1:disk:var and web1:cpu resolved immediately into 1 quiet summary;
	// /home (91%), /tmp (no data), and memory (OOM killer) stayed open.
	_, openVar := openIncidentMessage(t, st, "web1:disk:var")
	_, openCPU := openIncidentMessage(t, st, "web1:cpu")
	_, openHome := openIncidentMessage(t, st, "web1:disk:home")
	_, openTmp := openIncidentMessage(t, st, "web1:disk:tmp")
	_, openMem := openIncidentMessage(t, st, "web1:memory")
	require.False(t, openVar)
	require.False(t, openCPU)
	require.True(t, openHome, "91% >= new warn_pct 90 must stay open")
	require.True(t, openTmp, "unknown / no-data disk check must stay open")
	require.True(t, openMem, "OOM killer warning must stay open")

	res := quietOutboxRows(t, st, "hook")
	require.Len(t, res, 1)
	require.NotNil(t, res[0].QuietResolve)
	require.Equal(t, alert.QuietCauseConfig, res[0].QuietResolve.Cause)
	require.Equal(t, 2, res[0].QuietResolve.Count)
	require.Equal(t, reasonThresholdsRaised, res[0].QuietResolve.Reason)

	// A stale push carrying the pre-reload AssignmentVersion must not bounce web1:disk:var or web1:cpu open again.
	later := time.Now().Add(time.Second)
	stale := pushReq(agentID(1), "web1", items,
		agentproto.ResultMsg{Check: "web1:disk:var", Status: check.StatusWarning, Message: "/var 85% used",
			Disk: &check.DiskInfo{Mount: "/var", UsedPct: 85}, At: later},
		agentproto.ResultMsg{Check: "web1:cpu", Status: check.StatusWarning, Message: "cpu 84% busy",
			Host: &check.HostInfo{Kind: "cpu", Pct: new(84)}, At: later},
	)
	stale.AssignmentVersion = first.AssignmentVersion
	resp := e.push(t, key, stale)
	require.NotEqual(t, first.AssignmentVersion, resp.AssignmentVersion)
	_, openVar = openIncidentMessage(t, st, "web1:disk:var")
	_, openCPU = openIncidentMessage(t, st, "web1:cpu")
	require.False(t, openVar)
	require.False(t, openCPU)
}

func TestQuietResolveOnSourceRemoval(t *testing.T) {
	st := openStore(t, testutil.NewDB(t))
	rc := newReceiver(t)
	s := newTestServer(t, st, configsrc.Dir{Path: t.TempDir()})
	ctx := context.Background()

	withSrc := loadConfig(t, noQuiet+`
sources:
  - name: telegraf
    type: push
    env: prod
    token: test-push-source-token-00000000
channels:
  - name: hook
    type: webhook
    url: `+rc.URL+`
alert_rules:
  - name: all
    match: {}
    channels: [hook]
`)
	withoutSrc := loadConfig(t, noQuiet+`
channels:
  - name: hook
    type: webhook
    url: `+rc.URL+`
alert_rules:
  - name: all
    match: {}
    channels: [hook]
`)

	require.NoError(t, s.Apply(ctx, withSrc, "rev1"))
	require.NoError(t, s.loadSourceChecks(ctx))

	now := time.Now()
	cpu := 96.0
	for _, at := range []time.Time{now.Add(-time.Minute), now} {
		n, rejected, err := s.ingest(ctx, s.runtime(), s.runtime().Sources["telegraf"], []hostsource.Sample{{
			Host:  "db-01",
			At:    at,
			CPU:   &cpu,
			Disks: []hostsource.Disk{{Mount: "/var", UsedPct: 97}},
		}}, at)
		require.NoError(t, err)
		require.Empty(t, rejected)
		require.Equal(t, 2, n)
	}
	_, openCPU := openIncidentMessage(t, st, "db-01:cpu")
	_, openDisk := openIncidentMessage(t, st, "db-01:disk:var")
	require.True(t, openCPU)
	require.True(t, openDisk)

	require.NoError(t, s.Apply(ctx, withoutSrc, "rev2"))

	_, openCPU = openIncidentMessage(t, st, "db-01:cpu")
	_, openDisk = openIncidentMessage(t, st, "db-01:disk:var")
	require.False(t, openCPU)
	require.False(t, openDisk)

	res := quietOutboxRows(t, st, "hook")
	require.Len(t, res, 1)
	require.NotNil(t, res[0].QuietResolve)
	require.Equal(t, alert.QuietCauseConfig, res[0].QuietResolve.Cause)
	require.Equal(t, 2, res[0].QuietResolve.Count)
	require.Equal(t, reasonSourceRemoved, res[0].QuietResolve.Reason)
}
