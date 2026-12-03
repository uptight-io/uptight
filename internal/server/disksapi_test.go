package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/forecast"
)

func TestParseDisksQuery(t *testing.T) {
	q, err := parseDisksQuery(url.Values{})
	require.NoError(t, err)
	require.Equal(t, DisksQuery{Sort: "used", Page: 1, PerPage: 50}, q)

	q, err = parseDisksQuery(url.Values{"sort": {"free"}, "status": {"down, warning"}, "q": {"  web "},
		"page": {"3"}, "per_page": {"20"}})
	require.NoError(t, err)
	require.Equal(t, DisksQuery{Sort: "free", Statuses: []string{"down", "warning"}, Q: "web", Page: 3, PerPage: 20}, q)
	for _, s := range diskSorts {
		q, err = parseDisksQuery(url.Values{"sort": {s}})
		require.NoError(t, err)
		require.Equal(t, s, q.Sort)
	}

	for _, c := range []struct {
		v    url.Values
		want error
	}{
		{url.Values{"sort": {"problems"}}, errInvalidSort},
		{url.Values{"status": {"broken"}}, errInvalidStatus},
		{url.Values{"status": {"critical"}}, errCriticalStatus},
		{url.Values{"page": {"0"}}, errInvalidPage},
		{url.Values{"page": {"x"}}, errInvalidPage},
		{url.Values{"per_page": {"201"}}, errInvalidPerPage},
		{url.Values{"per_page": {"-1"}}, errInvalidPerPage},
	} {
		_, err := parseDisksQuery(c.v)
		require.ErrorIs(t, err, c.want, c.v.Encode())
	}
}

func TestHandleDisksBadQuery(t *testing.T) {
	// The query is parsed before anything is read, so a bare Server
	// answers it.
	for _, q := range []string{"sort=nope", "status=critical", "page=0", "per_page=999"} {
		rec := httptest.NewRecorder()
		(&Server{}).handleDisks(rec, httptest.NewRequest(http.MethodGet, "/api/v1/inventory/disks?"+q, nil))
		require.Equal(t, http.StatusBadRequest, rec.Code, q)
	}
	rec := httptest.NewRecorder()
	(&Server{}).handleDisks(rec, httptest.NewRequest(http.MethodGet, "/api/v1/inventory/disks?sort=nope", nil))
	require.JSONEq(t, `{"error":"invalid sort"}`, rec.Body.String())
}

// diskFixtureConfig sets discovery.disk, a watch rule with disk thresholds
// for /data*, an agent check data-disk with its own and one (scratch)
// without, and a push data source with a disk block.
func diskFixtureConfig() *config.Config {
	return &config.Config{
		Discovery: config.Discovery{
			Disk: &config.DiskPatch{WarnPct: new(80)},
			Rules: []config.DiscoveryRule{{Name: "big-disks", Action: "watch", Kind: "disk",
				Identity: config.StringList{"/data*"}, Disk: &config.DiskPatch{CritPct: new(90)}, File: "discovery.yaml"}},
		},
		AgentChecks: []config.AgentCheck{
			{Name: "backup-disk", Kind: "disk", Target: "/backup", Disk: &config.DiskPatch{WarnPct: new(70)}, File: "agents.yaml"},
			{Name: "scratch", Kind: "disk", Target: "/scratch", File: "agents.yaml"},
		},
	}
}

// diskFixture is the live checks, rows and inputs of one agent (web1,
// agent id agentID(1)) with discovered disks / and /data and the agent
// checks backup-disk and scratch, a pm2 app, and a data source host db-01
// with disk / and a cpu check.
func diskFixture(t *testing.T) ([]LiveCheck, []CheckStatus, diskSources) {
	t.Helper()
	cfg := diskFixtureConfig()
	id := agentID(1)
	items := []agentproto.InventoryItem{
		{Kind: "disk", Identity: "/", Display: "/", State: "mounted"},
		{Kind: "disk", Identity: "/data", Display: "/data", State: "mounted"},
		pm2("api"),
	}
	out := agents.Compute(cfg, agents.AgentInput{ID: id, DisplayHost: "web1", Inventory: items}, nil)
	var lcs []LiveCheck
	var rows []CheckStatus
	add := func(lc LiveCheck, st check.Status, msg string) {
		lcs = append(lcs, lc)
		rows = append(rows, CheckStatus{Name: lc.Name, Type: lc.Check.Type, Status: st,
			StatusLabel: alert.LevelLabel(lc.Check.Type, st), Message: msg})
	}
	for _, d := range out.Checks {
		lc := LiveCheck{Name: d.Name, Check: d.Check, Owner: "agent", Source: d.Source, AgentID: id, Host: "web1"}
		if d.Source == "discovered" {
			lc.Kind, lc.Identity = d.Kind, d.Identity
		}
		st := check.StatusUp
		if d.Name == "web1:disk:data" {
			st = check.StatusDown
		}
		add(lc, st, d.Name+" message")
	}
	set := testSourceSet()
	for _, name := range set.Names() {
		sc, _ := set.Get(name)
		add(LiveCheck{Name: name, Check: sc.Check, Owner: sourceOwner, Source: sourceCheckSource, Host: sc.Host,
			Kind: sc.Kind, Identity: sc.Target}, check.StatusWarning, "from telegraf")
	}
	src := pushSource()
	src.Disk, src.File = &config.DiskPatch{InodeWarnPct: new(50)}, "sources.yaml"
	latest := map[string]check.DiskInfo{
		"web1:disk:root": {Mount: "/", FSType: "ext4", Device: "/dev/sda1", SizeBytes: 1000, UsedBytes: 400,
			AvailBytes: 600, UsedPct: 40, InodesUsedPct: new(5)},
		"web1:disk:data": {Mount: "/data", FSType: "xfs", Device: "/dev/sdb", SizeBytes: 10000, UsedBytes: 9600,
			AvailBytes: 400, UsedPct: 96},
		// A data source that reports only the percentage.
		"db-01:disk:root": {Mount: "/", UsedPct: 70},
	}
	return lcs, rows, diskSources{cfg: cfg, outputs: map[string]agents.Output{id: out},
		sources: map[string]config.Source{"telegraf": src}, set: set,
		latest: func(name string) (check.DiskInfo, bool) { d, ok := latest[name]; return d, ok }}
}

// diskByCheck finds the row of check name.
func diskByCheck(t *testing.T, rows []DiskRow, name string) DiskRow {
	t.Helper()
	for _, r := range rows {
		if r.Check == name {
			return r
		}
	}
	t.Fatalf("disk %q not found", name)
	return DiskRow{}
}

func diskChecks(rows []DiskRow) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Check)
	}
	return out
}

func TestCollectDisks(t *testing.T) {
	lcs, rows, in := diskFixture(t)
	disks := collectDisks(lcs, rows, in)
	// Only disks: no heartbeat, pm2 app or cpu check; agent checks included.
	require.ElementsMatch(t, []string{"web1:backup-disk", "web1:disk:data", "web1:disk:root", "web1:scratch",
		"db-01:disk:root"}, diskChecks(disks))

	root := diskByCheck(t, disks, "web1:disk:root")
	require.Equal(t, DiskRow{Check: "web1:disk:root", Host: "web1", ServerID: agentID(1), Source: "agent", Mount: "/",
		FSType: "ext4", Device: "/dev/sda1", Status: "up", StatusLabel: "up", Message: "web1:disk:root message",
		UsedPct: new(40), InodesUsedPct: new(5), SizeBytes: new(uint64(1000)), UsedBytes: new(uint64(400)),
		AvailBytes: new(uint64(600)), Thresholds: &DiskThresholds{WarnPct: 80, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95},
		ThresholdSource: "default", ThresholdName: "discovery.disk"}, root)

	data := diskByCheck(t, disks, "web1:disk:data")
	require.Equal(t, "critical", data.StatusLabel)
	require.Equal(t, &DiskThresholds{WarnPct: 80, CritPct: 90, InodeWarnPct: 85, InodeCritPct: 95}, data.Thresholds)
	require.Equal(t, []string{"discovery_rule", "big-disks", "discovery.yaml"},
		[]string{data.ThresholdSource, data.ThresholdName, data.ThresholdFile})
	require.Nil(t, data.InodesUsedPct, "not reported")

	// An agent check: the mount is its target; no measurement yet.
	backup := diskByCheck(t, disks, "web1:backup-disk")
	require.Equal(t, "/backup", backup.Mount)
	require.Nil(t, backup.UsedPct)
	require.Nil(t, backup.SizeBytes)
	require.Equal(t, &DiskThresholds{WarnPct: 70, CritPct: 95, InodeWarnPct: 85, InodeCritPct: 95}, backup.Thresholds)
	require.Equal(t, []string{"agent_check", "backup-disk", "agents.yaml"},
		[]string{backup.ThresholdSource, backup.ThresholdName, backup.ThresholdFile})
	scratch := diskByCheck(t, disks, "web1:scratch")
	require.Equal(t, "/scratch", scratch.Mount)
	require.Equal(t, "default", scratch.ThresholdSource)

	src := diskByCheck(t, disks, "db-01:disk:root")
	require.Equal(t, "db-01", src.Host)
	require.Equal(t, "source-db-01", src.ServerID)
	require.Equal(t, "push:telegraf", src.Source)
	require.Equal(t, "/", src.Mount)
	require.Equal(t, "warning", src.Status)
	require.Equal(t, new(70), src.UsedPct)
	require.Nil(t, src.SizeBytes, "the source reports no sizes")
	require.Nil(t, src.AvailBytes)
	require.Equal(t, &DiskThresholds{WarnPct: 80, CritPct: 95, InodeWarnPct: 50, InodeCritPct: 95}, src.Thresholds)
	require.Equal(t, []string{"data_source", "telegraf", "sources.yaml"},
		[]string{src.ThresholdSource, src.ThresholdName, src.ThresholdFile})
}

func TestCollectDisksWithoutOutputOrSource(t *testing.T) {
	lcs, rows, in := diskFixture(t)
	// No computed Output for the agent, no config, and the source gone.
	in.outputs, in.cfg, in.sources, in.latest = nil, nil, nil, nil
	disks := collectDisks(lcs, rows, in)
	require.Len(t, disks, 5)
	for _, d := range disks {
		require.Nil(t, d.Thresholds, d.Check)
		require.Equal(t, "default", d.ThresholdSource, d.Check)
		require.Empty(t, d.ThresholdName, d.Check)
		require.Nil(t, d.UsedPct, d.Check)
	}
	// An agent check's mount comes from its Output: unknown without one.
	require.Equal(t, "", diskByCheck(t, disks, "web1:backup-disk").Mount)
	require.Equal(t, "/data", diskByCheck(t, disks, "web1:disk:data").Mount)
	require.Equal(t, ":telegraf", diskByCheck(t, disks, "db-01:disk:root").Source)
}

func TestDiskRowJSON(t *testing.T) {
	b, err := json.Marshal(DiskRow{Check: "web1:disk:root", ThresholdSource: "default"})
	require.NoError(t, err)
	require.JSONEq(t, `{"check":"web1:disk:root","host":"","server_id":"","source":"","mount":"","fstype":"",
		"device":"","status":"","status_label":"","message":"","last_result_at":null,"used_pct":null,
		"inodes_used_pct":null,"size_bytes":null,"used_bytes":null,"avail_bytes":null,"thresholds":null,
		"threshold_source":"default","threshold_name":"","threshold_file":"","forecast":null}`, string(b))
	b, err = json.Marshal(buildDisks(nil, DisksQuery{Sort: "used", Page: 1, PerPage: 50}))
	require.NoError(t, err)
	require.JSONEq(t, `{"sort":"used","page":1,"per_page":50,"total":0,"matched":0,
		"statuses":{"total":0,"up":0,"warning":0,"down":0,"unknown":0,"critical":0},"disks":[]}`, string(b))
}

// sortFixture: four disks; c has no measurement.
func sortFixture() []DiskRow {
	mk := func(host, mount string, used *int, avail *uint64, st, label string) DiskRow {
		return DiskRow{Check: host + ":disk:" + mount, Host: host, Mount: mount, UsedPct: used, AvailBytes: avail,
			Status: st, StatusLabel: label}
	}
	return []DiskRow{
		mk("b", "/var", new(50), new(uint64(10)), "up", "up"),
		mk("a", "/", new(90), new(uint64(500)), "down", "critical"),
		mk("c", "/data", nil, nil, "unknown", "unknown"),
		withFill(mk("a", "/var", new(50), nil, "warning", "warning"), 48),
	}
}

// withFill gives r a filling forecast reaching critical in hours.
func withFill(r DiskRow, hours int) DiskRow {
	r.Forecast = &forecast.Disk{State: forecast.Filling, CriticalInHours: &hours}
	return r
}

func TestBuildDisksSorts(t *testing.T) {
	for sort, want := range map[string][]string{
		// Most used first; a tie falls back to host; no measurement last.
		"used": {"a:disk:/", "a:disk:/var", "b:disk:/var", "c:disk:/data"},
		// Fewest free bytes first; disks without sizes last.
		"free": {"b:disk:/var", "a:disk:/", "a:disk:/var", "c:disk:/data"},
		// Filling disks soonest first, then the rest by used %.
		"fill":  {"a:disk:/var", "a:disk:/", "b:disk:/var", "c:disk:/data"},
		"host":  {"a:disk:/", "a:disk:/var", "b:disk:/var", "c:disk:/data"},
		"mount": {"a:disk:/", "c:disk:/data", "a:disk:/var", "b:disk:/var"},
	} {
		v := buildDisks(sortFixture(), DisksQuery{Sort: sort, Page: 1, PerPage: 50})
		require.Equal(t, want, diskChecks(v.Disks), sort)
		require.Equal(t, sort, v.Sort)
	}
}

func TestBuildDisksFilters(t *testing.T) {
	q := DisksQuery{Sort: "host", Page: 1, PerPage: 50}
	v := buildDisks(sortFixture(), q)
	require.Equal(t, StatusCounts{Total: 4, Up: 1, Warning: 1, Down: 1, Unknown: 1, Critical: 1}, v.Statuses)
	require.Equal(t, 4, v.Total)
	require.Equal(t, 4, v.Matched)

	q.Statuses = []string{"down", "warning"}
	v = buildDisks(sortFixture(), q)
	require.Equal(t, []string{"a:disk:/", "a:disk:/var"}, diskChecks(v.Disks))
	require.Equal(t, 2, v.Matched)
	require.Equal(t, 4, v.Total, "the total ignores the filters")
	require.Equal(t, 4, v.Statuses.Total)

	q.Statuses, q.Q = nil, "VAR"
	require.Equal(t, []string{"a:disk:/var", "b:disk:/var"}, diskChecks(buildDisks(sortFixture(), q).Disks))
	q.Q = "c"
	require.Equal(t, []string{"c:disk:/data"}, diskChecks(buildDisks(sortFixture(), q).Disks))
	q.Q = "nothing"
	v = buildDisks(sortFixture(), q)
	require.Empty(t, v.Disks)
	require.NotNil(t, v.Disks)
}

func TestBuildDisksPaging(t *testing.T) {
	var rows []DiskRow
	for i := range 7 {
		rows = append(rows, DiskRow{Check: "h:disk:" + strconv.Itoa(i), Host: "h", Mount: "/m" + strconv.Itoa(i),
			UsedPct: new(i * 10), Status: "up"})
	}
	v := buildDisks(rows, DisksQuery{Sort: "used", Page: 2, PerPage: 3})
	require.Equal(t, []string{"h:disk:3", "h:disk:2", "h:disk:1"}, diskChecks(v.Disks))
	require.Equal(t, 7, v.Matched)
	require.Equal(t, 2, v.Page)
	require.Equal(t, 3, v.PerPage)
	v = buildDisks(rows, DisksQuery{Sort: "used", Page: 9, PerPage: 3})
	require.Empty(t, v.Disks)
	require.NotNil(t, v.Disks)
}

// TestDisksAPI runs GET /api/v1/inventory/disks on a database: an agent
// with a discovered disk under a rule, a default disk and an agent check
// disk, and a push data source host with a disk.
func TestDisksAPI(t *testing.T) {
	e := newAgentEnvExtra(t, `discovery:
  disk: { warn_pct: 80 }
  rules:
    - name: big-disks
      action: watch
      kind: disk
      identity: ["/data*"]
      disk: { crit_pct: 90 }
agent_checks:
  - name: backup-disk
    kind: disk
    target: /backup
    severity: warning
    on: { host: "web*" }
    disk: { warn_pct: 70 }
sources:
  - name: telegraf
    type: push
    env: prod
    token: `+pushToken+`
    disk: { inode_warn_pct: 50 }
`, nil)
	key := e.enroll(t, agentID(1), "web1")
	items := []agentproto.InventoryItem{{Kind: "disk", Identity: "/", Display: "/", State: "mounted"},
		{Kind: "disk", Identity: "/data", Display: "/data", State: "mounted"}}
	e.push(t, key, pushReq(agentID(1), "web1", items))
	// Two results each: fail_threshold and recovery_threshold are 2.
	for _, at := range []time.Time{time.Now().Add(-time.Second), time.Now()} {
		e.push(t, key, pushReq(agentID(1), "web1", items,
			agentproto.ResultMsg{Check: "web1:disk:data", Status: check.StatusWarning, Message: "/data 88% used", At: at,
				Disk: &check.DiskInfo{Mount: "/data", FSType: "xfs", Device: "/dev/sdb", SizeBytes: 1000, UsedBytes: 880,
					AvailBytes: 120, UsedPct: 88, InodesUsedPct: new(3)}},
			agentproto.ResultMsg{Check: "web1:disk:root", Status: check.StatusUp, Message: "/ 20% used", At: at,
				Disk: &check.DiskInfo{Mount: "/", FSType: "ext4", SizeBytes: 1000, UsedBytes: 200, AvailBytes: 800, UsedPct: 20}}))
	}
	code, body := post(t, e.url+"/ingest/v1/sources/telegraf", pushToken,
		[]byte(`{"hosts":[{"host":"db-01","disks":[{"mount":"/srv","used_pct":61}]}]}`), false)
	require.Equal(t, http.StatusOK, code, body)

	list := func(query string) DisksView {
		t.Helper()
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/inventory/disks"+query, "")
		require.Equal(t, http.StatusOK, code, body)
		var v DisksView
		require.NoError(t, json.Unmarshal([]byte(body), &v), body)
		return v
	}
	v := list("")
	require.Equal(t, "used", v.Sort)
	require.Equal(t, 4, v.Total)
	require.Equal(t, []string{"web1:disk:data", "db-01:disk:srv", "web1:disk:root", "web1:backup-disk"}, diskChecks(v.Disks))

	data := diskByCheck(t, v.Disks, "web1:disk:data")
	require.Equal(t, agentID(1), data.ServerID)
	require.Equal(t, "agent", data.Source)
	require.Equal(t, "warning", data.Status)
	require.Equal(t, new(88), data.UsedPct)
	require.Equal(t, new(uint64(120)), data.AvailBytes)
	require.Equal(t, &DiskThresholds{WarnPct: 80, CritPct: 90, InodeWarnPct: 85, InodeCritPct: 95}, data.Thresholds)
	require.Equal(t, []string{"discovery_rule", "big-disks", "config.yaml"},
		[]string{data.ThresholdSource, data.ThresholdName, data.ThresholdFile})
	root := diskByCheck(t, v.Disks, "web1:disk:root")
	require.Equal(t, []string{"default", "discovery.disk"}, []string{root.ThresholdSource, root.ThresholdName})
	backup := diskByCheck(t, v.Disks, "web1:backup-disk")
	require.Equal(t, "/backup", backup.Mount)
	require.Equal(t, "agent_check", backup.ThresholdSource)
	require.Nil(t, backup.UsedPct)
	srv := diskByCheck(t, v.Disks, "db-01:disk:srv")
	require.Equal(t, "source-db-01", srv.ServerID)
	require.Equal(t, "push:telegraf", srv.Source)
	require.Equal(t, "/srv", srv.Mount)
	require.Equal(t, new(61), srv.UsedPct)
	require.Equal(t, []string{"data_source", "telegraf"}, []string{srv.ThresholdSource, srv.ThresholdName})
	require.Equal(t, 50, srv.Thresholds.InodeWarnPct)

	// The server ids are the Servers page's.
	for _, id := range []string{agentID(1), "source-db-01"} {
		code, body := admin(t, http.MethodGet, e.url+"/api/v1/servers/"+id, "")
		require.Equal(t, http.StatusOK, code, body)
	}

	require.Equal(t, []string{"web1:disk:data", "web1:disk:root", "db-01:disk:srv", "web1:backup-disk"},
		diskChecks(list("?sort=free").Disks))
	require.Equal(t, []string{"db-01:disk:srv", "web1:disk:root", "web1:backup-disk", "web1:disk:data"},
		diskChecks(list("?sort=host").Disks))
	require.Equal(t, []string{"web1:disk:data"}, diskChecks(list("?status=warning&q=web").Disks))
	v = list("?q=srv&per_page=1")
	require.Equal(t, 1, v.Matched)
	require.Equal(t, 1, v.PerPage)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/inventory/disks?status=critical", "")
	require.Equal(t, http.StatusBadRequest, code, body)
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/inventory/disks?sort=size", "")
	require.Equal(t, http.StatusBadRequest, code, body)
	require.JSONEq(t, `{"error":"invalid sort"}`, body)
	code, _ = get(t, e.url+"/api/v1/inventory/disks", "")
	require.Equal(t, http.StatusUnauthorized, code, "the route needs the API token")
}
