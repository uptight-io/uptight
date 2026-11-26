package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/configsrc"
)

func TestParseContainersQuery(t *testing.T) {
	q, err := parseContainersQuery(url.Values{})
	require.NoError(t, err)
	require.Equal(t, ContainersQuery{Sort: "status", Page: 1, PerPage: containersPerPage}, q)

	q, err = parseContainersQuery(url.Values{"state": {"running,removed"}, "health": {"unhealthy, none"},
		"verdict": {"watch"}, "status": {"down,warning"}, "sort": {"restarts"}, "host": {" app- "},
		"project": {"shop"}, "image": {"nginx*"}, "q": {"web"}, "page": {"2"}, "per_page": {"10"}})
	require.NoError(t, err)
	require.Equal(t, ContainersQuery{Host: "app-", Q: "web", Project: "shop", Image: "nginx*",
		States: []string{"running", "removed"}, Healths: []string{"unhealthy", "none"}, Verdicts: []string{"watch"},
		Statuses: []string{"down", "warning"}, Sort: "restarts", Page: 2, PerPage: 10}, q)

	long := string(make([]byte, maxContainerFilter+1))
	for v, want := range map[string]error{
		"state=paused": errInvalidContainerState, "health=sick": errInvalidHealth, "verdict=maybe": errInvalidVerdict,
		"status=critical": errCriticalStatus, "sort=size": errInvalidSort, "page=0": errInvalidPage,
		"per_page=201": errInvalidPerPage, "q=" + url.QueryEscape(long): errInvalidContainerFilter,
		"image=" + url.QueryEscape(long): errInvalidContainerFilter,
		"server=a/b":                     errInvalidContainerServer, "server=" + string(make([]byte, 65)): errInvalidContainerServer,
	} {
		vals, err := url.ParseQuery(v)
		require.NoError(t, err)
		_, err = parseContainersQuery(vals)
		require.ErrorIs(t, err, want, v)
	}
	rec := httptest.NewRecorder()
	(&Server{}).handleContainers(rec, httptest.NewRequest(http.MethodGet, "/api/v1/inventory/containers?state=x", nil))
	require.Equal(t, http.StatusBadRequest, rec.Code)
}

func ctr(identity, image, project, service, watch string, policies ...string) agentproto.InventoryItem {
	c := &agentproto.ContainerItem{Runtime: "docker", Image: image, Project: project, Service: service, Watch: watch}
	for i, p := range policies {
		c.Replicas = append(c.Replicas, agentproto.ContainerReplica{Name: identity + string(rune('1'+i)), RestartPolicy: p})
	}
	state := agentproto.ContainerStateRunning
	if project == "stopped" {
		state = agentproto.ContainerStateStopped
	}
	return agentproto.InventoryItem{Kind: "container", Identity: identity, Display: identity, State: state, Container: c}
}

// containerFixture is two servers: app-01 with three container items (one
// watched by default, one waiting, one ignored by its label) and a removed
// watched identity, and db-01 with an agent check on a reported container.
func containerFixture() containerSources {
	outs := map[string]agents.Output{
		"a1": {
			Items: map[string][]agentproto.InventoryItem{"container": {
				ctr("shop/web", "nginx:1.25.4", "shop", "web", "", "always", "always"),
				ctr("ci/job", "registry.gitlab.com/ci/runner:1", "ci", "job", "", "no"),
				ctr("tools/x", "quay.io/oauth2-proxy/oauth2-proxy:v7", "stopped", "x", "false", "always"),
			}, "container-runtime": {{Kind: "container-runtime", Identity: "docker",
				Container: &agentproto.ContainerItem{Runtime: "docker", Version: "29.5.2", APIVersion: "1.54"}}}},
			Why: map[string]agents.Why{
				"container|shop/web": {Action: "watch", Reason: agents.WhyDefault, Note: "restart policy always or unless-stopped"},
				"container|ci/job":   {Action: "waiting", Reason: agents.WhyDefault},
				"container|tools/x":  {Action: "ignore", Reason: agents.WhyDefault, Note: "label uptight.watch=false", Chosen: true},
				"container|shop/old": {Action: "watch", Reason: agents.WhyKept, Missing: true},
			},
			Checks: []agents.CheckDef{
				{Name: "app-01:container:shop-old", Source: "discovered", Kind: "container", Identity: "shop/old"},
				{Name: "app-01:container:shop-web", Source: "discovered", Kind: "container", Identity: "shop/web"},
				{Name: "app-01:docker-daemon", Source: "discovered", Kind: "container-runtime", Identity: "docker"},
			},
		},
		"a2": {
			Items: map[string][]agentproto.InventoryItem{"container": {
				ctr("billing/api", "123456789012.dkr.ecr.eu-west-1.amazonaws.com/billing/api:7", "billing", "api", "", "no"),
			}},
			Why: map[string]agents.Why{"container|billing/api": {Action: "waiting", Reason: agents.WhyDefault}},
			Checks: []agents.CheckDef{
				{Name: "db-01:billing-api", Source: "agent_check", Kind: "container", Identity: "billing/api"},
			},
		},
	}
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	checks := map[string]CheckStatus{
		"app-01:container:shop-web":  {Name: "app-01:container:shop-web", Status: check.StatusUp, StatusLabel: "up", Message: "running 2/2", LastResultAt: &at},
		"app-01:container:shop-old":  {Name: "app-01:container:shop-old", Status: check.StatusWarning, StatusLabel: "warning", Message: "removed"},
		"db-01:billing-api":          {Name: "db-01:billing-api", Status: check.StatusDown, StatusLabel: "down", Message: "unhealthy"},
		"app-01:container:not-there": {},
	}
	latest := map[string]check.ContainerInfo{
		"app-01:container:shop-web": {Kind: "container", Runtime: "docker", Running: 2, Total: 2, Health: "healthy",
			ImageVersion: "1.25.4", Replicas: []check.ContainerReplicaInfo{{RestartCount: 1}, {RestartCount: 2}}},
		"db-01:billing-api": {Kind: "container", Running: 1, Total: 1, Health: "unhealthy", Runs: 4, OOMKilled: true,
			Replicas: []check.ContainerReplicaInfo{{RestartCount: 9}}},
		"app-01:container:shop-old": {Kind: "container", Removed: true, Image: "shop/old:3", Project: "shop", Service: "old"},
	}
	return containerSources{
		servers: []containerServer{{ID: "a1", Host: "app-01"}, {ID: "a2", Host: "db-01"}, {ID: "a3", Host: "none"}},
		outputs: outs, checks: checks,
		latest: func(name string) (check.ContainerInfo, bool) { ci, ok := latest[name]; return ci, ok },
	}
}

func containerIDs(rows []ContainerRow) []string {
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Host+" "+r.Identity)
	}
	return out
}

func containerRow(t *testing.T, rows []ContainerRow, identity string) ContainerRow {
	t.Helper()
	for _, r := range rows {
		if r.Identity == identity {
			return r
		}
	}
	t.Fatalf("no row %q", identity)
	return ContainerRow{}
}

func TestCollectContainers(t *testing.T) {
	rows := collectContainers(containerFixture())
	require.Equal(t, []string{"app-01 shop/web", "app-01 ci/job", "app-01 tools/x", "app-01 shop/old", "db-01 billing/api"},
		containerIDs(rows))

	web := containerRow(t, rows, "shop/web")
	require.Equal(t, "running", web.State)
	require.Equal(t, "a1", web.ServerID)
	require.Equal(t, "nginx:1.25.4", web.Image)
	require.Equal(t, []string{"shop", "web", "docker", "always"}, []string{web.Project, web.Service, web.Runtime, web.RestartPolicy})
	require.Equal(t, 2, web.Replicas)
	require.Equal(t, []string{"watch", "default", "restart policy always or unless-stopped"}, []string{web.Verdict, web.Reason, web.Note})
	require.True(t, web.Watched)
	require.Equal(t, "app-01:container:shop-web", web.Check)
	require.Equal(t, []string{"up", "up", "running 2/2"}, []string{web.Status, web.StatusLabel, web.Message})
	require.NotNil(t, web.LastResultAt)
	require.Equal(t, "healthy", web.Health)
	require.Equal(t, new(2), web.Running)
	require.Equal(t, new(3), web.Restarts)
	require.Equal(t, "1.25.4", web.ImageVersion)

	job := containerRow(t, rows, "ci/job")
	require.False(t, job.Watched)
	require.Equal(t, "waiting", job.Verdict)
	require.Equal(t, "unknown", job.Health)
	require.Empty(t, job.Status)
	require.Nil(t, job.Restarts)

	x := containerRow(t, rows, "tools/x")
	require.Equal(t, []string{"ignore", "stopped"}, []string{x.Verdict, x.State})

	old := containerRow(t, rows, "shop/old")
	require.Equal(t, "removed", old.State)
	require.Equal(t, []string{"watch", "kept", "warning"}, []string{old.Verdict, old.Reason, old.Status})
	require.Equal(t, "shop/old:3", old.Image, "a removed row takes its image from the latest detail")
	require.Equal(t, "none", old.Health)

	api := containerRow(t, rows, "billing/api")
	require.Equal(t, "waiting", api.Verdict, "the item's own verdict; an agent check watches it")
	require.True(t, api.Watched)
	require.Equal(t, "db-01:billing-api", api.Check)
	require.Equal(t, "agent_check", api.CheckSource, "a config agent check, which a decision does not change")
	require.Equal(t, "discovered", web.CheckSource)
	require.Empty(t, job.CheckSource)
	require.Equal(t, "unhealthy", api.Health)
	require.True(t, api.OOMKilled)
	require.Equal(t, new(4), api.Runs)
}

func TestBuildContainersFiltersAndFacets(t *testing.T) {
	rows := collectContainers(containerFixture())
	q := func(v string) ContainersView {
		t.Helper()
		vals, err := url.ParseQuery(v)
		require.NoError(t, err)
		cq, err := parseContainersQuery(vals)
		require.NoError(t, err)
		return buildContainers(rows, cq)
	}
	v := q("")
	require.Equal(t, 5, v.Total)
	require.Equal(t, 5, v.Matched)
	require.Equal(t, map[string]int{"running": 3, "stopped": 1, "removed": 1}, v.States)
	require.Equal(t, map[string]int{"healthy": 1, "unhealthy": 1, "starting": 0, "none": 1, "unknown": 2}, v.Healths)
	// status: problems first, then up, then unwatched by host and identity
	require.Equal(t, []string{"db-01 billing/api", "app-01 shop/old", "app-01 shop/web", "app-01 ci/job", "app-01 tools/x"},
		containerIDs(v.Containers))

	// A facet leaves its own filter out.
	v = q("state=running")
	require.Equal(t, 3, v.Matched)
	require.Equal(t, map[string]int{"running": 3, "stopped": 1, "removed": 1}, v.States)
	require.Equal(t, map[string]int{"healthy": 1, "unhealthy": 1, "starting": 0, "none": 0, "unknown": 1}, v.Healths)
	v = q("health=unknown")
	require.Equal(t, []string{"app-01 ci/job", "app-01 tools/x"}, containerIDs(v.Containers))
	require.Equal(t, map[string]int{"running": 1, "stopped": 1, "removed": 0}, v.States)

	require.Equal(t, []string{"app-01 tools/x"}, containerIDs(q("image=oauth2-proxy/*").Containers),
		"a pattern matches the normalised image name")
	require.Equal(t, []string{"db-01 billing/api"}, containerIDs(q("image=dkr.ecr").Containers),
		"plain text matches within the reference")
	require.Equal(t, []string{"db-01 billing/api"}, containerIDs(q("project=BILLING").Containers))
	require.Equal(t, []string{"app-01 ci/job"}, containerIDs(q("verdict=waiting&host=app").Containers))
	require.Equal(t, []string{"db-01 billing/api"}, containerIDs(q("server=a2").Containers), "one server, exactly")
	require.Equal(t, []string{"db-01 billing/api", "app-01 shop/old"}, containerIDs(q("status=down,warning").Containers))
	require.Equal(t, []string{"app-01 shop/web"}, containerIDs(q("q=SHOP-WEB").Containers), "q matches the check name")
	require.Equal(t, []string{"db-01 billing/api", "app-01 shop/web", "app-01 shop/old", "app-01 ci/job", "app-01 tools/x"},
		containerIDs(q("sort=restarts").Containers), "most restarts first; rows without a latest result last")
	require.Equal(t, []string{"db-01 billing/api", "app-01 ci/job", "app-01 shop/old", "app-01 shop/web", "app-01 tools/x"},
		containerIDs(q("sort=name").Containers))
	require.Equal(t, []string{"app-01 ci/job", "app-01 shop/old", "app-01 shop/web", "app-01 tools/x", "db-01 billing/api"},
		containerIDs(q("sort=host").Containers))
	require.Equal(t, "123456789012.dkr.ecr.eu-west-1.amazonaws.com/billing/api:7",
		q("sort=image").Containers[0].Image)

	v = q("sort=host&per_page=2&page=2")
	require.Equal(t, 5, v.Matched)
	require.Equal(t, []string{"app-01 shop/web", "app-01 tools/x"}, containerIDs(v.Containers))
	v = q("sort=host&per_page=2&page=9")
	require.Empty(t, v.Containers)
	require.NotNil(t, v.Containers)
}

func TestServerContainers(t *testing.T) {
	f := containerFixture()
	sc := serverContainers(f.outputs["a1"], map[string]int{"container:kubernetes": 3})
	require.Equal(t, &ServerContainers{Runtime: "docker", Version: "29.5.2", APIVersion: "1.54",
		Check: "app-01:docker-daemon", Items: 3, Watched: 2, BuiltinCounts: map[string]int{"container:kubernetes": 3}}, sc)
	sc = serverContainers(f.outputs["a2"], nil)
	require.Equal(t, &ServerContainers{Items: 1, Watched: 1, BuiltinCounts: map[string]int{}}, sc)
	require.Nil(t, serverContainers(agents.Output{}, nil))
	// An agent too old for containers: the block says what it needs.
	gated := agents.Output{Version: "0.9.2", Gated: map[string]string{"container": "0.10.0", "container-runtime": "0.10.0"}}
	require.Equal(t, &ServerContainers{NeedsAgent: "0.10.0", BuiltinCounts: map[string]int{}}, serverContainers(gated, nil))
	off := agents.Output{Items: map[string][]agentproto.InventoryItem{"container-runtime": {{Kind: "container-runtime",
		Identity: "docker", State: "disabled", Container: &agentproto.ContainerItem{Runtime: "docker"}}}}}
	require.Equal(t, "disabled", serverContainers(off, nil).State)
	require.Equal(t, &ServerContainers{BuiltinCounts: map[string]int{"container:ci": 1}},
		serverContainers(agents.Output{}, map[string]int{"container:ci": 1}))
}

// TestContainersAPI: the containers inventory, the server's containers
// block and the check detail end to end, and containers never count as
// hosts.
func TestContainersAPI(t *testing.T) {
	e := newAgentEnvExtra(t, `discovery:
  rules:
    - { name: ignore-sidecars, action: ignore, kind: container, image: ["oauth2-proxy/*"] }
`, nil)
	key := e.enroll(t, agentID(1), "app-01")
	items := []agentproto.InventoryItem{
		{Kind: "container-runtime", Identity: "docker", Display: "docker", State: "running",
			Container: &agentproto.ContainerItem{Runtime: "docker", Version: "29.5.2", APIVersion: "1.54", Socket: "/var/run/docker.sock"}},
		ctr("shop/web", "nginx:1.25.4", "shop", "web", "", "always"),
		ctr("auth/proxy", "quay.io/oauth2-proxy/oauth2-proxy:v7", "auth", "proxy", "", "always"),
		ctr("ci/job", "alpine", "ci", "job", "", "no"),
		{Kind: "systemd", Identity: "docker.service", Display: "docker.service", State: "running"},
	}
	info := &check.ContainerInfo{Kind: "container", Runtime: "docker", Image: "nginx:1.25.4", Project: "shop",
		Service: "web", Running: 1, Total: 1, Health: "unhealthy", HealthOutput: "curl: (7) refused",
		Replicas: []check.ContainerReplicaInfo{{Name: "shop-web-1", ID: "0123456789ab", State: "running", RestartCount: 5}}}
	for _, at := range []time.Time{time.Now().Add(-time.Second), time.Now()} {
		req := pushReq(agentID(1), "app-01", items,
			agentproto.ResultMsg{Check: "app-01:container:shop-web", Status: check.StatusDown, Message: "unhealthy", At: at,
				Container: info})
		req.BuiltinCounts = map[string]int{"container:auto-remove": 2, "container:kubernetes": 7}
		e.push(t, key, req)
	}

	var v ContainersView
	e.adminGet(t, "/api/v1/inventory/containers", &v)
	require.Equal(t, 3, v.Total)
	require.Equal(t, []string{"app-01 shop/web", "app-01 auth/proxy", "app-01 ci/job"}, containerIDs(v.Containers))
	web := v.Containers[0]
	require.Equal(t, "app-01:container:shop-web", web.Check)
	require.Equal(t, "down", web.Status)
	require.Equal(t, "unhealthy", web.Health)
	require.Equal(t, new(5), web.Restarts)
	proxy := v.Containers[1]
	require.Equal(t, []string{"ignore", "rule", "ignore-sidecars"}, []string{proxy.Verdict, proxy.Reason, proxy.Rule})
	require.Equal(t, map[string]int{"healthy": 0, "unhealthy": 1, "starting": 0, "none": 0, "unknown": 2}, v.Healths)

	e.adminGet(t, "/api/v1/inventory/containers?health=unhealthy", &v)
	require.Equal(t, []string{"app-01 shop/web"}, containerIDs(v.Containers))
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/inventory/containers?sort=size", "")
	require.Equal(t, http.StatusBadRequest, code, body)

	var sd ServerDetail
	e.adminGet(t, "/api/v1/servers/"+agentID(1), &sd)
	require.Equal(t, &ServerContainers{Runtime: "docker", Version: "29.5.2", APIVersion: "1.54",
		Check: "app-01:docker-daemon", State: "running", Items: 3, Watched: 1,
		BuiltinCounts: map[string]int{"container:auto-remove": 2, "container:kubernetes": 7}}, sd.Containers)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/"+url.PathEscape("app-01:container:shop-web"), "")
	require.Equal(t, http.StatusOK, code, body)
	var cd struct {
		Container *check.ContainerInfo `json:"container"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &cd))
	require.NotNil(t, cd.Container)
	require.Equal(t, "curl: (7) refused", cd.Container.HealthOutput)
	require.Equal(t, "0123456789ab", cd.Container.Replicas[0].ID)
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/checks/"+url.PathEscape("app-01:agent"), "")
	require.Equal(t, http.StatusOK, code, body)
	require.NotContains(t, body, `"container"`)

	// The docker.service unit is covered by the daemon's check.
	var groups []DiscoveredGroup
	e.adminGet(t, "/api/v1/discovered?status=ignored", &groups)
	found := false
	for _, g := range groups {
		if g.Kind == "systemd" && g.Identity == "docker.service" {
			found = true
		}
	}
	require.True(t, found, "docker.service is ignored: %+v", groups)

	// A decision watches a waiting container (the decisions route takes the
	// kind from the registry); it is chosen, so it goes down once removed.
	e.postDecision(t, `{"agent_id":"`+agentID(1)+`","kind":"container","identity":"ci/job","action":"watch"}`, "alice")
	e.adminGet(t, "/api/v1/inventory/containers?q=ci/job", &v)
	require.Len(t, v.Containers, 1)
	require.Equal(t, []string{"watch", "decision", "app-01:container:ci-job"},
		[]string{v.Containers[0].Verdict, v.Containers[0].Reason, v.Containers[0].Check})

	// Containers never count as hosts.
	s := New(agentServerConfig(), e.st, configsrc.Dir{Path: t.TempDir()})
	n, err := s.countHosts(context.Background(), time.Now())
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

// TestContainersServerFilter: ?server= keeps one server's rows exactly,
// where ?host= is a prefix (web-1 also matches web-10).
func TestContainersServerFilter(t *testing.T) {
	out := func(identity string) agents.Output {
		return agents.Output{Items: map[string][]agentproto.InventoryItem{"container": {ctr(identity, "nginx", "", "", "", "always")}},
			Why: map[string]agents.Why{"container|" + identity: {Action: "waiting"}}}
	}
	in := containerSources{servers: []containerServer{{ID: "w1", Host: "web-1"}, {ID: "w10", Host: "web-10"}},
		outputs: map[string]agents.Output{"w1": out("a"), "w10": out("b")}}
	rows := collectContainers(in)
	byHost, err := parseContainersQuery(url.Values{"host": {"web-1"}})
	require.NoError(t, err)
	require.Equal(t, []string{"web-1 a", "web-10 b"}, containerIDs(buildContainers(rows, byHost).Containers))
	byServer, err := parseContainersQuery(url.Values{"server": {"w1"}})
	require.NoError(t, err)
	require.Equal(t, []string{"web-1 a"}, containerIDs(buildContainers(rows, byServer).Containers))
}

// TestContainersNeedsAgent: the servers whose agent the version gate stops
// from watching containers are listed, so an empty inventory says why.
func TestContainersNeedsAgent(t *testing.T) {
	in := containerFixture()
	in.outputs["a3"] = agents.Output{Version: "0.9.2", Gated: map[string]string{"container": "0.10.0"}}
	in.outputs["a4"] = agents.Output{Version: "0.9.2", Gated: map[string]string{"cpu": "0.6.0"}}
	in.servers = append(in.servers, containerServer{ID: "a4", Host: "old-cpu"})
	require.Equal(t, []ContainerAgentNote{{ServerID: "a3", Host: "none", Version: "0.9.2", Needs: "0.10.0"}},
		containersNeedsAgent(in, ""))
	require.Empty(t, containersNeedsAgent(in, "a1"))
	require.NotNil(t, buildContainers(nil, ContainersQuery{Sort: "status", Page: 1, PerPage: 50}).NeedsAgent)
}

func TestTypeTitleOfKinds(t *testing.T) {
	require.Equal(t, "Container", typeTitle("container"))
	require.Equal(t, "Container runtime", typeTitle("container-runtime"))
	require.Equal(t, "Disk", typeTitle("disk"))
	require.Equal(t, "custom", typeTitle("custom"))
}
