package agents

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// withKind registers h for kind for the length of the test, in place of
// the kind's own registration if it has one.
func withKind(t *testing.T, kind string, h KindHooks) {
	t.Helper()
	old, had := kindHooks[kind]
	delete(kindHooks, kind)
	registerKind(kind, h)
	t.Cleanup(func() {
		delete(kindHooks, kind)
		if had {
			kindHooks[kind] = old
		}
	})
}

// withVerdict adds a default verdict hook for kind for the length of the
// test.
func withVerdict(t *testing.T, kind string, f VerdictFunc) {
	t.Helper()
	old := kindVerdicts[kind]
	registerVerdict(kind, f)
	t.Cleanup(func() {
		if old == nil {
			delete(kindVerdicts, kind)
		} else {
			kindVerdicts[kind] = old
		}
	})
}

// descTags reads an item's tag layer from its Description, "k=v,k=v": a
// stand-in for a container's labels or a workload's namespace.
func descTags(it agentproto.InventoryItem) map[string]string {
	if it.Description == "" {
		return nil
	}
	out := map[string]string{}
	for _, kv := range strings.Split(it.Description, ",") {
		k, v, _ := strings.Cut(kv, "=")
		out[k] = v
	}
	return out
}

func checkDef(t *testing.T, o Output, name string) CheckDef {
	t.Helper()
	for _, d := range o.Checks {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("no check %q in %v", name, checkNames(o))
	return CheckDef{}
}

func checkNames(o Output) []string {
	var out []string
	for _, d := range o.Checks {
		out = append(out, d.Name)
	}
	return out
}

// prevFrom is what Manager.compute carries over from o's checks.
func prevFrom(o Output) (map[string]string, map[string]PrevCheck) {
	names, checks := map[string]string{}, map[string]PrevCheck{}
	for _, d := range o.Checks {
		if d.Source != "discovered" {
			continue
		}
		spec := d.Spec
		key := d.Kind + "|" + d.Identity
		names[key] = d.Name
		checks[key] = PrevCheck{Name: d.Name, ItemTags: d.ItemTags, Spec: &spec, Image: d.Image}
	}
	return names, checks
}

func TestItemTagsLayer(t *testing.T) {
	withKind(t, "widget", KindHooks{ItemTags: descTags})
	in := AgentInput{ID: "a1", DisplayHost: "app-01", StaticTags: map[string]string{"env": "staging", "role": "web"},
		Inventory: []agentproto.InventoryItem{{Kind: "widget", Identity: "shop/web",
			Description: "team=pay,role=db,host=evil,agent=evil,env=prod,empty="}}}
	o := Compute(&config.Config{}, in, nil)

	d := checkDef(t, o, "app-01:widget:shop-web")
	require.Equal(t, map[string]string{"host": "app-01", "agent": "a1", "env": "staging", "role": "db", "team": "pay"},
		d.Check.Tags, "item tags win over agent tags, never over host, agent or env, and skip empty values")
	require.Equal(t, "staging", d.Check.Env)
	require.Equal(t, "pay", d.ItemTags["team"])
	require.Equal(t, map[string]string{"host": "app-01", "agent": "a1", "env": "staging", "role": "web"}, o.Tags,
		"the agent's own tags have no item layer")
	require.Equal(t, "web", checkDef(t, o, "app-01:agent").Check.Tags["role"], "nor has the heartbeat")
}

func TestItemTagsAuthoritativeEnv(t *testing.T) {
	withKind(t, "widget", KindHooks{ItemTags: descTags, AuthoritativeEnv: true})
	in := AgentInput{ID: "a1", DisplayHost: "c1", StaticTags: map[string]string{"env": "staging"},
		Inventory: []agentproto.InventoryItem{
			{Kind: "widget", Identity: "payments/api", Description: "env=prod,host=evil,namespace=payments"},
			{Kind: "widget", Identity: "dev/api", Description: "namespace=dev"}}}
	o := Compute(&config.Config{}, in, nil)

	d := checkDef(t, o, "c1:widget:payments-api")
	require.Equal(t, "prod", d.Check.Env)
	require.Equal(t, "prod", d.Check.Tags["env"])
	require.Equal(t, "c1", d.Check.Tags["host"], "authoritative covers env only")
	require.Equal(t, "staging", checkDef(t, o, "c1:widget:dev-api").Check.Env, "no item env: the agent's")
}

func TestItemTagsCarriedForMissingItem(t *testing.T) {
	withKind(t, "widget", KindHooks{ItemTags: descTags})
	item := agentproto.InventoryItem{Kind: "widget", Identity: "shop/web", Description: "team=pay"}
	in := AgentInput{ID: "a1", DisplayHost: "app-01", StaticTags: map[string]string{"env": "prod"},
		Inventory: []agentproto.InventoryItem{item}}
	o1 := Compute(&config.Config{}, in, nil)

	// The item is gone; the agent's own env changed meanwhile.
	in.Inventory = nil
	in.StaticTags = map[string]string{"env": "staging"}
	in.Previous, in.PrevChecks = prevFrom(o1)
	o2 := Compute(&config.Config{}, in, nil)
	d := checkDef(t, o2, "app-01:widget:shop-web")
	require.True(t, o2.Why["widget|shop/web"].Missing)
	require.Equal(t, "pay", d.Check.Tags["team"], "the last item tags keep routing the missing item")
	require.Equal(t, "staging", d.Check.Env, "over the agent's current tags")
	require.Equal(t, map[string]string{"team": "pay"}, d.ItemTags, "and are carried again")

	// Carried again on the next compute, from the carried check.
	in.Previous, in.PrevChecks = prevFrom(o2)
	o3 := Compute(&config.Config{}, in, nil)
	require.Equal(t, "pay", checkDef(t, o3, "app-01:widget:shop-web").Check.Tags["team"])

	// Without PrevChecks there is nothing to carry.
	in.PrevChecks = nil
	o4 := Compute(&config.Config{}, in, nil)
	require.NotContains(t, checkDef(t, o4, "app-01:widget:shop-web").Check.Tags, "team")
}

func TestMissingPolicyRetireAfterGrace(t *testing.T) {
	withKind(t, "widget", KindHooks{Missing: MissingPolicy{Retire: true, After: 10 * time.Minute, Reason: "deleted"}})
	t0 := time.Date(2026, 11, 26, 10, 0, 0, 0, time.UTC)
	in := AgentInput{ID: "a1", DisplayHost: "c1", Now: t0,
		Previous: map[string]string{"widget|ns/api": "c1:widget:ns-api", "pm2|worker": "c1:pm2:worker"}}

	o := Compute(&config.Config{}, in, nil)
	w := o.Why["widget|ns/api"]
	require.True(t, w.Missing)
	require.Equal(t, t0, w.MissingSince, "first computed missing now")
	require.Contains(t, checkNames(o), "c1:widget:ns-api")
	require.Nil(t, o.Expired)
	require.True(t, o.Why["pm2|worker"].Missing)
	require.True(t, o.Why["pm2|worker"].MissingSince.IsZero(), "a kept kind has no missing-since")

	in.MissingSince = map[string]time.Time{"widget|ns/api": t0}
	in.Now = t0.Add(10*time.Minute - time.Second)
	o = Compute(&config.Config{}, in, nil)
	require.Contains(t, checkNames(o), "c1:widget:ns-api", "inside the grace")
	require.Equal(t, t0, o.Why["widget|ns/api"].MissingSince)

	in.Now = t0.Add(10 * time.Minute)
	o = Compute(&config.Config{}, in, nil)
	require.NotContains(t, checkNames(o), "c1:widget:ns-api", "retired after the grace")
	require.NotContains(t, o.Why, "widget|ns/api")
	require.Equal(t, map[string]string{"c1:widget:ns-api": "deleted"}, o.Expired)
	require.Contains(t, checkNames(o), "c1:pm2:worker", "keep is still the default policy")

	// A missing-since in the future (clock step back) restarts the grace.
	in.MissingSince = map[string]time.Time{"widget|ns/api": t0.Add(time.Hour)}
	o = Compute(&config.Config{}, in, nil)
	require.Equal(t, in.Now, o.Why["widget|ns/api"].MissingSince)

	// An ignore drops the item at once, which is no expiry.
	o = Compute(&config.Config{}, in, []Decision{{Kind: "widget", Identity: "ns/api", Action: "ignore"}})
	require.NotContains(t, checkNames(o), "c1:widget:ns-api")
	require.Nil(t, o.Expired)
}

func TestMissingPolicyReasonDefault(t *testing.T) {
	withKind(t, "widget", KindHooks{Missing: MissingPolicy{Retire: true}})
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "c1", Now: time.Now(),
		Previous: map[string]string{"widget|x": "c1:widget:x"}}, nil)
	require.Equal(t, map[string]string{"c1:widget:x": ReasonRemoved}, o.Expired, "no grace: retired at once")
}

func TestKindDefaultVerdict(t *testing.T) {
	withKind(t, "widget", KindHooks{Verdict: func(it agentproto.InventoryItem, vc VerdictContext) (Why, bool) {
		switch it.State {
		case "always":
			return Why{Action: "watch", Reason: "restart-policy"}, true
		case "label":
			return Why{Action: "watch", Reason: "label", Note: "uptight.watch=true on " + vc.Host}, true
		case "oneoff":
			return Why{Action: "waiting", Reason: WhyDefault}, true
		}
		return Why{}, false
	}})
	cfg := &config.Config{Discovery: config.Discovery{Rules: []config.DiscoveryRule{
		{Name: "no-ci", Action: "ignore", Kind: "widget", Identity: []string{"ci/*"}}}}}
	in := AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: []agentproto.InventoryItem{
		{Kind: "widget", Identity: "shop/web", State: "always"},
		{Kind: "widget", Identity: "shop/api", State: "label"},
		{Kind: "widget", Identity: "dev/tmp", State: "oneoff"},
		{Kind: "widget", Identity: "dev/other", State: "unknown"},
		{Kind: "widget", Identity: "ci/runner", State: "always"},
		{Kind: "widget", Identity: "dev/decided", State: "oneoff"},
	}, Previous: map[string]string{"widget|gone/web": "app-01:widget:gone-web"}}
	decisions := []Decision{{AgentID: "a1", Kind: "widget", Identity: "dev/decided", Action: "watch"}}
	o := Compute(cfg, in, decisions)

	require.Equal(t, Why{Action: "watch", Reason: "restart-policy"}, o.Why["widget|shop/web"])
	require.Equal(t, "uptight.watch=true on app-01", o.Why["widget|shop/api"].Note)
	require.Equal(t, "waiting", o.Why["widget|dev/tmp"].Action)
	require.Equal(t, Why{Action: "watch", Reason: WhyDefault}, o.Why["widget|dev/other"], "no verdict: built-in default")
	require.Equal(t, WhyRule, o.Why["widget|ci/runner"].Reason, "a rule wins over the hook")
	require.Equal(t, WhyDecision, o.Why["widget|dev/decided"].Reason, "a decision wins over the hook")
	require.Equal(t, Why{Action: "watch", Reason: WhyKept, Missing: true}, o.Why["widget|gone/web"],
		"a missing item of a hooked kind is kept, not judged without its item")
	require.Equal(t, []WaitingItem{{Kind: "widget", Identity: "dev/tmp", State: "oneoff"}}, o.Waiting)
}

func TestRegisterVerdictCoversAnotherKind(t *testing.T) {
	withKind(t, "widget", KindHooks{})
	withVerdict(t, "systemd", func(it agentproto.InventoryItem, vc VerdictContext) (Why, bool) {
		if it.Identity != "docker.service" {
			return Why{}, false
		}
		for _, o := range vc.Inventory {
			if o.Kind == "widget" {
				return Why{Action: "ignore", Reason: "covered", Note: "covered by " + vc.Host + ":docker-daemon"}, true
			}
		}
		return Why{}, false
	})
	items := []agentproto.InventoryItem{{Kind: "systemd", Identity: "docker.service"}, {Kind: "systemd", Identity: "nginx.service"}}
	o := Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: items}, nil)
	require.Equal(t, "waiting", o.Why["systemd|docker.service"].Action, "no runtime item: systemd's default")

	items = append(items, agentproto.InventoryItem{Kind: "widget", Identity: "docker"})
	o = Compute(&config.Config{}, AgentInput{ID: "a1", DisplayHost: "app-01", Inventory: items}, nil)
	require.Equal(t, Why{Action: "ignore", Reason: "covered", Note: "covered by app-01:docker-daemon"},
		o.Why["systemd|docker.service"])
	require.Equal(t, "waiting", o.Why["systemd|nginx.service"].Action)
	require.Len(t, o.Ignored, 1)
}

func TestKindNamingHook(t *testing.T) {
	withKind(t, "widget", KindHooks{Name: func(host, identity string) string {
		ns, name, _ := strings.Cut(identity, "/")
		return host + ":widget:" + Slug(ns) + "." + Slug(name)
	}})
	require.Equal(t, "c1:widget:payments.api", DiscoveredName("c1", "widget", "payments/api"))
	require.Equal(t, "c1:pm2:api", DiscoveredName("c1", "pm2", "api"), "other kinds keep the default")

	in := AgentInput{ID: "a1", DisplayHost: "c1",
		Inventory: []agentproto.InventoryItem{{Kind: "widget", Identity: "payments/api"}}}
	o := Compute(&config.Config{}, in, nil)
	require.Contains(t, checkNames(o), "c1:widget:payments.api")
	require.Equal(t, "c1:widget:payments.api", checkDef(t, o, "c1:widget:payments.api").Spec.Name)

	// An existing name is kept while it carries the host.
	in.Previous = map[string]string{"widget|payments/api": "c1:widget:payments-api"}
	o = Compute(&config.Config{}, in, nil)
	require.Contains(t, checkNames(o), "c1:widget:payments-api")
}

func TestKindSeverityAndSpecHook(t *testing.T) {
	var got []SpecContext
	withKind(t, "widget", KindHooks{Severity: "warning", ItemTags: descTags,
		Spec: func(spec *agentproto.CheckSpec, sc SpecContext) {
			got = append(got, sc)
			if sc.Item != nil {
				spec.TimeoutMS = 1234
			} else if sc.Prev != nil && sc.Prev.Spec != nil {
				spec.TimeoutMS = sc.Prev.Spec.TimeoutMS // carried while missing
			}
		}})
	in := AgentInput{ID: "a1", DisplayHost: "h",
		Inventory: []agentproto.InventoryItem{{Kind: "widget", Identity: "w", Description: "team=a"}}}
	o1 := Compute(&config.Config{}, in, nil)
	d := checkDef(t, o1, "h:widget:w")
	require.Equal(t, "warning", d.Check.Severity)
	require.Equal(t, 1234, d.Spec.TimeoutMS)
	require.Len(t, got, 1)
	require.Equal(t, "w", got[0].Item.Identity)
	require.Equal(t, "h", got[0].Host)
	require.Nil(t, got[0].Prev)

	cfg := &config.Config{Discovery: config.Discovery{Severity: map[string]string{"widget": "critical"}}}
	require.Equal(t, "critical", checkDef(t, Compute(cfg, in, nil), "h:widget:w").Check.Severity,
		"discovery.severity wins over the kind's default")

	got = nil
	in.Inventory = nil
	in.Previous, in.PrevChecks = prevFrom(o1)
	o2 := Compute(&config.Config{}, in, nil)
	require.Len(t, got, 1)
	require.Nil(t, got[0].Item)
	require.True(t, got[0].Why.Missing)
	require.Equal(t, "h:widget:w", got[0].Prev.Name)
	require.Equal(t, 1234, checkDef(t, o2, "h:widget:w").Spec.TimeoutMS)
}

func TestSanitizeInventoryKindHooks(t *testing.T) {
	withKind(t, "widget", KindHooks{
		SanitizeItem: func(it *agentproto.InventoryItem) string {
			if it.State == "bad" {
				return "bad state"
			}
			it.Display = strings.ToUpper(it.Display)
			return ""
		},
		ClearItem: func(it *agentproto.InventoryItem) { it.State = "" },
	})
	items := []agentproto.InventoryItem{
		{Kind: "widget", Identity: "a", Display: "a", State: "running"},
		{Kind: "widget", Identity: "b", State: "bad"},
		{Kind: "widget", Identity: "c|d"},
		{Kind: "gadget", Identity: "x"},
		{Kind: "pm2", Identity: "w", State: "online"},
	}
	out, dropped := sanitizeInventory(items)
	require.Equal(t, []agentproto.InventoryItem{
		{Kind: "widget", Identity: "a", Display: "A", State: "running"},
		{Kind: "pm2", Identity: "w", State: "online"},
	}, out)
	require.Equal(t, `widget item "b": bad state`, dropped[0])
	require.Contains(t, dropped[1], "invalid identity")
	require.Contains(t, dropped[2], `invalid kind "gadget"`)
	require.Equal(t, "a", items[0].Display, "the input is not modified")

	tr := truncateItems(out)
	require.Equal(t, "running", tr[0].State, "a kind keeps its own payload")
	require.Equal(t, "", tr[1].State, "and it is cleared on other kinds")
}

func TestPushCarriesItemTagsAcrossRestart(t *testing.T) {
	withKind(t, "widget", KindHooks{ItemTags: descTags})
	st := openTestStore(t)
	m, _ := loadTestManager(t, st, time.Now)
	ctx := context.Background()
	id := agentTestID(1)
	key := enrollPush(t, m, id, "app-01", []agentproto.InventoryItem{
		{Kind: "widget", Identity: "shop/web", Description: "team=pay"}, {Kind: "pm2", Identity: "worker"}})
	ci, ok := m.Registry().Get("app-01:widget:shop-web")
	require.True(t, ok)
	require.Equal(t, "pay", ci.Check.Tags["team"])

	var raw []byte
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT spec FROM checks WHERE name = 'app-01:widget:shop-web'`).Scan(&raw))
	var ss StoredSpec
	require.NoError(t, json.Unmarshal(raw, &ss))
	require.Equal(t, map[string]string{"team": "pay"}, ss.ItemTags)
	require.NoError(t, st.Pool().QueryRow(ctx, `SELECT spec FROM checks WHERE name = 'app-01:pm2:worker'`).Scan(&raw))
	require.NotContains(t, string(raw), "item_tags", "kinds without item tags store what they did")

	// The item goes; its check is kept with its tags.
	items := []agentproto.InventoryItem{{Kind: "pm2", Identity: "worker"}}
	_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), Inventory: items, SentAt: time.Now()})
	require.NoError(t, err)
	ci, ok = m.Registry().Get("app-01:widget:shop-web")
	require.True(t, ok)
	require.Equal(t, "pay", ci.Check.Tags["team"])

	// A restart reads them back from the stored spec.
	fresh, _ := loadTestManager(t, st, time.Now)
	ci, ok = fresh.Registry().Get("app-01:widget:shop-web")
	require.True(t, ok)
	require.Equal(t, "pay", ci.Check.Tags["team"])
	require.Equal(t, map[string]string{"team": "pay"}, ci.ItemTags)
	require.NotNil(t, ci.Spec)
	require.Equal(t, "shop/web", ci.Spec.Target)
}

func TestPushRetiresMissingItemAfterGrace(t *testing.T) {
	withKind(t, "widget", KindHooks{Missing: MissingPolicy{Retire: true, After: 10 * time.Minute,
		Reason: "deleted from the cluster"}})
	clk := newFakeClock()
	m, sink := loadTestManager(t, openTestStore(t), clk.Now)
	ctx := context.Background()
	id := agentTestID(1)
	key := enrollPush(t, m, id, "c1", []agentproto.InventoryItem{{Kind: "widget", Identity: "ns/api"}})
	push := func() {
		t.Helper()
		_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "c1", Version: "1",
			InventoryHash: agentproto.InventoryHash(nil), SentAt: clk.Now()})
		require.NoError(t, err)
	}

	push()
	gone := clk.Now()
	require.Contains(t, agentNames(m, id), "c1:widget:ns-api", "kept inside the grace")
	out, _ := m.Output(id)
	require.Equal(t, gone, out.Why["widget|ns/api"].MissingSince)

	clk.Advance(9 * time.Minute)
	push()
	require.Contains(t, agentNames(m, id), "c1:widget:ns-api")
	out, _ = m.Output(id)
	require.Equal(t, gone, out.Why["widget|ns/api"].MissingSince, "the grace runs from the first miss")

	clk.Advance(time.Minute)
	push()
	require.Equal(t, []string{"c1:agent"}, agentNames(m, id))
	var resolved []sinkCall
	for _, c := range callsOf(sink, "resolve") {
		if c.Name == "c1:widget:ns-api" {
			resolved = append(resolved, c)
		}
	}
	require.Len(t, resolved, 1)
	require.Equal(t, "deleted from the cluster", resolved[0].Reason)
	require.Empty(t, m.missingSince(id))
}

// decisionStore counts ListDecisions calls and can run a hook inside one.
type decisionStore struct {
	Store
	lists  atomic.Int64
	during func()
}

func (d *decisionStore) ListDecisions(ctx context.Context) ([]store.Decision, error) {
	d.lists.Add(1)
	ds, err := d.Store.ListDecisions(ctx)
	if f := d.during; f != nil {
		d.during = nil
		f()
	}
	return ds, err
}

func TestDecisionsCache(t *testing.T) {
	ds := &decisionStore{Store: openTestStore(t)}
	st := ds.Store.(*store.Store)
	m, _ := loadTestManager(t, ds, time.Now)
	ctx := context.Background()
	items := []agentproto.InventoryItem{{Kind: "systemd", Identity: "nginx.service", State: "active"}}
	var keys []string
	for i := range 3 {
		keys = append(keys, enrollPush(t, m, agentTestID(i+1), fmt.Sprintf("web%d", i), items))
	}
	require.EqualValues(t, 1, ds.lists.Load(), "Load reads the decisions once; pushes use the cache")
	push := func(i int) {
		t.Helper()
		_, err := m.Push(ctx, keys[i], agentproto.PushRequest{AgentID: agentTestID(i + 1),
			Hostname: fmt.Sprintf("web%d", i), Version: "1", InventoryHash: agentproto.InventoryHash(items),
			SentAt: time.Now()})
		require.NoError(t, err)
	}
	why := func(i int) string {
		out, _ := m.Output(agentTestID(i + 1))
		return out.Why["systemd|nginx.service"].Action
	}

	// A decision written without an invalidation is not seen: the cache is
	// what serves pushes.
	_, err := st.PutDecision(ctx, store.Decision{Kind: "systemd", Identity: "nginx.service", Action: "watch",
		CreatedBy: "alice", CreatedAt: time.Now()})
	require.NoError(t, err)
	push(0)
	require.Equal(t, "waiting", why(0))
	require.EqualValues(t, 1, ds.lists.Load())

	// The server runs RecomputeAll after a decision change (and a config
	// apply): one read for every agent.
	require.NoError(t, m.RecomputeAll(ctx))
	require.EqualValues(t, 2, ds.lists.Load())
	for i := range 3 {
		require.Equal(t, "watch", why(i), "agent %d", i)
	}
	push(1)
	require.EqualValues(t, 2, ds.lists.Load())

	// InvalidateDecisions alone: the next push reads again.
	_, err = st.PutDecision(ctx, store.Decision{AgentID: agentTestID(3), Kind: "systemd", Identity: "nginx.service",
		Action: "ignore", CreatedBy: "alice", CreatedAt: time.Now()})
	require.NoError(t, err)
	m.InvalidateDecisions()
	push(2)
	require.Equal(t, "ignore", why(2))
	require.EqualValues(t, 3, ds.lists.Load())

	// A Load (startup, promotion) reads again too.
	require.NoError(t, m.Load(ctx))
	require.EqualValues(t, 4, ds.lists.Load())
}

func TestDecisionsCacheSkipsRacedRead(t *testing.T) {
	ds := &decisionStore{Store: openTestStore(t)}
	m, _ := loadTestManager(t, ds, time.Now)
	ctx := context.Background()
	key := enrollPush(t, m, agentTestID(1), "web0", nil)
	require.EqualValues(t, 1, ds.lists.Load())

	// An invalidation lands while a read is in flight: that read may have
	// missed the write behind it, so it is used once but not cached.
	m.InvalidateDecisions()
	ds.during = m.InvalidateDecisions
	_, err := m.decisions(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 2, ds.lists.Load())
	_, err = m.Push(ctx, key, agentproto.PushRequest{AgentID: agentTestID(1), Hostname: "web0", Version: "1",
		InventoryHash: agentproto.InventoryHash(nil), SentAt: time.Now()})
	require.NoError(t, err)
	require.EqualValues(t, 3, ds.lists.Load(), "the raced read was not cached")
	_, err = m.decisions(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 3, ds.lists.Load(), "the next read was")
}

func TestPushResultHook(t *testing.T) {
	var calls atomic.Int64
	withKind(t, "widget", KindHooks{Result: func(r agentproto.ResultMsg, res *check.Result) {
		calls.Add(1)
		res.Message = "hooked: " + r.Message
	}})
	m, sink := loadTestManager(t, openTestStore(t), time.Now)
	ctx := context.Background()
	id := agentTestID(1)
	items := []agentproto.InventoryItem{{Kind: "widget", Identity: "w"}, {Kind: "pm2", Identity: "p"}}
	key := enrollPush(t, m, id, "h", items)
	now := time.Now()
	_, err := m.Push(ctx, key, agentproto.PushRequest{AgentID: id, Hostname: "h", Version: "1",
		InventoryHash: agentproto.InventoryHash(items), SentAt: now, Results: []agentproto.ResultMsg{
			{Check: "h:widget:w", Status: check.StatusUp, Message: "running 3/3", At: now},
			{Check: "h:pm2:p", Status: check.StatusUp, Message: "online", At: now}}})
	require.NoError(t, err)
	require.EqualValues(t, 1, calls.Load(), "only the kind's own results")
	msgs := map[string]string{}
	for _, c := range callsOf(sink, "handle") {
		msgs[c.Name] = c.Result.Message
	}
	require.Equal(t, "hooked: running 3/3", msgs["h:widget:w"])
	require.Equal(t, "online", msgs["h:pm2:p"])
}
