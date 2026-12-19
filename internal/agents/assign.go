package agents

import (
	"cmp"
	"maps"
	"path"
	"sort"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/kinds"
)

// AgentInput is everything Compute needs to know about one agent.
type AgentInput struct {
	ID, DisplayHost                string
	Facts                          map[string]string // reported host facts (agentproto.FactKeys); lowest precedence
	TokenTags, AWSTags, StaticTags map[string]string
	Inventory                      []agentproto.InventoryItem
	// Previous maps identity key "kind|identity" to the check name of items
	// that were watched (discovered) before.
	Previous map[string]string
	// PrevChecks carries over, by the same key, what the previous check of a
	// discovered item held: its item tags (kept while the item is missing)
	// and its spec (for a kind's Spec hook). nil carries nothing; Previous
	// alone decides what was watched.
	PrevChecks map[string]PrevCheck
	// MissingSince is when each missing item of a kind with a retire policy
	// was first computed missing (Why.MissingSince of the agent's last
	// Output); an item absent here went missing at Now.
	MissingSince map[string]time.Time
	// Now is the compute time, which ages missing items (KindHooks.Missing).
	// With a zero Now only a policy without grace retires an item.
	Now time.Time
	// Version is the agent's version: an item of a kind it does not run
	// (the version gate) covers no other item. "" counts as current.
	Version string
}

// Decision is a one-off discovery decision (AgentID "" is global). It mirrors
// store.Decision so this package stays free of store.
type Decision struct {
	ID                              int64
	AgentID, Kind, Identity, Action string
	CreatedBy                       string
	CreatedAt                       time.Time
}

// The reasons a Why gives for a verdict.
const (
	WhyDecision = "decision" // a per-server or global decision
	WhyRule     = "rule"     // the first matching discovery rule
	WhyDefault  = "default"  // no decision or rule: pm2/java/node/disk/cpu/memory/io watch, systemd waits
	WhyKept     = "kept"     // systemd with no verdict, watched because it was watched before
	WhyBuiltin  = "builtin"  // the agent reports it ignored-builtin
)

// Why is the verdict Compute gave one item and what decided it.
type Why struct {
	Action             string    // watch|ignore|waiting
	Reason             string    // one of the Why* constants
	RuleName, RuleFile string    // the deciding rule (Reason WhyRule)
	Decision           *Decision // a copy of the deciding decision (Reason WhyDecision)
	// Missing is set for a previously watched item the agent no longer
	// reports (kept watched by step 4); every other verdict is of an
	// inventory item.
	Missing bool
	// MissingSince is when a missing item of a kind that retires missing
	// items was first computed missing; zero otherwise.
	MissingSince time.Time
	// Note is a kind's default verdict hook's short explanation, for
	// example "covered by app-01:docker-daemon"; "" otherwise.
	Note string
	// Chosen is set by a kind's default verdict when the item itself asked
	// for the action (a label such as uptight.watch=true): Reason stays
	// WhyDefault, but the kind's spec treats it like a rule (kinds.Verdict).
	Chosen bool
}

// CheckDef is one live agent check as central sees it.
type CheckDef struct {
	Name     string
	Check    config.Check
	Settings config.Settings
	Spec     agentproto.CheckSpec
	// Source is "discovered", "agent_check" or "heartbeat".
	Source         string
	Kind, Identity string
	// File is the config file of an agent_check; "" for every other source.
	File string
	// ItemTags is the item tag layer merged into Check.Tags (a discovered
	// check of a kind with a KindHooks.ItemTags hook); nil otherwise.
	ItemTags map[string]string
	// Image is a discovered container check's item image, as last reported
	// (carried over while the item is missing); "" otherwise.
	Image string
}

// WaitingItem is an inventory item as Output lists it: in Waiting (no
// watch/ignore verdict), Ignored or Java. Vendor, Version and VendorSource
// are a java item's runtime (see agentproto.InventoryItem); "" for other
// kinds and for agents that do not report them.
type WaitingItem struct {
	Kind, Identity, Display, State, Description string
	Vendor, Version, VendorSource               string
}

// Output is the computed state of one agent.
type Output struct {
	Tags    map[string]string
	Checks  []CheckDef // sorted by Name
	Waiting []WaitingItem
	Ignored []WaitingItem
	// Java is every java item of the inventory, whatever its verdict, in
	// inventory order (first report of an identity only). Why and Checks
	// tell whether each is watched.
	Java       []WaitingItem
	Assignment agentproto.Assignment
	// Why holds the verdict of every inventory item and every kept-watched
	// missing item, keyed "kind|identity". It is never nil.
	Why map[string]Why
	// Version is the agent's reported version (set by Manager.compute).
	Version string
	// Probes are the names of the probe specs (run_from checks) in the
	// Assignment, sorted. Checks never holds them.
	Probes []string
	// Expired maps the name of each check this compute retired under its
	// kind's missing-item policy to its resolve reason; nil when none.
	Expired map[string]string
	// Items are the inventory items of every kind whose hooks set
	// KindHooks.KeepItems (containers), whatever their verdict, by kind, in
	// inventory order (first report of an identity only); nil when none.
	// Shared: never modified.
	Items map[string][]agentproto.InventoryItem
	// Gated maps each kind the version gate removed something of (a check,
	// an item, a verdict) to the agent release it needs: what pages show as
	// "needs agent ≥ X". nil when nothing was gated.
	Gated map[string]string
}

func globAny(globs []string, s string) bool {
	for _, g := range globs {
		if ok, err := path.Match(g, s); err == nil && ok {
			return true
		}
	}
	return false
}

// ruleMatches reports whether rule r selects the item kind|identity on
// host; image is a container item's image reference ("" for every other
// item, and for a missing one), which a rule's image patterns must match.
func ruleMatches(r config.DiscoveryRule, kind, identity, image, host string, tags map[string]string) bool {
	if r.Kind != "" && r.Kind != kind {
		return false
	}
	if len(r.Identity) > 0 && !globAny(r.Identity, identity) {
		return false
	}
	if !r.MatchesImage(image) {
		return false
	}
	return r.On.Matches(host, tags)
}

// agentSpecExpect is the protocol form of an agent check's expectation;
// maxMS (central's effective max_ms, 0 for kinds without latency) fills
// an expectation without its own max_ms. nil when nothing is set.
func agentSpecExpect(e *config.Expect, maxMS int) *agentproto.Expect {
	var x config.Expect
	if e != nil {
		x = *e
	}
	if x.MaxMS <= 0 && maxMS > 0 {
		x.MaxMS = maxMS
	}
	if len(x.Status) == 0 && x.BodyContains == "" && x.MaxMS == 0 {
		return nil
	}
	return &agentproto.Expect{Status: x.Status.Strings(), BodyContains: x.BodyContains, MaxMS: x.MaxMS}
}

// appliedMaxMS is the max_ms the agent applies for spec: its Expect.MaxMS
// for an http or tcp check or a check with a health URL, else 0 (an
// expect.max_ms on a process check without a health URL is accepted but
// nothing applies it).
func appliedMaxMS(spec agentproto.CheckSpec) int {
	if spec.Expect != nil && (spec.Kind == "http" || spec.Kind == "tcp" || spec.HealthURL != "") {
		return spec.Expect.MaxMS
	}
	return 0
}

// diskSpec is the protocol form of effective disk thresholds.
func diskSpec(t config.DiskThresholds) *agentproto.DiskSpec {
	return &agentproto.DiskSpec{WarnPct: t.WarnPct, CritPct: t.CritPct,
		InodeWarnPct: t.InodeWarnPct, InodeCritPct: t.InodeCritPct}
}

func processKind(kind string) bool {
	switch kind {
	case "pm2", "java", "node", "systemd":
		return true
	}
	return false
}

// runsMatch reports whether some item of the raw inventory items, other than
// an ignored build-tool daemon, matches one of m's runs entries. It never
// looks at watch/ignore verdicts, so a discovery rule scoped by a tag that a
// runs rule sets is not circular.
func runsMatch(m config.TagMatch, items []agentproto.InventoryItem) bool {
	for _, it := range items {
		if it.State == agentproto.StateIgnoredBuiltin {
			continue
		}
		if m.RunsMatch(it.Kind, it.Identity) {
			return true
		}
	}
	return false
}

// computeTags computes an agent's effective tags in precedence order: facts,
// token tags, AWS tags, tag_rules (when cfg is non-nil), static reported tags,
// then host and agent.
func computeTags(cfg *config.Config, in AgentInput) map[string]string {
	host := in.DisplayHost
	tags := map[string]string{}
	for _, m := range []map[string]string{in.Facts, in.TokenTags, in.AWSTags} {
		for k, v := range m {
			tags[k] = v
		}
	}
	if cfg != nil {
		for _, r := range cfg.TagRules {
			if r.Match.Selector().Matches(host, tags) && (len(r.Match.Runs) == 0 || runsMatch(r.Match, in.Inventory)) {
				for k, v := range r.Tags {
					tags[k] = v
				}
			}
		}
	}
	for k, v := range in.StaticTags {
		tags[k] = v
	}
	tags["host"], tags["agent"] = host, in.ID
	return tags
}

// Compute derives an agent's effective tags, checks and assignment.
func Compute(cfg *config.Config, in AgentInput, decisions []Decision) Output {
	host := in.DisplayHost

	// 1. tags, lowest precedence first: facts, token tags, AWS tags,
	// tag_rules, the other reported tags, then host and agent.
	tags := computeTags(cfg, in)

	// 2. env
	env := tags["env"]
	if env == "" {
		env = "unknown"
	}

	mkCheck := func(name, typ, sev string) config.Check {
		// Each check owns its tags, so nothing downstream can change another's.
		return config.Check{Name: name, Type: typ, Env: env, Severity: sev, Tags: maps.Clone(tags)}
	}
	// mkItemCheck is mkCheck with an item tag layer over the agent's tags.
	mkItemCheck := func(name, typ, sev string, item map[string]string, authoritative bool) config.Check {
		if len(item) == 0 {
			return mkCheck(name, typ, sev)
		}
		t := mergeItemTags(tags, item, authoritative)
		e := t["env"]
		if e == "" {
			e = "unknown"
		}
		return config.Check{Name: name, Type: typ, Env: e, Severity: sev, Tags: t}
	}

	type disc struct {
		kind, identity string
		rule           *config.DiscoveryRule
		why            Why
		item           *agentproto.InventoryItem // nil for a missing item
		itemTags       map[string]string
		image          string
	}
	var watched []disc
	out := Output{Why: map[string]Why{}}
	seen := map[string]bool{}
	// itemWhy is the verdict on a reported item.
	itemWhy := func(it agentproto.InventoryItem, vc VerdictContext) (Why, *config.DiscoveryRule) {
		why, rule := verdict(cfg, decisions, in.ID, it.Kind, it.Identity, itemImage(it), host, tags)
		if why.Reason == WhyDefault {
			// no decision or rule: the kind's own default, if it has one
			if w, ok := defaultVerdict(it, vc); ok {
				why = w
			}
		}
		if it.State == agentproto.StateIgnoredBuiltin {
			// the agent never watches it (a build-tool daemon)
			why, rule = Why{Action: "ignore", Reason: WhyBuiltin}, nil
		}
		if _, wasWatched := in.Previous[it.Kind+"|"+it.Identity]; why.Action == "waiting" && wasWatched {
			why = Why{Action: "watch", Reason: WhyKept}
		}
		return why, rule
	}
	vc := VerdictContext{Host: host, Tags: tags, Inventory: in.Inventory}
	// Only an item that is itself watched, of a kind the agent runs, covers
	// others (the Docker runtime's docker.service): an ignored or gated
	// runtime check exists nowhere to cover them.
	var covering []agentproto.InventoryItem
	for _, it := range in.Inventory {
		if !kinds.HasCovers(it.Kind) || !kindSupported(in.Version, it.Kind) {
			continue
		}
		if why, _ := itemWhy(it, vc); why.Action == "watch" {
			covering = append(covering, it)
		}
	}
	vc.covered = kinds.Covered(host, covering)
	for _, it := range in.Inventory {
		key := it.Kind + "|" + it.Identity
		if seen[key] {
			continue
		}
		seen[key] = true
		why, rule := itemWhy(it, vc)
		out.Why[key] = why
		action := why.Action
		w := WaitingItem{Kind: it.Kind, Identity: it.Identity, Display: it.Display, State: it.State, Description: it.Description,
			Vendor: it.Vendor, Version: it.Version, VendorSource: it.VendorSource}
		if it.Kind == "java" {
			out.Java = append(out.Java, w)
		}
		if h, _ := hooksFor(it.Kind); h.KeepItems {
			if out.Items == nil {
				out.Items = map[string][]agentproto.InventoryItem{}
			}
			out.Items[it.Kind] = append(out.Items[it.Kind], it)
		}
		switch action {
		case "watch":
			d := disc{kind: it.Kind, identity: it.Identity, rule: rule, why: why, image: itemImage(it)}
			item := it
			d.item = &item
			if h, _ := hooksFor(it.Kind); h.ItemTags != nil {
				d.itemTags = h.ItemTags(it)
			}
			watched = append(watched, d)
		case "ignore":
			out.Ignored = append(out.Ignored, w)
		default:
			out.Waiting = append(out.Waiting, w)
		}
	}
	// 4. keep-watched: previously watched items missing from the inventory,
	// unless an ignore decides them or their kind retires them after a grace
	for key, prevName := range in.Previous {
		if seen[key] {
			continue
		}
		kind, identity, ok := strings.Cut(key, "|")
		if !ok {
			continue
		}
		h, _ := hooksFor(kind)
		prev := in.PrevChecks[key]
		// A missing container keeps the image it was last reported with, so
		// a rule's image patterns still select it (its severity included).
		why, rule := verdict(cfg, decisions, in.ID, kind, identity, prev.Image, host, tags)
		if why.Action == "ignore" {
			continue
		}
		// A kind with its own default cannot run it without the item: the
		// item was watched before, so it stays watched as kept.
		if why.Action == "waiting" || (why.Reason == WhyDefault && hasDefaultVerdict(kind)) {
			why = Why{Action: "watch", Reason: WhyKept}
		}
		policy := h.Missing
		if h.MissingOf != nil {
			policy = h.MissingOf(prev.Spec, in.Inventory)
		}
		if policy.Retire {
			since := in.MissingSince[key]
			if since.IsZero() || since.After(in.Now) {
				since = in.Now
			}
			if in.Now.Sub(since) >= policy.After {
				if out.Expired == nil {
					out.Expired = map[string]string{}
				}
				out.Expired[prevName] = cmp.Or(policy.Reason, ReasonRemoved)
				continue
			}
			why.MissingSince = since
		}
		why.Missing = true
		out.Why[key] = why
		// The tags the item had when last reported keep routing its check.
		watched = append(watched, disc{kind: kind, identity: identity, rule: rule, why: why,
			itemTags: prev.ItemTags, image: prev.Image})
	}
	sort.Slice(watched, func(i, j int) bool {
		if watched[i].kind != watched[j].kind {
			return watched[i].kind < watched[j].kind
		}
		return watched[i].identity < watched[j].identity
	})

	// 5. agent checks (computed first so they can win over discovered items)
	var agentDefs []CheckDef
	covered := map[string]bool{}
	for _, ac := range cfg.AgentChecks {
		if !ac.On.Matches(host, tags) {
			continue
		}
		typ := ac.Kind
		switch ac.Kind {
		case "tcp":
			typ = "agent-tcp"
		case "http":
			typ = "agent-http"
		}
		name := AgentCheckName(host, ac.Name)
		c := mkCheck(name, typ, ac.Severity)
		c.ExtraChannels = ac.ExtraChannels
		c.SettingsPatch = ac.SettingsPatch
		st := config.Effective(cfg.Defaults, c)
		// A cpu, memory or io check has no target: its identity is its kind.
		identity := ac.Target
		if agentproto.IsHostKind(ac.Kind) {
			identity = ac.Kind
		}
		maxMS := 0
		if ac.Kind == "http" || ac.Kind == "tcp" || (processKind(ac.Kind) && ac.HealthURL != "") {
			maxMS = st.MaxMS
		}
		spec := agentproto.CheckSpec{
			Name: name, Kind: ac.Kind, Target: identity,
			IntervalMS: int(st.Interval.Milliseconds()), RetryIntervalMS: retryIntervalMS(st),
			TimeoutMS: int(st.Timeout.Milliseconds()),
			Expect:    agentSpecExpect(ac.Expect, maxMS),
		}
		if ac.Kind == "http" || (processKind(ac.Kind) && ac.HealthURL != "") {
			spec.CertWarnDays = st.CertWarnDays
		}
		switch {
		case processKind(ac.Kind):
			spec.HealthURL = ac.HealthURL
		case ac.Kind == "disk":
			spec.Disk = diskSpec(config.EffectiveDisk(cfg.Discovery.Disk, ac.Disk))
		case agentproto.IsHostKind(ac.Kind):
			spec.Host = hostSpec(config.EffectiveHost(ac.Kind, cfg.Discovery.Host(ac.Kind), ac.Host(ac.Kind)))
		}
		// The kind's own settings (a container's RemovedLevel): an agent
		// check is a chosen watch.
		kinds.FillSpec(&spec, true)
		st.MaxMS = appliedMaxMS(spec)
		agentDefs = append(agentDefs, CheckDef{Name: name, Check: c, Settings: st, Spec: spec,
			Source: "agent_check", Kind: ac.Kind, Identity: identity, File: ac.File})
		covered[ac.Kind+"|"+identity] = true
	}

	// 7. names for discovered items. A previous name is kept only while it
	// still carries the current display host: after a host change it is
	// replaced (and so retired), freeing it for the agent that now holds
	// the old host.
	keepPrev := func(key string) (string, bool) {
		prev, ok := in.Previous[key]
		return prev, ok && strings.HasPrefix(prev, host+":")
	}
	var kept []disc
	cands := map[string]string{}
	for _, d := range watched {
		key := d.kind + "|" + d.identity
		if covered[key] {
			continue
		}
		kept = append(kept, d)
		if prev, ok := keepPrev(key); ok {
			cands[key] = prev
		} else {
			cands[key] = DiscoveredName(host, d.kind, d.identity)
		}
	}
	names := Disambiguate(cands)
	for key := range cands {
		if prev, ok := keepPrev(key); ok {
			names[key] = prev
		}
	}
	// taken guards discovered names against this agent's other check names.
	taken := map[string]bool{HeartbeatName(host): true}
	for _, d := range agentDefs {
		taken[d.Name] = true
	}

	// 3. discovered check definitions
	var defs []CheckDef
	for _, d := range kept {
		key := d.kind + "|" + d.identity
		name := names[key]
		if taken[name] {
			name += "-2"
		}
		taken[name] = true
		sev := ""
		if d.rule != nil {
			sev = d.rule.Severity
		}
		if sev == "" {
			sev = cfg.Discovery.Severity[d.kind]
		}
		if sev == "" {
			sev = config.DefaultHostSeverity[d.kind] // "" unless a host kind
		}
		h, _ := hooksFor(d.kind)
		if sev == "" {
			sev = h.Severity
		}
		if sev == "" {
			sev = "critical"
		}
		c := mkItemCheck(name, d.kind, sev, d.itemTags, h.AuthoritativeEnv)
		st := config.Effective(cfg.Defaults, c)
		spec := agentproto.CheckSpec{
			Name: name, Kind: d.kind, Target: d.identity,
			IntervalMS: int(st.Interval.Milliseconds()), RetryIntervalMS: retryIntervalMS(st),
			TimeoutMS: int(st.Timeout.Milliseconds()),
		}
		switch {
		case d.kind == "disk":
			var ruleDisk *config.DiskPatch
			if d.rule != nil {
				ruleDisk = d.rule.Disk
			}
			spec.Disk = diskSpec(config.EffectiveDisk(cfg.Discovery.Disk, ruleDisk))
		case agentproto.IsHostKind(d.kind):
			// Like a disk, a host check never takes a rule's health_url or expect.
			var ruleHost *config.HostPatch
			if d.rule != nil {
				ruleHost = d.rule.Host(d.kind)
			}
			spec.Host = hostSpec(config.EffectiveHost(d.kind, cfg.Discovery.Host(d.kind), ruleHost))
		case d.rule != nil:
			spec.HealthURL = d.rule.HealthURL
			maxMS := 0
			if spec.HealthURL != "" {
				spec.CertWarnDays = st.CertWarnDays
				maxMS = st.MaxMS
			}
			spec.Expect = agentSpecExpect(d.rule.Expect, maxMS)
		}
		if h.Spec != nil {
			sc := SpecContext{Host: host, Item: d.item, Why: d.why, Rule: d.rule}
			if p, ok := in.PrevChecks[key]; ok {
				sc.Prev = &p
			}
			h.Spec(&spec, sc)
		}
		st.MaxMS = appliedMaxMS(spec)
		var itemTags map[string]string
		if len(d.itemTags) > 0 {
			itemTags = maps.Clone(d.itemTags)
		}
		defs = append(defs, CheckDef{Name: name, Check: c, Settings: st, Spec: spec,
			Source: "discovered", Kind: d.kind, Identity: d.identity, ItemTags: itemTags, Image: d.image})
	}
	defs = append(defs, agentDefs...)

	// waiting items now covered by an agent check disappear from Waiting
	var waiting []WaitingItem
	for _, w := range out.Waiting {
		if !covered[w.Kind+"|"+w.Identity] {
			waiting = append(waiting, w)
		}
	}
	out.Waiting = waiting

	// 6. heartbeat
	hsev := cfg.Discovery.Severity["agent"]
	if hsev == "" {
		hsev = "critical"
	}
	hb := mkCheck(HeartbeatName(host), "agent", hsev)
	defs = append(defs, CheckDef{Name: hb.Name, Check: hb, Settings: config.Effective(cfg.Defaults, hb),
		Source: "heartbeat"})

	sort.Slice(defs, func(i, j int) bool { return defs[i].Name < defs[j].Name })
	out.Tags, out.Checks = maps.Clone(tags), defs
	// 8. assignment
	out.Assignment.Checks = []agentproto.CheckSpec{}
	for _, d := range defs {
		if d.Source != "heartbeat" {
			out.Assignment.Checks = append(out.Assignment.Checks, d.Spec)
		}
	}
	out.Assignment.Version = out.Assignment.ComputeVersion()
	return out
}

func retryIntervalMS(st config.Settings) int {
	if st.RetryInterval > 0 && st.RetryInterval < st.Interval {
		return int(st.RetryInterval.Milliseconds())
	}
	return 0
}

// verdict decides one item: the agent's own decision, else the global one,
// else the first matching rule, else the built-in default (systemd waits,
// every other kind is watched), which Compute then offers to the kind's
// default verdict hooks (KindHooks.Verdict, registerVerdict). The returned
// rule is the watch rule whose settings (severity, health_url, disk) the
// check takes, or nil.
func verdict(cfg *config.Config, decisions []Decision, agentID, kind, identity, image, host string,
	tags map[string]string) (Why, *config.DiscoveryRule) {
	var dec *Decision
	for i := range decisions {
		d := &decisions[i]
		if d.Kind != kind || d.Identity != identity {
			continue
		}
		if d.AgentID == agentID {
			dec = d
			break
		}
		if d.AgentID == "" {
			dec = d
		}
	}
	if dec != nil && dec.Action != "" {
		c := *dec
		return Why{Action: c.Action, Reason: WhyDecision, Decision: &c},
			ruleFor(cfg, kind, identity, image, host, tags, "watch")
	}
	for i := range cfg.Discovery.Rules {
		r := &cfg.Discovery.Rules[i]
		if ruleMatches(*r, kind, identity, image, host, tags) {
			why := Why{Action: r.Action, Reason: WhyRule, RuleName: r.Name, RuleFile: r.File}
			if r.Action == "watch" {
				return why, r
			}
			why.Action = "ignore"
			return why, nil
		}
	}
	if kind == "systemd" {
		return Why{Action: "waiting", Reason: WhyDefault}, nil
	}
	return Why{Action: "watch", Reason: WhyDefault}, nil
}

// ruleFor returns the first matching rule of the given action, used to pick
// health_url and severity when a decision (not a rule) chose to watch.
func ruleFor(cfg *config.Config, kind, identity, image, host string, tags map[string]string, action string) *config.DiscoveryRule {
	for i := range cfg.Discovery.Rules {
		r := &cfg.Discovery.Rules[i]
		if r.Action == action && ruleMatches(*r, kind, identity, image, host, tags) {
			return r
		}
	}
	return nil
}
