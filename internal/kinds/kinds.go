// Package kinds is the single list of the kinds central knows for agents:
// the inventory kinds agents discover and the kinds of agent_checks, with
// what each one allows and needs. Config validation and built-in
// settings, the discovery decisions API, Run now and the version gate read
// their lists from it, and agents.Compute its per-kind hooks (default
// verdict, covers, item tags, naming, spec), so a feature adds a kind by
// registering it in its own file of this package (builtin.go,
// container.go) and edits no list elsewhere.
//
// The registry is filled during package initialisation and never changes
// afterwards; every function here is safe for concurrent use.
package kinds

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
)

// HeartbeatType is the check type of an agent's heartbeat. It is an agent
// check type and a discovery.severity key, but not a kind.
const HeartbeatType = "agent"

// Runs says what a tag rule's match.runs entry may name of a kind.
type Runs int

const (
	// RunsNo: runs never names the kind (every host has it, or it is not
	// discovered).
	RunsNo Runs = iota
	// RunsBare: runs may name the bare kind only ("container"), which
	// matches a host that reports any item of it.
	RunsBare
	// RunsGlob: runs may name the kind, optionally followed by
	// ":<path.Match glob>" on the identity ("systemd:nginx.service").
	RunsGlob
)

// Missing is what Compute does with a watched item the agent no longer
// reports.
type Missing string

const (
	// MissingKeep keeps the check (its agent reports the item's absence,
	// such as "not running", until a decision or rule ignores it).
	MissingKeep Missing = "keep"
	// MissingRetireAfter keeps the check for the kind's MissingGrace, then
	// retires it.
	MissingRetireAfter Missing = "retire-after"
)

// The verdict actions.
const (
	ActionWatch   = "watch"
	ActionIgnore  = "ignore"
	ActionWaiting = "waiting"
)

// Verdict is a kind's default verdict on one item: what happens to it
// when no decision and no discovery rule decides.
type Verdict struct {
	Action string // ActionWatch, ActionIgnore or ActionWaiting
	// Chosen is set when the item itself asked for Action (a label such as
	// uptight.watch=true), which counts like a rule or a decision: it is
	// not a default.
	Chosen bool
	// Note says why, for people ("restart policy always"); "" for the
	// plain default.
	Note string
}

// Kind describes one kind. The zero value of every optional field is the
// behaviour of the original process kinds.
type Kind struct {
	// Name is the kind as InventoryItem.Kind, CheckSpec.Kind and config
	// "kind:" spell it.
	Name string
	// CheckType is the type of the checks central makes of the kind; ""
	// means Name.
	CheckType string

	// Discovery: agents report items of the kind; discovery rules,
	// discovery.severity and decisions may name it.
	Discovery bool
	// AgentCheck: agent_checks may name the kind.
	AgentCheck bool
	// Runs is what a tag rule's runs entry may name of the kind.
	Runs Runs
	// FixedIdentity: an item's Identity always equals its Kind (cpu,
	// memory, io), so rules select nothing by identity and an agent check
	// takes no target.
	FixedIdentity bool
	// HealthURL: a rule or agent check of the kind may set health_url.
	HealthURL bool
	// Expect: a rule or agent check of the kind may set expect.
	Expect bool

	// MinAgent is the first agent release (strict x.y.z) that runs checks
	// of the kind; "" for every release. Central never assigns a check of
	// the kind to an older agent (the version gate).
	MinAgent string
	// DefaultSeverity is the severity of a discovered check of the kind
	// when no rule or discovery.severity sets one; "" means critical.
	DefaultSeverity string
	// Interval, FailThreshold and RecoveryThreshold are the built-in
	// settings of the kind's checks, under every defaults level; 0 keeps
	// the agent check built-ins (30s, 3, 2).
	Interval                         time.Duration
	FailThreshold, RecoveryThreshold int
	// Missing is the kind's missing-item policy ("" means MissingKeep),
	// and MissingGrace the grace of MissingRetireAfter.
	Missing      Missing
	MissingGrace time.Duration
	// MissingOf, when set, decides the policy of one missing item instead
	// of Missing and MissingGrace, from the spec its check was last sent
	// (nil when unknown) and the agent's whole inventory. A grace of 0
	// with MissingRetireAfter retires the check at once; reason is the
	// resolve reason of a check it retires ("" for the standard one).
	MissingOf func(prev *agentproto.CheckSpec, inv []agentproto.InventoryItem) (m Missing, grace time.Duration, reason string)

	// Title is how people read the kind's check type ("Container"), on
	// the dashboard's type groups and counts; "" shows the type itself.
	Title string

	// DefaultVerdict decides an item when no decision and no rule does;
	// nil watches. It may be called with only Kind and Identity set (a
	// missing item).
	DefaultVerdict func(it agentproto.InventoryItem) Verdict
	// Covers names the items of any kind that default to ignored because
	// an item of this kind covers them, keyed "kind|identity", with the
	// note that says why; inv holds the agent's items of this kind whose
	// own verdict is watch (and that the agent's version runs), so an
	// ignored or gated item covers nothing. A decision or rule still wins.
	// nil: none.
	Covers func(host string, inv []agentproto.InventoryItem) map[string]string
	// ItemTags are tags an item adds to its own check, over the agent's
	// tags; they never replace host, agent or env unless
	// ItemTagsAuthoritative. nil: none.
	ItemTags              func(it agentproto.InventoryItem) map[string]string
	ItemTagsAuthoritative bool
	// CheckName names the discovered check of an item on host; "" (or a
	// nil func) leaves the standard name, <host>:<kind>:<slug>.
	CheckName func(host, identity string) string
	// Spec fills the kind's settings into a check spec central assigns.
	// chosen is set when a decision, a discovery rule, an agent check or
	// the item itself (Verdict.Chosen) chose the watch, and clear for a
	// default watch or a kept one. nil: nothing to fill.
	Spec func(spec *agentproto.CheckSpec, chosen bool)
}

// Type is the kind's check type.
func (k Kind) Type() string {
	if k.CheckType != "" {
		return k.CheckType
	}
	return k.Name
}

var registry []Kind

// Register adds kinds to the registry. It is called only during package
// initialisation; it panics on a kind without a name or with a name or
// check type already registered, an invalid MinAgent, Missing or Runs,
// and on Runs or an agent check on a kind that is not discovered or has a
// fixed identity where that makes no sense.
func Register(ks ...Kind) {
	for _, k := range ks {
		switch {
		case k.Name == "" || strings.ContainsAny(k.Name, "|: "):
			panic(fmt.Sprintf("kinds: invalid name %q", k.Name))
		case k.Name == HeartbeatType || k.Type() == HeartbeatType:
			panic(fmt.Sprintf("kinds: %q is the heartbeat type", k.Name))
		case k.MinAgent != "" && !validVersion(k.MinAgent):
			panic(fmt.Sprintf("kinds: %s: invalid min agent %q", k.Name, k.MinAgent))
		case k.Missing != "" && k.Missing != MissingKeep && k.Missing != MissingRetireAfter:
			panic(fmt.Sprintf("kinds: %s: invalid missing policy %q", k.Name, k.Missing))
		case k.Missing == MissingRetireAfter && k.MissingGrace <= 0:
			panic(fmt.Sprintf("kinds: %s: retire-after needs a grace", k.Name))
		case k.Runs < RunsNo || k.Runs > RunsGlob:
			panic(fmt.Sprintf("kinds: %s: invalid runs %d", k.Name, k.Runs))
		case k.Runs != RunsNo && !k.Discovery:
			panic(fmt.Sprintf("kinds: %s: runs needs a discovered kind", k.Name))
		case !k.Discovery && !k.AgentCheck:
			panic(fmt.Sprintf("kinds: %s: neither discovered nor an agent check kind", k.Name))
		}
		for _, o := range registry {
			if o.Name == k.Name || o.Type() == k.Type() {
				panic(fmt.Sprintf("kinds: %s registered twice", k.Name))
			}
		}
		registry = append(registry, k)
	}
}

func validVersion(v string) bool {
	_, ok := agentproto.ParseStrictVersion(v)
	return ok
}

// Get returns the registered kind name.
func Get(name string) (Kind, bool) {
	for _, k := range registry {
		if k.Name == name {
			return k, true
		}
	}
	return Kind{}, false
}

// ByCheckType returns the registered kind whose checks have type typ.
func ByCheckType(typ string) (Kind, bool) {
	for _, k := range registry {
		if k.Type() == typ {
			return k, true
		}
	}
	return Kind{}, false
}

// All returns every registered kind, in registration order.
func All() []Kind { return slices.Clone(registry) }

func names(keep func(Kind) bool) []string {
	var out []string
	for _, k := range registry {
		if keep(k) {
			out = append(out, k.Name)
		}
	}
	return out
}

// DiscoveryKinds are the kinds agents discover, in registration order: the
// kinds of discovery rules, discovery.severity keys (with HeartbeatType),
// and inventory items central keeps.
func DiscoveryKinds() []string { return names(func(k Kind) bool { return k.Discovery }) }

// DecisionKinds are the kinds a discovery decision may name: the discovery
// kinds.
func DecisionKinds() []string { return DiscoveryKinds() }

// AgentCheckKinds are the kinds agent_checks may name, in registration
// order.
func AgentCheckKinds() []string { return names(func(k Kind) bool { return k.AgentCheck }) }

// RunsKinds are the kinds a tag rule's runs entry may name.
func RunsKinds() []string { return names(func(k Kind) bool { return k.Runs != RunsNo }) }

// RunsGlobKinds are the RunsKinds whose entries may carry a ":glob".
func RunsGlobKinds() []string { return names(func(k Kind) bool { return k.Runs == RunsGlob }) }

// CheckTypes are the check types of every kind, in registration order.
func CheckTypes() []string {
	out := make([]string, 0, len(registry)+1)
	for _, k := range registry {
		out = append(out, k.Type())
	}
	return out
}

// AgentCheckTypes are the check types central assigns to agents:
// CheckTypes, then HeartbeatType.
func AgentCheckTypes() []string { return append(CheckTypes(), HeartbeatType) }

// IsDiscovery reports whether agents discover items of kind.
func IsDiscovery(kind string) bool {
	k, ok := Get(kind)
	return ok && k.Discovery
}

// IsAgentCheck reports whether agent_checks may name kind.
func IsAgentCheck(kind string) bool {
	k, ok := Get(kind)
	return ok && k.AgentCheck
}

// MinAgent is the first agent release that runs checks of kind; "" for
// every release and for a kind that is not registered (a probe spec, for
// one, has its own gate).
func MinAgent(kind string) string {
	k, _ := Get(kind)
	return k.MinAgent
}

// DefaultSeverity is the severity of a discovered check of kind when no
// rule or discovery.severity sets one: "critical" unless the kind says
// otherwise.
func DefaultSeverity(kind string) string {
	if k, ok := Get(kind); ok && k.DefaultSeverity != "" {
		return k.DefaultSeverity
	}
	return "critical"
}

// MissingPolicy is kind's missing-item policy and its grace (0 unless
// MissingRetireAfter). An unregistered kind keeps.
func MissingPolicy(kind string) (Missing, time.Duration) {
	k, _ := Get(kind)
	if k.Missing == "" {
		return MissingKeep, 0
	}
	return k.Missing, k.MissingGrace
}

// DefaultVerdict is the default verdict on it: its kind's DefaultVerdict,
// else watch.
func DefaultVerdict(it agentproto.InventoryItem) Verdict {
	if k, ok := Get(it.Kind); ok && k.DefaultVerdict != nil {
		return k.DefaultVerdict(it)
	}
	return Verdict{Action: ActionWatch}
}

// Covered merges every kind's Covers over inv, the watched items of an
// agent on host that may cover others (see Kind.Covers): the
// "kind|identity" keys that default to ignored, each with its note. It is
// never nil.
func Covered(host string, inv []agentproto.InventoryItem) map[string]string {
	out := map[string]string{}
	for _, k := range registry {
		if k.Covers != nil {
			maps.Copy(out, k.Covers(host, inv))
		}
	}
	return out
}

// HasCovers reports whether items of kind may cover others (Kind.Covers).
func HasCovers(kind string) bool {
	k, ok := Get(kind)
	return ok && k.Covers != nil
}

// Title is how people read check type typ: its kind's Title, else typ.
func Title(typ string) string {
	if k, ok := ByCheckType(typ); ok && k.Title != "" {
		return k.Title
	}
	return typ
}

// ItemTags are the tags it adds to its own check (nil when none), and
// whether they may replace host, agent and env.
func ItemTags(it agentproto.InventoryItem) (map[string]string, bool) {
	k, ok := Get(it.Kind)
	if !ok || k.ItemTags == nil {
		return nil, false
	}
	return k.ItemTags(it), k.ItemTagsAuthoritative
}

// CheckName is kind's own name for the discovered check of identity on
// host, or "" for the standard name.
func CheckName(host, kind, identity string) string {
	if k, ok := Get(kind); ok && k.CheckName != nil {
		return k.CheckName(host, identity)
	}
	return ""
}

// FillSpec applies spec.Kind's Spec hook to spec (see Kind.Spec).
func FillSpec(spec *agentproto.CheckSpec, chosen bool) {
	if k, ok := Get(spec.Kind); ok && k.Spec != nil {
		k.Spec(spec, chosen)
	}
}

// List joins kinds for a message: "a, b, c".
func List(kinds []string) string { return strings.Join(kinds, ", ") }

// ListAnd joins kinds for a message: "a, b and c".
func ListAnd(kinds []string) string { return listLast(kinds, " and ") }

// ListOr joins kinds for a message: "a, b or c".
func ListOr(kinds []string) string { return listLast(kinds, " or ") }

func listLast(kinds []string, last string) string {
	if len(kinds) < 2 {
		return strings.Join(kinds, "")
	}
	return strings.Join(kinds[:len(kinds)-1], ", ") + last + kinds[len(kinds)-1]
}
