package agents

import (
	"fmt"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// KindHooks are one discovery kind's extensions to Compute and to the push
// sanitising (containers, Kubernetes workloads). A feature registers its
// kind's hooks from its own file (assign_container.go, assign_kube.go) with
// registerKind, in an init function; a kind without hooks behaves exactly as
// before. Every field is optional.
//
// The static per-kind facts (minimum agent version, default interval,
// decision kinds) live in the kinds registry (internal/kinds); these are the
// parts that need this package's types.
type KindHooks struct {
	// ItemTags returns the tag layer of a reported item. Compute merges it
	// over the agent's tags on the item's discovered check, and carries the
	// last one over while the item is missing and still watched, so routing
	// survives the item's removal. It never overrides host or agent, nor env
	// unless AuthoritativeEnv is set. Discovery rules and tag_rules match the
	// agent's tags only, and an agent check of the kind gets no item layer.
	ItemTags func(it agentproto.InventoryItem) map[string]string
	// AuthoritativeEnv lets ItemTags set the env tag, and so the env, of the
	// item's check (Kubernetes namespaces).
	AuthoritativeEnv bool

	// Verdict is the kind's default verdict: it decides a reported item no
	// decision or discovery rule decided. ok false falls back to the built-in
	// default (systemd waits, every other kind is watched). A missing item is
	// never passed to it. See also registerVerdict.
	Verdict VerdictFunc

	// Missing is the kind's policy for a previously watched item the agent no
	// longer reports. The zero value keeps it watched.
	Missing MissingPolicy

	// Name is the check name of a discovered item of the kind on host; nil
	// is DiscoveredName's default <host>:<kind>:<slug>. The name is kept for
	// as long as it carries the host, so a changed hook renames nothing that
	// already exists.
	Name func(host, identity string) string

	// Severity is the kind's default severity, after the discovery rule's
	// and discovery.severity; "" is critical.
	Severity string

	// Spec completes the spec of a discovered check of the kind after
	// Compute filled the common fields.
	Spec func(spec *agentproto.CheckSpec, sc SpecContext)

	// SanitizeItem cuts a reported item of the kind to central's limits in
	// place. A non-empty return drops the item, with that reason in the log.
	SanitizeItem func(it *agentproto.InventoryItem) string
	// ClearItem clears the kind's own payload fields on an item of another
	// kind, so a payload only ever rides on the kind that owns it.
	ClearItem func(it *agentproto.InventoryItem)

	// Result copies the kind-specific payload of an agent result, sanitised,
	// into res. It is called only for results of discovered or agent checks
	// of the kind.
	Result func(r agentproto.ResultMsg, res *check.Result)
}

// MissingPolicy is what Compute does with a previously watched item the
// agent no longer reports.
type MissingPolicy struct {
	// Retire false keeps the item watched while no ignore decides it (the
	// agent then reports the check itself, as "removed" or "not found").
	// Retire true keeps it watched for After since it went missing, then
	// retires its check.
	Retire bool
	After  time.Duration
	// Reason is the resolve reason of a check retired so; "" is
	// ReasonRemoved.
	Reason string
}

// VerdictContext is what a VerdictFunc may read besides the item.
type VerdictContext struct {
	Host string
	// Tags are the agent's tags. Shared: never modified.
	Tags map[string]string
	// Inventory is the agent's whole inventory. Shared: never modified.
	Inventory []agentproto.InventoryItem
}

// VerdictFunc is a default verdict hook. ok false leaves the item to the next
// hook, then to the built-in default.
type VerdictFunc func(it agentproto.InventoryItem, vc VerdictContext) (why Why, ok bool)

// SpecContext is what a Spec hook may read.
type SpecContext struct {
	Host string
	// Item is the reported item; nil for a missing (kept) item.
	Item *agentproto.InventoryItem
	// Why is the item's verdict (Missing set for a missing item).
	Why Why
	// Rule is the discovery rule whose settings the check takes, or nil.
	Rule *config.DiscoveryRule
	// Prev is the item's previous check, or nil.
	Prev *PrevCheck
}

// PrevCheck is what Compute carries over from the previous check of a
// discovered item, keyed "kind|identity" in AgentInput.PrevChecks.
type PrevCheck struct {
	Name string
	// ItemTags is the item tag layer the check was computed with.
	ItemTags map[string]string
	// Spec is the spec the agent was sent, or nil when unknown.
	Spec *agentproto.CheckSpec
}

// kindHooks holds the registered hooks by kind. It is written only by init
// functions (and tests), so reads need no lock.
var kindHooks = map[string]KindHooks{}

// kindVerdicts holds the extra default verdict hooks by kind, in
// registration order (registerVerdict).
var kindVerdicts = map[string][]VerdictFunc{}

// registerKind registers the hooks of kind. A kind registers once.
func registerKind(kind string, h KindHooks) {
	if _, dup := kindHooks[kind]; dup {
		panic(fmt.Sprintf("agents: kind %q registered twice", kind))
	}
	kindHooks[kind] = h
}

// registerVerdict adds a default verdict hook for kind, run after the
// kind's own KindHooks.Verdict, in registration order. A feature uses it to
// give another feature's kind a default (containers ignore the
// docker.service systemd unit their runtime check covers).
func registerVerdict(kind string, f VerdictFunc) {
	kindVerdicts[kind] = append(kindVerdicts[kind], f)
}

// hooksFor returns the hooks of kind, the zero KindHooks when none are
// registered.
func hooksFor(kind string) (KindHooks, bool) {
	h, ok := kindHooks[kind]
	return h, ok
}

// hookedKind reports whether kind has registered hooks; such a kind is an
// inventory kind (sanitizeInventory).
func hookedKind(kind string) bool {
	_, ok := kindHooks[kind]
	return ok
}

// defaultVerdict runs the default verdict hooks of it's kind, in order, and
// reports the first verdict given.
func defaultVerdict(it agentproto.InventoryItem, vc VerdictContext) (Why, bool) {
	if h, ok := kindHooks[it.Kind]; ok && h.Verdict != nil {
		if why, ok := h.Verdict(it, vc); ok {
			return why, true
		}
	}
	for _, f := range kindVerdicts[it.Kind] {
		if why, ok := f(it, vc); ok {
			return why, true
		}
	}
	return Why{}, false
}

// hasDefaultVerdict reports whether kind has any default verdict hook.
func hasDefaultVerdict(kind string) bool {
	h := kindHooks[kind]
	return h.Verdict != nil || len(kindVerdicts[kind]) > 0
}

// mergeItemTags returns agent tags with the item tag layer merged over them:
// host and agent are never replaced, nor env unless authoritative, and an
// empty item value is skipped. agent is not modified; the result is always a
// fresh map.
func mergeItemTags(agent, item map[string]string, authoritative bool) map[string]string {
	out := make(map[string]string, len(agent)+len(item))
	for k, v := range agent {
		out[k] = v
	}
	for k, v := range item {
		switch {
		case k == "host" || k == "agent" || v == "":
		case k == "env" && !authoritative:
		default:
			out[k] = v
		}
	}
	return out
}
