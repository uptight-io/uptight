package agent

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/check"
)

// A Subsystem is a part of the agent with its own loop and its own cache,
// such as containers (containers.go). It plugs into the agent through
// RegisterSubsystem, so a feature adds its files without editing agent.go:
//
//   - Run starts, in the subsystem's own goroutine, after one Prime pass
//     that comes before the agent's first discovery. Neither ever runs inside
//     observe or holds the agent's locks, so a hung dependency (a socket that
//     never answers) never makes the process checks stale.
//   - discover adds Inventory to the agent's inventory, and send lets
//     Contribute add the subsystem's fields to each push; both only read the
//     subsystem's cache and never wait on I/O.
//   - Accept takes in each successful push response.
//   - Checker builds the checkers of the check kinds the subsystem runs.
//
// Embed BaseSubsystem for no-op defaults.
type Subsystem interface {
	// Prime runs one bounded pass, so the first inventory already
	// includes the subsystem's items.
	Prime(ctx context.Context)
	// Run runs the subsystem's loop until ctx ends.
	Run(ctx context.Context)
	// Inventory returns the subsystem's inventory items.
	Inventory() []agentproto.InventoryItem
	// Contribute sets the subsystem's fields of a push request.
	Contribute(req *agentproto.PushRequest)
	// Accept takes in a successful push response.
	Accept(resp agentproto.PushResponse)
	// Checker builds the checker of an assigned spec of a kind the
	// subsystem runs; ok is false for every other kind.
	Checker(spec agentproto.CheckSpec) (c check.Checker, ok bool)
	// Summary is what `uptight-agent test` prints about the subsystem
	// after a Prime: whole lines, none when it has nothing to say.
	Summary() []string
}

// BaseSubsystem implements every Subsystem method as a no-op.
type BaseSubsystem struct{}

func (BaseSubsystem) Prime(context.Context)                 {}
func (BaseSubsystem) Run(context.Context)                   {}
func (BaseSubsystem) Inventory() []agentproto.InventoryItem { return nil }
func (BaseSubsystem) Contribute(*agentproto.PushRequest)    {}
func (BaseSubsystem) Accept(agentproto.PushResponse)        {}
func (BaseSubsystem) Summary() []string                     { return nil }
func (BaseSubsystem) Checker(agentproto.CheckSpec) (check.Checker, bool) {
	return nil, false
}

// SubsystemEnv is what a subsystem is built from.
type SubsystemEnv struct {
	Config   *Config
	Deps     Deps // with defaults filled in
	Hostname string
}

var (
	subsystemsMu sync.Mutex
	subsystems   = map[string]func(SubsystemEnv) Subsystem{}
)

// RegisterSubsystem registers a subsystem under a unique name, from an
// init function. Every agent (and every `uptight-agent test` pass) builds
// one of each with newFn, in name order; newFn may return nil to leave
// the subsystem out.
func RegisterSubsystem(name string, newFn func(SubsystemEnv) Subsystem) {
	subsystemsMu.Lock()
	defer subsystemsMu.Unlock()
	if _, dup := subsystems[name]; dup {
		panic(fmt.Sprintf("agent: subsystem %q registered twice", name))
	}
	subsystems[name] = newFn
}

// newSubsystems builds the registered subsystems, in name order.
func newSubsystems(env SubsystemEnv) []Subsystem {
	subsystemsMu.Lock()
	names := make([]string, 0, len(subsystems))
	for n := range subsystems {
		names = append(names, n)
	}
	sort.Strings(names)
	fns := make([]func(SubsystemEnv) Subsystem, len(names))
	for i, n := range names {
		fns[i] = subsystems[n]
	}
	subsystemsMu.Unlock()
	var out []Subsystem
	for _, f := range fns {
		if s := f(env); s != nil {
			out = append(out, s)
		}
	}
	return out
}

// subsystemInventory is every subsystem's inventory, in subsystem order.
func subsystemInventory(subs []Subsystem) []agentproto.InventoryItem {
	var out []agentproto.InventoryItem
	for _, s := range subs {
		out = append(out, s.Inventory()...)
	}
	return out
}

// statusSilent is the Status of SilentResult: never sent.
const statusSilent check.Status = -1

// SilentResult is what a subsystem's checker returns when it must send
// no result at all: for example a container check while the container
// runtime is down, so that the check keeps its last status and the
// runtime check alone reports the outage. handleResult drops it.
func SilentResult() check.Result { return check.Result{Status: statusSilent} }

// isSilent reports whether r is a SilentResult.
func isSilent(r check.Result) bool { return r.Status == statusSilent }

// subsystemChecker asks each subsystem for spec's checker.
func subsystemChecker(subs []Subsystem, spec agentproto.CheckSpec) (check.Checker, bool) {
	for _, s := range subs {
		if c, ok := s.Checker(spec); ok {
			return c, true
		}
	}
	return nil, false
}
