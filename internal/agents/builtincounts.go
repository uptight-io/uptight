package agents

import (
	"maps"
	"sync"
)

// builtinCounts keeps each agent's last pushed BuiltinCounts (sanitised):
// the containers it saw but never inventories, by reason. They change
// nothing central assigns and are not part of the inventory hash, so they
// are kept in memory only: blank after a restart or a failover until each
// agent's next push. The zero value is ready to use.
type builtinCounts struct {
	mu sync.Mutex
	m  map[string]map[string]int
}

// set records an agent's counts from a push; none forgets the agent's.
func (b *builtinCounts) set(id string, counts map[string]int) {
	counts = sanitizeBuiltinCounts(counts)
	b.mu.Lock()
	defer b.mu.Unlock()
	if counts == nil {
		delete(b.m, id)
		return
	}
	if b.m == nil {
		b.m = map[string]map[string]int{}
	}
	b.m[id] = counts
}

// get returns a copy of an agent's counts; nil when none.
func (b *builtinCounts) get(id string) map[string]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return maps.Clone(b.m[id])
}

// BuiltinCounts returns a copy of the BuiltinCounts the agent id sent with
// its last push to this process (agentproto.PushRequest.BuiltinCounts, cut
// to central's limits); nil when it sent none, or none since this process
// started.
func (m *Manager) BuiltinCounts(id string) map[string]int { return m.builtins.get(id) }
