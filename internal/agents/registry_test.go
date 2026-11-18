package agents

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/config"
)

func info(name, agentID string) CheckInfo {
	return CheckInfo{Check: config.Check{Name: name, Type: "pm2"}, AgentID: agentID, Source: "discovered"}
}

func TestRegistryWithAgent(t *testing.T) {
	orig := NewRegistry(map[string]CheckInfo{
		"a1:pm2:x": info("a1:pm2:x", "A"),
		"a1:agent": info("a1:agent", "A"),
		"b1:pm2:y": info("b1:pm2:y", "B"),
	})
	next := orig.WithAgent("A", map[string]CheckInfo{"a1:pm2:z": info("a1:pm2:z", "A")})

	require.Equal(t, []string{"a1:pm2:z", "b1:pm2:y"}, next.Names())
	got, ok := next.Get("b1:pm2:y")
	require.True(t, ok)
	require.Equal(t, "B", got.AgentID)
	_, ok = next.Get("a1:pm2:x")
	require.False(t, ok)

	// The original is unchanged.
	require.Equal(t, []string{"a1:agent", "a1:pm2:x", "b1:pm2:y"}, orig.Names())
	_, ok = orig.Get("a1:pm2:z")
	require.False(t, ok)

	var nilReg *Registry
	_, ok = nilReg.Get("a1:pm2:x")
	require.False(t, ok)
	require.Empty(t, nilReg.Names())
	require.Equal(t, []string{"a1:agent"}, nilReg.WithAgent("A", map[string]CheckInfo{"a1:agent": info("a1:agent", "A")}).Names())
}

func TestRegistryCopiesInput(t *testing.T) {
	m := map[string]CheckInfo{"a1:agent": info("a1:agent", "A")}
	r := NewRegistry(m)
	m["b1:agent"] = info("b1:agent", "B")
	require.Equal(t, []string{"a1:agent"}, r.Names())
}

func TestRegistryAgentIndex(t *testing.T) {
	orig := NewRegistry(map[string]CheckInfo{
		"a1:pm2:x": info("a1:pm2:x", "A"),
		"b1:pm2:y": info("b1:pm2:y", "B"),
		"b1:agent": info("b1:agent", "B"),
	})
	next := orig.WithAgent("A", map[string]CheckInfo{"a1:pm2:z": info("a1:pm2:z", "A")})
	require.Equal(t, reflect.ValueOf(orig.byAgent["B"]).Pointer(), reflect.ValueOf(next.byAgent["B"]).Pointer(),
		"an untouched agent's entries are shared, not copied")

	for _, r := range []*Registry{orig, next, next.WithAgent("B", nil)} {
		seen := 0
		for _, id := range []string{"A", "B"} {
			for name, ci := range agentEntries(r, id) {
				got, ok := r.Get(name)
				require.True(t, ok, name)
				require.Equal(t, got, ci, name)
				require.Equal(t, id, ci.AgentID)
				seen++
			}
		}
		require.Len(t, r.Names(), seen, "every entry belongs to exactly one agent")
	}
	require.Empty(t, agentEntries(next.WithAgent("B", nil), "B"))
	require.Equal(t, []string{"a1:pm2:x"}, slices.Sorted(maps.Keys(agentEntries(orig, "A"))))
}
