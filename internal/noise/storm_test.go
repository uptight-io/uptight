package noise

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// members returns n candidates from id first, each with a copy of tags.
func members(first int64, n int, tags map[string]string) []Member {
	out := make([]Member, n)
	for i := range out {
		t := map[string]string{}
		for k, v := range tags {
			t[k] = v
		}
		out[i] = Member{ID: first + int64(i), Tags: t}
	}
	return out
}

func idRange(first int64, n int) []int64 {
	out := make([]int64, n)
	for i := range out {
		out[i] = first + int64(i)
	}
	return out
}

func TestPickStormBelowThreshold(t *testing.T) {
	_, _, _, ok := PickStorm(map[string]string{"dc": "east"}, members(1, 9, map[string]string{"dc": "east"}), StormThreshold)
	require.False(t, ok)
}

func TestPickStormAtThreshold(t *testing.T) {
	// Out of order on purpose: ids come back ascending.
	cands := members(1, 10, map[string]string{"dc": "east"})
	cands[0], cands[9] = cands[9], cands[0]
	key, value, ids, ok := PickStorm(map[string]string{"dc": "east"}, cands, StormThreshold)
	require.True(t, ok)
	require.Equal(t, "dc", key)
	require.Equal(t, "east", value)
	require.Equal(t, idRange(1, 10), ids)
}

func TestPickStormLargestKeyWins(t *testing.T) {
	cands := append(members(1, 12, map[string]string{"dc": "east", "role": "web"}),
		members(13, 3, map[string]string{"dc": "west", "role": "web"})...)
	key, value, ids, ok := PickStorm(map[string]string{"dc": "east", "role": "web"}, cands, StormThreshold)
	require.True(t, ok)
	require.Equal(t, "role", key)
	require.Equal(t, "web", value)
	require.Equal(t, idRange(1, 15), ids)
}

func TestPickStormTieAlphabetical(t *testing.T) {
	cands := members(1, 10, map[string]string{"dc": "east", "az": "1a"})
	key, value, ids, ok := PickStorm(map[string]string{"dc": "east", "az": "1a"}, cands, StormThreshold)
	require.True(t, ok)
	require.Equal(t, "az", key)
	require.Equal(t, "1a", value)
	require.Equal(t, idRange(1, 10), ids)
}

func TestPickStormIgnoresAgentAndHostKeys(t *testing.T) {
	subject := map[string]string{"agent": "x", "host": "x"}
	_, _, _, ok := PickStorm(subject, members(1, 10, subject), StormThreshold)
	require.False(t, ok)
}

// ip, ips and the EC2 addresses are per-host keys, and Docker-bridged agents
// on different hosts can share ip=172.17.0.2: they never describe a storm.
func TestPickStormIgnoresAddressKeys(t *testing.T) {
	subject := map[string]string{"agent": "a1", "host": "h1", "ip": "172.17.0.2", "ips": "172.17.0.2",
		"ec2.local_ipv4": "10.0.0.5", "ec2.public_ipv4": "54.1.2.3"}
	key, _, _, ok := PickStorm(subject, members(1, 10, subject), StormThreshold)
	require.False(t, ok, key)
}

func TestPickStormOnlySubjectValue(t *testing.T) {
	_, _, _, ok := PickStorm(map[string]string{"dc": "east"}, members(1, 10, map[string]string{"dc": "west"}), StormThreshold)
	require.False(t, ok)
}

func TestPickStormPrefersSpecificOverEnv(t *testing.T) {
	cands := append(members(1, 10, map[string]string{"env": "prod", "dc": "east"}),
		members(11, 2, map[string]string{"env": "prod", "dc": "west"})...)
	key, value, ids, ok := PickStorm(map[string]string{"env": "prod", "dc": "east"}, cands, StormThreshold)
	require.True(t, ok)
	require.Equal(t, "dc", key)
	require.Equal(t, "east", value)
	require.Equal(t, idRange(1, 10), ids)
}

func TestPickStormEnvFallback(t *testing.T) {
	cands := make([]Member, 10)
	for i := range cands {
		cands[i] = Member{ID: int64(i + 1), Tags: map[string]string{"env": "prod", "host": "h" + string(rune('a'+i))}}
	}
	key, value, ids, ok := PickStorm(map[string]string{"env": "prod", "host": "ha"}, cands, StormThreshold)
	require.True(t, ok)
	require.Equal(t, "env", key)
	require.Equal(t, "prod", value)
	require.Equal(t, idRange(1, 10), ids)
}

// A candidate without the key never matches, even when the subject's value is
// empty.
func TestPickStormNeedsKeyPresent(t *testing.T) {
	cands := members(1, 10, map[string]string{"role": "web"})
	_, _, _, ok := PickStorm(map[string]string{"dc": ""}, cands, StormThreshold)
	require.False(t, ok)
}

func TestStormConstants(t *testing.T) {
	require.Equal(t, 10, StormThreshold)
	require.Equal(t, "2m0s", StormWindow.String())
	require.Equal(t, "30s", StormSettle.String())
}
