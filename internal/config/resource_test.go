package config

import (
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/stretchr/testify/require"
)

func TestResourceCheckTypes(t *testing.T) {
	require.Equal(t, []string{"disk", "cpu", "memory", "io"}, ResourceCheckTypes)
	require.Equal(t, append([]string{"disk"}, agentproto.HostKinds...), ResourceCheckTypes)
	for _, k := range ResourceCheckTypes {
		require.Contains(t, AgentCheckTypes, k)
		require.Contains(t, discoveryKinds, k)
	}

	for _, k := range []string{"disk", "cpu", "memory", "io"} {
		require.True(t, IsResourceType(k), k)
	}
	for _, k := range []string{"http", "pm2", "agent", "agent-tcp", "Disk", "", "internal"} {
		require.False(t, IsResourceType(k), k)
	}

	s := Effective(Defaults{}, Check{Type: "cpu"})
	require.Equal(t, 60*time.Second, s.Interval)
	require.Equal(t, 2, s.FailThreshold)
	require.Equal(t, 2, s.RecoveryThreshold)
	s = Effective(Defaults{}, Check{Type: "pm2"})
	require.Equal(t, 30*time.Second, s.Interval)
	require.Equal(t, 3, s.FailThreshold)
	s = Effective(Defaults{}, Check{Type: "agent"})
	require.Equal(t, 1, s.FailThreshold)
	require.Equal(t, 1, s.RecoveryThreshold)
}
