package agentproto

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCentralCapabilities(t *testing.T) {
	caps := CentralCapabilities()
	require.Equal(t, []string{CapContainers}, caps)
	require.True(t, slices.IsSorted(caps))
	caps[0] = "x"
	require.Equal(t, CapContainers, CentralCapabilities()[0], "a new slice on every call")
	require.True(t, HasCapability(CentralCapabilities(), "containers"))
	require.False(t, HasCapability(CentralCapabilities(), "kube"))
	require.False(t, HasCapability(nil, CapContainers))
}

func TestCapabilitiesWireCompat(t *testing.T) {
	// An old central's responses decode without capabilities.
	var push PushResponse
	require.NoError(t, json.Unmarshal([]byte(`{"assignment_version":"x","push_interval_ms":15000}`), &push))
	require.Nil(t, push.Capabilities)
	var enroll EnrollResponse
	require.NoError(t, json.Unmarshal([]byte(`{"agent_key":"k","display_host":"h"}`), &enroll))
	require.Nil(t, enroll.Capabilities)
	// Omitted when unset.
	b, err := json.Marshal(PushResponse{})
	require.NoError(t, err)
	require.NotContains(t, string(b), "capabilities")
	b, err = json.Marshal(EnrollResponse{})
	require.NoError(t, err)
	require.NotContains(t, string(b), "capabilities")
	b, err = json.Marshal(EnrollResponse{AgentKey: "k", Capabilities: CentralCapabilities()})
	require.NoError(t, err)
	require.JSONEq(t, `{"agent_key":"k","display_host":"","capabilities":["containers"]}`, string(b))
}
