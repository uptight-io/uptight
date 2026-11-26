package agents

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
)

func TestEnrollAndPushAdvertiseCapabilities(t *testing.T) {
	m, _, _ := newTestManager(t)
	ctx := context.Background()
	id := agentTestID(1)
	resp, err := m.Enroll(ctx, agentproto.EnrollRequest{Token: managerTestToken, AgentID: id, Hostname: "app-01",
		Version: "1"})
	require.NoError(t, err)
	require.Equal(t, []string{agentproto.CapContainers}, resp.Capabilities)

	push, err := m.Push(ctx, resp.AgentKey, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		InventoryHash: agentproto.InventoryHash(nil), SentAt: time.Now()})
	require.NoError(t, err)
	require.Equal(t, []string{agentproto.CapContainers}, push.Capabilities)
	// Again on an unchanged push, which sends no assignment.
	push, err = m.Push(ctx, resp.AgentKey, agentproto.PushRequest{AgentID: id, Hostname: "app-01", Version: "1",
		AssignmentVersion: push.AssignmentVersion, InventoryHash: agentproto.InventoryHash(nil), SentAt: time.Now()})
	require.NoError(t, err)
	require.Nil(t, push.Assignment)
	require.Equal(t, []string{agentproto.CapContainers}, push.Capabilities)
}
