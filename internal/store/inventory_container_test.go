package store

import (
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/agentproto"
)

// TestCleanInventoryKeepsContainer: cleaning an inventory keeps a container
// item's payload (cleaned, on a copy) and leaves other items without one.
func TestCleanInventoryKeepsContainer(t *testing.T) {
	c := &agentproto.ContainerItem{Runtime: "docker", Image: "nginx:1.25\x00", Project: "shop", Service: "web",
		Watch: "true", Replicas: []agentproto.ContainerReplica{{Name: "shop-web-1\x01", RestartPolicy: "always"}}}
	in := []agentproto.InventoryItem{
		{Kind: "container", Identity: "shop/web", State: "running", Container: c},
		{Kind: "pm2", Identity: "api", State: "running"},
	}
	out := CleanInventory(in)
	require.Equal(t, "nginx:1.25�", out[0].Container.Image)
	require.Equal(t, "shop-web-1�", out[0].Container.Replicas[0].Name)
	require.Equal(t, "always", out[0].Container.Replicas[0].RestartPolicy)
	require.Equal(t, "true", out[0].Container.Watch)
	require.Nil(t, out[1].Container)
	out[0].Container.Replicas[0].Name = "x"
	require.Equal(t, "shop-web-1\x01", c.Replicas[0].Name, "the input is not modified")
}
