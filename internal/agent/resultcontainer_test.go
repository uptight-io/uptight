package agent

import (
	"testing"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
)

func TestHandleResultCarriesContainer(t *testing.T) {
	captureLogs(t)
	fx := newFixture(t, "https://127.0.0.1:1", "")
	a, err := New(fx.cfg, "1.0.0", fx.deps)
	require.NoError(t, err)
	a.handleResult("h:container:shop-web", check.Result{Status: check.StatusDown, Message: "running 0/2",
		Container: &check.ContainerInfo{Kind: "container", Runtime: "docker", Running: 0, Total: 2}})
	msgs, _, err := a.buf.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, msgs, 1)
	require.Equal(t, &check.ContainerInfo{Kind: "container", Runtime: "docker", Running: 0, Total: 2}, msgs[0].Container)
}
