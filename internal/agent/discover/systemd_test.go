package discover

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

const unitsOut = `nginx.service loaded active running A high performance web server
● broken.service loaded failed failed Broken thing
ghost.service not-found inactive dead ghost.service
`

func TestListUnitsParse(t *testing.T) {
	r := &fakeRunner{out: []byte(unitsOut)}
	units, err := ListUnits(context.Background(), r)
	require.NoError(t, err)
	require.Equal(t, []Cmd{{Name: "systemctl", Args: []string{"list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"}, UID: -1, GID: -1}}, r.cmds)
	require.Equal(t, []Unit{
		{"nginx.service", "loaded", "active", "running", "A high performance web server"},
		{"broken.service", "loaded", "failed", "failed", "Broken thing"},
		{"ghost.service", "not-found", "inactive", "dead", "ghost.service"},
	}, units)
	inv := SystemdInventory(units)
	require.Len(t, inv, 2)
	require.Equal(t, "failed (failed)", inv[1].State)
	require.Equal(t, "systemd", inv[0].Kind)
	require.Equal(t, "nginx.service", inv[0].Identity)
}

func TestShowUnitsParse(t *testing.T) {
	out := "Id=a.service\nLoadState=loaded\nActiveState=active\nSubState=running\nNRestarts=3\n\nId=b.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nNRestarts=0\n"
	r := &fakeRunner{out: []byte(out)}
	m, err := ShowUnits(context.Background(), r, []string{"a.service", "b.service"})
	require.NoError(t, err)
	require.Equal(t, []string{"show", "--property=Id,LoadState,ActiveState,SubState,NRestarts", "--no-pager", "--", "a.service", "b.service"}, r.cmds[0].Args)
	require.Equal(t, UnitState{"a.service", "loaded", "active", "running", 3}, m["a.service"])
	require.Equal(t, "not-found", m["b.service"].LoadState)
}

// uptight-agent's own upgrade unit is inventoried as ignored-builtin, so
// central never lists it as waiting nor lets a watch rule check it.
func TestSystemdInventoryIgnoresUpgradeUnit(t *testing.T) {
	inv := SystemdInventory([]Unit{
		{"uptight-agent.service", "loaded", "active", "running", "Uptight monitoring agent"},
		{"uptight-agent-upgrade.service", "loaded", "inactive", "dead", "Uptight agent upgrade"},
	})
	require.Len(t, inv, 2)
	require.Equal(t, "active (running)", inv[0].State)
	require.Equal(t, "uptight-agent-upgrade.service", inv[1].Identity)
	require.Equal(t, agentproto.StateIgnoredBuiltin, inv[1].State)
}
