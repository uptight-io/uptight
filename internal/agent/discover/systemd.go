package discover

import (
	"context"
	"strconv"
	"strings"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// Unit is one row of systemctl list-units.
type Unit struct{ Name, Load, Active, Sub, Description string }

// ListUnits lists every service unit.
func ListUnits(ctx context.Context, r Runner) ([]Unit, error) {
	out, err := r.Run(ctx, Cmd{Name: "systemctl", UID: -1, GID: -1,
		Args: []string{"list-units", "--type=service", "--all", "--no-legend", "--plain", "--no-pager"}})
	if err != nil {
		return nil, err
	}
	var units []Unit
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "●"))
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		u := Unit{Name: f[0], Load: f[1], Active: f[2], Sub: f[3]}
		if len(f) > 4 {
			// The description is the rest of the line, spacing preserved.
			rest := line
			for i := 0; i < 4; i++ {
				rest = strings.TrimSpace(strings.TrimPrefix(rest, f[i]))
			}
			u.Description = rest
		}
		units = append(units, u)
	}
	return units, nil
}

// UpgradeUnit is uptight-agent's own upgrade unit (the deb ships it). It is
// inventoried as agentproto.StateIgnoredBuiltin.
const UpgradeUnit = "uptight-agent-upgrade.service"

// RemediateUnit is uptight-agent's remediation unit (the deb ships it),
// inventoried as agentproto.StateIgnoredBuiltin like UpgradeUnit.
const RemediateUnit = "uptight-agent-remediate.service"

// SystemdInventory turns units into inventory items, skipping not-found ones.
func SystemdInventory(units []Unit) []agentproto.InventoryItem {
	var items []agentproto.InventoryItem
	for _, u := range units {
		if u.Load == "not-found" {
			continue
		}
		state := u.Active + " (" + u.Sub + ")"
		if u.Name == UpgradeUnit || u.Name == RemediateUnit {
			// An idle oneshot by design: never waiting, never watched.
			state = agentproto.StateIgnoredBuiltin
		}
		items = append(items, agentproto.InventoryItem{
			Kind: "systemd", Identity: u.Name, Display: u.Name,
			State: state, Description: u.Description,
		})
	}
	return items
}

// UnitState is the result of systemctl show for one unit.
type UnitState struct {
	Name, LoadState, ActiveState, SubState string
	NRestarts                              int
}

// ShowUnits reports the state of the named units.
func ShowUnits(ctx context.Context, r Runner, names []string) (map[string]UnitState, error) {
	args := append([]string{"show", "--property=Id,LoadState,ActiveState,SubState,NRestarts", "--no-pager", "--"}, names...)
	out, err := r.Run(ctx, Cmd{Name: "systemctl", Args: args, UID: -1, GID: -1})
	if err != nil {
		return nil, err
	}
	res := map[string]UnitState{}
	for _, block := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n\n") {
		var u UnitState
		for _, line := range strings.Split(block, "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch k {
			case "Id":
				u.Name = v
			case "LoadState":
				u.LoadState = v
			case "ActiveState":
				u.ActiveState = v
			case "SubState":
				u.SubState = v
			case "NRestarts":
				u.NRestarts, _ = strconv.Atoi(v)
			}
		}
		if u.Name != "" {
			res[u.Name] = u
		}
	}
	return res, nil
}
