//go:build !pro

package mcpserver

import (
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestToolNames(t *testing.T) {
	var names []string
	for _, tl := range Tools {
		names = append(names, tl.Name)
	}
	require.Equal(t, []string{"summary", "dashboard", "list_checks", "get_check", "check_results",
		"check_history", "list_incidents", "get_incident", "list_agents", "list_servers", "get_server", "list_disks", "find_package", "list_containers", "get_agent_upgrades",
		"list_discovered", "list_decisions",
		"list_mutes", "list_services", "config_status", "list_config", "export_config", "audit_log", "cluster_status",
		"list_maintenance", "list_status_pages", "who_is_on_call", "incident_escalation"}, names)
	sorted := slices.Clone(names)
	sort.Strings(sorted)
	require.Len(t, slices.Compact(sorted), len(names))

	_, ok := ToolByName("get_check")
	require.True(t, ok)
	_, ok = ToolByName("ack_incident")
	require.False(t, ok)
}
