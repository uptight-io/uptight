package e2e

import (
	"encoding/json"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/testutil"
)

// mcpToken is the MCP token (named "e2e") every HA end-to-end node accepts.
const mcpToken = "e2e-mcp-token-0123456789"

// mcpJSON decodes content item 0 of the successful tool call name into v.
func mcpJSON(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any, v any) {
	t.Helper()
	res := testutil.MCPCall(t, cs, name, args)
	text := testutil.MCPText(t, res, 0)
	require.False(t, res.IsError, "%s: %s", name, text)
	require.NoError(t, json.Unmarshal([]byte(text), v), "%s: %s", name, text)
}
