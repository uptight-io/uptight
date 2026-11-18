package testutil

import (
	"context"
	"net/http"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
)

// headerTransport sets the bearer token and extra headers on every request.
type headerTransport struct {
	token   string
	headers []string // name, value pairs
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if h.token != "" {
		r.Header.Set("Authorization", "Bearer "+h.token)
	}
	for i := 0; i+1 < len(h.headers); i += 2 {
		r.Header.Set(h.headers[i], h.headers[i+1])
	}
	return http.DefaultTransport.RoundTrip(r)
}

// MCPConnect connects an MCP SDK client to the streamable HTTP endpoint,
// sending "Authorization: Bearer <token>" (unless token is "") and each
// name/value pair of headers on every request. The session is closed when
// the test ends.
func MCPConnect(t *testing.T, endpoint, token string, headers ...string) (*sdk.ClientSession, error) {
	t.Helper()
	client := sdk.NewClient(&sdk.Implementation{Name: "uptight-test", Version: "test"}, nil)
	transport := &sdk.StreamableClientTransport{
		Endpoint:   endpoint,
		HTTPClient: &http.Client{Transport: headerTransport{token: token, headers: headers}},
		MaxRetries: -1,
		// No standalone SSE GET after a legacy initialize: it would land
		// late in request counts.
		DisableStandaloneSSE: true,
	}
	cs, err := client.Connect(context.Background(), transport, nil)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs, nil
}

// MCPSession is MCPConnect that fails the test on error.
func MCPSession(t *testing.T, endpoint, token string, headers ...string) *sdk.ClientSession {
	t.Helper()
	cs, err := MCPConnect(t, endpoint, token, headers...)
	require.NoError(t, err)
	return cs
}

// MCPCall calls the tool name with args and fails the test on a protocol error.
func MCPCall(t *testing.T, cs *sdk.ClientSession, name string, args map[string]any) *sdk.CallToolResult {
	t.Helper()
	params := &sdk.CallToolParams{Name: name}
	if args != nil {
		params.Arguments = args
	}
	res, err := cs.CallTool(context.Background(), params)
	require.NoError(t, err)
	return res
}

// MCPText returns the text of content item i of res.
func MCPText(t *testing.T, res *sdk.CallToolResult, i int) string {
	t.Helper()
	require.Greater(t, len(res.Content), i, "content items")
	tc, ok := res.Content[i].(*sdk.TextContent)
	require.True(t, ok, "content %d is %T", i, res.Content[i])
	return tc.Text
}
