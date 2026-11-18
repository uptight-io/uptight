package hostname

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDisplay(t *testing.T) {
	require.Equal(t, "app-prod-01.example.com", Display("App_Prod 01.example.COM"))
	require.Equal(t, "unknown-host", Display(""))
	require.Equal(t, "unknown-host", Display("___"))
	require.Equal(t, "web-01", Display("--Web_01--"))
	long := Display("--Web_01--" + strings.Repeat("a", 100))
	require.Len(t, long, MaxDisplay)
	require.True(t, strings.HasPrefix(long, "web-01--a"))
	require.Equal(t, strings.Repeat("a", 62), Display(strings.Repeat("a", 62)+"-b"), "no trailing '-' after the cut")
}
