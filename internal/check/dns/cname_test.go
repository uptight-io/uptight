package dns

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCNAMEIsSelf(t *testing.T) {
	require.True(t, cnameIsSelf("www.example.com", "www.example.com."))
	require.True(t, cnameIsSelf("WWW.Example.com.", "www.example.COM"))
	require.False(t, cnameIsSelf("www.example.com", "example.net."))
	require.False(t, cnameIsSelf("www.example.com", "www.example.com.cdn.net."))
}
