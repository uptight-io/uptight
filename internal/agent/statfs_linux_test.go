//go:build linux

package agent

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStatfsRoot(t *testing.T) {
	st, err := Statfs("/")
	require.NoError(t, err)
	require.Positive(t, st.BlockSize)
	require.Positive(t, st.Blocks)
}
