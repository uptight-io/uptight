package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestMainEmbedsTZData guards the tzdata import: the alpine runtime image has
// no zoneinfo, and a dev machine's system zoneinfo would hide its absence at
// runtime.
func TestMainEmbedsTZData(t *testing.T) {
	src, err := os.ReadFile("main.go")
	require.NoError(t, err)
	require.Contains(t, string(src), `_ "time/tzdata"`)
}
