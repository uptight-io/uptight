package agentproto

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseStrictVersion(t *testing.T) {
	for in, want := range map[string][3]int{
		"0.8.0":         {0, 8, 0},
		"0.8.10":        {0, 8, 10},
		"10.0.0":        {10, 0, 0},
		"999999999.0.1": {999999999, 0, 1},
	} {
		got, ok := ParseStrictVersion(in)
		require.True(t, ok, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{"0.8", "v0.8.0", "0.8.0-rc1", "01.8.0", "0.08.0", "0.8.0 ",
		"1000000000.0.0", "0.8.0\n", "../0.8.0", "", "dev", "0.8.0.1", "+1.0.0", "0..0", "１.0.0"} {
		_, ok := ParseStrictVersion(in)
		require.False(t, ok, "%q", in)
	}
}

func TestCompareVersions(t *testing.T) {
	v := func(s string) [3]int {
		out, ok := ParseStrictVersion(s)
		require.True(t, ok, s)
		return out
	}
	require.Equal(t, 1, CompareVersions(v("0.8.10"), v("0.8.9")))
	require.Equal(t, -1, CompareVersions(v("0.8.9"), v("0.8.10")))
	require.Equal(t, 1, CompareVersions(v("0.9.0"), v("0.8.99")))
	require.Equal(t, 1, CompareVersions(v("1.0.0"), v("0.99.99")))
	require.Equal(t, 0, CompareVersions(v("0.8.1"), v("0.8.1")))
}
