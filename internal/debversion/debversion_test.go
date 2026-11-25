package debversion

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func TestCompare(t *testing.T) {
	// Each pair is a < b, checked against dpkg --compare-versions.
	for _, c := range [][2]string{
		{"1.0", "1.1"},
		{"1.0", "1.0-1"},
		{"1.0-1", "1.0-2"},
		{"1.0~rc1", "1.0"},
		{"1.0~rc1-1", "1.0-1"},
		{"1.0~~", "1.0~"},
		{"1.0", "1.0a"},
		{"1.0a", "1.0+"},
		{"1.0+", "1.0.1"},
		{"1.9", "1.10"},
		{"2.0", "1:1.0"},
		{"1:1.0", "2:0.1"},
		{"3.0.13-0ubuntu3.1", "3.0.13-0ubuntu3.2"},
		{"3.0.13-0ubuntu3.2", "3.0.13-0ubuntu3.10"},
		{"2.39-0ubuntu8.2", "2.39-0ubuntu8.3"},
		{"1:9.6p1-3ubuntu13.3", "1:9.6p1-3ubuntu13.4"},
		{"5.15.0.115.115", "5.15.0.116"},
		{"5.15.0.116", "5.15.0.116.116"},
		{"1.2.3-1~deb12u1", "1.2.3-1"},
		{"0.5", "0.5.0"},
		{"1.001", "1.2"},
	} {
		require.Equal(t, -1, sign(Compare(c[0], c[1])), "%s < %s", c[0], c[1])
		require.Equal(t, 1, sign(Compare(c[1], c[0])), "%s > %s", c[1], c[0])
	}
	for _, c := range [][2]string{
		{"1.0", "1.0"},
		{"0:1.0", "1.0"},
		{"1.0-0", "1.0"},
		{"1.01", "1.1"},
		{"1.0-1", "1.0-01"},
	} {
		require.Zero(t, Compare(c[0], c[1]), "%s == %s", c[0], c[1])
	}
}

func TestValid(t *testing.T) {
	for _, v := range []string{"1", "1.0", "1:1.0-1", "3.0.13-0ubuntu3.2", "1:9.6p1-3ubuntu13.4", "2.0~rc1+dfsg-1~bpo12+1",
		"1.2-3-4", "5.15.0.116.116", "0.0.0"} {
		require.True(t, Valid(v), v)
	}
	for _, v := range []string{"", "a1.0", ":1.0", "x:1.0", "1.0-", "1.0 ", "1.0;rm", "1.0$(x)", "1.0\n", "1.0_1",
		"1.0-a:b", "1.0/2", "-1", "1:", "1.0-1-", "1.0'", string(make([]byte, MaxLen+1))} {
		require.False(t, Valid(v), "%q", v)
	}
}
