package discover

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

func TestSplitNixName(t *testing.T) {
	for _, tc := range []struct {
		in, name, version string
		ok                bool
	}{
		{"glibc-2.39-52", "glibc", "2.39-52", true},
		{"python3.11-requests-2.31.0", "python3.11-requests", "2.31.0", true},
		{"openssh-9.7p1", "openssh", "9.7p1", true},
		{"bash-interactive-5.2p26-man", "bash-interactive", "5.2p26", true},
		{"linux-6.6.30-modules", "linux", "6.6.30", true},
		{"linux-6.6.30-modules-shrunk", "linux", "6.6.30", true},
		{"zlib-1.3.1-dev", "zlib", "1.3.1", true},
		{"glibc-2.39-52-bin", "glibc", "2.39-52", true},
		{"unit-sshd.service", "", "", false},
		{"source", "", "", false},
		{"nixos-system-web-1-24.05.20240701.abcdef0", "", "", false},
		{"etc-hosts", "", "", false},
		{"system-units-1.0", "", "", false},
		{"X-Restart-Triggers-sshd-1", "", "", false},
		{"unit-script-foo-start-1", "", "", false},
		{"1.0", "", "", false},
	} {
		name, version, ok := SplitNixName(tc.in)
		require.Equal(t, tc.ok, ok, tc.in)
		require.Equal(t, tc.name, name, tc.in)
		require.Equal(t, tc.version, version, tc.in)
	}
}

func TestParseNixStorePaths(t *testing.T) {
	f, err := os.Open("testdata/nix/requisites.txt")
	require.NoError(t, err)
	defer f.Close()
	pkgs, truncated, err := ParseNixStorePaths(f)
	require.NoError(t, err)
	require.False(t, truncated)
	var got []string
	for _, p := range pkgs {
		require.Empty(t, p.Arch)
		require.Empty(t, p.Source)
		require.Empty(t, p.SourceVersion)
		got = append(got, p.Name+" "+p.Version)
	}
	require.Equal(t, []string{"bash-interactive 5.2p26", "curl 8.7.1", "glibc 2.39-52", "linux 6.6.30", "openssh 9.7p1",
		"openssl 3.0.14", "python3 3.11.9", "python3.11-requests 2.31.0", "xz 5.4.6", "zlib 1.3.1"}, got)
}

func TestParseNixStorePathsCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= agentproto.MaxPackages; i++ {
		fmt.Fprintf(&b, "/nix/store/%s-p%05d-1.0\n", strings.Repeat("a", 32), i)
	}
	pkgs, truncated, err := ParseNixStorePaths(strings.NewReader(b.String()))
	require.NoError(t, err)
	require.True(t, truncated)
	require.Len(t, pkgs, agentproto.MaxPackages)
	require.Equal(t, "p00000", pkgs[0].Name)
}
