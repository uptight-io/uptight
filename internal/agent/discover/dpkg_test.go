package discover

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

func TestParseDpkgStatus(t *testing.T) {
	f, err := os.Open("testdata/dpkg/status")
	require.NoError(t, err)
	defer f.Close()
	pkgs, truncated, err := ParseDpkgStatus(f)
	require.NoError(t, err)
	require.False(t, truncated)
	require.Len(t, pkgs, 10)

	byName := map[string][]agentproto.Package{}
	for _, p := range pkgs {
		byName[p.Name] = append(byName[p.Name], p)
	}
	require.NotContains(t, byName, "vim-tiny", "config-files only: not installed")
	require.Equal(t, []agentproto.Package{{Name: "bash", Version: "5.1-6ubuntu1.1", Arch: "amd64"}}, byName["bash"], "held packages are installed")
	require.Equal(t, []agentproto.Package{
		{Name: "libc6", Version: "2.35-0ubuntu3.1", Arch: "amd64", Source: "glibc"},
		{Name: "libc6", Version: "2.35-0ubuntu3.1", Arch: "i386", Source: "glibc"},
	}, byName["libc6"])
	require.Equal(t, []agentproto.Package{{Name: "linux-image-5.15.0-1050-aws", Version: "5.15.0-1050.55", Arch: "amd64",
		Source: "linux-signed-aws"}}, byName["linux-image-5.15.0-1050-aws"], "a source version equal to the version is dropped")
	require.Equal(t, []agentproto.Package{{Name: "openssh-server", Version: "1:8.9p1-3ubuntu0.6", Arch: "amd64", Source: "openssh"}},
		byName["openssh-server"])

	require.IsNonDecreasing(t, keys(pkgs))
}

func keys(pkgs []agentproto.Package) []string {
	out := make([]string, len(pkgs))
	for i, p := range pkgs {
		out[i] = p.Name + "\x00" + p.Arch
	}
	return out
}

func TestParseDpkgStatusSourceVersion(t *testing.T) {
	pkgs, _, err := ParseDpkgStatus(strings.NewReader(
		"Package: foo-bin\nStatus: install ok installed\nArchitecture: amd64\nSource: foo (1.2-3)\nVersion: 1.2-3build1\n"))
	require.NoError(t, err)
	require.Equal(t, []agentproto.Package{{Name: "foo-bin", Version: "1.2-3build1", Arch: "amd64", Source: "foo", SourceVersion: "1.2-3"}}, pkgs)

	// A Source naming the package itself is stored as "".
	pkgs, _, err = ParseDpkgStatus(strings.NewReader(
		"Package: foo\nStatus: install ok installed\nSource: foo (1.0)\nVersion: 1.0\n"))
	require.NoError(t, err)
	require.Equal(t, []agentproto.Package{{Name: "foo", Version: "1.0"}}, pkgs)
}

func TestParseDpkgStatusCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= agentproto.MaxPackages; i++ {
		fmt.Fprintf(&b, "Package: p%05d\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n", i)
	}
	pkgs, truncated, err := ParseDpkgStatus(strings.NewReader(b.String()))
	require.NoError(t, err)
	require.True(t, truncated)
	require.Len(t, pkgs, agentproto.MaxPackages)
}

func TestParseDpkgStatusNoTrailingNewline(t *testing.T) {
	pkgs, _, err := ParseDpkgStatus(strings.NewReader(
		"Package: a\nStatus: install ok installed\nVersion: 1\n\nPackage: b\nStatus: install ok installed\nVersion: 2"))
	require.NoError(t, err)
	require.Equal(t, []agentproto.Package{{Name: "a", Version: "1"}, {Name: "b", Version: "2"}}, pkgs)
}

func TestParseDpkgStatusStates(t *testing.T) {
	for status, kept := range map[string]bool{
		"install ok triggers-pending":      true,
		"install ok triggers-awaited":      true,
		"install ok half-configured":       true,
		"hold ok installed":                true,
		"install ok installed":             true,
		"install ok unpacked":              true,
		"install ok half-installed":        true,
		"install reinstreq half-installed": true,
		"install reinstreq installed":      true,
		"deinstall ok installed":           true,
		"deinstall ok half-configured":     true,
		"purge ok installed":               true,
		"unknown ok unpacked":              true,
		"deinstall ok config-files":        false,
		"purge ok config-files":            false,
		"purge ok not-installed":           false,
		"unknown ok not-installed":         false,
		"install ok not-installed":         false,
		"install ok bogus":                 false,
		"bogus ok installed":               false,
		"install bogus installed":          false,
		"install ok":                       false,
		"install ok installed extra":       false,
	} {
		pkgs, _, err := ParseDpkgStatus(strings.NewReader(
			"Package: p\nStatus: " + status + "\nVersion: 1.0\nDescription: x\n continuation Status: install ok installed\n"))
		require.NoError(t, err)
		if kept {
			require.Len(t, pkgs, 1, status)
		} else {
			require.Empty(t, pkgs, status)
		}
	}
}

// A continuation line never starts a field, and stanzas without a name or
// version are skipped.
func TestParseDpkgStatusContinuations(t *testing.T) {
	pkgs, _, err := ParseDpkgStatus(strings.NewReader(
		"Package: a\nStatus: install ok installed\nVersion: 1\nDescription: d\n Package: evil\n\tVersion: 9\n .\n\n" +
			"Package: noversion\nStatus: install ok installed\n\n" +
			"Status: install ok installed\nVersion: 1\n"))
	require.NoError(t, err)
	require.Equal(t, []agentproto.Package{{Name: "a", Version: "1"}}, pkgs)
}
