package secrets

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestResolverEnvBeatsFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "s.yaml")
	require.NoError(t, os.WriteFile(f, []byte("portal_user: fromfile\nonly_file: x1234\n"), 0o600))
	t.Setenv("UPTIGHT_SECRET_PORTAL_USER", "fromenv")
	r, err := NewResolver(f)
	require.NoError(t, err)
	v, _ := r.Lookup("portal_user")
	require.Equal(t, "fromenv", v)
	v, ok := r.Lookup("only_file")
	require.True(t, ok)
	require.Equal(t, "x1234", v)
	_, ok = r.Lookup("absent")
	require.False(t, ok)
}

func TestResolverMissingFile(t *testing.T) {
	_, err := NewResolver(filepath.Join(t.TempDir(), "nope.yaml"))
	require.Error(t, err)
}

func TestEnvName(t *testing.T) {
	require.Equal(t, "UPTIGHT_SECRET_PORTAL_USER", EnvName("portal_user"))
	require.Equal(t, "UPTIGHT_SECRET_DB_PASS_1", EnvName("db.pass-1"))
}

func TestRefs(t *testing.T) {
	require.Equal(t, []string{"a", "b.c", "a"}, Refs("x ${secret:a} y ${secret:b.c} ${secret:a} ${secret:bad name}"))
	require.Empty(t, Refs("nothing"))
}

func TestExpand(t *testing.T) {
	t.Setenv("UPTIGHT_SECRET_TOK", "s3cret")
	r, err := NewResolver("")
	require.NoError(t, err)
	got, err := Expand("Bearer ${secret:tok}!", r)
	require.NoError(t, err)
	require.Equal(t, "Bearer s3cret!", got)
}

func TestExpandMissing(t *testing.T) {
	r, _ := NewResolver("")
	_, err := Expand("u=${secret:nope}", r)
	require.ErrorContains(t, err, `secret "nope" not found (set UPTIGHT_SECRET_NOPE or add it to secrets_file)`)
}

func TestScrubber(t *testing.T) {
	s := NewScrubber([]string{"hunter22", "abc", "a b&c=d"})
	require.Equal(t, "pw=[redacted] abc", s.Scrub("pw=hunter22 abc"))
	require.Equal(t, "q=[redacted]", s.Scrub("q=a+b%26c%3Dd"))
	require.Equal(t, "p=[redacted]", s.Scrub("p=a%20b&c=d"))
	require.Equal(t, "x", (*Scrubber)(nil).Scrub("x"))
}

func TestScrubberLongestFirst(t *testing.T) {
	s := NewScrubber([]string{"pass", "password1"})
	require.Equal(t, "[redacted] [redacted]", s.Scrub("password1 pass"))
}

func TestIsRef(t *testing.T) {
	require.True(t, IsRef("${secret:a}"))
	for _, s := range []string{"x${secret:a}", "${secret:a}${secret:b}", "", "${secret:bad name}"} {
		require.False(t, IsRef(s), s)
	}
}

func TestAllValues(t *testing.T) {
	f := filepath.Join(t.TempDir(), "s.yaml")
	require.NoError(t, os.WriteFile(f, []byte("db: filevalue1\n"), 0o600))
	t.Setenv("UPTIGHT_SECRET_API_KEY", "envvalue22")
	r, err := NewResolver(f)
	require.NoError(t, err)
	got := AllValues(r)
	require.Contains(t, got, "filevalue1")
	require.Contains(t, got, "envvalue22")
	require.Nil(t, AllValues(lookupOnly{}), "a resolver that cannot list its values gives none")
}

type lookupOnly struct{}

func (lookupOnly) Lookup(string) (string, bool) { return "", false }
