package configsrc

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDirRevisionChangesWithContent(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("x: 1\n"), 0o600))
	d := Dir{Path: dir}
	got, rev1, err := d.Fetch(context.Background())
	require.NoError(t, err)
	require.Equal(t, dir, got)
	require.Len(t, rev1, 64)
	_, rev1b, err := d.Fetch(context.Background())
	require.NoError(t, err)
	require.Equal(t, rev1, rev1b)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "a.yaml"), []byte("x: 2\n"), 0o600))
	_, rev2, err := d.Fetch(context.Background())
	require.NoError(t, err)
	require.NotEqual(t, rev1, rev2)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hi"), 0o600))
	_, rev3, err := d.Fetch(context.Background())
	require.NoError(t, err)
	require.Equal(t, rev2, rev3)
}

func run(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

func TestGitSource(t *testing.T) {
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.com")
	root := t.TempDir()
	bare := filepath.Join(root, "bare.git")
	run(t, root, "init", "--bare", bare) // no -b: git < 2.28 on Ubuntu 18.04/20.04
	run(t, bare, "symbolic-ref", "HEAD", "refs/heads/main")
	scratch := filepath.Join(root, "scratch")
	run(t, root, "clone", bare, scratch)
	run(t, scratch, "checkout", "-B", "main")
	require.NoError(t, os.WriteFile(filepath.Join(scratch, "a.yaml"), []byte("v: 1\n"), 0o600))
	run(t, scratch, "add", ".")
	run(t, scratch, "commit", "-m", "first")
	run(t, scratch, "push", "origin", "main")
	first := run(t, scratch, "rev-parse", "HEAD")

	work := filepath.Join(root, "work")
	ctx := context.Background()
	g := &Git{URL: bare, Branch: "main", WorkDir: work}
	dir, rev, err := g.Fetch(ctx)
	require.NoError(t, err)
	require.Equal(t, first, rev)
	require.Len(t, rev, 40)
	b, err := os.ReadFile(filepath.Join(dir, "a.yaml"))
	require.NoError(t, err)
	require.Equal(t, "v: 1\n", string(b))

	require.NoError(t, os.WriteFile(filepath.Join(scratch, "a.yaml"), []byte("v: 2\n"), 0o600))
	run(t, scratch, "commit", "-am", "second")
	run(t, scratch, "push", "origin", "main")
	second := run(t, scratch, "rev-parse", "HEAD")
	dir, rev, err = g.Fetch(ctx)
	require.NoError(t, err)
	require.Equal(t, second, rev)
	b, _ = os.ReadFile(filepath.Join(dir, "a.yaml"))
	require.Equal(t, "v: 2\n", string(b))

	// A new value on the same WorkDir must not re-clone.
	marker := filepath.Join(work, ".git", "uptight-marker")
	require.NoError(t, os.WriteFile(marker, nil, 0o600))
	g2 := &Git{URL: bare, Branch: "main", WorkDir: work}
	_, rev, err = g2.Fetch(ctx)
	require.NoError(t, err)
	require.Equal(t, second, rev)
	require.FileExists(t, marker)

	dir, err = g2.Checkout(ctx, first)
	require.NoError(t, err)
	b, _ = os.ReadFile(filepath.Join(dir, "a.yaml"))
	require.Equal(t, "v: 1\n", string(b))

	run(t, work, "remote", "set-url", "origin", "/nonexistent")
	dir, err = g2.Checkout(ctx, second)
	require.NoError(t, err)
	b, _ = os.ReadFile(filepath.Join(dir, "a.yaml"))
	require.Equal(t, "v: 2\n", string(b))
	_, err = g2.Checkout(ctx, first)
	require.NoError(t, err)
}

func TestGitSourceDifferentOriginReclones(t *testing.T) {
	t.Setenv("GIT_AUTHOR_NAME", "t")
	t.Setenv("GIT_AUTHOR_EMAIL", "t@example.com")
	t.Setenv("GIT_COMMITTER_NAME", "t")
	t.Setenv("GIT_COMMITTER_EMAIL", "t@example.com")
	root := t.TempDir()
	mk := func(name, content string) string {
		bare := filepath.Join(root, name+".git")
		run(t, root, "init", "--bare", bare) // no -b: git < 2.28 on Ubuntu 18.04/20.04
		run(t, bare, "symbolic-ref", "HEAD", "refs/heads/main")
		s := filepath.Join(root, name+"-s")
		run(t, root, "clone", bare, s)
		run(t, s, "checkout", "-B", "main")
		require.NoError(t, os.WriteFile(filepath.Join(s, "a.yaml"), []byte(content), 0o600))
		run(t, s, "add", ".")
		run(t, s, "commit", "-m", "c")
		run(t, s, "push", "origin", "main")
		return bare
	}
	one, two := mk("one", "v: one\n"), mk("two", "v: two\n")
	work := filepath.Join(root, "work")
	_, _, err := (&Git{URL: one, Branch: "main", WorkDir: work}).Fetch(context.Background())
	require.NoError(t, err)
	dir, _, err := (&Git{URL: two, Branch: "main", WorkDir: work}).Fetch(context.Background())
	require.NoError(t, err)
	b, _ := os.ReadFile(filepath.Join(dir, "a.yaml"))
	require.Equal(t, "v: two\n", string(b))
}

func TestGitFetchErrorRedactsCredentials(t *testing.T) {
	g := Git{URL: "https://user:s3cr3tpass@127.0.0.1:1/x.git", Branch: "main", WorkDir: filepath.Join(t.TempDir(), "work")}
	_, _, err := g.Fetch(context.Background())
	require.Error(t, err)
	require.NotContains(t, err.Error(), "s3cr3tpass")
	require.Contains(t, err.Error(), "127.0.0.1:1/x.git")
}
