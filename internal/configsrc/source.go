// Package configsrc fetches the monitoring config from a directory or a git
// repository.
package configsrc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Source yields a directory of config files and a revision identifying its
// contents.
type Source interface {
	Fetch(ctx context.Context) (dir, revision string, err error)
}

// Pinner can restore an earlier revision. Only Git implements it.
type Pinner interface {
	Checkout(ctx context.Context, revision string) (dir string, err error)
}

// Dir is a plain local directory.
type Dir struct{ Path string }

// Fetch returns the directory and the sha256 over its sorted (relative path,
// contents) pairs for every *.yaml/*.yml file.
func (d Dir) Fetch(ctx context.Context) (string, string, error) {
	var files []string
	err := filepath.WalkDir(d.Path, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if p != d.Path && strings.HasPrefix(e.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if ext := filepath.Ext(p); ext == ".yaml" || ext == ".yml" {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return "", "", err
	}
	sort.Strings(files)
	h := sha256.New()
	for _, p := range files {
		data, err := os.ReadFile(p)
		if err != nil {
			return "", "", err
		}
		rel, err := filepath.Rel(d.Path, p)
		if err != nil {
			return "", "", err
		}
		fmt.Fprintf(h, "%d:%s\n%d:", len(rel), filepath.ToSlash(rel), len(data))
		h.Write(data)
		h.Write([]byte{'\n'})
	}
	return d.Path, hex.EncodeToString(h.Sum(nil)), nil
}

// Git keeps a full clone of URL's Branch in WorkDir.
type Git struct{ URL, Branch, WorkDir string }

const gitTimeout = 60 * time.Second

func (g Git) git(ctx context.Context, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, gitTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	// An interrupted git removes its lock files; WaitDelay bounds the wait.
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", g.redact(strings.Join(args, " ")), err, g.redact(strings.TrimSpace(stderr.String())))
	}
	return strings.TrimSpace(stdout.String()), nil
}

// redact hides the password in URL wherever URL appears in s.
func (g Git) redact(s string) string {
	u, err := url.Parse(g.URL)
	if err != nil || u.User == nil {
		return s
	}
	s = strings.ReplaceAll(s, g.URL, u.Redacted())
	if pw, ok := u.User.Password(); ok && pw != "" {
		s = strings.ReplaceAll(s, pw, "xxxxx")
	}
	return s
}

// Fetch brings WorkDir up to date with origin/Branch, cloning if needed.
func (g Git) Fetch(ctx context.Context) (string, string, error) {
	cloned := false
	if _, err := os.Stat(filepath.Join(g.WorkDir, ".git")); err == nil {
		origin, err := g.git(ctx, "-C", g.WorkDir, "remote", "get-url", "origin")
		if err == nil && origin == g.URL {
			cloned = true
		} else if err := os.RemoveAll(g.WorkDir); err != nil {
			return "", "", err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", "", err
	}
	if cloned {
		if _, err := g.git(ctx, "-C", g.WorkDir, "fetch", "origin", g.Branch); err != nil {
			return "", "", err
		}
		if _, err := g.git(ctx, "-C", g.WorkDir, "reset", "--hard", "FETCH_HEAD"); err != nil {
			return "", "", err
		}
	} else if _, err := g.git(ctx, "clone", "--branch", g.Branch, g.URL, g.WorkDir); err != nil {
		return "", "", err
	}
	rev, err := g.git(ctx, "-C", g.WorkDir, "rev-parse", "HEAD")
	if err != nil {
		return "", "", err
	}
	return g.WorkDir, rev, nil
}

// Checkout resets WorkDir to revision, fetching from origin only if the
// commit is not already present.
func (g Git) Checkout(ctx context.Context, revision string) (string, error) {
	if _, err := g.git(ctx, "-C", g.WorkDir, "cat-file", "-e", revision+"^{commit}"); err != nil {
		if _, err := g.git(ctx, "-C", g.WorkDir, "fetch", "origin"); err != nil {
			return "", err
		}
	}
	if _, err := g.git(ctx, "-C", g.WorkDir, "reset", "--hard", revision); err != nil {
		return "", err
	}
	return g.WorkDir, nil
}

var (
	_ Source = Dir{}
	_ Source = Git{}
	_ Pinner = Git{}
)
