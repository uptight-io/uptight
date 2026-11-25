package selfupdate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// File name suffixes next to the agent's executable.
const (
	// previousSuffix is the binary that ran before the last swap; it is
	// kept until the new one is confirmed, for the rollback.
	previousSuffix = ".previous"
	// rejectedSuffix is a binary rolled back on Windows: the running
	// executable can be renamed there but not removed, so it is moved
	// aside and removed by the next start.
	rejectedSuffix = ".rejected"
	// tempPrefix starts the name of a download in progress.
	tempPrefix = ".uptight-agent-download-"
)

// FS is the file operations of a swap and a rollback, replaceable in tests
// (to act out Windows, where a running executable may be renamed but not
// removed or replaced).
type FS interface {
	Rename(oldpath, newpath string) error
	Remove(name string) error
	Link(oldname, newname string) error
}

// osFS is the real file system.
type osFS struct{}

func (osFS) Rename(o, n string) error { return os.Rename(o, n) }
func (osFS) Remove(n string) error    { return os.Remove(n) }
func (osFS) Link(o, n string) error   { return os.Link(o, n) }

// removeIfExists removes name; a missing file is not an error.
func removeIfExists(fsys FS, name string) error {
	if err := fsys.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// swap puts the verified binary at fresh (a file in exe's directory) in
// place of exe, keeping the running binary as exe+".previous".
//
// Unix: the running binary is hard-linked (or, where links fail, copied) to
// .previous, then fresh is renamed over exe: one atomic rename, so exe is
// never missing. Windows: a running executable cannot be replaced or
// removed, only renamed, so exe is renamed to .previous and fresh is then
// renamed to exe (and .previous back if that fails).
func swap(fsys FS, windows bool, exe, fresh string) error {
	prev := exe + previousSuffix
	if err := removeIfExists(fsys, prev); err != nil {
		return fmt.Errorf("remove the old %s: %w", filepath.Base(prev), err)
	}
	if windows {
		if err := fsys.Rename(exe, prev); err != nil {
			return fmt.Errorf("move the running binary aside: %w", err)
		}
		if err := fsys.Rename(fresh, exe); err != nil {
			if rerr := fsys.Rename(prev, exe); rerr != nil {
				return fmt.Errorf("put the new binary in place: %w (and putting the old one back failed: %v)", err, rerr)
			}
			return fmt.Errorf("put the new binary in place: %w", err)
		}
		return nil
	}
	if err := fsys.Link(exe, prev); err != nil {
		if cerr := copyFile(exe, prev); cerr != nil {
			return fmt.Errorf("keep the running binary as %s: %w", filepath.Base(prev), cerr)
		}
	}
	if err := fsys.Rename(fresh, exe); err != nil {
		_ = removeIfExists(fsys, prev)
		return fmt.Errorf("put the new binary in place: %w", err)
	}
	return nil
}

// restore puts exe+".previous" back in place of exe (the rollback).
//
// Unix: one atomic rename over exe. Windows: the running (new) exe is
// renamed to exe+".rejected", then .previous to exe; the rejected binary is
// removed by the next start (removeLeftovers).
func restore(fsys FS, windows bool, exe string) error {
	prev := exe + previousSuffix
	if !windows {
		return fsys.Rename(prev, exe)
	}
	rej := exe + rejectedSuffix
	if err := removeIfExists(fsys, rej); err != nil {
		return fmt.Errorf("remove the old %s: %w", filepath.Base(rej), err)
	}
	if err := fsys.Rename(exe, rej); err != nil {
		return fmt.Errorf("move the running binary aside: %w", err)
	}
	if err := fsys.Rename(prev, exe); err != nil {
		if rerr := fsys.Rename(rej, exe); rerr != nil {
			return fmt.Errorf("put the previous binary back: %w (and undoing that failed: %v)", err, rerr)
		}
		return fmt.Errorf("put the previous binary back: %w", err)
	}
	return nil
}

// removeLeftovers removes what an earlier run may have left in exe's
// directory: a rejected binary and interrupted downloads. Errors are
// ignored (the files are harmless).
func removeLeftovers(fsys FS, exe string) {
	_ = removeIfExists(fsys, exe+rejectedSuffix)
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(exe), tempPrefix+"*"))
	for _, m := range matches {
		_ = removeIfExists(fsys, m)
	}
}

// copyFile copies src to dst (through a temp file in dst's directory and a
// rename), with src's permission bits.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(dst), tempPrefix+"copy-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Chmod(fi.Mode().Perm())
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
