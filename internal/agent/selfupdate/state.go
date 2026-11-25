package selfupdate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

const (
	// pendingFile in the state directory records a swap until the new
	// binary is confirmed or rolled back.
	pendingFile = "self-update.json"
	// statusFile in the state directory is the last outcome, reported to
	// central like the apt upgrade's status.json.
	statusFile = "self-update-status.json"
	// maxStateBytes caps how much of either file is read.
	maxStateBytes = 16 << 10
	// maxErrorBytes caps an outcome's error text.
	maxErrorBytes = 2048
	// pointerSuffix names the file next to the executable that holds the
	// state directory of an unconfirmed swap (see writePointer).
	pointerSuffix = ".self-update-state"
	// maxPointerBytes caps the pointer file.
	maxPointerBytes = 4096
)

// Pending is self-update.json: a swap from From to To that the new binary
// has not confirmed yet.
type Pending struct {
	From string    `json:"from"`
	To   string    `json:"to"`
	At   time.Time `json:"at"` // when the swap was made
	// Deadline is when the new binary must have reached central. The swap
	// sets At + ConfirmWindow; the first start of the new binary moves it
	// to that start + ConfirmWindow, so a slow restart does not count
	// against it.
	Deadline time.Time `json:"deadline"`
	// Starts counts the starts of the new binary; MaxStarts unconfirmed
	// starts are a crash loop and roll back.
	Starts int `json:"starts"`
}

// validate checks a decoded Pending.
func (p Pending) validate() error {
	from, ok1 := agentproto.ParseStrictVersion(p.From)
	to, ok2 := agentproto.ParseStrictVersion(p.To)
	if !ok1 || !ok2 {
		return errors.New("from and to must be x.y.z")
	}
	if agentproto.CompareVersions(to, from) <= 0 {
		return errors.New("to is not newer than from")
	}
	if p.At.IsZero() || p.Deadline.IsZero() || p.Starts < 0 {
		return errors.New("at, deadline and starts must be set")
	}
	return nil
}

// readStrict reads at most maxStateBytes of path and decodes one JSON
// object into v, refusing unknown fields and trailing data.
func readStrict(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxStateBytes {
		return fmt.Errorf("larger than %d bytes", maxStateBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("data after the JSON object")
	}
	return nil
}

// writeAtomic writes v as JSON to path: a 0600 temp file in the same
// directory, synced, then renamed into place. The directory is created
// 0700 when missing.
func writeAtomic(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// readPending reads and validates self-update.json in dir.
func readPending(dir string) (Pending, error) {
	var p Pending
	if err := readStrict(filepath.Join(dir, pendingFile), &p); err != nil {
		return Pending{}, err
	}
	if err := p.validate(); err != nil {
		return Pending{}, err
	}
	return p, nil
}

// readOutcome reads and validates self-update-status.json in dir.
func readOutcome(dir string) (*agentproto.UpgradeOutcome, error) {
	var o agentproto.UpgradeOutcome
	if err := readStrict(filepath.Join(dir, statusFile), &o); err != nil {
		return nil, err
	}
	if _, ok := agentproto.ParseStrictVersion(o.Version); !ok {
		return nil, errors.New("version is not x.y.z")
	}
	if !slices.Contains(agentproto.UpgradeStates, o.State) {
		return nil, errors.New("unknown state")
	}
	o.Error = cleanError(o.Error)
	return &o, nil
}

// cleanError makes s valid UTF-8 without control characters other than
// tab and newline, and keeps its last maxErrorBytes bytes.
func cleanError(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r == '\t' || r == '\n' || !unicode.IsControl(r) {
			return r
		}
		return -1
	}, s)
	if len(s) <= maxErrorBytes {
		return s
	}
	s = s[len(s)-maxErrorBytes:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}

// writePointer records dir, the state directory that holds
// self-update.json, in exe+".self-update-state" (mode 0600, through a temp
// file and a rename). A new binary that refuses agent.yaml cannot read
// state_dir from it; FailStart then finds the swap through this file. It
// sits next to the executable, in a directory only the agent's own account
// may write (Status checks it), so it is trusted like the binary itself.
func writePointer(exe, dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(exe), tempPrefix+"state-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = f.Chmod(0o600)
	if err == nil {
		_, err = f.WriteString(abs + "\n")
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, exe+pointerSuffix)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// readPointer reads the state directory recorded by writePointer: one
// absolute path on one line, without control characters.
func readPointer(exe string) (string, error) {
	f, err := os.Open(exe + pointerSuffix)
	if err != nil {
		return "", err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxPointerBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxPointerBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", exe+pointerSuffix, maxPointerBytes)
	}
	dir := strings.TrimSuffix(string(raw), "\n")
	if dir == "" || !filepath.IsAbs(dir) || !utf8.ValidString(dir) || strings.IndexFunc(dir, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%s does not hold an absolute path", exe+pointerSuffix)
	}
	return dir, nil
}

// dropStalePointer removes the pointer next to exe when the directory it
// names holds no valid swap (one confirmed or rolled back by a build that
// left it behind).
func dropStalePointer(exe string) {
	dir, err := readPointer(exe)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		if _, err = readPending(dir); err == nil {
			return
		}
	}
	_ = os.Remove(exe + pointerSuffix)
}
