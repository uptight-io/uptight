package agent

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// Buffer is a disk-backed, append-only queue of results: one JSONL segment
// per minute (seg-<unixmin>.jsonl). It is safe for concurrent use.
type Buffer struct {
	mu       sync.Mutex
	dir      string
	maxAge   time.Duration
	maxBytes int64
	now      func() time.Time
	n        int
}

// CursorSeg is how far into one segment a Peek read.
type CursorSeg struct {
	Name   string
	Offset int64
}

// Cursor marks the end of a Peek; Ack removes everything up to it.
type Cursor struct{ Segs []CursorSeg }

type segment struct {
	name string
	min  int64
	size int64
}

// OpenBuffer opens (creating if needed) the buffer in dir and reads any
// segments left by an earlier process.
func OpenBuffer(dir string, maxAge time.Duration, maxBytes int64, now func() time.Time) (*Buffer, error) {
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b := &Buffer{dir: dir, maxAge: maxAge, maxBytes: maxBytes, now: now}
	segs, err := b.segments()
	if err != nil {
		return nil, err
	}
	for _, s := range segs {
		if err := b.terminate(s.name); err != nil {
			return nil, err
		}
	}
	if err := b.recount(); err != nil {
		return nil, err
	}
	return b, nil
}

// terminate ends a torn last line (from a crash mid-write) with a newline so
// later appends start on a fresh line.
func (b *Buffer) terminate(name string) error {
	p := filepath.Join(b.dir, name)
	f, err := os.OpenFile(p, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, fi.Size()-1); err != nil {
		return err
	}
	if last[0] != '\n' {
		_, err = f.WriteAt([]byte("\n"), fi.Size())
	}
	return err
}

func (b *Buffer) segments() ([]segment, error) {
	ents, err := os.ReadDir(b.dir)
	if err != nil {
		return nil, err
	}
	var segs []segment
	for _, e := range ents {
		name := e.Name()
		if !strings.HasPrefix(name, "seg-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		m, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(name, "seg-"), ".jsonl"), 10, 64)
		if err != nil {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		segs = append(segs, segment{name: name, min: m, size: fi.Size()})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].min < segs[j].min })
	return segs, nil
}

func (b *Buffer) recount() error {
	segs, err := b.segments()
	if err != nil {
		return err
	}
	n := 0
	for _, s := range segs {
		data, err := os.ReadFile(filepath.Join(b.dir, s.name))
		if err != nil {
			return err
		}
		n += bytes.Count(data, []byte("\n"))
	}
	b.n = n
	return nil
}

// Add appends results to the current minute's segment.
func (b *Buffer) Add(rs ...agentproto.ResultMsg) error {
	if len(rs) == 0 {
		return nil
	}
	var buf bytes.Buffer
	for _, r := range rs {
		line, err := json.Marshal(r)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	name := fmt.Sprintf("seg-%d.jsonl", b.now().Unix()/60)
	f, err := os.OpenFile(filepath.Join(b.dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	b.n += len(rs)
	return nil
}

// Peek returns the oldest results, at most max and at most maxBytes of
// encoded JSON lines, but always at least one when any are buffered.
func (b *Buffer) Peek(max int, maxBytes int64) ([]agentproto.ResultMsg, Cursor, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []agentproto.ResultMsg
	var cur Cursor
	var total int64
	segs, err := b.segments()
	if err != nil {
		return nil, cur, err
	}
	for _, s := range segs {
		f, err := os.Open(filepath.Join(b.dir, s.name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, cur, err
		}
		rd := bufio.NewReader(f)
		var off int64
		stop := false
		for {
			line, err := rd.ReadBytes('\n')
			if len(line) > 0 && line[len(line)-1] == '\n' {
				ln := int64(len(line))
				var r agentproto.ResultMsg
				if json.Unmarshal(line, &r) != nil {
					off += ln // corrupt line: skip it
				} else {
					if len(out) > 0 && (len(out) >= max || total+ln > maxBytes) {
						stop = true
						break
					}
					out = append(out, r)
					total += ln
					off += ln
				}
			}
			if err != nil {
				if err != io.EOF {
					f.Close()
					return nil, cur, err
				}
				break
			}
		}
		f.Close()
		if off > 0 {
			cur.Segs = append(cur.Segs, CursorSeg{Name: s.name, Offset: off})
		}
		if stop {
			break
		}
	}
	return out, cur, nil
}

// Ack removes the data a Peek returned: whole segments are deleted and a
// partly read segment is rewritten without its head. A segment that Prune
// already removed is ignored.
func (b *Buffer) Ack(c Cursor) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, cs := range c.Segs {
		p := filepath.Join(b.dir, filepath.Base(cs.Name))
		data, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if cs.Offset >= int64(len(data)) {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		tmp := p + ".tmp"
		if err := os.WriteFile(tmp, data[cs.Offset:], 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, p); err != nil {
			return err
		}
	}
	return b.recount()
}

// Prune drops segments older than maxAge, then the oldest segments until the
// total size is at most maxBytes. It returns how many unsent results it
// dropped.
func (b *Buffer) Prune() (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	before := b.n
	err := b.prune()
	if err != nil {
		return 0, err
	}
	return max(before-b.n, 0), nil
}

func (b *Buffer) prune() error {
	segs, err := b.segments()
	if err != nil {
		return err
	}
	cutoff := b.now().Add(-b.maxAge).Unix() / 60
	var total int64
	var keep []segment
	for _, s := range segs {
		if s.min < cutoff {
			if err := os.Remove(filepath.Join(b.dir, s.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		keep = append(keep, s)
		total += s.size
	}
	for _, s := range keep {
		if total <= b.maxBytes {
			break
		}
		if err := os.Remove(filepath.Join(b.dir, s.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		total -= s.size
	}
	return b.recount()
}

// Len is the number of buffered results.
func (b *Buffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.n
}
