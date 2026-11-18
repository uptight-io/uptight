package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/stretchr/testify/require"
)

func msg(i int, pad int) agentproto.ResultMsg {
	return agentproto.ResultMsg{Check: fmt.Sprintf("c%d", i), Status: check.StatusUp,
		Message: strings.Repeat("x", pad), At: time.Unix(1700000000, 0).UTC()}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestBufferPersistsAndPrunes(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Unix(1700000000, 0)}
	b, err := OpenBuffer(dir, time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	require.NoError(t, b.Add(msg(1, 0), msg(2, 0), msg(3, 0)))
	require.Equal(t, 3, b.Len())

	b, err = OpenBuffer(dir, time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	require.Equal(t, 3, b.Len())
	rs, cur, err := b.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, rs, 3)
	require.Equal(t, "c1", rs[0].Check)

	rs, cur, err = b.Peek(2, 1<<20)
	require.NoError(t, err)
	require.Len(t, rs, 2)
	require.NoError(t, b.Ack(cur))
	require.Equal(t, 1, b.Len())
	rs, _, err = b.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Equal(t, []string{"c3"}, []string{rs[0].Check})

	// persists the partial head across re-open
	b, err = OpenBuffer(dir, time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	require.Equal(t, 1, b.Len())

	// age pruning
	clk.add(30 * time.Minute)
	require.NoError(t, b.Add(msg(4, 0)))
	clk.add(40 * time.Minute) // first segment is now 70m old
	mustPrune(t, b)
	require.Equal(t, 1, b.Len())
	rs, _, err = b.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "c4", rs[0].Check)
}

func TestBufferSizeCapDropsOldestFirst(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Unix(1700000000, 0)}
	b, err := OpenBuffer(dir, time.Hour, 1024, clk.now)
	require.NoError(t, err)
	for i := 0; i < 10; i++ {
		require.NoError(t, b.Add(msg(i, 900)))
		clk.add(time.Minute)
	}
	require.Equal(t, 10, b.Len())
	mustPrune(t, b)
	require.Less(t, b.Len(), 10)
	require.GreaterOrEqual(t, b.Len(), 1)
	rs, _, err := b.Peek(100, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "c9", rs[len(rs)-1].Check)
	require.NotEqual(t, "c0", rs[0].Check)
	var total int64
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		fi, _ := e.Info()
		total += fi.Size()
	}
	require.LessOrEqual(t, total, int64(1024))
}

func TestBufferAckAfterPrune(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Unix(1700000000, 0)}
	b, err := OpenBuffer(dir, time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	require.NoError(t, b.Add(msg(1, 0), msg(2, 0)))
	clk.add(2 * time.Minute)
	require.NoError(t, b.Add(msg(3, 0)))

	rs, cur, err := b.Peek(2, 1<<20)
	require.NoError(t, err)
	require.Len(t, rs, 2)
	// the peeked segment ages out
	clk.add(59 * time.Minute)
	mustPrune(t, b)
	require.Equal(t, 1, b.Len())
	require.NoError(t, b.Ack(cur))
	require.Equal(t, 1, b.Len())
	rs, _, err = b.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Equal(t, "c3", rs[0].Check)
}

func TestBufferPeekByteCap(t *testing.T) {
	clk := &clock{t: time.Unix(1700000000, 0)}
	b, err := OpenBuffer(t.TempDir(), time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	for i := 0; i < 10; i++ {
		require.NoError(t, b.Add(msg(i, 1024)))
	}
	rs, _, err := b.Peek(100, 3*1024)
	require.NoError(t, err)
	require.Len(t, rs, 2)
	rs, _, err = b.Peek(100, 10)
	require.NoError(t, err)
	require.Len(t, rs, 1)
	rs, _, err = b.Peek(3, 1<<20)
	require.NoError(t, err)
	require.Len(t, rs, 3)
}

func TestBufferEmptyPeek(t *testing.T) {
	b, err := OpenBuffer(t.TempDir(), time.Hour, 1<<20, time.Now)
	require.NoError(t, err)
	rs, cur, err := b.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Empty(t, rs)
	require.NoError(t, b.Ack(cur))
	mustPrune(t, b)
	require.Equal(t, 0, b.Len())
}

func TestBufferTornTailRecovers(t *testing.T) {
	dir := t.TempDir()
	clk := &clock{t: time.Unix(1700000000, 0)}
	b, err := OpenBuffer(dir, time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	require.NoError(t, b.Add(msg(1, 0)))
	ents, _ := os.ReadDir(dir)
	f, err := os.OpenFile(filepath.Join(dir, ents[0].Name()), os.O_APPEND|os.O_WRONLY, 0o600)
	require.NoError(t, err)
	_, _ = f.WriteString(`{"check":"torn`)
	f.Close()

	b, err = OpenBuffer(dir, time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	require.NoError(t, b.Add(msg(2, 0)))
	rs, _, err := b.Peek(10, 1<<20)
	require.NoError(t, err)
	require.Len(t, rs, 2)
	require.Equal(t, "c2", rs[1].Check)
}

func TestBufferConcurrentAddAck(t *testing.T) {
	const n = 1000
	b, err := OpenBuffer(t.TempDir(), time.Hour, 1<<30, time.Now)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < n; i++ {
			if err := b.Add(msg(i, 10)); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	var seen []string
	deadline := time.Now().Add(20 * time.Second)
	for len(seen) < n && time.Now().Before(deadline) {
		rs, cur, err := b.Peek(50, 1<<20)
		require.NoError(t, err)
		if len(rs) == 0 {
			time.Sleep(time.Millisecond)
			continue
		}
		for _, r := range rs {
			seen = append(seen, r.Check)
		}
		require.NoError(t, b.Ack(cur))
	}
	<-done
	require.Len(t, seen, n)
	for i, c := range seen {
		require.Equal(t, fmt.Sprintf("c%d", i), c)
	}
	require.Equal(t, 0, b.Len())
}

func mustPrune(t *testing.T, b *Buffer) int {
	t.Helper()
	n, err := b.Prune()
	require.NoError(t, err)
	return n
}

func TestBufferPruneReportsDropped(t *testing.T) {
	clk := &clock{t: time.Unix(1700000000, 0)}
	b, err := OpenBuffer(t.TempDir(), time.Hour, 1<<20, clk.now)
	require.NoError(t, err)
	require.NoError(t, b.Add(msg(1, 0), msg(2, 0)))
	clk.add(2 * time.Minute)
	require.NoError(t, b.Add(msg(3, 0)))
	require.Equal(t, 0, mustPrune(t, b))
	clk.add(time.Hour)
	require.Equal(t, 2, mustPrune(t, b), "the two results of the expired segment")
	require.Equal(t, 1, b.Len())
}
