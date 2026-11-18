package hostres

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

var ringT0 = time.Date(2026, 11, 10, 14, 0, 0, 0, time.UTC)

func TestRingMinGap(t *testing.T) {
	var r Ring
	r.Add(Sample{At: ringT0})
	r.Add(Sample{At: ringT0.Add(time.Second)})
	r.Add(Sample{At: ringT0.Add(3 * time.Second)})
	require.Equal(t, 2, r.Len())
	// A sample older than the newest is dropped too.
	r.Add(Sample{At: ringT0.Add(-time.Minute)})
	require.Equal(t, 2, r.Len())
}

func TestRingWindow(t *testing.T) {
	var r Ring
	require.Nil(t, r.Window(5*time.Minute))
	for i := 0; i <= 60; i++ {
		r.Add(Sample{At: ringT0.Add(time.Duration(i) * 10 * time.Second)})
	}
	w := r.Window(5 * time.Minute)
	require.Equal(t, ringT0.Add(5*time.Minute), w[0].At)
	require.Equal(t, ringT0.Add(10*time.Minute), w[len(w)-1].At)
	require.Len(t, w, 31)

	w = r.Window(30 * time.Minute)
	require.Equal(t, ringT0, w[0].At, "not covered: the oldest")

	r.Reset()
	require.Zero(t, r.Len())
	require.Nil(t, r.Window(time.Minute))
}

func TestRingBounds(t *testing.T) {
	var r Ring
	for i := 0; i <= 720; i++ {
		r.Add(Sample{At: ringT0.Add(time.Duration(i) * 10 * time.Second)})
	}
	w := r.Window(time.Hour)
	require.Equal(t, ringT0.Add(90*time.Minute), w[0].At)
	require.Equal(t, 181, r.Len())

	var fast Ring
	for i := 0; i < 2000; i++ {
		fast.Add(Sample{At: ringT0.Add(time.Duration(i) * 2 * time.Second)})
	}
	require.Equal(t, 901, fast.Len())
	require.LessOrEqual(t, fast.Len(), MaxSamples)

	// Device names are interned against the newest stored sample.
	var in Ring
	in.Add(Sample{At: ringT0, IOTicks: map[string]uint64{strings.Clone("sda"): 1}})
	in.Add(Sample{At: ringT0.Add(10 * time.Second), IOTicks: map[string]uint64{string([]byte{'s', 'd', 'a'}): 2}})
	got := in.Window(time.Hour)
	require.Len(t, got, 2)
	var keys []string
	for _, s := range got {
		for k := range s.IOTicks {
			keys = append(keys, k)
		}
	}
	require.Len(t, keys, 2)
	require.Equal(t, unsafe.StringData(keys[0]), unsafe.StringData(keys[1]))

	w1, w2 := in.Window(time.Hour), in.Window(time.Hour)
	require.NotSame(t, &w1[0], &w2[0])
}

func TestRingDoesNotMutateCallerMap(t *testing.T) {
	var r Ring
	r.Add(Sample{At: ringT0, IOTicks: map[string]uint64{"sda": 1}})
	m := map[string]uint64{"sda": 2, "sdb": 3}
	r.Add(Sample{At: ringT0.Add(10 * time.Second), IOTicks: m})
	m["sdc"] = 4
	w := r.Window(time.Hour)
	require.Equal(t, map[string]uint64{"sda": 2, "sdb": 3}, w[1].IOTicks)
}

func TestRingMaxSamples(t *testing.T) {
	r := Ring{}
	// Samples 2s apart over less than the 30m horizon cannot exceed it,
	// so force the bound with a ring built directly.
	for i := 0; i < MaxSamples+10; i++ {
		r.samples = append(r.samples, Sample{At: ringT0.Add(time.Duration(i) * time.Millisecond)})
	}
	newest := ringT0.Add(time.Duration(MaxSamples+10)*time.Millisecond + 2*time.Second)
	r.Add(Sample{At: newest})
	require.Equal(t, MaxSamples, r.Len())
	w := r.Window(time.Hour)
	require.Equal(t, newest, w[len(w)-1].At)
	require.Equal(t, ringT0.Add(11*time.Millisecond), w[0].At, "the oldest are dropped first")
}

func TestRingKeepsMonotonic(t *testing.T) {
	now := time.Now()
	var r Ring
	for i := 0; i < 5; i++ {
		r.Add(Sample{At: now.Add(time.Duration(i) * 10 * time.Second)})
	}
	for _, s := range r.Window(time.Hour) {
		require.True(t, strings.Contains(s.At.String(), "m="), s.At.String())
	}
}
