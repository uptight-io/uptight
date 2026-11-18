package hostres

import (
	"slices"
	"sync"
	"time"
)

// Ring keeps samples in time order, in memory only. It keeps MaxWindow of
// history plus the one sample at or before its start (the base of a full
// MaxWindow), at most MaxSamples samples, and drops a sample less than
// MinGap after the newest. A stored sample is never mutated, and Window
// shares its maps with callers, who treat them as read-only. The zero
// value is ready.
type Ring struct {
	mu      sync.Mutex
	samples []Sample
	names   map[string]string // the newest sample's device names, for interning
}

// Add stores s, unless it is less than MinGap after the newest sample.
// Device names already in the newest sample reuse that string, so a
// device's name is stored once, not once per sample.
func (r *Ring) Add(s Sample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n := len(r.samples); n > 0 && s.At.Before(r.samples[n-1].At.Add(MinGap)) {
		return
	}
	if s.IOTicks != nil {
		ticks := make(map[string]uint64, len(s.IOTicks))
		names := make(map[string]string, len(s.IOTicks))
		for k, v := range s.IOTicks {
			if prev, ok := r.names[k]; ok {
				k = prev
			}
			ticks[k] = v
			names[k] = k
		}
		s.IOTicks = ticks
		r.names = names
	}
	r.samples = append(r.samples, s)

	// Prune: keep the newest sample at or before newest-MaxWindow and all
	// after it.
	cutoff := s.At.Add(-MaxWindow)
	if i := baseIndex(r.samples, cutoff); i > 0 {
		r.samples = slices.Delete(r.samples, 0, i)
	}
	if extra := len(r.samples) - MaxSamples; extra > 0 {
		r.samples = slices.Delete(r.samples, 0, extra)
	}
}

// baseIndex is the index of the newest sample with At <= cutoff, or 0 when
// there is none.
func baseIndex(ss []Sample, cutoff time.Time) int {
	for i := len(ss) - 1; i >= 0; i-- {
		if !ss[i].At.After(cutoff) {
			return i
		}
	}
	return 0
}

// Reset drops every sample.
func (r *Ring) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.samples)
	r.samples = r.samples[:0]
	r.names = nil
}

// Window returns a new slice from the base (the newest sample with
// At <= newest.At-w, else the oldest) through the newest; nil when the
// ring is empty. The samples' maps are shared and read-only.
func (r *Ring) Window(w time.Duration) []Sample {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.samples) == 0 {
		return nil
	}
	newest := r.samples[len(r.samples)-1]
	return slices.Clone(r.samples[baseIndex(r.samples, newest.At.Add(-w)):])
}

// Len is the number of samples kept.
func (r *Ring) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.samples)
}
