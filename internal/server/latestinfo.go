package server

import (
	"sync"

	"uptight.io/uptight/internal/check"
)

// The engine's latest-detail cache: Engine.LatestInfo returns the detail a
// kind's checks carry (a container's ContainerInfo, for one) from each
// check's latest result, up results included. Up results store no detail
// in the results table, so this cache is how an inventory page or a check
// detail shows the detail of a healthy check.
//
// It works like LatestDisk: it is memory only and kept by the leader only.
// It is blank after a restart or a failover (Engine.Load clears it) until
// each check's next result, and a page reading it shows no detail for a
// check until then. A result that carries no detail of a registered kind
// forgets the check's last one, and resolving a removed check forgets it
// too. Only plain checks keep one; a run_from check never does.
//
// A kind registers its extractor with registerLatestInfo from its own file
// (latestinfo_<kind>.go), so features never edit this one.

// latestInfoFunc returns the detail of its kind that r carries, or nil when
// r carries none. It must return a value, not a pointer into r, so readers
// can never change what the engine holds. r is already scrubbed and cleaned
// by storeResult.
type latestInfoFunc func(r check.Result) any

var (
	latestInfoMu    sync.RWMutex
	latestInfoKinds []latestInfoFunc
)

// registerLatestInfo adds a kind's extractor. It is meant for init
// functions.
func registerLatestInfo(f latestInfoFunc) {
	latestInfoMu.Lock()
	defer latestInfoMu.Unlock()
	latestInfoKinds = append(latestInfoKinds, f)
}

// latestInfo returns the detail of the first registered kind r carries, or
// nil when it carries none.
func latestInfo(r check.Result) any {
	latestInfoMu.RLock()
	defer latestInfoMu.RUnlock()
	for _, f := range latestInfoKinds {
		if v := f(r); v != nil {
			return v
		}
	}
	return nil
}

// setLatest records the detail r carries as name's latest, or forgets
// name's latest when r carries none.
func (e *Engine) setLatest(name string, r check.Result) {
	v := e.infoOf(r)
	e.mu.Lock()
	defer e.mu.Unlock()
	if v != nil {
		e.latest[name] = v
	} else {
		delete(e.latest, name)
	}
}

// LatestInfo returns the kind detail of check name's latest result (see
// the top of latestinfo.go). ok is false when that result carried none,
// the check was resolved since, or this node has evaluated no result for
// it since it started or last became leader.
func (e *Engine) LatestInfo(name string) (v any, ok bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v, ok = e.latest[name]
	return v, ok
}

// LatestInfoOf is LatestInfo typed: ok is false also when the detail is not
// a T.
func LatestInfoOf[T any](e *Engine, name string) (T, bool) {
	v, ok := e.LatestInfo(name)
	if !ok {
		var zero T
		return zero, false
	}
	t, ok := v.(T)
	return t, ok
}
