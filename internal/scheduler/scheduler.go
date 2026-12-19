// Package scheduler runs checks on their intervals with staggered starts and
// a global concurrency limit.
package scheduler

import (
	"context"
	"fmt"
	"hash/fnv"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"uptight.io/uptight/internal/check"
)

const defaultConcurrency = 256

// Job is one scheduled check. Version is the hex sha256 of the JSON of the
// interpolated check plus its Settings; it is held in memory only and never
// stored or logged. A change in it restarts the job.
type Job struct {
	Name          string
	Interval      time.Duration
	RetryInterval time.Duration
	Timeout       time.Duration
	Checker       check.Checker
	Version       string
}

func (j Job) nextInterval(status check.Status) time.Duration {
	if status == check.StatusDown && j.RetryInterval > 0 && j.RetryInterval < j.Interval {
		return j.RetryInterval
	}
	return j.Interval
}

type entry struct {
	job    Job
	cancel context.CancelFunc
	done   chan struct{}
	// trigger (capacity 1) asks the job's goroutine for a run outside the
	// schedule (RunNow). busy is set while a run is in progress, including
	// while it waits for the concurrency semaphore.
	trigger chan struct{}
	busy    atomic.Bool
}

// Scheduler owns one goroutine per job.
type Scheduler struct {
	handle func(name string, r check.Result)
	sem    chan struct{}

	mu   sync.Mutex
	jobs map[string]*entry
}

// New returns a Scheduler. concurrency <= 0 means 256.
func New(handle func(name string, r check.Result), concurrency int) *Scheduler {
	if concurrency <= 0 {
		concurrency = defaultConcurrency
	}
	return &Scheduler{
		handle: handle,
		sem:    make(chan struct{}, concurrency),
		jobs:   map[string]*entry{},
	}
}

// Update starts new jobs, stops removed ones and restarts jobs whose Version,
// Interval, RetryInterval or Timeout changed. Unchanged jobs keep their
// timing. It waits for in-flight runs of removed or restarted jobs before
// returning.
func (s *Scheduler) Update(jobs []Job) {
	s.mu.Lock()
	defer s.mu.Unlock()

	want := make(map[string]Job, len(jobs))
	for _, j := range jobs {
		want[j.Name] = j
	}
	var stopped []*entry
	for name, e := range s.jobs {
		j, ok := want[name]
		if ok && j.Version == e.job.Version && j.Interval == e.job.Interval &&
			j.RetryInterval == e.job.RetryInterval && j.Timeout == e.job.Timeout {
			continue
		}
		e.cancel()
		stopped = append(stopped, e)
		delete(s.jobs, name)
	}
	for _, e := range stopped {
		<-e.done
	}
	for _, j := range want {
		if _, ok := s.jobs[j.Name]; ok {
			continue
		}
		s.start(j)
	}
}

func (s *Scheduler) start(j Job) {
	ctx, cancel := context.WithCancel(context.Background())
	e := &entry{job: j, cancel: cancel, done: make(chan struct{}), trigger: make(chan struct{}, 1)}
	s.jobs[j.Name] = e
	go func() {
		defer close(e.done)
		s.loop(ctx, e)
	}()
}

// RunNow asks the named jobs to run at once, outside their schedule. The run
// happens on the job's own goroutine, so it never overlaps a scheduled run.
// Unknown names and jobs whose run is in flight are skipped; a name given
// twice counts once. It returns the names it queued, in input order, or nil.
// The stagger and the ticker phase are unchanged.
func (s *Scheduler) RunNow(names []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var queued []string
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		e, ok := s.jobs[name]
		if !ok || e.busy.Load() {
			continue
		}
		select {
		case e.trigger <- struct{}{}:
		default: // a trigger is already pending; it covers this request
		}
		queued = append(queued, name)
	}
	return queued
}

// Stop stops every job and waits for in-flight runs.
func (s *Scheduler) Stop() {
	s.Update(nil)
}

// Running returns the sorted names of scheduled jobs.
func (s *Scheduler) Running() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.jobs))
	for n := range s.jobs {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func (s *Scheduler) loop(ctx context.Context, e *entry) {
	j := e.job
	if j.Interval <= 0 {
		return
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(j.Name))
	delay := time.Duration(int64(h.Sum32()) % int64(j.Interval))

	timer := time.NewTimer(delay)
	defer timer.Stop()
	firstRun := true
	lastStatus := check.StatusUp
wait:
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			break wait
		case <-e.trigger:
			if st, ok := s.run(ctx, e); ok {
				lastStatus = st
			}
			if ctx.Err() != nil {
				return
			}
			// When the delay fired during the triggered run, the scheduled
			// first run is skipped, like a tick that fires during a run.
			select {
			case <-timer.C:
				firstRun = false
				break wait
			default:
			}
		}
	}

	curWait := j.Interval
	if !firstRun {
		curWait = j.nextInterval(lastStatus)
	}
	ticker := time.NewTicker(curWait)
	defer ticker.Stop()
	if firstRun {
		st, ok := s.run(ctx, e)
		if !ok {
			return
		}
		if nextWait := j.nextInterval(st); nextWait != curWait {
			curWait = nextWait
			ticker.Reset(curWait)
		}
	}
	for {
		// A tick that fired while the run was in progress is skipped. A
		// pending trigger is never drained here: one sent after busy cleared
		// must cause a new run.
		select {
		case <-ticker.C:
		default:
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-e.trigger:
		}
		st, ok := s.run(ctx, e)
		if !ok {
			return
		}
		if nextWait := j.nextInterval(st); nextWait != curWait {
			curWait = nextWait
			ticker.Reset(curWait)
		}
	}
}

func (s *Scheduler) run(ctx context.Context, e *entry) (check.Status, bool) {
	j := e.job
	e.busy.Store(true)
	defer e.busy.Store(false)
	// A pending trigger is satisfied by this run, whose check starts after it.
	select {
	case <-e.trigger:
	default:
	}
	select {
	case s.sem <- struct{}{}:
	case <-ctx.Done():
		return 0, false
	}
	defer func() { <-s.sem }()

	timeout := max(j.Interval, j.Timeout)
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res := safeRun(rctx, j.Checker)
	if ctx.Err() != nil {
		return 0, false // job was stopped; the result is not meaningful
	}
	if res.At.IsZero() {
		res.At = time.Now()
	}
	s.handle(j.Name, res)
	return res.Status, true
}

func safeRun(ctx context.Context, c check.Checker) (res check.Result) {
	defer func() {
		if p := recover(); p != nil {
			res = check.Result{Status: check.StatusDown, Message: fmt.Sprintf("internal error: %v", p)}
		}
	}()
	return c.Run(ctx)
}
