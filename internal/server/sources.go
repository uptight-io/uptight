package server

import (
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/hostsource"
	"uptight.io/uptight/internal/store"
)

// Host data sources (config key sources) feed cpu, memory, io and disk
// checks for hosts without the agent: a push source receives metrics on
// POST /ingest/v1/sources/{name}, a pull source (Pro: prometheus,
// influxdb) is polled by the leader. Their checks are owned by "source"
// in the checks table and are the engine's fourth check source, after the
// config, the agent Registry and the central (vulnerability) checks.
//
// The leader keeps, per check, when its metric was last reported. A
// metric not reported for the source's stale_after is unknown (a "no data"
// warning after fail_threshold); a host not reported for forget_after has
// its checks retired and their incidents resolved. A new leader loads the
// checks from the database and gives each a fresh stale_after.

const (
	sourceOwner = "source"
	// sourceCheckSource is the LiveCheck and CheckStatus Source of a data
	// source check.
	sourceCheckSource = "data_source"
	// maxSourceBody caps a push body after decompression.
	maxSourceBody = 8 << 20
	// sourceTimeout bounds the work behind one push.
	sourceTimeout = 60 * time.Second
	// pullTick is how often the leader looks for pull sources that are due.
	pullTick = 5 * time.Second
	// maxPullTimeout bounds one pull.
	maxPullTimeout = 30 * time.Second
	// maxSourceErrors is how many rejected hosts a push response lists.
	maxSourceErrors = 50

	reasonSourceForgot  = "host no longer reported by its data source"
	reasonSourceRemoved = "data source removed or changed in the config"
)

// sourceCheck is one live data source check.
type sourceCheck struct {
	Check    config.Check
	Settings config.Settings
	ID       int64
	// Source names the data source; Host, Kind (cpu, memory, io, disk)
	// and Target (the mount of a disk, else the kind) describe the check.
	Source, Host, Kind, Target string
}

// sourceCheckSet is the published set of live data source checks. It is
// immutable once published; a nil set is empty.
type sourceCheckSet struct{ m map[string]sourceCheck }

// Get returns the named check.
func (s *sourceCheckSet) Get(name string) (sourceCheck, bool) {
	if s == nil {
		return sourceCheck{}, false
	}
	c, ok := s.m[name]
	return c, ok
}

// Names returns the check names, sorted.
func (s *sourceCheckSet) Names() []string {
	if s == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(s.m))
}

// sourceSeen is the leader's memory of one data source check.
type sourceSeen struct {
	Source, Host, Kind, Target string
	// LastAt is the newest reported sample time, LastSeen when the host
	// was last reported at all (any metric), LastStale when an unknown
	// result was last sent for it.
	LastAt, LastSeen, LastStale time.Time
}

// SourceStatus is one data source in GET /api/v1/sources.
type SourceStatus struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Env  string `json:"env"`
	File string `json:"file"`
	// Running is false when this edition cannot run the source (a pull
	// source in the Community edition); NotRunning says why.
	Running    bool   `json:"running"`
	NotRunning string `json:"not_running,omitempty"`
	// LastDataAt is the last push or successful pull, LastError the error
	// of the last failed push or pull (cleared by a good one) and
	// LastErrorAt its time.
	LastDataAt  *time.Time `json:"last_data_at"`
	LastError   string     `json:"last_error"`
	LastErrorAt *time.Time `json:"last_error_at"`
	// Hosts and Checks count what the source feeds now; Conflicts are
	// check names another owner (an agent) already has, so the source's
	// data for them is dropped.
	Hosts     int      `json:"hosts"`
	Checks    int      `json:"checks"`
	Conflicts []string `json:"conflicts"`
	// Interval is a pull source's polling interval; StaleAfter and
	// ForgetAfter the effective timings, in seconds.
	IntervalS    int `json:"interval_s,omitempty"`
	StaleAfterS  int `json:"stale_after_s"`
	ForgetAfterS int `json:"forget_after_s"`
	// PushPath is a push source's ingest path.
	PushPath string `json:"push_path,omitempty"`
}

// SourceHost is one host of a source in GET /api/v1/sources/{name}.
type SourceHost struct {
	Host     string    `json:"host"`
	Checks   []string  `json:"checks"`
	LastSeen time.Time `json:"last_seen"`
	Stale    bool      `json:"stale"`
}

// sourceRun is a source's runtime record (guarded by sources.mu).
type sourceRun struct {
	lastData, lastErrAt, lastPull time.Time
	lastErr                       string
	pulling                       bool
	counters                      hostsource.IOCounters
}

// sourceState is the leader's data source state.
type sourceState struct {
	mu sync.Mutex
	// seen is every check the leader tracks, by name.
	seen map[string]*sourceSeen
	// conflicts are names another owner holds, by source; dropped until
	// the next config apply.
	conflicts map[string]map[string]bool
	runs      map[string]*sourceRun
	// loaded is set once the checks were read from the database this term.
	loaded bool
}

func (st *sourceState) run(name string) *sourceRun {
	if st.runs == nil {
		st.runs = map[string]*sourceRun{}
	}
	r, ok := st.runs[name]
	if !ok {
		r = &sourceRun{}
		st.runs[name] = r
	}
	return r
}

// sourceCheckDef is the check a measurement of src lives in.
func sourceCheckDef(src config.Source, m hostsource.Measurement) config.Check {
	tags := map[string]string{"host": m.Host, "source": src.Name}
	for k, v := range src.Tags {
		if _, builtin := tags[k]; !builtin {
			tags[k] = v
		}
	}
	return config.Check{Name: m.Check, Type: m.Type, Env: src.Env, Severity: src.CheckSeverity(), Tags: tags}
}

// sourceDefaults is the config defaults source checks resolve settings
// with: the live runtime's, else none.
func sourceDefaults(rt *Runtime) config.Defaults {
	if rt == nil || rt.Config == nil {
		return config.Defaults{}
	}
	return rt.Config.Defaults
}

// loadSourceChecks reads the live data source checks from the database at
// promotion. Each gets a fresh stale_after: the new leader has not heard
// from any source yet.
func (s *Server) loadSourceChecks(ctx context.Context) error {
	rows, err := s.st.OwnedChecks(ctx, sourceOwner)
	if err != nil {
		return err
	}
	now := time.Now()
	st := &s.sources
	st.mu.Lock()
	defer st.mu.Unlock()
	st.seen = map[string]*sourceSeen{}
	st.conflicts = map[string]map[string]bool{}
	set := &sourceCheckSet{m: map[string]sourceCheck{}}
	rt := s.runtime()
	for _, row := range rows {
		var c config.Check
		if err := json.Unmarshal(row.Spec, &c); err != nil {
			slog.Warn("skip unreadable data source check", "check", row.Name, "error", err)
			continue
		}
		c.Name = row.Name
		src, target := c.Tags["source"], c.Tags["target"]
		if target == "" {
			target = c.Type
		}
		st.seen[row.Name] = &sourceSeen{Source: src, Host: c.Tags["host"], Kind: c.Type, Target: target,
			LastAt: now, LastSeen: now}
		set.m[row.Name] = sourceCheck{Check: c, Settings: config.Effective(sourceDefaults(rt), c), ID: row.ID,
			Source: src, Host: c.Tags["host"], Kind: c.Type, Target: target}
	}
	st.loaded = true
	s.sourceChecks.Store(set)
	return nil
}

// syncSourcesLocked makes the database and the published set match
// st.seen under rt: entries whose source is gone, changed type or no
// longer accepts the host are dropped first. It resolves the incidents of
// retired checks. The caller holds st.mu.
func (s *Server) syncSourcesLocked(ctx context.Context, rt *Runtime, now time.Time) {
	st := &s.sources
	var rows []store.CheckRow
	defs := map[string]sourceCheck{}
	for name, sn := range st.seen {
		src, ok := rt.Sources[sn.Source]
		if !ok || !src.AcceptsHost(sn.Host) {
			delete(st.seen, name)
			continue
		}
		m := hostsource.Measurement{Check: name, Type: sn.Kind, Host: sn.Host, Target: sn.Target}
		c := sourceCheckDef(src, m)
		if sn.Kind == "disk" {
			c.Tags["target"] = sn.Target
		}
		spec, err := json.Marshal(c)
		if err != nil {
			slog.Error("data source check spec", "check", name, "error", err)
			continue
		}
		rows = append(rows, store.CheckRow{Name: name, Type: c.Type, Env: c.Env, Severity: c.Severity,
			Owner: sourceOwner, Spec: spec})
		defs[name] = sourceCheck{Check: c, Settings: config.Effective(rt.Config.Defaults, c),
			Source: sn.Source, Host: sn.Host, Kind: sn.Kind, Target: sn.Target}
	}
	var res store.SyncResult
	if err := withDB(ctx, func(ctx context.Context) error {
		var err error
		res, err = s.st.SyncOwnedChecks(ctx, sourceOwner, rows, now)
		return err
	}); err != nil {
		slog.Error("sync data source checks", "error", err)
		return
	}
	old := s.sourceChecks.Load()
	set := &sourceCheckSet{m: make(map[string]sourceCheck, len(res.IDs))}
	for name, def := range defs {
		id, ok := res.IDs[name]
		if !ok {
			continue
		}
		def.ID = id
		set.m[name] = def
	}
	for _, name := range res.Conflicts {
		if sn, ok := st.seen[name]; ok {
			if st.conflicts[sn.Source] == nil {
				st.conflicts[sn.Source] = map[string]bool{}
			}
			st.conflicts[sn.Source][name] = true
			slog.Warn("data source check name is taken; its data is ignored", "check", name, "source", sn.Source)
			delete(st.seen, name)
		}
	}
	s.sourceChecks.Store(set)
	if len(res.Retired) > 0 {
		bctx, flush := s.engine.WithResolveBatch(ctx, alert.QuietCauseSource, "", now)
		defer func() {
			if err := flush(); err != nil {
				slog.Error("flush quiet resolve notifications", "cause", alert.QuietCauseSource, "error", err)
			}
		}()
		for _, name := range res.Retired {
			reason := reasonSourceForgot
			var c *config.Check
			if sc, ok := old.Get(name); ok {
				c = &sc.Check
				if _, still := rt.Sources[sc.Source]; !still {
					reason = reasonSourceRemoved
				}
			}
			if err := s.engine.Resolve(bctx, name, reason, now, c); err != nil && !errors.Is(err, store.ErrNotLeader) {
				slog.Error("resolve data source check", "check", name, "error", err)
			}
		}
	}
}

// sourcesApplied brings the data source checks in line with a newly
// applied runtime: settings follow new defaults, and checks of removed or
// changed sources are retired. Conflicts are retried.
func (s *Server) sourcesApplied(ctx context.Context, rt *Runtime, old *Runtime, now time.Time) {
	st := &s.sources
	st.mu.Lock()
	defer st.mu.Unlock()
	if !st.loaded {
		return
	}
	st.conflicts = map[string]map[string]bool{}
	for name, sn := range st.seen {
		src, ok := rt.Sources[sn.Source]
		if !ok {
			delete(st.seen, name)
			continue
		}
		if old != nil {
			if prev, ok := old.Sources[sn.Source]; ok && prev.Type != src.Type {
				delete(st.seen, name) // a push source turned pull starts over
			}
		}
	}
	s.syncSourcesLocked(ctx, rt, now)
}

// errSourcesNotReady is ingest's error before the leader has loaded the
// data source checks (a promotion in progress).
var errSourcesNotReady = errors.New("not ready")

// ingest evaluates samples of src and feeds them to the engine; it returns
// how many checks were fed and the hosts it turned away.
func (s *Server) ingest(ctx context.Context, rt *Runtime, src config.Source, samples []hostsource.Sample, now time.Time) (int, []RejectedHost, error) {
	st := &s.sources
	var rejected []RejectedHost
	var feed []hostsource.Measurement
	st.mu.Lock()
	if !st.loaded {
		st.mu.Unlock()
		return 0, nil, errSourcesNotReady
	}
	hosts := map[string]bool{}
	for _, sn := range st.seen {
		if sn.Source == src.Name {
			hosts[sn.Host] = true
		}
	}
	dirty := false
	for _, smp := range samples {
		if p := hostsource.Problems(smp); len(p) > 0 {
			rejected = append(rejected, RejectedHost{Host: smp.Host, Problems: p})
			continue
		}
		host, _ := hostsource.HostName(smp.Host)
		if !src.AcceptsHost(host) {
			rejected = append(rejected, RejectedHost{Host: smp.Host, Problems: []string{"host does not match the source's hosts"}})
			continue
		}
		if !hosts[host] && len(hosts) >= config.MaxSourceHosts {
			rejected = append(rejected, RejectedHost{Host: smp.Host,
				Problems: []string{"the source already feeds the most hosts it may"}})
			continue
		}
		hosts[host] = true
		for _, m := range hostsource.Evaluate(src, rt.Config.Discovery, smp) {
			if st.conflicts[src.Name][m.Check] {
				continue
			}
			sn, ok := st.seen[m.Check]
			switch {
			case !ok:
				sn = &sourceSeen{Source: src.Name, Host: m.Host, Kind: m.Type, Target: m.Target}
				st.seen[m.Check] = sn
				dirty = true
			case sn.Source != src.Name:
				// Two sources report the same host: the first one keeps it.
				continue
			case !m.Result.At.After(sn.LastAt):
				sn.LastSeen = now
				continue // not newer than what the check already has
			}
			sn.LastAt, sn.LastSeen = m.Result.At, now
			feed = append(feed, m)
		}
	}
	run := st.run(src.Name)
	run.lastData = now
	if len(rejected) > 0 && len(feed) == 0 {
		run.lastErr, run.lastErrAt = rejected[0].Problems[0], now
	} else {
		run.lastErr = ""
	}
	if dirty {
		s.syncSourcesLocked(ctx, rt, now)
	}
	set := s.sourceChecks.Load()
	st.mu.Unlock()

	n := 0
	for _, m := range feed {
		if _, ok := set.Get(m.Check); !ok {
			continue // a conflict found by the sync
		}
		s.engine.HandleResult(ctx, m.Check, m.Result)
		n++
	}
	return n, rejected, nil
}

// RejectedHost is a host a push or pull did not take, and why.
type RejectedHost struct {
	Host     string   `json:"host"`
	Problems []string `json:"problems"`
}

// sweepSources sends unknown results for stale metrics and forgets hosts
// past forget_after. The sweep loop calls it on the leader.
func (s *Server) sweepSources(ctx context.Context, now time.Time) {
	rt := s.runtime()
	if rt == nil {
		return
	}
	st := &s.sources
	type stale struct {
		name string
		r    check.Result
	}
	var out []stale
	st.mu.Lock()
	if !st.loaded {
		st.mu.Unlock()
		return
	}
	set := s.sourceChecks.Load()
	dirty := false
	for name, sn := range st.seen {
		src, ok := rt.Sources[sn.Source]
		if !ok || now.Sub(sn.LastSeen) >= src.Forget() {
			delete(st.seen, name)
			dirty = true
			continue
		}
		every := time.Minute
		if sc, ok := set.Get(name); ok && sc.Settings.Interval > 0 {
			every = sc.Settings.Interval
		}
		if now.Sub(sn.LastAt) >= src.Stale() && now.Sub(sn.LastStale) >= every {
			sn.LastStale = now
			out = append(out, stale{name, hostsource.Stale(src, sn.LastAt, now)})
		}
	}
	if dirty {
		s.syncSourcesLocked(ctx, rt, now)
		set = s.sourceChecks.Load()
	}
	st.mu.Unlock()
	for _, o := range out {
		if _, ok := set.Get(o.name); ok {
			s.engine.HandleResult(ctx, o.name, o.r)
		}
	}
}

// pullerFor returns the puller of a pull source type, or why this server
// cannot run it.
func pullerFor(typ string) (hostsource.Puller, string) {
	p, ok := hostsource.PullerFor(typ)
	switch {
	case !ok:
		return nil, "a " + typ + " source needs the Uptight Pro build with a Team license"
	case !edition.Has(edition.PullSources):
		return nil, "a " + typ + " source needs an Uptight Team license"
	}
	return p, ""
}

// pullSourcesLoop polls the due pull sources while this node leads.
func (s *Server) pullSourcesLoop(ctx context.Context) {
	t := time.NewTicker(pullTick)
	defer t.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		rt := s.runtime()
		if rt == nil {
			continue
		}
		now := time.Now()
		for _, name := range slices.Sorted(maps.Keys(rt.Sources)) {
			src := rt.Sources[name]
			if !src.Pull() {
				continue
			}
			p, why := pullerFor(src.Type)
			if why != "" {
				continue
			}
			st := &s.sources
			st.mu.Lock()
			run := st.run(name)
			due := !run.pulling && st.loaded && now.Sub(run.lastPull) >= src.PollInterval()
			if due {
				run.pulling, run.lastPull = true, now
			}
			st.mu.Unlock()
			if !due {
				continue
			}
			wg.Go(func() { s.pullOne(ctx, rt, src, p) })
		}
	}
}

// pullOne runs one pull of src and ingests what it returns.
func (s *Server) pullOne(ctx context.Context, rt *Runtime, src config.Source, p hostsource.Puller) {
	defer func() {
		s.sources.mu.Lock()
		s.sources.run(src.Name).pulling = false
		s.sources.mu.Unlock()
	}()
	pctx, cancel := context.WithTimeout(ctx, min(src.PollInterval(), maxPullTimeout))
	defer cancel()
	now := time.Now()
	samples, err := p.Pull(pctx, s.client, src, now)
	if err != nil {
		msg := check.CleanText(rt.Scrubber.Scrub(err.Error()))
		slog.Warn("data source pull failed", "source", src.Name, "error", msg)
		s.sources.mu.Lock()
		run := s.sources.run(src.Name)
		run.lastErr, run.lastErrAt = msg, now
		s.sources.mu.Unlock()
		return
	}
	if _, rejected, _ := s.ingest(ctx, rt, src, samples, now); len(rejected) > 0 {
		slog.Debug("data source pull rejected hosts", "source", src.Name, "hosts", len(rejected))
	}
}

// sourceRoutes registers the read-only data source API.
func (s *Server) sourceRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/sources", s.handleSources)
	api.HandleFunc("GET /api/v1/sources/{name}", s.handleSource)
}

// sourceStatus is the status of src at now. The caller holds sources.mu.
func (s *Server) sourceStatusLocked(src config.Source, set *sourceCheckSet) SourceStatus {
	st := &s.sources
	v := SourceStatus{Name: src.Name, Type: src.Type, Env: src.Env, File: src.File, Running: true,
		StaleAfterS: int(src.Stale() / time.Second), ForgetAfterS: int(src.Forget() / time.Second),
		Conflicts: slices.Sorted(maps.Keys(st.conflicts[src.Name]))}
	if v.Conflicts == nil {
		v.Conflicts = []string{}
	}
	if src.Type == config.SourcePush {
		v.PushPath = "/ingest/v1/sources/" + src.Name
	} else {
		v.IntervalS = int(src.PollInterval() / time.Second)
		if _, why := pullerFor(src.Type); why != "" {
			v.Running, v.NotRunning = false, why
		}
	}
	if r, ok := st.runs[src.Name]; ok {
		if !r.lastData.IsZero() {
			at := r.lastData
			v.LastDataAt = &at
		}
		if r.lastErr != "" {
			at := r.lastErrAt
			v.LastError, v.LastErrorAt = r.lastErr, &at
		}
	}
	hosts := map[string]bool{}
	for _, name := range set.Names() {
		if sc, _ := set.Get(name); sc.Source == src.Name {
			v.Checks++
			hosts[sc.Host] = true
		}
	}
	v.Hosts = len(hosts)
	return v
}

func (s *Server) handleSources(w http.ResponseWriter, r *http.Request) {
	rt := s.runtime()
	out := []SourceStatus{}
	if rt != nil {
		s.sources.mu.Lock()
		set := s.sourceChecks.Load()
		for _, name := range slices.Sorted(maps.Keys(rt.Sources)) {
			out = append(out, s.sourceStatusLocked(rt.Sources[name], set))
		}
		s.sources.mu.Unlock()
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": out})
}

func (s *Server) handleSource(w http.ResponseWriter, r *http.Request) {
	rt := s.runtime()
	name := r.PathValue("name")
	var src config.Source
	ok := false
	if rt != nil {
		src, ok = rt.Sources[name]
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, errorBody("unknown source"))
		return
	}
	now := time.Now()
	s.sources.mu.Lock()
	set := s.sourceChecks.Load()
	v := s.sourceStatusLocked(src, set)
	byHost := map[string]*SourceHost{}
	for cname, sn := range s.sources.seen {
		if sn.Source != name {
			continue
		}
		h, ok := byHost[sn.Host]
		if !ok {
			h = &SourceHost{Host: sn.Host, Checks: []string{}}
			byHost[sn.Host] = h
		}
		h.Checks = append(h.Checks, cname)
		if sn.LastSeen.After(h.LastSeen) {
			h.LastSeen = sn.LastSeen
		}
		if now.Sub(sn.LastAt) >= src.Stale() {
			h.Stale = true
		}
	}
	s.sources.mu.Unlock()
	hosts := make([]SourceHost, 0, len(byHost))
	for _, h := range byHost {
		slices.Sort(h.Checks)
		hosts = append(hosts, *h)
	}
	slices.SortFunc(hosts, func(a, b SourceHost) int { return strings.Compare(a.Host, b.Host) })
	writeJSON(w, http.StatusOK, map[string]any{"source": v, "hosts": hosts})
}

// PushResponse is the answer to a push.
type PushResponse struct {
	// Checks is how many check results were taken.
	Checks   int            `json:"checks"`
	Rejected []RejectedHost `json:"rejected"`
}

// handleSourcePush is POST /ingest/v1/sources/{name}: a push source's
// metrics, authenticated with the source's token.
func (s *Server) handleSourcePush(w http.ResponseWriter, r *http.Request) {
	rt := s.runtime()
	name := r.PathValue("name")
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var src config.Source
	ok := false
	if rt != nil {
		src, ok = rt.Sources[name]
	}
	// An unknown source and a wrong token answer alike, so the API does
	// not tell which source names exist.
	if !ok || src.Type != config.SourcePush || src.Token == "" ||
		subtle.ConstantTimeCompare([]byte(token), []byte(src.Token)) != 1 {
		writeJSON(w, http.StatusUnauthorized, errorBody("unknown source or invalid token"))
		return
	}
	if _, leader := s.leaderFence(); !leader || !s.serving() {
		writeJSON(w, http.StatusServiceUnavailable, errorBody("not ready"))
		return
	}
	body, err := readSourceBody(w, r)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), sourceTimeout)
	defer cancel()
	now := time.Now()
	s.sources.mu.Lock()
	counters := &s.sources.run(name).counters
	samples, perr := hostsource.ParsePush(body, now, counters)
	if perr != nil {
		run := s.sources.run(name)
		run.lastErr, run.lastErrAt = perr.Error(), now
	}
	s.sources.mu.Unlock()
	if perr != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(perr.Error()))
		return
	}
	n, rejected, err := s.ingest(ctx, rt, src, samples, now)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, errorBody(err.Error()))
		return
	}
	if rejected == nil {
		rejected = []RejectedHost{}
	}
	if len(rejected) > maxSourceErrors {
		rejected = rejected[:maxSourceErrors]
	}
	code := http.StatusOK
	if n == 0 && len(rejected) > 0 {
		code = http.StatusBadRequest
	}
	writeJSON(w, code, PushResponse{Checks: n, Rejected: rejected})
}

// readSourceBody reads a push body, gunzipping it when Content-Encoding is
// gzip, up to maxSourceBody bytes. On failure it writes the response.
func readSourceBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	var body io.Reader = http.MaxBytesReader(w, r.Body, maxSourceBody)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody("malformed gzip body"))
			return nil, err
		}
		defer zr.Close()
		body = io.LimitReader(zr, maxSourceBody+1)
	}
	b, err := io.ReadAll(body)
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig) || len(b) > maxSourceBody:
		writeJSON(w, http.StatusRequestEntityTooLarge, errorBody("request body too large"))
		return nil, errors.New("too large")
	case err != nil:
		writeJSON(w, http.StatusBadRequest, errorBody("could not read the body"))
		return nil, err
	}
	return b, nil
}

// sourceHostKey is the server key and sourceHostID the server id of a host
// a data source reports.
func sourceHostKey(host string) string { return "host:" + host }
func sourceHostID(host string) string  { return "source-" + host }

// sourceServerHosts are the hosts the data sources report, as servers for
// the Servers page, sorted by host. A host is silent once every one of its
// metrics is past its source's stale_after.
func (s *Server) sourceServerHosts(now time.Time) []serverHost {
	rt := s.runtime()
	set := s.sourceChecks.Load()
	type acc struct {
		src      config.Source
		lastSeen time.Time
		fresh    bool
	}
	byHost := map[string]*acc{}
	s.sources.mu.Lock()
	for _, name := range set.Names() {
		sc, _ := set.Get(name)
		a, ok := byHost[sc.Host]
		if !ok {
			a = &acc{}
			if rt != nil {
				a.src = rt.Sources[sc.Source]
			}
			a.src.Name = sc.Source
			byHost[sc.Host] = a
		}
		if sn, ok := s.sources.seen[name]; ok {
			if sn.LastSeen.After(a.lastSeen) {
				a.lastSeen = sn.LastSeen
			}
			if now.Sub(sn.LastAt) < a.src.Stale() {
				a.fresh = true
			}
		}
	}
	s.sources.mu.Unlock()
	out := make([]serverHost, 0, len(byHost))
	for _, host := range slices.Sorted(maps.Keys(byHost)) {
		a := byHost[host]
		var seen *time.Time
		if !a.lastSeen.IsZero() {
			t := a.lastSeen
			seen = &t
		}
		out = append(out, serverHost{key: sourceHostKey(host), row: ServerRow{
			ID: sourceHostID(host), Source: a.src.Type + ":" + a.src.Name, DisplayHost: host, Hostname: host,
			LastSeenAt: seen, Silent: !a.fresh, Facts: map[string]string{},
			Tags: map[string]string{"host": host, "source": a.src.Name},
		}})
	}
	return out
}
