package agents

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

const (
	// maxResultAge drops results older than this: the agent buffer keeps 24h.
	maxResultAge = 25 * time.Hour
	// maxFuture is how far ahead of central a result may be before it is
	// clamped to central now.
	maxFuture = time.Minute
	// maxHostname is the longest hostname an agent may enroll or push with.
	maxHostname = 253

	// Push limits (validatePush) and ingest truncation.
	maxTags        = 96
	maxTagLen      = agentproto.MaxTagLen
	maxItems       = 2000
	maxIdentity    = 1024
	maxDisplay     = 256
	maxDescription = 1024
	maxResults     = 10000
	maxResultText  = 4 << 10 // result message and step body

	// ReasonRemoved is the resolve reason of an agent check that left its
	// agent's assignment.
	ReasonRemoved = "check removed from assignment"
	// heartbeatEvery is the default heartbeat check interval: an unchanged
	// heartbeat is stored at most this often.
	heartbeatEvery = 30 * time.Second

	reasonRetired = "agent retired"
	reasonRevoked = "agent revoked"
)

var (
	ErrBadToken        = errors.New("invalid enrollment token")
	ErrUnknownKey      = errors.New("unknown agent key")
	ErrRevoked         = errors.New("revoked")
	ErrRetired         = errors.New("retired")
	ErrAlreadyEnrolled = errors.New("agent already enrolled")
	ErrNotReady        = errors.New("not ready")
)

type remoteAddrKey struct{}

// WithRemoteAddr returns ctx carrying the agent's remote address, for logs.
func WithRemoteAddr(ctx context.Context, addr string) context.Context {
	return context.WithValue(ctx, remoteAddrKey{}, addr)
}

func remoteAddr(ctx context.Context) string {
	s, _ := ctx.Value(remoteAddrKey{}).(string)
	return s
}

// RequestError is a malformed agent request. Its message is safe to return
// to the agent.
type RequestError struct{ Msg string }

func (e *RequestError) Error() string { return e.Msg }

// Sink receives agent check results and retirements. *server.Engine
// satisfies it.
type Sink interface {
	// HandleResult and RecordHistory bound their database work by ctx's
	// deadline but ignore its cancellation.
	HandleResult(ctx context.Context, name string, r check.Result)
	RecordHistory(ctx context.Context, name string, r check.Result)
	Resolve(ctx context.Context, name, reason string, at time.Time, c *config.Check) error
}

// resolveBatcher is optionally implemented by Sink to coalesce multiple Resolve
// calls into one quiet summary per channel.
type resolveBatcher interface {
	WithResolveBatch(ctx context.Context, cause, target string, at time.Time) (context.Context, func() error)
}

func (m *Manager) withResolveBatch(ctx context.Context, cause, target string, at time.Time) (context.Context, func()) {
	if rb, ok := m.sink.(resolveBatcher); ok {
		bctx, flush := rb.WithResolveBatch(ctx, cause, target, at)
		return bctx, func() {
			if err := flush(); err != nil {
				slog.Error("flush quiet resolve notifications", "cause", cause, "error", err)
			}
		}
	}
	return ctx, func() {}
}

func agentHostFromEntries(entries map[string]CheckInfo) string {
	for name, ci := range entries {
		if h := ci.Check.Tags["host"]; h != "" {
			return h
		}
		if ci.Source == "heartbeat" {
			return strings.TrimSuffix(name, ":agent")
		}
	}
	return ""
}

// Store is the database the Manager uses. *store.Store satisfies it; tests
// wrap it to inject failures or count calls.
type Store interface {
	AgentCheckNames(ctx context.Context) ([]string, error)
	AgentCheckIDs(ctx context.Context) (map[string]store.AgentCheckRef, error)
	ListAgents(ctx context.Context) ([]store.Agent, error)
	ListAgentSummaries(ctx context.Context) ([]store.Agent, error)
	ListDecisions(ctx context.Context) ([]store.Decision, error)
	SyncAgentChecks(ctx context.Context, agentID string, rows []store.AgentCheckRow, at time.Time) (store.SyncResult, error)
	SetAssignmentVersion(ctx context.Context, id, version string) error
	EnrollAgent(ctx context.Context, a store.Agent) (store.Agent, error)
	AgentByKeyHash(ctx context.Context, hash string) (store.Agent, error)
	AgentByID(ctx context.Context, id string) (store.Agent, error)
	TouchAgent(ctx context.Context, id string, at time.Time, version, hostname string, tags map[string]string) error
	SetInventory(ctx context.Context, id string, items []agentproto.InventoryItem, hash string) error
	RevokeAgent(ctx context.Context, id string, at time.Time) error
	RetireAgent(ctx context.Context, id string, at time.Time) ([]string, error)
	ResetAgentKey(ctx context.Context, id string) error
	SetUpgradeReport(ctx context.Context, id string, u store.UpgradeState) error
	SetUpgradeRequest(ctx context.Context, id string, r store.UpgradeRequest) error
	SetAgentPackages(ctx context.Context, id string, r agentproto.PackageReport, hash string, at time.Time) error
	DeleteAgentPackages(ctx context.Context, id string) error
}

// StoredSpec is the spec JSON of every agent-owned checks row. Spec is nil
// for the heartbeat.
type StoredSpec struct {
	Source   string                `json:"source"`
	Kind     string                `json:"kind"`
	Identity string                `json:"identity"`
	Spec     *agentproto.CheckSpec `json:"spec"`
	// ItemTags is a discovered check's item tag layer (CheckDef.ItemTags),
	// stored so a missing item keeps its routing across a restart; absent
	// for every kind without an item tag hook, so their rows are unchanged.
	ItemTags map[string]string `json:"item_tags,omitempty"`
	// Image is a discovered container check's item image (CheckDef.Image),
	// stored so a missing container keeps matching image rules across a
	// restart; absent for every other kind.
	Image string `json:"image,omitempty"`
}

// Manager enrolls agents, ingests their pushes and keeps their checks (the
// Registry and the agent-owned checks rows) in line with the config.
//
// Lock order: a per-agent mutex, then upgradeMu, then regMu, then mu.
type Manager struct {
	st   Store
	cfg  func() *config.Config
	sc   config.AgentsConfig
	sink Sink
	now  func() time.Time

	reg   atomic.Pointer[Registry]
	ready atomic.Bool
	// regMu guards every read-modify-write of reg. It is held only for the
	// swap, never across a database or Sink call.
	regMu sync.Mutex

	mu      sync.Mutex // guards the fields below
	locks   map[string]*sync.Mutex
	owned   map[string]bool
	outputs map[string]Output
	skews   map[string]time.Duration
	dropped map[string]string               // agentID/what -> last dropped summary, see warnDropped
	beats   map[string]beat                 // last heartbeat fed to the sink, by agent id
	runNow  map[string]map[string]time.Time // queued Run now: agent id -> check name -> expiry; in memory only
	// ingested is the results ingested lately, by agent id: result -> when
	// it was ingested. A resent batch is recognised by it; in memory only, so
	// a batch resent across a restart or failover is ingested twice.
	ingested map[string]map[seenKey]time.Time
	loadedAt time.Time
	// seen is each agent's last push (or last_seen_at at Load), for
	// AgentSilent without a database read.
	seen map[string]time.Time
	// outGen increments whenever an agent's Output changes host, tags or
	// version: the probe table is rebuilt on the next read.
	outGen     uint64
	capLogged  map[string]int // run_from check -> matched count last logged over the cap
	manyLogged map[string]int // agent id -> probe count last logged over manyProbes
	// decs caches every discovery decision while decsValid; decsGen counts
	// invalidations, so a read that raced one is never cached (decisions).
	decs      []Decision
	decsValid bool
	decsGen   uint64
	// missing is, by agent id, when each missing item of a kind with a
	// retire policy was first computed missing: the Why.MissingSince of the
	// agent's last accepted Output. In memory only, so after a restart or a
	// failover an item's grace starts again.
	missing map[string]map[string]time.Time
	// hostStored is the agents whose inventory this process stored, and
	// hostAskedAt when it last asked for one because the agent supports
	// host checks but the stored inventory lost its host items (askHost);
	// in memory only.
	hostStored  map[string]bool
	hostAskedAt map[string]time.Time
	// pkgHook is called with an agent's id after Push changed its stored
	// package report (SetPackagesHook); nil means none.
	pkgHook func(agentID string)

	// ptable caches the probe table (see probeTable).
	ptable atomic.Pointer[probeTable]

	// upgradeMu serialises the agent upgrade decisions (upgradeOrder,
	// RequestUpgrade) and guards the fleet snapshot they plan on, so
	// concurrent pushes never exceed a ring's max_parallel.
	upgradeMu     sync.Mutex
	upgradeSnap   []store.Agent // summaries; nil until first read
	upgradeSnapAt time.Time
	upgradeErrAt  time.Time // last snapshot error logged
	// centralVersion is central's own build version (SetCentralVersion).
	centralVersion atomic.Pointer[string]
	// rem is the remediation reports last recorded (remediation.go).
	rem remediationState
	// builtins is each agent's last pushed BuiltinCounts (builtincounts.go).
	builtins builtinCounts
}

// seenKey identifies one agent result: its check and the time on the agent's
// own clock, which is the same in every resend (the corrected time is not:
// the skew estimate changes from push to push).
type seenKey struct {
	check string
	at    int64
}

// seenFor is how long an ingested result is remembered. An agent resends
// within its request timeout (45s) plus its longest backoff (15s).
const seenFor = 5 * time.Minute

// beat is the last heartbeat fed to the sink for one agent.
type beat struct {
	name   string
	status check.Status
	at     time.Time
}

// NewManager returns a Manager. cfg returns the raw config of the live
// runtime (nil while none is live). Zero durations in sc get their defaults.
func NewManager(st Store, cfg func() *config.Config, sc config.AgentsConfig, sink Sink, now func() time.Time) *Manager {
	if sc.PushInterval.Duration <= 0 {
		sc.PushInterval.Duration = 15 * time.Second
	}
	if sc.SilentAfter.Duration <= 0 {
		sc.SilentAfter.Duration = 45 * time.Second
	}
	if sc.LateResultAge.Duration <= 0 {
		sc.LateResultAge.Duration = 5 * time.Minute
	}
	return &Manager{
		st: st, cfg: cfg, sc: sc, sink: sink, now: now,
		locks:    map[string]*sync.Mutex{},
		owned:    map[string]bool{},
		outputs:  map[string]Output{},
		skews:    map[string]time.Duration{},
		dropped:  map[string]string{},
		beats:    map[string]beat{},
		runNow:   map[string]map[string]time.Time{},
		seen:     map[string]time.Time{},
		ingested: map[string]map[seenKey]time.Time{},
		missing:  map[string]map[string]time.Time{},

		capLogged:   map[string]int{},
		manyLogged:  map[string]int{},
		hostStored:  map[string]bool{},
		hostAskedAt: map[string]time.Time{},
	}
}

// Registry returns the live agent checks.
func (m *Manager) Registry() *Registry { return m.reg.Load() }

// Ready reports whether Load has succeeded.
func (m *Manager) Ready() bool { return m.ready.Load() }

// Owns reports whether name is a live agent check or any agent-owned row,
// retired ones included.
func (m *Manager) Owns(name string) bool {
	if _, ok := m.Registry().Get(name); ok {
		return true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.owned[name]
}

// ClockSkew returns central now minus the agent's clock at its last push.
func (m *Manager) ClockSkew(id string) time.Duration {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.skews[id]
}

// Outputs returns a copy of the last computed Output of every agent, by id.
// The Outputs themselves are shared and must not be modified.
func (m *Manager) Outputs() map[string]Output {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.outputs)
}

// Output returns the last computed Output of one agent. It is shared and
// must not be modified.
func (m *Manager) Output(id string) (Output, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out, ok := m.outputs[id]
	return out, ok
}

func (m *Manager) loadTime() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loadedAt
}

// silent reports whether a is silent at now: an agent is silent when
// now - max(last_seen_at, loadedAt) > SilentAfter.
func (m *Manager) silent(a store.Agent, now, loadedAt time.Time) bool {
	since := loadedAt
	if a.LastSeenAt != nil && a.LastSeenAt.After(since) {
		since = *a.LastSeenAt
	}
	return now.Sub(since) > m.sc.SilentAfter.Duration
}

// AgentStatus is an agent summary (no inventory) and whether it is silent.
type AgentStatus struct {
	store.Agent
	Silent bool
}

// Agents returns every non-retired agent's summary, sorted by display host,
// with its silence, from one summary query.
func (m *Manager) Agents(ctx context.Context) ([]AgentStatus, error) {
	list, err := m.st.ListAgentSummaries(ctx)
	if err != nil {
		return nil, fmt.Errorf("list agents: %w", err)
	}
	now, loadedAt := m.now(), m.loadTime()
	out := make([]AgentStatus, len(list))
	for i, a := range list {
		out[i] = AgentStatus{Agent: a, Silent: m.silent(a, now, loadedAt)}
	}
	return out, nil
}

// SilentAgents maps the id of every non-retired agent to whether it is
// silent.
func (m *Manager) SilentAgents(ctx context.Context) (map[string]bool, error) {
	list, err := m.Agents(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(list))
	for _, a := range list {
		out[a.ID] = a.Silent
	}
	return out, nil
}

func (m *Manager) lockFor(id string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.locks[id]
	if !ok {
		l = &sync.Mutex{}
		m.locks[id] = l
	}
	return l
}

func (m *Manager) setOutput(id string, out Output) {
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.outputs[id]
	if !ok || outputChanged(old, out) {
		m.outGen++
	}
	if len(out.Gated) > 0 && !maps.Equal(old.Gated, out.Gated) {
		// Once per change: the gated checks and items are simply absent,
		// so say why.
		var needs []string
		for _, k := range slices.Sorted(maps.Keys(out.Gated)) {
			needs = append(needs, k+" ≥ "+out.Gated[k])
		}
		slog.Warn("agent too old for some kinds: their checks are not assigned until it is upgraded",
			"agent", id, "version", out.Version, "needs", strings.Join(needs, ", "))
	}
	m.outputs[id] = out
	var since map[string]time.Time
	for key, why := range out.Why {
		if why.Missing && !why.MissingSince.IsZero() {
			if since == nil {
				since = map[string]time.Time{}
			}
			since[key] = why.MissingSince
		}
	}
	if since == nil {
		delete(m.missing, id)
	} else {
		m.missing[id] = since
	}
}

// missingSince returns agent id's missing-since times (see Manager.missing).
// The map is shared: never modified.
func (m *Manager) missingSince(id string) map[string]time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.missing[id]
}

// setEntries replaces agent id's Registry entries.
func (m *Manager) setEntries(id string, entries map[string]CheckInfo) {
	m.regMu.Lock()
	defer m.regMu.Unlock()
	m.reg.Store(m.reg.Load().WithAgent(id, entries))
}

// agentEntries returns a copy of agent id's entries of r: an O(agent) lookup.
func agentEntries(r *Registry, id string) map[string]CheckInfo {
	out := maps.Clone(r.agent(id))
	if out == nil {
		out = map[string]CheckInfo{}
	}
	return out
}

// previous maps "kind|identity" to the name of every discovered entry.
func previous(entries map[string]CheckInfo) map[string]string {
	prev := map[string]string{}
	for name, ci := range entries {
		if ci.Source == "discovered" {
			prev[ci.Kind+"|"+ci.Identity] = name
		}
	}
	return prev
}

// prevChecks maps "kind|identity" to what Compute carries over from every
// discovered entry: its item tags and spec.
func prevChecks(entries map[string]CheckInfo) map[string]PrevCheck {
	prev := map[string]PrevCheck{}
	for name, ci := range entries {
		if ci.Source == "discovered" {
			prev[ci.Kind+"|"+ci.Identity] = PrevCheck{Name: name, ItemTags: ci.ItemTags, Spec: ci.Spec, Image: ci.Image}
		}
	}
	return prev
}

func checksOf(entries map[string]CheckInfo) map[string]config.Check {
	out := make(map[string]config.Check, len(entries))
	for name, ci := range entries {
		out[name] = ci.Check
	}
	return out
}

// sameEntries reports whether entries already describe out's checks.
func sameEntries(entries map[string]CheckInfo, out Output) bool {
	if len(entries) != len(out.Checks) {
		return false
	}
	for _, d := range out.Checks {
		ci, ok := entries[d.Name]
		if !ok || ci.Source != d.Source || ci.Kind != d.Kind || ci.Identity != d.Identity ||
			ci.Settings != d.Settings || !reflect.DeepEqual(ci.Check, d.Check) || !maps.Equal(ci.ItemTags, d.ItemTags) ||
			ci.Image != d.Image {
			return false
		}
	}
	return true
}

// isAWSTag reports whether a reported tag key comes from AWS metadata.
func isAWSTag(k string) bool {
	switch k {
	case "cloud", "region", "instance_id":
		return true
	}
	return strings.HasPrefix(k, "ec2.")
}

func keyHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func validAgentID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// tokenTags returns the tags of the enrollment token named name.
func (m *Manager) tokenTags(name string) map[string]string {
	for _, t := range m.sc.EnrollmentTokens {
		if t.Name == name {
			return t.Tags
		}
	}
	return nil
}

// BaseTags returns a's effective tags without tag_rules, with Compute's
// precedence: the reported facts (isReportedFact), then the token tags, then
// the other reported tags, then host and agent. The admin API shows them for
// an agent that has no computed Output yet.
func (m *Manager) BaseTags(a store.Agent) map[string]string {
	tags := map[string]string{}
	for k, v := range a.ReportedTags {
		if isReportedFact(a.Version, k) {
			tags[k] = v
		}
	}
	maps.Copy(tags, m.tokenTags(a.TokenName))
	for k, v := range a.ReportedTags {
		if !isReportedFact(a.Version, k) {
			tags[k] = v
		}
	}
	tags["host"], tags["agent"] = a.DisplayHost, a.ID
	return tags
}

// factsSince is the first uptight-agent release that reports host facts
// (agentproto.FactKeys). It must equal the release VERSION this feature ships
// in (0.3.6); 0.3.5 and older report no facts.
const factsSince = "0.3.6"

// reportsFacts reports whether an agent of version reports host facts, so
// central ranks its fact-named reported tags as facts. An older agent's
// reported tags are all agent.yaml tags, even ones named os or arch, so it
// computes exactly the tags it did before facts existed. A version that does
// not start with a number (a "dev" build, or none) counts as current.
func reportsFacts(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	since, _ := parseVersion(factsSince)
	return slices.Compare(v[:], since[:]) >= 0
}

// ipFactsSince is the first uptight-agent release that reports ip, ips,
// ec2.local_ipv4 and ec2.public_ipv4. It must equal the release VERSION
// this feature ships in (0.7.4).
const ipFactsSince = "0.7.4"

// factKeySince maps the fact keys added after factsSince to the release
// that added them.
var factKeySince = map[string]string{"ip": ipFactsSince, "ips": ipFactsSince,
	"ec2.local_ipv4": ipFactsSince, "ec2.public_ipv4": ipFactsSince}

// isReportedFact reports whether central ranks the reported tag key of an
// agent of version as a host fact: key is one of agentproto.FactKeys, the
// agent reports facts (reportsFacts), and it is at least the release that
// added key. A version that does not start with a number counts as current.
// An older agent's tag of that name is an agent.yaml (or AWS) tag, so it
// keeps the precedence it had before the key became a fact.
func isReportedFact(version, key string) bool {
	if !agentproto.IsFactKey(key) || !reportsFacts(version) {
		return false
	}
	since, ok := factKeySince[key]
	if !ok {
		return true
	}
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	added, _ := parseVersion(since)
	return slices.Compare(v[:], added[:]) >= 0
}

// parseVersion reads the leading MAJOR[.MINOR[.PATCH]] of version, with an
// optional "v" prefix; missing parts are 0 and anything after them (a
// "-rc1" suffix) is ignored.
func parseVersion(version string) ([3]int, bool) {
	var v [3]int
	s := strings.TrimPrefix(version, "v")
	for i := range v {
		n := 0
		for n < len(s) && s[n] >= '0' && s[n] <= '9' {
			n++
		}
		if n == 0 || n > 9 {
			return v, i > 0
		}
		v[i], _ = strconv.Atoi(s[:n])
		s = s[n:]
		if !strings.HasPrefix(s, ".") {
			return v, true
		}
		s = s[1:]
	}
	return v, true
}

// decisions returns every discovery decision. They are read once and cached
// until InvalidateDecisions: a push no longer reads them. The slice is
// shared: never modified.
func (m *Manager) decisions(ctx context.Context) ([]Decision, error) {
	m.mu.Lock()
	if m.decsValid {
		ds := m.decs
		m.mu.Unlock()
		return ds, nil
	}
	gen := m.decsGen
	m.mu.Unlock()
	ds, err := m.st.ListDecisions(ctx)
	if err != nil {
		return nil, fmt.Errorf("list decisions: %w", err)
	}
	out := make([]Decision, len(ds))
	for i, d := range ds {
		out[i] = Decision{ID: d.ID, AgentID: d.AgentID, Kind: d.Kind, Identity: d.Identity, Action: d.Action,
			CreatedBy: d.CreatedBy, CreatedAt: d.CreatedAt}
	}
	m.mu.Lock()
	// An invalidation since the read began may describe a write the read
	// missed: use the result once, but never cache it.
	if m.decsGen == gen {
		m.decs, m.decsValid = out, true
	}
	m.mu.Unlock()
	return out, nil
}

// InvalidateDecisions drops the cached discovery decisions, so the next
// compute reads them again. It must be called after every committed change
// to the decisions; RecomputeAll and Load call it, and the server calls
// RecomputeAll after every decision change and config apply. Only the
// leader serves agents, and a promotion runs Load, so a decision changed on
// another node is never served from a stale cache.
func (m *Manager) InvalidateDecisions() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decsGen++
	m.decs, m.decsValid = nil, false
}

func splitReportedTags(version string, reported map[string]string) (facts, aws, static map[string]string) {
	facts, aws, static = map[string]string{}, map[string]string{}, map[string]string{}
	for k, v := range reported {
		switch {
		case isReportedFact(version, k):
			facts[k] = v
		case isAWSTag(k):
			aws[k] = v
		default:
			static[k] = v
		}
	}
	return facts, aws, static
}

// AgentTags returns agentID's effective tags from memory when live, else
// recomputed from the stored agent record (retired agents included).
func (m *Manager) AgentTags(ctx context.Context, agentID string) map[string]string {
	if agentID == "" {
		return nil
	}
	if out, ok := m.Output(agentID); ok {
		return maps.Clone(out.Tags)
	}
	a, err := m.st.AgentByID(ctx, agentID)
	if err != nil {
		return nil
	}
	facts, aws, static := splitReportedTags(a.Version, a.ReportedTags)
	return computeTags(m.cfg(), AgentInput{
		ID: a.ID, DisplayHost: a.DisplayHost, Facts: facts,
		TokenTags: m.tokenTags(a.TokenName), AWSTags: aws, StaticTags: static, Inventory: a.Inventory,
	})
}

// compute runs Compute for a with the given previous checks of a (its
// Registry entries, or at Load the ones its stored rows describe).
func (m *Manager) compute(cfg *config.Config, a store.Agent, decisions []Decision, prev map[string]CheckInfo) Output {
	facts, aws, static := splitReportedTags(a.Version, a.ReportedTags)
	out := Compute(cfg, AgentInput{
		ID: a.ID, DisplayHost: a.DisplayHost, Facts: facts, TokenTags: m.tokenTags(a.TokenName),
		AWSTags: aws, StaticTags: static, Inventory: a.Inventory, Previous: previous(prev),
		PrevChecks: prevChecks(prev), MissingSince: m.missingSince(a.ID), Now: m.now(), Version: a.Version,
	}, decisions)
	// The registry Settings (cert hold, check page) carry the warn days the
	// agent really applies; the Spec keeps central's value.
	for i := range out.Checks {
		d := &out.Checks[i]
		if d.Spec.CertWarnDays > 0 {
			d.Settings.CertWarnDays = agentCertWarnDays(a.Version, d.Spec.CertWarnDays)
		}
	}
	// Checks of a kind go only to agents that run it (cpu, memory and io
	// since 0.6.0, containers since kinds.ContainersSince); an older
	// agent's (an agent check of such a kind, or a downgraded agent's kept
	// items) are retired instead of left silent.
	out = gateKinds(a.Version, out)
	out.Version = a.Version
	// Probe specs (run_from checks this agent is a location of) go only to
	// agents that run them.
	if probes := m.probeTable(cfg).byAgent[a.ID]; len(probes) > 0 && supportsProbes(a.Version) {
		out.Assignment.Checks = append(out.Assignment.Checks, probes...)
		out.Probes = probeNames(probes)
		out.Assignment.Version = out.Assignment.ComputeVersion()
	}
	return out
}

// certWarnDaysSince is the first uptight-agent release that applies
// CheckSpec.CertWarnDays. It must equal the release VERSION (0.4.3).
const certWarnDaysSince = "0.4.3"

// legacyAgentCertWarnDays is what agents <= 0.4.2 apply to agent http and
// health-URL checks. It is not a default: no checker reads it.
const legacyAgentCertWarnDays = 21

// appliesCertWarnDays reports whether an agent of version applies
// CheckSpec.CertWarnDays. A version that does not start with a number
// ("dev", or none) counts as current.
func appliesCertWarnDays(version string) bool {
	v, ok := parseVersion(version)
	if !ok {
		return true
	}
	since, _ := parseVersion(certWarnDaysSince)
	return slices.Compare(v[:], since[:]) >= 0
}

// agentCertWarnDays is the warn days an agent of version applies to a spec
// carrying specDays: specDays for current agents, 21 for older ones, 0 (not
// applicable) when specDays is 0.
func agentCertWarnDays(version string, specDays int) int {
	switch {
	case specDays <= 0:
		return 0
	case appliesCertWarnDays(version):
		return specDays
	default:
		return legacyAgentCertWarnDays
	}
}

// sync stores out's checks for agent a, resolves the checks it retired
// (described by old) and records the assignment version. It returns the
// agent's new Registry entries whenever the checks were stored, even with an
// error from a later step.
func (m *Manager) sync(ctx context.Context, a store.Agent, out Output, old map[string]config.Check) (map[string]CheckInfo, error) {
	rows := make([]store.AgentCheckRow, 0, len(out.Checks))
	for _, d := range out.Checks {
		ss := StoredSpec{Source: d.Source, Kind: d.Kind, Identity: d.Identity, ItemTags: d.ItemTags, Image: d.Image}
		if d.Source != "heartbeat" {
			spec := d.Spec
			ss.Spec = &spec
		}
		b, err := json.Marshal(ss)
		if err != nil {
			return nil, fmt.Errorf("encode spec of %s: %w", d.Name, err)
		}
		rows = append(rows, store.AgentCheckRow{Name: d.Name, Type: d.Check.Type, Env: d.Check.Env,
			Severity: d.Check.Severity, Spec: b})
	}
	now := m.now()
	res, err := m.st.SyncAgentChecks(ctx, a.ID, rows, now)
	if err != nil {
		return nil, fmt.Errorf("sync checks: %w", err)
	}

	entries := make(map[string]CheckInfo, len(out.Checks))
	m.mu.Lock()
	for _, d := range out.Checks {
		ci := CheckInfo{Check: d.Check, Settings: d.Settings, ID: res.IDs[d.Name], AgentID: a.ID,
			Source: d.Source, Kind: d.Kind, Identity: d.Identity, ItemTags: d.ItemTags, Image: d.Image}
		if d.Source != "heartbeat" {
			spec := d.Spec
			ci.Spec = &spec
		}
		entries[d.Name] = ci
		m.owned[d.Name] = true
	}
	m.mu.Unlock()

	if len(res.Retired) > 0 {
		func() {
			rctx, flush := m.withResolveBatch(ctx, alert.QuietCauseRemoved, a.DisplayHost, now)
			defer flush()
			for _, name := range res.Retired {
				var c *config.Check
				if oc, ok := old[name]; ok {
					c = &oc
				}
				reason := ReasonRemoved
				if r, ok := out.Expired[name]; ok {
					reason = r // retired by its kind's missing-item policy
				}
				if err := m.sink.Resolve(rctx, name, reason, now, c); err != nil {
					slog.Error("resolve removed agent check", "agent", a.ID, "check", name, "error", err)
				}
			}
		}()
	}
	if out.Assignment.Version != a.AssignmentVersion {
		if err := m.st.SetAssignmentVersion(ctx, a.ID, out.Assignment.Version); err != nil {
			return entries, fmt.Errorf("set assignment version: %w", err)
		}
	}
	return entries, nil
}

// Load computes every agent's checks from the stored inventory and fills the
// Registry. Enroll and Push return ErrNotReady until it succeeds. Only a
// store-level failure is an error: an agent whose checks cannot be synced is
// logged and keeps its stored checks.
func (m *Manager) Load(ctx context.Context) error {
	cfg := m.cfg()
	if cfg == nil {
		return errors.New("no live config")
	}
	now := m.now()
	names, err := m.st.AgentCheckNames(ctx)
	if err != nil {
		return fmt.Errorf("agent check names: %w", err)
	}
	list, err := m.st.ListAgents(ctx)
	if err != nil {
		return fmt.Errorf("list agents: %w", err)
	}
	refs, err := m.st.AgentCheckIDs(ctx)
	if err != nil {
		return fmt.Errorf("agent checks: %w", err)
	}
	// A promotion reloads: whatever this node cached in an earlier term is
	// stale.
	m.InvalidateDecisions()
	decisions, err := m.decisions(ctx)
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.loadedAt = now
	clear(m.missing)
	for _, n := range names {
		m.owned[n] = true
	}
	for _, a := range list {
		if a.LastSeenAt != nil {
			m.seen[a.ID] = *a.LastSeenAt
		}
	}
	m.mu.Unlock()

	prevs := map[string]map[string]CheckInfo{}
	olds := map[string]map[string]config.Check{}
	specs := make(map[string]StoredSpec, len(refs))
	for name, ref := range refs {
		var ss StoredSpec
		if err := json.Unmarshal(ref.Spec, &ss); err != nil {
			return fmt.Errorf("check %s: decode spec: %w", name, err)
		}
		specs[name] = ss
		if olds[ref.AgentID] == nil {
			prevs[ref.AgentID], olds[ref.AgentID] = map[string]CheckInfo{}, map[string]config.Check{}
		}
		olds[ref.AgentID][name] = config.Check{Name: name, Type: ref.Type, Env: ref.Env, Severity: ref.Severity}
		if ss.Source == "discovered" {
			prevs[ref.AgentID][name] = CheckInfo{Source: ss.Source, Kind: ss.Kind, Identity: ss.Identity,
				ItemTags: ss.ItemTags, Spec: ss.Spec, Image: ss.Image}
		}
	}

	all := map[string]CheckInfo{}
	for _, a := range list {
		if a.RevokedAt != nil {
			continue // a revoked agent has no live checks
		}
		entries, err := m.loadAgent(ctx, cfg, a, decisions, prevs[a.ID], olds[a.ID])
		if err != nil {
			// One agent's failure must not stop central: keep serving its
			// stored checks until a later push or recompute succeeds.
			slog.Error("load agent", "agent", a.ID, "error", err)
			entries = storedEntries(cfg, a.ID, refs, specs, olds[a.ID], a.Version)
		}
		maps.Copy(all, entries)
	}
	m.regMu.Lock()
	m.reg.Store(NewRegistry(all))
	m.regMu.Unlock()
	// The probe table needs every agent's Output and Registry entries, so
	// the agents that are probe locations are computed again before ready:
	// their stored assignment version then already includes the probes.
	for id := range m.probeTable(cfg).byAgent {
		if err := m.recomputeAgent(ctx, id); err != nil {
			slog.Error("load agent probes", "agent", id, "error", err)
		}
	}
	m.ready.Store(true)
	return nil
}

// storedEntries builds agent id's Registry entries from its stored checks
// rows, for when its checks cannot be recomputed. old has no tags, so the
// certificate warn days come from the stored spec (what the agent was sent),
// adjusted for the agent's version, when it carries them, and max_ms is the
// stored spec's applied value (appliedMaxMS), 0 without a stored spec.
func storedEntries(cfg *config.Config, id string, refs map[string]store.AgentCheckRef, specs map[string]StoredSpec,
	old map[string]config.Check, version string) map[string]CheckInfo {
	out := map[string]CheckInfo{}
	for name, ref := range refs {
		if ref.AgentID != id {
			continue
		}
		c, ss := old[name], specs[name]
		set := config.Effective(cfg.Defaults, c)
		if ss.Spec != nil && ss.Spec.CertWarnDays > 0 {
			set.CertWarnDays = agentCertWarnDays(version, ss.Spec.CertWarnDays)
		}
		set.MaxMS = 0
		if ss.Spec != nil {
			set.MaxMS = appliedMaxMS(*ss.Spec)
		}
		out[name] = CheckInfo{Check: c, Settings: set, ID: ref.ID, AgentID: id,
			Source: ss.Source, Kind: ss.Kind, Identity: ss.Identity, ItemTags: ss.ItemTags, Spec: ss.Spec,
			Image: ss.Image}
	}
	return out
}

func (m *Manager) loadAgent(ctx context.Context, cfg *config.Config, a store.Agent, decisions []Decision,
	prev map[string]CheckInfo, old map[string]config.Check) (map[string]CheckInfo, error) {
	l := m.lockFor(a.ID)
	l.Lock()
	defer l.Unlock()
	out := m.compute(cfg, a, decisions, prev)
	entries, err := m.sync(ctx, a, out, old)
	if err != nil {
		return nil, err
	}
	m.setOutput(a.ID, out)
	return entries, nil
}

// RecomputeAll recomputes every agent's checks against the live config and
// decisions. Per-agent errors are logged and joined.
//
// It is what follows a decision change or a config apply, so it first drops
// the cached decisions (InvalidateDecisions).
func (m *Manager) RecomputeAll(ctx context.Context) error {
	m.InvalidateDecisions()
	if !m.Ready() {
		return ErrNotReady
	}
	if m.cfg() == nil {
		return errors.New("no live config")
	}
	list, err := m.st.ListAgentSummaries(ctx)
	if err != nil {
		return fmt.Errorf("list agents: %w", err)
	}
	var errs []error
	for _, a := range list {
		if err := m.recomputeAgent(ctx, a.ID); err != nil {
			slog.Error("recompute agent", "agent", a.ID, "error", err)
			errs = append(errs, fmt.Errorf("agent %s: %w", a.ID, err))
		}
	}
	return errors.Join(errs...)
}

// recomputeAgent recomputes one agent's checks. The agent, the config and the
// decisions are read under the agent lock, so a push or a later config that
// finished meanwhile is never overwritten with older state. Unchanged checks
// are not synced again.
func (m *Manager) recomputeAgent(ctx context.Context, id string) error {
	l := m.lockFor(id)
	l.Lock()
	defer l.Unlock()
	cfg := m.cfg()
	if cfg == nil {
		return errors.New("no live config")
	}
	decisions, err := m.decisions(ctx)
	if err != nil {
		return err
	}
	a, err := m.st.AgentByID(ctx, id)
	if err != nil {
		return err
	}
	if a.RetiredAt != nil || a.RevokedAt != nil {
		return nil // no live checks
	}
	cur := agentEntries(m.Registry(), id)
	prevOut, hadOut := m.Output(id)
	wasCand := hadOut && len(cur) > 0
	out := m.compute(cfg, a, decisions, cur)
	cur, err = m.commitRecompute(ctx, a, out, cur)
	if err == nil && probeCandidacyChanged(cfg, wasCand, prevOut, out, cur) {
		// See Push: the probe table now sees the agent's new Output.
		a.AssignmentVersion = out.Assignment.Version
		out = m.compute(cfg, a, decisions, cur)
		_, err = m.commitRecompute(ctx, a, out, cur)
	}
	return err
}

// commitRecompute is recomputeAgent's sync of out for agent a: unchanged
// checks are not synced again, and out is stored as a's Output whenever its
// checks are. It returns a's Registry entries afterwards.
func (m *Manager) commitRecompute(ctx context.Context, a store.Agent, out Output,
	cur map[string]CheckInfo) (map[string]CheckInfo, error) {
	if sameEntries(cur, out) && out.Assignment.Version == a.AssignmentVersion {
		m.setOutput(a.ID, out)
		return cur, nil
	}
	entries, err := m.sync(ctx, a, out, checksOf(cur))
	if entries != nil {
		m.setEntries(a.ID, entries)
		m.setOutput(a.ID, out)
		cur = entries
	}
	return cur, err
}

// Enroll registers an agent and returns its key, once.
func (m *Manager) Enroll(ctx context.Context, req agentproto.EnrollRequest) (agentproto.EnrollResponse, error) {
	if !m.Ready() {
		return agentproto.EnrollResponse{}, ErrNotReady
	}
	var token *config.EnrollmentToken
	for i := range m.sc.EnrollmentTokens {
		t := &m.sc.EnrollmentTokens[i]
		if t.Token != "" && subtle.ConstantTimeCompare([]byte(req.Token), []byte(t.Token)) == 1 && token == nil {
			token = t
		}
	}
	if token == nil {
		return agentproto.EnrollResponse{}, ErrBadToken
	}
	if !validAgentID(req.AgentID) {
		return agentproto.EnrollResponse{}, &RequestError{Msg: "invalid agent_id"}
	}
	if !validHostname(req.Hostname) {
		return agentproto.EnrollResponse{}, &RequestError{Msg: "invalid hostname"}
	}

	var raw [32]byte
	_, _ = rand.Read(raw[:]) // never fails
	key := hex.EncodeToString(raw[:])
	a, err := m.st.EnrollAgent(ctx, store.Agent{
		ID: req.AgentID, Hostname: req.Hostname, KeyHash: keyHash(key), Version: req.Version,
		TokenName: token.Name, ReportedTags: req.Tags, EnrolledAt: m.now(),
	})
	switch {
	case errors.Is(err, store.ErrAgentEnrolled):
		return agentproto.EnrollResponse{}, ErrAlreadyEnrolled
	case errors.Is(err, store.ErrAgentRevoked):
		return agentproto.EnrollResponse{}, ErrRevoked
	case errors.Is(err, store.ErrAgentRetired):
		return agentproto.EnrollResponse{}, ErrRetired
	case err != nil:
		return agentproto.EnrollResponse{}, err
	}
	slog.Info("agent enrolled", "agent", a.ID, "host", a.DisplayHost, "token", token.Name)
	return agentproto.EnrollResponse{AgentKey: key, DisplayHost: a.DisplayHost,
		Capabilities: agentproto.CentralCapabilities()}, nil
}

func validHostname(h string) bool { return h != "" && len(h) <= maxHostname }

// validatePush rejects a push that breaks the protocol itself. Fields that
// merely exceed central's limits are dropped by sanitizeTags and
// sanitizeInventory instead: a 400 makes the agent drop its results, so one
// odd pm2 app name or a host with many EC2 tags would silence the whole host.
func validatePush(req agentproto.PushRequest) error {
	if !validHostname(req.Hostname) {
		return &RequestError{Msg: "invalid hostname"}
	}
	if len(req.Results) > maxResults {
		return &RequestError{Msg: fmt.Sprintf("too many results (max %d)", maxResults)}
	}
	return nil
}

// sanitizeTags drops tags whose key or value is too long, then keeps the
// first maxTags: the non-fact keys sorted, then the reported facts of an
// agent of version (isReportedFact), so host facts are the first to go. The
// facts are ordered by the release that added the key, then the key, so the
// newest facts go before the original ones (os, kernel, virt …).
// It returns what it dropped, for the log.
func sanitizeTags(tags map[string]string, version string) (map[string]string, []string) {
	var dropped []string
	var keys, facts []string
	for k := range tags {
		if isReportedFact(version, k) {
			facts = append(facts, k)
		} else {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	slices.SortFunc(facts, func(a, b string) int {
		// parseVersion("") is 0.0.0: the original facts sort first.
		va, _ := parseVersion(factKeySince[a])
		vb, _ := parseVersion(factKeySince[b])
		return cmp.Or(slices.Compare(va[:], vb[:]), strings.Compare(a, b))
	})
	keys = append(keys, facts...)
	out := make(map[string]string, min(len(tags), maxTags))
	for _, k := range keys {
		v := tags[k]
		switch {
		case len(k) > maxTagLen || len(v) > maxTagLen:
			dropped = append(dropped, fmt.Sprintf("tag %q: longer than %d bytes", truncate(k, 40), maxTagLen))
		case len(out) >= maxTags:
			dropped = append(dropped, fmt.Sprintf("tag %q: more than %d tags", truncate(k, 40), maxTags))
		default:
			out[k] = v
		}
	}
	return out, dropped
}

// inventoryKind reports whether an agent may report items of kind: a built-in
// kind or one with registered hooks (KindHooks).
func inventoryKind(kind string) bool {
	return processKind(kind) || kind == "disk" || agentproto.IsHostKind(kind) || hookedKind(kind)
}

// sanitizeInventory drops items with an unknown kind or an unusable identity
// (a disk's must be an absolute mount point; a cpu, memory or io item's is
// its kind) and items their kind's SanitizeItem hook refuses, then keeps the
// first maxItems. A hook cuts the items it keeps to its limits in place, on
// a copy of the item (it must copy a pointer payload before changing it).
// It returns what it dropped, for the log.
func sanitizeInventory(items []agentproto.InventoryItem) ([]agentproto.InventoryItem, []string) {
	var dropped []string
	out := make([]agentproto.InventoryItem, 0, min(len(items), maxItems))
	for _, it := range items {
		switch {
		case !inventoryKind(it.Kind):
			dropped = append(dropped, fmt.Sprintf("item %q: invalid kind %q", truncate(it.Identity, 40), truncate(it.Kind, 20)))
		case it.Identity == "" || len(it.Identity) > maxIdentity || strings.Contains(it.Identity, "|") ||
			(it.Kind == "disk" && !strings.HasPrefix(it.Identity, "/")) ||
			(agentproto.IsHostKind(it.Kind) && it.Identity != it.Kind):
			dropped = append(dropped, fmt.Sprintf("%s item %q: invalid identity", it.Kind, truncate(it.Identity, 40)))
		case len(out) >= maxItems:
			dropped = append(dropped, fmt.Sprintf("%s item %q: more than %d items", it.Kind, truncate(it.Identity, 40), maxItems))
		default:
			if h, _ := hooksFor(it.Kind); h.SanitizeItem != nil {
				if why := h.SanitizeItem(&it); why != "" {
					dropped = append(dropped, fmt.Sprintf("%s item %q: %s", it.Kind, truncate(it.Identity, 40), truncate(why, 80)))
					continue
				}
			}
			out = append(out, it)
		}
	}
	return out, dropped
}

// warnDropped logs what a push lost to central's limits, once per change for
// each agent, so a host that always sends the same bad tag logs it once.
func (m *Manager) warnDropped(agentID, what string, dropped []string) {
	key := agentID + "/" + what
	msg := strings.Join(dropped, "; ")
	m.mu.Lock()
	same := m.dropped[key] == msg
	if msg == "" {
		delete(m.dropped, key)
	} else {
		m.dropped[key] = msg
	}
	m.mu.Unlock()
	if same || msg == "" {
		return
	}
	const show = 5
	if len(dropped) > show {
		msg = strings.Join(dropped[:show], "; ") + fmt.Sprintf("; and %d more", len(dropped)-show)
	}
	slog.Warn("agent push exceeded central limits; dropped", "agent", agentID, "what", what,
		"count", len(dropped), "dropped", msg)
}

// truncate cuts s to at most n bytes without splitting a UTF-8 sequence.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sanitizeHTTPTiming returns a non-negative copy of t for HTTP-capable kinds,
// or nil for non-HTTP checks and nil inputs.
func sanitizeHTTPTiming(kind string, t *check.HTTPTiming) *check.HTTPTiming {
	switch kind {
	case probeKind, "http", "pm2", "java", "node", "systemd":
		return t.Sanitized()
	default:
		return nil
	}
}

// sanitizeDisk returns a copy of d with its text fields cut to their limits;
// nil stays nil.
func sanitizeDisk(d *check.DiskInfo) *check.DiskInfo {
	if d == nil {
		return nil
	}
	out := *d
	out.Mount = truncate(out.Mount, maxIdentity)
	out.FSType = truncate(out.FSType, 64)
	out.Device = truncate(out.Device, 256)
	if d.InodesUsedPct != nil {
		out.InodesUsedPct = new(*d.InodesUsedPct)
	}
	return &out
}

// truncateItems returns items with Display and Description cut to their
// limits, every hooked kind's payload cleared on the items of other kinds
// (KindHooks.ClearItem), and the Java runtime fields kept only where they
// mean something: on java items, Vendor and Version cut to
// agentproto.MaxRuntimeField and VendorSource one of the known sources (""
// otherwise, and whenever Vendor is "").
func truncateItems(items []agentproto.InventoryItem) []agentproto.InventoryItem {
	out := slices.Clone(items)
	for i := range out {
		it := &out[i]
		it.Display = truncate(it.Display, maxDisplay)
		it.Description = truncate(it.Description, maxDescription)
		for kind, h := range kindHooks {
			if h.ClearItem != nil && kind != it.Kind {
				h.ClearItem(it)
			}
		}
		if it.Kind != "java" {
			it.Vendor, it.Version, it.VendorSource = "", "", ""
			continue
		}
		it.Vendor = truncate(it.Vendor, agentproto.MaxRuntimeField)
		it.Version = truncate(it.Version, agentproto.MaxRuntimeField)
		if it.Vendor == "" || (it.VendorSource != agentproto.VendorSourceRelease && it.VendorSource != agentproto.VendorSourcePath) {
			it.VendorSource = ""
		}
	}
	return out
}

// authenticate finds the agent holding the key hash and checks it may push
// as agentID.
func (m *Manager) authenticate(ctx context.Context, hash, agentID string) (store.Agent, error) {
	a, err := m.st.AgentByKeyHash(ctx, hash)
	if errors.Is(err, store.ErrAgentNotFound) {
		return a, ErrUnknownKey
	}
	if err != nil {
		return a, err
	}
	if a.RevokedAt != nil {
		return a, ErrRevoked
	}
	if a.RetiredAt != nil || a.ID != agentID {
		return a, ErrUnknownKey
	}
	return a, nil
}

// CheckKey reports whether key (the raw bearer key) belongs to an active
// agent, so a push can be refused before its body is read. Push checks the
// key again, with the agent id from the body.
func (m *Manager) CheckKey(ctx context.Context, key string) error {
	if !m.Ready() {
		return ErrNotReady
	}
	a, err := m.st.AgentByKeyHash(ctx, keyHash(key))
	switch {
	case errors.Is(err, store.ErrAgentNotFound):
		return ErrUnknownKey
	case err != nil:
		return err
	case a.RevokedAt != nil:
		return ErrRevoked
	case a.RetiredAt != nil:
		return ErrUnknownKey
	}
	return nil
}

// Push ingests one push from the agent holding key (the raw bearer key).
func (m *Manager) Push(ctx context.Context, key string, req agentproto.PushRequest) (agentproto.PushResponse, error) {
	if !m.Ready() {
		return agentproto.PushResponse{}, ErrNotReady
	}
	// 1. authenticate
	hash := keyHash(key)
	a, err := m.authenticate(ctx, hash, req.AgentID)
	if err != nil {
		return agentproto.PushResponse{}, err
	}
	// hookID is the agent whose stored package report this push changed.
	// Deferred before the lock, so (defers run last in, first out) the hook
	// runs after the agent's lock is released.
	var hookID string
	defer func() {
		if hookID == "" {
			return
		}
		if f := m.packagesHook(); f != nil {
			f(hookID)
		}
	}()
	l := m.lockFor(a.ID)
	l.Lock()
	defer l.Unlock()
	// Again under the lock: a Retire or Revoke may have finished meanwhile.
	if a, err = m.authenticate(ctx, hash, req.AgentID); err != nil {
		return agentproto.PushResponse{}, err
	}
	cfg := m.cfg()
	if cfg == nil {
		return agentproto.PushResponse{}, ErrNotReady
	}
	if err := validatePush(req); err != nil {
		return agentproto.PushResponse{}, err
	}

	// 2. touch and skew
	if host := check.CleanText(req.Hostname); host != a.Hostname {
		// Expected after a rename; otherwise a sign of a cloned machine that
		// kept both its machine id and its agent key.
		slog.Warn("agent hostname changed", "agent", a.ID, "old", a.Hostname, "new", host,
			"remote", remoteAddr(ctx))
	}
	tags, droppedTags := sanitizeTags(req.Tags, req.Version)
	m.warnDropped(a.ID, "tags", droppedTags)
	req.Tags = tags
	now := m.now()
	if err := m.st.TouchAgent(ctx, a.ID, now, req.Version, req.Hostname, req.Tags); err != nil {
		return agentproto.PushResponse{}, fmt.Errorf("touch agent: %w", err)
	}
	oldVersion := a.Version
	a.ReportedTags, a.Version = store.CleanTags(req.Tags), check.CleanText(req.Version)
	// As TouchAgent stored them, so the pushing agent is never silent, and
	// its soak is right, in its own push's upgrade plan.
	a.LastSeenAt = &now
	if a.Version != oldVersion {
		a.VersionSince = now
	}
	if req.Upgrade != nil {
		if err := m.noteUpgradeReport(ctx, &a, req.Upgrade, now); err != nil {
			return agentproto.PushResponse{}, fmt.Errorf("set upgrade report: %w", err)
		}
	}
	m.markUpgradeDone(ctx, &a)
	var skew time.Duration
	if !req.SentAt.IsZero() {
		skew = now.Sub(req.SentAt)
	}
	m.mu.Lock()
	m.skews[a.ID] = skew
	m.seen[a.ID] = now
	m.mu.Unlock()
	m.builtins.set(a.ID, req.BuiltinCounts)

	// 3. inventory
	var resp agentproto.PushResponse
	items := req.Inventory
	if items == nil && req.InventoryHash == agentproto.InventoryHash(nil) && req.InventoryHash != a.InventoryHash {
		// The empty hash fully describes an empty inventory, which the wire
		// format omits (omitempty): asking for it again would loop forever.
		items = []agentproto.InventoryItem{}
	}
	if items != nil {
		// The hash covers what the agent sent, so its next hash matches.
		h := agentproto.InventoryHash(items)
		var droppedItems []string
		items, droppedItems = sanitizeInventory(items)
		m.warnDropped(a.ID, "inventory", droppedItems)
		items = truncateItems(items)
		if err := m.st.SetInventory(ctx, a.ID, items, h); err != nil {
			return agentproto.PushResponse{}, fmt.Errorf("set inventory: %w", err)
		}
		a.Inventory, a.InventoryHash = store.CleanInventory(items), h
		// This process sanitized it: whatever host items it lacks, the agent
		// did not send, so askHost must not ask for it again.
		m.markHostAsked(a.ID)
	} else if req.InventoryHash != a.InventoryHash || m.hostItemsDropped(a) {
		resp.NeedInventory = true
	}

	// 3b. packages
	changed, err := m.pushPackages(ctx, &a, req, &resp)
	if err != nil {
		return agentproto.PushResponse{}, err
	}
	if changed {
		hookID = a.ID
	}

	// 4. recompute (the decisions come from the cache)
	decisions, err := m.decisions(ctx)
	if err != nil {
		return agentproto.PushResponse{}, err
	}
	entries := agentEntries(m.Registry(), a.ID)
	prevOut, hadOut := m.Output(a.ID)
	wasCand := hadOut && len(entries) > 0
	out := m.compute(cfg, a, decisions, entries)
	entries, syncErr := m.commitPush(ctx, a, out, entries)
	if syncErr == nil && probeCandidacyChanged(cfg, wasCand, prevOut, out, entries) {
		// This push changed what the probe table sees of the agent (a new
		// agent, new tags or version): compute again, so this push's
		// assignment already gains or drops its probes.
		a.AssignmentVersion = out.Assignment.Version // stored by commitPush
		out = m.compute(cfg, a, decisions, entries)
		entries, syncErr = m.commitPush(ctx, a, out, entries)
	}

	// 5. results, then 6. heartbeat. A failed sync still ingests the results
	// of the checks the agent already has, and reports the heartbeat down so
	// a permanent failure pages instead of hiding behind a fresh last_seen_at.
	staleAssignment := req.AssignmentVersion != "" && req.AssignmentVersion != out.Assignment.Version
	if err := m.ingestResults(ctx, a, entries, out.Probes, req.Results, staleAssignment, skew, now); err != nil {
		// The request deadline passed: fail so the agent keeps the batch.
		return agentproto.PushResponse{}, err
	}
	m.heartbeat(ctx, a, now, syncErr)
	if syncErr != nil {
		return agentproto.PushResponse{}, syncErr
	}

	// 7. response
	resp.AssignmentVersion = out.Assignment.Version
	if req.AssignmentVersion != resp.AssignmentVersion {
		as := out.Assignment
		resp.Assignment = &as
	}
	resp.PushIntervalMS = int(m.sc.PushInterval.Milliseconds())
	resp.Capabilities = agentproto.CentralCapabilities()
	// Taken only here, on the success path: a failed push keeps the queue.
	resp.RunNow = m.takeRunNow(a.ID, now)
	if supportsUpgrade(a.Version) {
		resp.Upgrade = m.upgradeOrder(ctx, cfg, a, now)
	}
	m.remediationPush(ctx, cfg, a, req.Remediation, &resp, now)
	return resp, nil
}

// commitPush syncs out for agent a unless entries and a's stored assignment
// version already describe it, and stores out as a's Output when that
// succeeds. It returns a's Registry entries afterwards.
func (m *Manager) commitPush(ctx context.Context, a store.Agent, out Output,
	entries map[string]CheckInfo) (map[string]CheckInfo, error) {
	var syncErr error
	if !sameEntries(entries, out) || out.Assignment.Version != a.AssignmentVersion {
		synced, err := m.sync(ctx, a, out, checksOf(entries))
		if synced != nil {
			m.setEntries(a.ID, synced)
			entries = synced
		}
		syncErr = err
	}
	if syncErr == nil {
		m.setOutput(a.ID, out)
	}
	return entries, syncErr
}

// heartbeat reports agent a's heartbeat after a push: up, or down when the
// push's assignment sync failed with syncErr.
func (m *Manager) heartbeat(ctx context.Context, a store.Agent, now time.Time, syncErr error) {
	r := check.Result{Status: check.StatusUp, Message: "agent reporting", At: now}
	if syncErr != nil {
		r = check.Result{Status: check.StatusDown, Message: "assignment sync failed: " + syncErr.Error(), At: now}
	}
	m.reportHeartbeat(ctx, a.ID, HeartbeatName(a.DisplayHost), r)
}

// reportHeartbeat feeds agent id's heartbeat result r for check name to the
// sink only when its status changed or the heartbeat interval has passed
// since the last one fed, so pushes every 15s and sweeps every 5s do not each
// store a history row. The caller holds the agent lock.
func (m *Manager) reportHeartbeat(ctx context.Context, id, name string, r check.Result) {
	every := heartbeatEvery
	if ci, ok := m.Registry().Get(name); ok && ci.Settings.Interval > 0 {
		every = ci.Settings.Interval
	}
	m.mu.Lock()
	last, ok := m.beats[id]
	if ok && last.name == name && last.status == r.Status && r.At.Sub(last.at) < every {
		m.mu.Unlock()
		return
	}
	m.beats[id] = beat{name: name, status: r.Status, at: r.At}
	m.mu.Unlock()
	m.sink.HandleResult(ctx, name, r)
}

// ingest feeds an agent's results for its own checks to the sink in time
// order, correcting their time for clock skew. A result of one of probes (the
// run_from checks in the agent's assignment) goes to the sink's ProbeSink
// side with the agent as its location; without a ProbeSink it is dropped. It
// stops with ctx's error once ctx's deadline has passed, since the sink could
// no longer store anything.
func (m *Manager) ingest(ctx context.Context, a store.Agent, entries map[string]CheckInfo, probes []string,
	results []agentproto.ResultMsg, skew time.Duration, now time.Time) error {
	return m.ingestResults(ctx, a, entries, probes, results, false, skew, now)
}

func (m *Manager) ingestResults(ctx context.Context, a store.Agent, entries map[string]CheckInfo, probes []string,
	results []agentproto.ResultMsg, staleAssignment bool, skew time.Duration, now time.Time) error {
	ps, hasProbeSink := m.sink.(ProbeSink)
	type timed struct {
		r    agentproto.ResultMsg
		at   time.Time
		kind string
	}
	// The results this agent already delivered in an earlier attempt of the
	// same batch: the agent resends a batch whose answer it never saw.
	m.mu.Lock()
	seen := m.ingested[a.ID]
	if seen == nil {
		seen = map[seenKey]time.Time{}
		m.ingested[a.ID] = seen
	}
	for k, at := range seen {
		if now.Sub(at) > seenFor {
			delete(seen, k)
		}
	}
	m.mu.Unlock()
	isSeen := func(k seenKey) bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		_, ok := seen[k]
		return ok
	}
	markSeen := func(k seenKey) {
		m.mu.Lock()
		defer m.mu.Unlock()
		seen[k] = now
	}

	keep := make([]timed, 0, len(results))
	dropped, replayed := 0, 0
	for _, r := range results {
		at := now
		if !r.At.IsZero() {
			at = r.At.Add(skew)
			if isSeen(seenKey{r.Check, r.At.UnixNano()}) {
				replayed++
				continue
			}
		}
		ci, ok := entries[r.Check]
		kind := ci.Kind
		if !ok && hasProbeSink && slices.Contains(probes, r.Check) {
			ok, kind = true, probeKind
		}
		if at.Before(now.Add(-maxResultAge)) || !ok || ci.Source == "heartbeat" {
			dropped++
			continue
		}
		if at.After(now.Add(maxFuture)) {
			at = now
		}
		keep = append(keep, timed{r, at, kind})
	}
	if replayed > 0 {
		slog.Info("skipped agent results already ingested from an earlier attempt", "agent", a.ID,
			"host", a.DisplayHost, "count", replayed)
	}
	if dropped > 0 {
		slog.Warn("dropped agent results for unknown checks or too old", "agent", a.ID, "host", a.DisplayHost,
			"count", dropped)
	}
	sort.SliceStable(keep, func(i, j int) bool { return keep[i].at.Before(keep[j].at) })
	late := now.Add(-m.sc.LateResultAge.Duration)
	for _, t := range keep {
		if err := ctx.Err(); errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("ingest results: %w", err)
		}
		steps := slices.Clone(t.r.Steps)
		for i := range steps {
			steps[i].Body = truncate(steps[i].Body, maxResultText)
			steps[i].Timing = sanitizeHTTPTiming(t.kind, steps[i].Timing)
		}
		var disk *check.DiskInfo
		if t.kind == "disk" { // only a disk check carries a disk measurement
			disk = sanitizeDisk(t.r.Disk)
		}
		// Only a cpu, memory or io check carries a host measurement of its
		// own kind: sanitizeHost returns nil for any other.
		res := check.Result{Status: t.r.Status, Message: truncate(t.r.Message, maxResultText),
			Latency: time.Duration(t.r.LatencyMS) * time.Millisecond, Steps: steps,
			Disk: disk, Host: sanitizeHost(t.kind, t.r.Host),
			Timing: sanitizeHTTPTiming(t.kind, t.r.Timing), At: t.at}
		// If the agent evaluated under a superseded assignment, re-score
		// thresholded disk/host readings against central's current thresholds
		// so a stale push cannot re-open a threshold-resolved incident.
		if staleAssignment && res.Status != check.StatusUnknown {
			ci := entries[t.r.Check]
			switch {
			case t.kind == "disk" && res.Disk != nil:
				res.Status = agentproto.EvalDiskStatus(*res.Disk, agentproto.NormalizeDiskSpec(ci.Spec.Disk))
			case agentproto.IsHostKind(t.kind) && res.Host != nil && !res.Host.WarmingUp && !res.Host.HostDevice &&
				(res.Host.OOMKills == nil || *res.Host.OOMKills == 0) && res.Host.Pct != nil:
				res.Status = agentproto.EvalHostStatus(*res.Host, agentproto.NormalizeHostSpec(t.kind, ci.Spec.Host))
			}
		}
		// A hooked kind copies its own payload, sanitised; only its own
		// checks' results carry one.
		if h, _ := hooksFor(t.kind); h.Result != nil {
			h.Result(t.r, &res)
		}
		if t.kind == probeKind {
			res.Certs = sanitizeCerts(t.r.Certs)
			loc := Location{Key: a.ID, Name: locName(a.DisplayHost), AgentID: a.ID, Version: a.Version}
			if t.at.Before(late) {
				ps.RecordProbeHistory(ctx, t.r.Check, loc, res)
			} else {
				ps.HandleProbeResult(ctx, t.r.Check, loc, res)
			}
			continue
		}
		if t.at.Before(late) {
			m.sink.RecordHistory(ctx, t.r.Check, res)
		} else {
			m.sink.HandleResult(ctx, t.r.Check, res)
		}
		if !t.r.At.IsZero() {
			markSeen(seenKey{t.r.Check, t.r.At.UnixNano()})
		}
	}
	return nil
}

// Retire retires the agent and its checks, resolving their incidents.
func (m *Manager) Retire(ctx context.Context, id string) error {
	l := m.lockFor(id)
	l.Lock()
	defer l.Unlock()
	now := m.now()
	names, err := m.st.RetireAgent(ctx, id, now)
	if err != nil {
		return err
	}
	cur := agentEntries(m.Registry(), id)
	rctx, flush := m.withResolveBatch(ctx, alert.QuietCauseRetire, agentHostFromEntries(cur), now)
	defer flush()
	for _, name := range names {
		var c *config.Check
		if ci, ok := cur[name]; ok {
			c = &ci.Check
		}
		// A failed resolve is retried by the server's orphan pass: the
		// retire itself is done.
		if err := m.sink.Resolve(rctx, name, reasonRetired, now, c); err != nil {
			slog.Error("resolve retired agent check", "agent", id, "check", name, "error", err)
		}
	}
	m.setEntries(id, nil)
	m.mu.Lock()
	delete(m.outputs, id)
	delete(m.missing, id)
	delete(m.skews, id)
	delete(m.beats, id)
	delete(m.runNow, id)
	delete(m.seen, id)
	delete(m.ingested, id)
	delete(m.manyLogged, id)
	m.outGen++
	m.mu.Unlock()
	return nil
}

// Revoke marks the agent revoked; its pushes and enrollments are refused.
// Every one of its live checks, the heartbeat included, has its incident
// resolved and leaves the Registry: a revoked agent has no live checks until
// ResetKey and its next push rebuild them.
func (m *Manager) Revoke(ctx context.Context, id string) error {
	l := m.lockFor(id)
	l.Lock()
	defer l.Unlock()
	now := m.now()
	if err := m.st.RevokeAgent(ctx, id, now); err != nil {
		return err
	}
	// Every Registry entry has a checks row, so the resolve's FK holds.
	cur := agentEntries(m.Registry(), id)
	rctx, flush := m.withResolveBatch(ctx, alert.QuietCauseRevoke, agentHostFromEntries(cur), now)
	defer flush()
	for name, ci := range cur {
		// The revoke itself is done; a failed resolve is only logged.
		if err := m.sink.Resolve(rctx, name, reasonRevoked, now, &ci.Check); err != nil {
			slog.Error("resolve revoked agent check", "agent", id, "check", name, "error", err)
		}
	}
	m.setEntries(id, nil)
	m.mu.Lock()
	delete(m.beats, id)
	delete(m.runNow, id)
	m.mu.Unlock()
	return nil
}

// ResetKey clears the agent's key and its revoked and retired marks, so its
// next enroll succeeds. An unknown id is store.ErrAgentNotFound.
func (m *Manager) ResetKey(ctx context.Context, id string) error {
	l := m.lockFor(id)
	l.Lock()
	defer l.Unlock()
	return m.st.ResetAgentKey(ctx, id)
}

// Sweep reports the heartbeat of every silent agent down. Agents never seen
// and revoked agents are skipped. Silence is computed from the summaries;
// only the candidates are re-read, under their lock.
func (m *Manager) Sweep(ctx context.Context) {
	if !m.Ready() {
		return
	}
	list, err := m.st.ListAgentSummaries(ctx)
	if err != nil {
		slog.Error("sweep agents", "error", err)
		return
	}
	now, loadedAt := m.now(), m.loadTime()
	m.expireRemediations(ctx, now)
	for _, a := range list {
		if ctx.Err() != nil {
			return
		}
		if a.RevokedAt != nil || a.LastSeenAt == nil || !m.silent(a, now, loadedAt) {
			continue
		}
		m.sweepAgent(ctx, a.ID)
	}
}

func (m *Manager) sweepAgent(ctx context.Context, id string) {
	l := m.lockFor(id)
	l.Lock()
	defer l.Unlock()
	// Re-read under the lock: a push, revoke or retire may have finished since
	// the agent was listed.
	a, err := m.st.AgentByID(ctx, id)
	if err != nil {
		slog.Error("sweep agent", "agent", id, "error", err)
		return
	}
	now := m.now()
	if a.RevokedAt != nil || a.RetiredAt != nil || a.LastSeenAt == nil || !m.silent(a, now, m.loadTime()) ||
		m.upgradeGrace(a, now) {
		return
	}
	m.reportHeartbeat(ctx, a.ID, HeartbeatName(a.DisplayHost), check.Result{Status: check.StatusDown,
		Message: "agent silent for " + alert.FormatDuration(now.Sub(*a.LastSeenAt)), At: now})
}
