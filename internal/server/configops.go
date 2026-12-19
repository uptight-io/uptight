package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/check/runonce"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

const (
	// sendTestTimeout bounds one channel send test.
	sendTestTimeout = 15 * time.Second
	// maxRevisionsLimit caps the limit of GET /api/v1/config/revisions.
	maxRevisionsLimit = 500
	defaultListLimit  = 50
)

func (s *Server) configOpsRoutes(api *http.ServeMux) {
	api.HandleFunc("POST /api/v1/checks/{name}/test", s.handleTestLive)
	api.HandleFunc("POST /api/v1/config/checks/test", s.handleTestDraft)
	api.HandleFunc("POST /api/v1/config/channels/{name}/test", s.handleChannelTest)
	api.HandleFunc("GET /api/v1/config/notices", s.handleNotices)
	api.HandleFunc("POST /api/v1/config/notices/{id}/dismiss", s.handleDismissNotice)
	api.HandleFunc("GET /api/v1/config/status", s.handleConfigStatus)
	api.HandleFunc("GET /api/v1/config/revisions", s.handleRevisions)
}

// TestResultView is the answer of a test now.
type TestResultView struct {
	Status    check.Status       `json:"status"`
	Message   string             `json:"message"`
	LatencyMS int64              `json:"latency_ms"`
	Timing    *check.HTTPTiming  `json:"timing,omitempty"`
	At        time.Time          `json:"at"`
	Steps     []check.StepResult `json:"steps"`
	Certs     []check.CertInfo   `json:"certs"`
}

const (
	errAgentTest    = "agent checks run on their agent, not on central: each result appears on the check page as it arrives"
	errInternalTest = "internal checks cannot be tested"
	errProbeDraft   = "run_from checks run on their agents; save the check, then use Test now on its page to run it from every location"
	errVulnTest     = "vulnerability checks are evaluated by central"
)

// refuseTest answers 409 for a check type that central cannot run, and
// reports whether it did.
func refuseTest(w http.ResponseWriter, typ string) bool {
	switch {
	case typ == "internal":
		writeJSON(w, http.StatusConflict, errorBody(errInternalTest))
	case typ == config.VulnerabilityCheckType:
		writeJSON(w, http.StatusConflict, errorBody(errVulnTest))
	case slices.Contains(config.AgentCheckTypes, typ):
		writeJSON(w, http.StatusConflict, errorBody(errAgentTest))
	default:
		return false
	}
	return true
}

func (s *Server) handleTestLive(w http.ResponseWriter, r *http.Request) {
	name, ok := pathCheckName(r)
	if !ok {
		writeCheckNotFound(w)
		return
	}
	if _, agent := s.manager.Registry().Get(name); agent {
		s.runNow(w, r, name)
		return
	}
	rt := s.runtime()
	if rt == nil {
		writeAdminError(w, r, errNoRuntime)
		return
	}
	c, ok := rt.Checks[name]
	if !ok {
		if vc, live := s.vulnChecks.Load().Get(name); live {
			refuseTest(w, vc.Check.Type)
			return
		}
		if sc, live := s.sourceChecks.Load().Get(name); live {
			writeJSON(w, http.StatusConflict, errorBody("this check is reported by the data source "+sc.Source+
				"; it cannot be run on demand"))
			return
		}
		if s.manager.Owns(name) {
			writeJSON(w, http.StatusConflict, errorBody(s.noLiveAgentMsg(r.Context(), name)))
			return
		}
		writeCheckNotFound(w)
		return
	}
	if c.RunFrom != nil {
		s.runProbe(w, r, rt, c)
		return
	}
	if refuseTest(w, c.Type) {
		return
	}
	s.runTest(w, r, rt, rt.Config.Defaults, c, false)
}

// ProbeRunLocation is one agent location's answer to a Test now of a
// run_from check.
type ProbeRunLocation struct {
	Name             string `json:"name"`
	Queued           bool   `json:"queued"`
	Message          string `json:"message"`
	ExpectedWithinMS int64  `json:"expected_within_ms"`
}

// ProbeRunView is the 202 answer of a Test now of a run_from check: each
// agent location queued (Run now) or refused, and the central location's
// result when run_from.central is set. The agents' results arrive per
// location on the check page.
type ProbeRunView struct {
	Probe     bool               `json:"probe"` // always true
	Locations []ProbeRunLocation `json:"locations"`
	Central   *TestResultView    `json:"central"`
	// CentralError is set when the central location's inline run failed
	// after agent locations were queued; their results still arrive.
	CentralError string `json:"central_error,omitempty"`
	RunNowSince  string `json:"run_now_since"`
}

// runProbe queues Run now of the run_from check c on each of its agent
// locations and, with run_from.central, runs it on central inline (not
// stored). It audits check.run_now and answers 202, or 409 when nothing
// could run. When the central run fails after agent locations were queued,
// the answer is still 202 with central_error, so the caller knows which
// agents will report; it is an error only when nothing else was queued.
func (s *Server) runProbe(w http.ResponseWriter, r *http.Request, rt *Runtime, c config.Check) {
	ctx := r.Context()
	tickets, err := s.manager.QueueProbeRunNow(ctx, c.Name)
	var re *agents.RunNowError
	switch {
	case errors.As(err, &re):
		if !c.RunFrom.Central {
			writeJSON(w, http.StatusConflict, errorBody(re.Msg))
			return
		}
		tickets = nil
	case errors.Is(err, agents.ErrNotReady):
		writeJSON(w, http.StatusServiceUnavailable, errorBody("agents not loaded yet; try again"))
		return
	case err != nil:
		writeAdminError(w, r, err)
		return
	}
	view := ProbeRunView{Probe: true, Locations: []ProbeRunLocation{}, RunNowSince: agents.ProbeSince}
	queued, refused := []string{}, []string{}
	var refusals []string
	for _, t := range tickets {
		l := ProbeRunLocation{Name: t.Location.Name, Queued: t.Queued, Message: t.Message}
		if t.Queued {
			l.ExpectedWithinMS = t.ExpectedWithin.Milliseconds()
			queued = append(queued, t.Location.Name)
		} else {
			refused = append(refused, t.Location.Name)
			refusals = append(refusals, t.Message)
		}
		view.Locations = append(view.Locations, l)
	}
	if len(queued) == 0 && !c.RunFrom.Central {
		writeJSON(w, http.StatusConflict, errorBody(strings.Join(refusals, "; ")))
		return
	}
	detail := map[string]any{"locations": queued, "refused": refused}
	var centralErr error
	if c.RunFrom.Central {
		tv, err := s.testView(ctx, rt, rt.Config.Defaults, c)
		if err != nil {
			centralErr = err
			detail["central"] = "error"
		} else {
			view.Central = &tv
			detail["central"] = tv.Status.String()
		}
	}
	s.audit(context.WithoutCancel(ctx), r, "check.run_now", "check", c.Name, detail)
	if centralErr != nil {
		if len(queued) == 0 {
			writeAdminError(w, r, centralErr)
			return
		}
		slog.Error("run_from test now: central location", "check", c.Name, "error", centralErr)
		view.CentralError = "the central run failed; see the hub log"
	}
	writeJSON(w, http.StatusAccepted, view)
}

// RunNowView is the 202 answer of a Run now.
type RunNowView struct {
	Queued           bool      `json:"queued"`
	Host             string    `json:"host"`
	AgentID          string    `json:"agent_id"`
	ExpectedWithinMS int64     `json:"expected_within_ms"`
	QueuedAt         time.Time `json:"queued_at"`
	RunNowSince      string    `json:"run_now_since"`
}

// runNow queues a run of the live agent check name on its agent, audits
// check.run_now and answers 202, or 409 with the refusal.
func (s *Server) runNow(w http.ResponseWriter, r *http.Request, name string) {
	t, err := s.manager.QueueRunNow(r.Context(), name)
	var re *agents.RunNowError
	switch {
	case errors.As(err, &re):
		writeJSON(w, http.StatusConflict, errorBody(re.Msg))
		return
	case errors.Is(err, agents.ErrNotReady):
		writeJSON(w, http.StatusServiceUnavailable, errorBody("agents not loaded yet; try again"))
		return
	case err != nil:
		writeAdminError(w, r, err)
		return
	}
	s.audit(context.WithoutCancel(r.Context()), r, "check.run_now", "check", name,
		map[string]any{"host": t.Host, "agent_id": t.AgentID})
	writeJSON(w, http.StatusAccepted, RunNowView{Queued: true, Host: t.Host, AgentID: t.AgentID,
		ExpectedWithinMS: t.ExpectedWithin.Milliseconds(), QueuedAt: t.QueuedAt.UTC(), RunNowSince: t.Since})
}

// noLiveAgentMsg is the 409 message for the agent-owned check name that is
// not in the Registry: its agent is revoked or retired, or the check left its
// assignment.
func (s *Server) noLiveAgentMsg(ctx context.Context, name string) string {
	rec, err := s.st.CheckByName(ctx, name)
	if err != nil {
		if !errors.Is(err, store.ErrCheckNotFound) {
			slog.Warn("run now: read check", "check", name, "error", err)
		}
		return agents.NoLiveAgentMsg
	}
	if rec.AgentID == "" {
		return agents.NoLiveAgentMsg
	}
	a, err := s.st.AgentByID(ctx, rec.AgentID)
	if err != nil {
		if !errors.Is(err, store.ErrAgentNotFound) {
			slog.Warn("run now: read agent", "check", name, "agent", rec.AgentID, "error", err)
		}
		return agents.NoLiveAgentMsg
	}
	switch {
	case a.RevokedAt != nil:
		return "agent " + a.DisplayHost + " is revoked; it cannot run checks now"
	case a.RetiredAt != nil:
		return "agent " + a.DisplayHost + " is retired; it cannot run checks now"
	}
	return agents.NoLiveAgentMsg
}

func (s *Server) handleTestDraft(w http.ResponseWriter, r *http.Request) {
	k, _ := config.KindBySlug("checks")
	var req struct {
		Spec    string `json:"spec"`
		Replace string `json:"replace"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	upsert, obj, ok := decodeSpec(w, k, req.Spec)
	if !ok {
		return
	}
	c, _ := obj.Value.(config.Check)
	if c.RunFrom != nil {
		// There is no saved spec for the agents to run (Judgment call g).
		writeJSON(w, http.StatusConflict, errorBody(errProbeDraft))
		return
	}
	if refuseTest(w, c.Type) || !uiRules(w, k, obj) {
		return
	}
	// config.secrets: the draft against the saved check it edits (or of
	// its name).
	saved := req.Replace
	if saved == "" {
		saved = obj.Name
	}
	prev, ok := s.savedObject(w, r, k, saved)
	if !ok {
		return
	}
	if _, ok := s.allowSecrets(w, r, k, obj.Name, obj.Value, prev); !ok {
		return
	}
	rt, ok := s.validateDraft(w, r, k, upsert, &obj, req.Replace)
	if !ok {
		return
	}
	if rt == nil {
		writeAdminError(w, r, errNoRuntime)
		return
	}
	// validateDraft put back the stored basic_auth passwords.
	c, _ = obj.Value.(config.Check)
	s.runTest(w, r, rt, rt.GitConfig.Defaults, c, true)
}

// validateDraft validates the draft check as handleConfigValidate does and
// returns the live runtime. With replace, a basic_auth password
// "[redacted]" in upsert and obj becomes the stored one (keepStored). On
// failure it has answered. applyMu is held only for the validation, not for
// the test run.
func (s *Server) validateDraft(w http.ResponseWriter, r *http.Request, k config.Kind, upsert *config.Config, obj *config.Object, replace string) (*Runtime, bool) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if replace != "" {
		if s.gitOwned(w, k, replace) {
			return nil, false
		}
		prev, err := s.st.UIObject(r.Context(), k.DB, replace)
		if err != nil {
			writeAdminError(w, r, err)
			return nil, false
		}
		keepStored(k, upsert, obj, prev)
	}
	if _, ok := s.dryRunOK(r.Context(), w, r, k, upsert, replace); !ok {
		return nil, false
	}
	return s.runtime(), true
}

// runTest runs c once, scrubs and answers the result, and audits check.test.
func (s *Server) runTest(w http.ResponseWriter, r *http.Request, rt *Runtime, d config.Defaults, c config.Check, draft bool) {
	view, err := s.testView(r.Context(), rt, d, c)
	if errors.Is(err, runonce.ErrNotRunnable) {
		writeJSON(w, http.StatusConflict, errorBody(errAgentTest))
		return
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	names := config.SecretNames(c)
	if names == nil {
		names = []string{}
	}
	s.audit(context.WithoutCancel(r.Context()), r, "check.test", "check", c.Name,
		map[string]any{"status": view.Status.String(), "draft": draft, "secrets": names})
	writeJSON(w, http.StatusOK, view)
}

// testView runs c once on central with defaults d and returns its scrubbed
// result. Nothing is stored or audited.
func (s *Server) testView(ctx context.Context, rt *Runtime, d config.Defaults, c config.Check) (TestResultView, error) {
	res, err := secrets.NewResolver(s.sc.SecretsFile)
	if err != nil {
		return TestResultView{}, err
	}
	var extra []string
	if g := s.sc.Config.Git; g != nil {
		if u, err := url.Parse(g.URL); err == nil && u.User != nil {
			if pw, ok := u.User.Password(); ok {
				extra = append(extra, pw)
			}
		}
	}
	out, err := runonce.Once(ctx, d, c, res, s.sc.PingPrivileged, extra)
	if err != nil {
		return TestResultView{}, err
	}
	clean := func(v string) string {
		if rt.Scrubber != nil {
			v = rt.Scrubber.Scrub(v)
		}
		return check.CleanText(v)
	}
	view := TestResultView{Status: out.Status, Message: clean(out.Message), LatencyMS: out.Latency.Milliseconds(),
		Timing: out.Timing.Sanitized(), At: out.At.UTC(), Steps: slices.Clone(out.Steps), Certs: out.Certs}
	if view.Steps == nil {
		view.Steps = []check.StepResult{}
	}
	if view.Certs == nil {
		view.Certs = []check.CertInfo{}
	}
	for i := range view.Steps {
		st := &view.Steps[i]
		st.Message, st.Body, st.URL = clean(st.Message), clean(st.Body), clean(st.URL)
	}
	return view, nil
}

func (s *Server) handleChannelTest(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	rt := s.runtime()
	var sender alert.Sender
	if rt != nil {
		sender = rt.Senders[name]
	}
	if sender == nil {
		writeJSON(w, http.StatusNotFound, errorBody("channel not found"))
		return
	}
	now := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), sendTestTimeout)
	defer cancel()
	err := sender.Send(ctx, alert.Notification{Event: alert.EventTest, Check: "uptight-test", Type: "internal",
		Env: "uptight", Severity: "info", Level: check.StatusUp,
		Message:  "Test notification from Uptight (sent by " + actor(r) + ")",
		OpenedAt: now, At: now})
	actx := context.WithoutCancel(r.Context())
	if err == nil {
		s.audit(actx, r, "channel.test", "channel", name, map[string]any{"ok": true})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	msg := err.Error()
	if rt.Scrubber != nil {
		msg = rt.Scrubber.Scrub(msg)
	}
	msg = check.CleanText(msg)
	s.audit(actx, r, "channel.test", "channel", name, map[string]any{"ok": false, "error": msg})
	writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": msg})
}

// NoticeView is one pending "retired by git" notice.
type NoticeView struct {
	ID        int64      `json:"id"`
	Kind      string     `json:"kind"` // URL slug
	Name      string     `json:"name"`
	File      string     `json:"file"`
	Revision  string     `json:"revision"`
	RetiredAt *time.Time `json:"retired_at"`
}

func (s *Server) handleNotices(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.PendingNotices(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	items := make([]NoticeView, 0, len(rows))
	for _, o := range rows {
		kind := o.Kind
		if k, ok := config.KindByDB(o.Kind); ok {
			kind = k.Slug
		}
		items = append(items, NoticeView{ID: o.ID, Kind: kind, Name: o.Name, File: o.SupersededFile,
			Revision: o.SupersededRev, RetiredAt: o.RetiredAt})
	}
	writeJSON(w, http.StatusOK, listResponse[NoticeView]{Items: items})
}

func (s *Server) handleDismissNotice(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid id"))
		return
	}
	if err := s.st.DismissNotice(context.WithoutCancel(r.Context()), id, actor(r), time.Now()); err != nil {
		writeAdminError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ConfigStatusView is the answer of GET /api/v1/config/status.
type ConfigStatusView struct {
	Source struct {
		Type   string `json:"type"` // git|dir
		URL    string `json:"url"`
		Branch string `json:"branch"`
		Dir    string `json:"dir"`
		PollMS int64  `json:"poll_ms"`
	} `json:"source"`
	Live struct {
		Revision  string     `json:"revision"`
		AppliedAt *time.Time `json:"applied_at"`
	} `json:"live"`
	LastReload struct {
		At             *time.Time `json:"at"`
		Trigger        string     `json:"trigger"`
		Revision       string     `json:"revision"`
		Applied        bool       `json:"applied"`
		Unchanged      bool       `json:"unchanged"`
		Problems       []string   `json:"problems"`
		FetchFailures  int        `json:"fetch_failures"`
		LastFetchError string     `json:"last_fetch_error"`
	} `json:"last_reload"`
	Warnings      []string `json:"warnings"`
	UptightConfig struct {
		Status  check.Status `json:"status"`
		Since   *time.Time   `json:"since"`
		Message string       `json:"message"`
	} `json:"uptight_config"`
	UIObjects map[string]int `json:"ui_objects"`
	Notices   int            `json:"notices"`
	Cluster   struct {
		LeaderNode  string            `json:"leader_node"`
		LeaderSince *time.Time        `json:"leader_since"`
		Epoch       int64             `json:"epoch"`
		Nodes       []ClusterNodeView `json:"nodes"`
	} `json:"cluster"`
	Deadman DeadmanView `json:"deadman"`
	// MCP describes the read-only MCP server of this node: token names only.
	MCP struct {
		Enabled bool     `json:"enabled"`
		Tokens  []string `json:"tokens"` // names, in config order; [] when off
	} `json:"mcp"`
}

func (s *Server) handleConfigStatus(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var v ConfigStatusView
	src := &v.Source
	src.Type, src.Dir, src.PollMS = "dir", s.sc.Config.Dir, s.sc.Config.Poll.Milliseconds()
	if g := s.sc.Config.Git; g != nil {
		src.Type, src.Branch = "git", g.Branch
		if u, err := url.Parse(g.URL); err == nil {
			u.User = nil
			src.URL = u.String()
		}
	}
	if rt := s.runtime(); rt != nil {
		v.Live.Revision = rt.Revision
	}
	revs, err := s.st.RecentRevisions(ctx, 50)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	for _, rev := range revs {
		if rev.Applied {
			at := rev.CreatedAt.UTC()
			v.Live.AppliedAt = &at
			break
		}
	}
	cs := s.currentStatus()
	lr := &v.LastReload
	if !cs.At.IsZero() {
		at := cs.At.UTC()
		lr.At = &at
	}
	lr.Trigger, lr.Revision, lr.Applied, lr.Unchanged = cs.Trigger, cs.LastReload.Revision, cs.LastReload.Applied, cs.LastReload.Unchanged
	lr.Problems, lr.FetchFailures, lr.LastFetchError = cs.LastReload.Problems, cs.FetchFailures, cs.LastFetchError
	if lr.Problems == nil {
		lr.Problems = []string{}
	}
	// The edition warning is computed now, not stored: a license can change
	// at runtime without a reload.
	v.Warnings = slices.Clone(cs.Warnings)
	if rt := s.runtime(); rt != nil {
		v.Warnings = append(v.Warnings, editionWarnings(rt.Config)...)
	}
	if v.Warnings == nil {
		v.Warnings = []string{}
	}
	v.UptightConfig.Status = check.StatusUnknown
	if st, _, ok := s.engine.Snapshot(configCheck); ok {
		v.UptightConfig.Status, v.UptightConfig.Message = st.Status, st.LastMessage
		if !st.Since.IsZero() {
			since := st.Since.UTC()
			v.UptightConfig.Since = &since
		}
	}
	counts, err := s.st.UIObjectCounts(ctx)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	v.UIObjects = map[string]int{}
	for _, k := range config.UIKinds {
		v.UIObjects[k.Slug] = counts[k.DB]
	}
	notices, err := s.st.PendingNotices(ctx)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	v.Notices = len(notices)
	if l, ok := s.knownLease(); ok {
		since := l.AcquiredAt.UTC()
		v.Cluster.LeaderNode, v.Cluster.LeaderSince, v.Cluster.Epoch = l.Node, &since, l.Epoch
	}
	if v.Cluster.Nodes, err = s.clusterNodes(ctx); err != nil {
		writeAdminError(w, r, err)
		return
	}
	v.Deadman = s.deadmanView()
	v.MCP.Enabled, v.MCP.Tokens = s.sc.MCP.Enabled(), make([]string, 0, len(s.sc.MCP.Tokens))
	for _, t := range s.sc.MCP.Tokens {
		v.MCP.Tokens = append(v.MCP.Tokens, t.Name)
	}
	writeJSON(w, http.StatusOK, v)
}

// RevisionView is one recorded config revision attempt.
type RevisionView struct {
	ID        int64     `json:"id"`
	Revision  string    `json:"revision"`
	Applied   bool      `json:"applied"`
	Problems  []string  `json:"problems"`
	CreatedAt time.Time `json:"created_at"`
}

func (s *Server) handleRevisions(w http.ResponseWriter, r *http.Request) {
	limit, err := parseLimit(r.URL.Query(), defaultListLimit, maxRevisionsLimit)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	revs, err := s.st.RecentRevisions(r.Context(), limit)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	items := make([]RevisionView, 0, len(revs))
	for _, rev := range revs {
		p := rev.Problems
		if p == nil {
			p = []string{}
		}
		items = append(items, RevisionView{ID: rev.ID, Revision: rev.Revision, Applied: rev.Applied, Problems: p,
			CreatedAt: rev.CreatedAt.UTC()})
	}
	writeJSON(w, http.StatusOK, listResponse[RevisionView]{Items: items})
}
