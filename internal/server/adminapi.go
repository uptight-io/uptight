package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/kinds"
	"uptight.io/uptight/internal/store"
)

// maxAdminBody limits an admin API request body.
const maxAdminBody = 1 << 20

// defaultHostsLimit and maxHostsLimit bound the hosts of a discovered group.
const (
	defaultHostsLimit = 200
	maxHostsLimit     = 500
)

// decisionKinds are the inventory kinds a discovery decision may name (from
// the kinds registry).
var decisionKinds = kinds.DecisionKinds()

// AgentView is one entry of GET /api/v1/agents.
type AgentView struct {
	ID          string            `json:"id"`
	Hostname    string            `json:"hostname"`
	DisplayHost string            `json:"display_host"`
	Version     string            `json:"version"`
	Tags        map[string]string `json:"tags"` // effective tags; before the first Output, token and reported tags
	LastSeenAt  *time.Time        `json:"last_seen_at"`
	Silent      bool              `json:"silent"`
	Revoked     bool              `json:"revoked"`
	CheckCount  int               `json:"check_count"` // assigned checks, heartbeat excluded
	ClockSkewMS int64             `json:"clock_skew_ms"`
	// Upgrade is the agent's place in the agent_upgrades rollout; never
	// nil from this central.
	Upgrade *agents.AgentUpgrade `json:"upgrade"`
	// Vulnerabilities is the agent's open vulnerability matches (actionable
	// CVEs and all open matches); nil without a stored package report.
	Vulnerabilities *AgentVulnCounts `json:"vulnerabilities"`
}

// DiscoveredGroup is one inventory item, grouped across agents, of GET
// /api/v1/discovered.
type DiscoveredGroup struct {
	Kind     string   `json:"kind"`
	Identity string   `json:"identity"`
	Display  string   `json:"display"`
	Status   string   `json:"status"` // waiting|ignored
	Agents   []string `json:"agents"` // display hosts of Hosts (same order and limit)
	Count    int      `json:"count"`
	// Description is the first non-empty description of the group's items.
	Description string `json:"description"`
	// Hosts are the group's hosts sorted by display host and truncated to
	// ?hosts_limit=.
	Hosts []DiscoveredHost `json:"hosts"`
	// States counts the hosts per state over all of the group's hosts.
	States map[string]int `json:"states"`
	// Decisions are the ignore decisions of the item (status=ignored only),
	// global first, then by display host and agent id.
	Decisions []Decision `json:"decisions"`
	// Rules are the ignore rules deciding the group's hosts, by name, counted
	// over all hosts (status=ignored only).
	Rules []DiscoveredRule `json:"rules"`
	// Builtin counts the hosts whose agent reports the item ignored-builtin.
	Builtin int `json:"builtin"`
	// Vendors counts a java group's hosts by Java runtime vendor, over all
	// hosts, by count descending then vendor ("" for hosts whose agent
	// could not tell, or does not report it). Omitted for other kinds.
	Vendors []JavaVendorCount `json:"vendors,omitempty"`
}

// DiscoveredRule is an ignore rule deciding Count hosts of an ignored group.
type DiscoveredRule struct {
	Name  string `json:"name"`
	File  string `json:"file"`
	Count int    `json:"count"`
}

// DiscoveredHost is one host of a DiscoveredGroup. Vendor, Version and
// VendorSource are a java item's runtime on that host (see GET
// /api/v1/java); omitted when empty.
type DiscoveredHost struct {
	AgentID      string `json:"agent_id"`
	DisplayHost  string `json:"display_host"`
	State        string `json:"state"`
	Vendor       string `json:"vendor,omitempty"`
	Version      string `json:"version,omitempty"`
	VendorSource string `json:"vendor_source,omitempty"`
}

// Decision is a one-off discovery decision. AgentID "" applies to all agents.
type Decision struct {
	ID        int64     `json:"id"`
	AgentID   string    `json:"agent_id"`
	Kind      string    `json:"kind"`
	Identity  string    `json:"identity"`
	Action    string    `json:"action"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	// DisplayHost is the agent's display host, retired agents included; ""
	// for a global decision and for an agent id with no agent row.
	DisplayHost  string `json:"display_host"`
	AgentRetired bool   `json:"agent_retired"`
	// Reporting is how many live servers report the item now. It is set
	// only on the global decisions of GET /api/v1/discovery/decisions, and
	// only once agents are loaded.
	Reporting *int `json:"reporting,omitempty"`
}

// putDecisionResponse is the POST /api/v1/discovery/decisions answer;
// Cleared is set only for clear_server_watches.
type putDecisionResponse struct {
	Decision
	Cleared *[]Decision `json:"cleared,omitempty"`
}

// MemberStatus is the current status of one service member.
type MemberStatus struct {
	Check  string       `json:"check"`
	Status check.Status `json:"status"`
}

// ServiceStatus is one entry of GET /api/v1/services.
type ServiceStatus struct {
	Name    string         `json:"name"`
	Display string         `json:"display"`
	Status  string         `json:"status"` // up|degraded|down|unknown
	Up      int            `json:"up"`
	Total   int            `json:"total"`
	Members []MemberStatus `json:"members"`
}

func (s *Server) adminRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/agents", s.handleAgents)
	api.HandleFunc("POST /api/v1/agents/{id}/revoke", s.handleAgentAction("agent.revoke", (*agents.Manager).Revoke))
	api.HandleFunc("DELETE /api/v1/agents/{id}", s.handleAgentAction("agent.retire", (*agents.Manager).Retire))
	api.HandleFunc("POST /api/v1/agents/{id}/reset-key", s.handleAgentAction("agent.reset_key", (*agents.Manager).ResetKey))
	api.HandleFunc("POST /api/v1/agents/{id}/upgrade", s.handleUpgradeNow)
	api.HandleFunc("GET /api/v1/agent-upgrades", s.handleAgentUpgrades)
	api.HandleFunc("GET /api/v1/discovered", s.handleDiscovered)
	api.HandleFunc("GET /api/v1/discovery/decisions", s.handleListDecisions)
	api.HandleFunc("POST /api/v1/discovery/decisions", s.handlePutDecision)
	api.HandleFunc("DELETE /api/v1/discovery/decisions/{id}", s.handleDeleteDecision)
	api.HandleFunc("GET /api/v1/services", s.handleServices)
}

// writeAdminError maps an error to its admin API response.
func writeAdminError(w http.ResponseWriter, r *http.Request, err error) {
	for _, m := range []struct {
		err  error
		code int
		msg  string
	}{
		{store.ErrAgentNotFound, http.StatusNotFound, "agent not found"},
		{store.ErrCheckNotFound, http.StatusNotFound, "check not found"},
		{store.ErrIncidentNotFound, http.StatusNotFound, "incident not found"},
		{store.ErrMuteNotFound, http.StatusNotFound, "mute not found"},
		{store.ErrUIObjectNotFound, http.StatusNotFound, "config object not found"},
		{store.ErrUIObjectExists, http.StatusConflict, "config object already exists"},
		{store.ErrVersionConflict, http.StatusConflict, "object changed since you opened it"},
		{store.ErrNotLeader, http.StatusServiceUnavailable, "not leader"},
		{store.ErrNoteNotFound, http.StatusNotFound, "note not found"},
		{store.ErrDecisionNotFound, http.StatusNotFound, "decision not found"},
		{store.ErrDecisionChanged, http.StatusConflict, "decision changed since you opened it"},
		{store.ErrWindowNotFound, http.StatusNotFound, "maintenance window not found"},
		{store.ErrWindowEnded, http.StatusConflict, "maintenance window has ended"},
		{store.ErrTooManyWindows, http.StatusConflict,
			fmt.Sprintf("too many active maintenance windows (%d); end one first", maxActiveWindows)},
	} {
		if errors.Is(err, m.err) {
			writeJSON(w, m.code, errorBody(m.msg))
			return
		}
	}
	slog.Error("admin request", "method", r.Method, "path", r.URL.Path, "error", err)
	writeJSON(w, http.StatusInternalServerError, errorBody("internal error"))
}

// handleAgents lists the agents by display host, paged like GET
// /api/v1/checks by limit (1..1000; all rows without it) and offset.
// X-Total-Count is the number of agents.
func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, err := parseLimit(q, 0, maxChecksLimit)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		if offset, err = strconv.Atoi(v); err != nil || offset < 0 {
			writeJSON(w, http.StatusBadRequest, errorBody(errInvalidOffset.Error()))
			return
		}
	}
	list, err := s.manager.Agents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	outs := s.manager.Outputs()
	rollout := s.manager.RolloutOf(list)
	views := make([]AgentView, 0, len(list))
	for _, a := range list { // sorted by display host
		out := outs[a.ID]
		tags := s.effectiveTags(outs, a.Agent)
		count := 0
		for _, d := range out.Checks {
			if d.Source != "heartbeat" {
				count++
			}
		}
		views = append(views, AgentView{
			ID: a.ID, Hostname: a.Hostname, DisplayHost: a.DisplayHost, Version: a.Version, Tags: tags,
			LastSeenAt: a.LastSeenAt, Silent: a.Silent, Revoked: a.RevokedAt != nil,
			CheckCount: count, ClockSkewMS: s.manager.ClockSkew(a.ID).Milliseconds(),
			Upgrade: new(rollout.Agents[a.ID]), Vulnerabilities: s.agentVulnCounts(a.ID),
		})
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(len(views)))
	views = views[min(offset, len(views)):]
	if limit > 0 && len(views) > limit {
		views = views[:limit]
	}
	writeJSON(w, http.StatusOK, views)
}

// handleAgentAction runs the Manager method act on the agent named by the
// path, records audit action after it succeeded and answers 204. The action
// ignores the client going away, so it is never applied half way.
func (s *Server) handleAgentAction(action string, act func(m *agents.Manager, ctx context.Context, id string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, id := context.WithoutCancel(r.Context()), r.PathValue("id")
		if err := act(s.manager, ctx, id); err != nil {
			writeAdminError(w, r, err)
			return
		}
		s.audit(ctx, r, action, "agent", id, nil)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handleDiscovered(w http.ResponseWriter, r *http.Request) {
	hostsLimit := defaultHostsLimit
	if v := r.URL.Query().Get("hosts_limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxHostsLimit {
			writeJSON(w, http.StatusBadRequest, errorBody("invalid hosts_limit"))
			return
		}
		hostsLimit = n
	}
	status := r.URL.Query().Get("status")
	if status == "" {
		status = "waiting"
	}
	if status != "waiting" && status != "ignored" {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid status"))
		return
	}
	list, err := s.st.ListAgentSummaries(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	outs := s.manager.Outputs()
	byKey := map[[2]string]*DiscoveredGroup{}
	groups := []*DiscoveredGroup{}
	newGroup := func(kind, identity string) *DiscoveredGroup {
		g := &DiscoveredGroup{Kind: kind, Identity: identity, Status: status, Agents: []string{},
			Hosts: []DiscoveredHost{}, States: map[string]int{}, Decisions: []Decision{}, Rules: []DiscoveredRule{}}
		byKey[[2]string{kind, identity}] = g
		groups = append(groups, g)
		return g
	}
	// ruleAt indexes each group's Rules by rule name.
	ruleAt := map[*DiscoveredGroup]map[string]int{}
	// vendorsOf counts each java group's hosts by runtime vendor.
	vendorsOf := map[*DiscoveredGroup]map[string]int{}
	for _, a := range list { // sorted by display host
		out, ok := outs[a.ID]
		if !ok {
			continue
		}
		items := out.Waiting
		if status == "ignored" {
			items = out.Ignored
		}
		for _, it := range items {
			g, ok := byKey[[2]string{it.Kind, it.Identity}]
			if !ok {
				g = newGroup(it.Kind, it.Identity)
			}
			if status == "ignored" {
				// counted over all hosts, before the hosts_limit cut
				switch why := out.Why[it.Kind+"|"+it.Identity]; why.Reason {
				case agents.WhyRule:
					if ruleAt[g] == nil {
						ruleAt[g] = map[string]int{}
					}
					i, ok := ruleAt[g][why.RuleName]
					if !ok {
						i = len(g.Rules)
						ruleAt[g][why.RuleName] = i
						g.Rules = append(g.Rules, DiscoveredRule{Name: why.RuleName, File: why.RuleFile})
					}
					g.Rules[i].Count++
				case agents.WhyBuiltin:
					g.Builtin++
				}
			}
			if g.Display == "" {
				g.Display = it.Display
			}
			if g.Description == "" {
				g.Description = it.Description
			}
			g.Hosts = append(g.Hosts, DiscoveredHost{AgentID: a.ID, DisplayHost: a.DisplayHost, State: it.State,
				Vendor: it.Vendor, Version: it.Version, VendorSource: it.VendorSource})
			g.States[it.State]++
			g.Count++
			if it.Kind == "java" {
				// counted over all hosts, before the hosts_limit cut
				if vendorsOf[g] == nil {
					vendorsOf[g] = map[string]int{}
				}
				vendorsOf[g][it.Vendor]++
			}
		}
	}
	for g, counts := range vendorsOf {
		g.Vendors = vendorCounts(counts)
	}
	if status == "ignored" {
		if err := s.addIgnoreDecisions(r.Context(), byKey, newGroup); err != nil {
			writeAdminError(w, r, err)
			return
		}
	}
	slices.SortFunc(groups, func(a, b *DiscoveredGroup) int {
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Identity, b.Identity)
	})
	out := make([]DiscoveredGroup, len(groups))
	for i, g := range groups {
		slices.SortFunc(g.Hosts, func(a, b DiscoveredHost) int {
			return cmp.Or(strings.Compare(a.DisplayHost, b.DisplayHost), strings.Compare(a.AgentID, b.AgentID))
		})
		slices.SortFunc(g.Rules, func(a, b DiscoveredRule) int { return strings.Compare(a.Name, b.Name) })
		if len(g.Hosts) > hostsLimit {
			g.Hosts = g.Hosts[:hostsLimit]
		}
		// agents is kept for compatibility: the display hosts of hosts, so
		// it is bounded the same way; count is the total.
		g.Agents = make([]string, len(g.Hosts))
		for j, h := range g.Hosts {
			g.Agents[j] = h.DisplayHost
		}
		out[i] = *g
	}
	writeJSON(w, http.StatusOK, out)
}

// addIgnoreDecisions joins every ignore decision to the ignored group of its
// item, creating a group (with no hosts) for a decision no server currently
// ignores, so every ignore stays undoable.
func (s *Server) addIgnoreDecisions(ctx context.Context, byKey map[[2]string]*DiscoveredGroup,
	newGroup func(kind, identity string) *DiscoveredGroup) error {
	ds, err := s.st.ListDecisions(ctx)
	if err != nil {
		return err
	}
	hosts, err := s.agentHosts(ctx)
	if err != nil {
		return err
	}
	ignores := slices.DeleteFunc(ds, func(d store.Decision) bool { return d.Action != "ignore" })
	for _, d := range s.decisionViews(ignores, hosts) {
		g, ok := byKey[[2]string{d.Kind, d.Identity}]
		if !ok {
			g = newGroup(d.Kind, d.Identity)
			g.Display = d.Identity
		}
		g.Decisions = append(g.Decisions, d)
	}
	for _, g := range byKey {
		slices.SortFunc(g.Decisions, func(a, b Decision) int {
			return cmp.Or(cmp.Compare(boolInt(a.AgentID != ""), boolInt(b.AgentID != "")),
				strings.Compare(a.DisplayHost, b.DisplayHost), strings.Compare(a.AgentID, b.AgentID))
		})
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// agentHosts returns the display host of every agent, retired included.
func (s *Server) agentHosts(ctx context.Context) (map[string]store.AgentHost, error) {
	return s.st.AgentHosts(ctx)
}

// decisionViews converts ds, filling display_host and agent_retired from
// hosts. It never returns nil.
func (s *Server) decisionViews(ds []store.Decision, hosts map[string]store.AgentHost) []Decision {
	out := make([]Decision, len(ds))
	for i, d := range ds {
		h := hosts[d.AgentID]
		if d.AgentID == "" {
			h = store.AgentHost{}
		}
		out[i] = Decision{ID: d.ID, AgentID: d.AgentID, Kind: d.Kind, Identity: d.Identity, Action: d.Action,
			CreatedBy: d.CreatedBy, CreatedAt: d.CreatedAt, DisplayHost: h.DisplayHost, AgentRetired: h.Retired}
	}
	return out
}

func (s *Server) handleListDecisions(w http.ResponseWriter, r *http.Request) {
	ds, err := s.st.ListDecisions(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	hosts, err := s.agentHosts(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	views := s.decisionViews(ds, hosts)
	if s.manager.Ready() {
		reporting, err := s.reportingCounts(r.Context())
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		for i := range views {
			if views[i].AgentID == "" {
				n := reporting[[2]string{views[i].Kind, views[i].Identity}]
				views[i].Reporting = &n
			}
		}
	}
	writeJSON(w, http.StatusOK, views)
}

// reportingCounts counts, by kind and identity, the live (not retired)
// agents whose inventory reports the item now: its verdict in their last
// computed Output, without the items kept watched after they went missing.
func (s *Server) reportingCounts(ctx context.Context) (map[[2]string]int, error) {
	list, err := s.st.ListAgentSummaries(ctx)
	if err != nil {
		return nil, err
	}
	outs := s.manager.Outputs()
	counts := map[[2]string]int{}
	for _, a := range list {
		out, ok := outs[a.ID]
		if !ok {
			continue
		}
		for key, why := range out.Why {
			kind, identity, ok := strings.Cut(key, "|")
			if !ok || why.Missing {
				continue
			}
			counts[[2]string{kind, identity}]++
		}
	}
	return counts, nil
}

// recomputeAgents applies a decision change to every agent's checks.
func (s *Server) recomputeAgents(ctx context.Context, cause, target string) {
	bctx, flush := s.engine.WithResolveBatch(ctx, cause, target, time.Now())
	defer func() {
		if err := flush(); err != nil {
			slog.Error("flush quiet resolve notifications", "cause", cause, "error", err)
		}
	}()
	if err := s.manager.RecomputeAll(bctx); err != nil {
		slog.Error("recompute agents after decision change", "error", err)
		return
	}
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	s.syncOpenIncidentRoutes(bctx, s.runtime(), time.Now())
}

func (s *Server) handlePutDecision(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AgentID  string `json:"agent_id"`
		Kind     string `json:"kind"`
		Identity string `json:"identity"`
		Action   string `json:"action"`
		// ClearServerWatches also deletes every per-server watch decision of
		// the item (a global ignore only), so the item stops everywhere.
		ClearServerWatches bool `json:"clear_server_watches"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	switch {
	case !slices.Contains(decisionKinds, req.Kind):
		writeJSON(w, http.StatusBadRequest, errorBody("invalid kind"))
		return
	case req.Identity == "":
		writeJSON(w, http.StatusBadRequest, errorBody("invalid identity"))
		return
	case req.Action != "watch" && req.Action != "ignore":
		writeJSON(w, http.StatusBadRequest, errorBody("invalid action"))
		return
	case req.ClearServerWatches && (req.AgentID != "" || req.Action != "ignore"):
		writeJSON(w, http.StatusBadRequest, errorBody(`clear_server_watches needs agent_id "" and action ignore`))
		return
	}
	ctx := context.WithoutCancel(r.Context())
	hosts := map[string]store.AgentHost{}
	if req.AgentID != "" {
		a, err := s.st.AgentByID(ctx, req.AgentID)
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		hosts[a.ID] = store.AgentHost{DisplayHost: a.DisplayHost, Retired: a.RetiredAt != nil}
	}
	in := store.Decision{AgentID: req.AgentID, Kind: req.Kind, Identity: req.Identity,
		Action: req.Action, CreatedBy: actor(r), CreatedAt: time.Now()}
	var d store.Decision
	var cleared []store.Decision
	var err error
	if req.ClearServerWatches {
		d, cleared, err = s.st.IgnoreEverywhere(ctx, in)
	} else {
		d, err = s.st.PutDecision(ctx, in)
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	cause := alert.QuietCauseConfig
	if req.Action == "ignore" {
		cause = alert.QuietCauseIgnore
	}
	s.recomputeAgents(ctx, cause, req.Identity)
	id := strconv.FormatInt(d.ID, 10)
	s.audit(ctx, r, "discovery.decide", "decision", id, map[string]string{
		"agent_id": d.AgentID, "kind": d.Kind, "identity": d.Identity, "action": d.Action,
		"previous_action": d.Previous})
	for _, c := range cleared {
		s.audit(ctx, r, "discovery.undecide", "decision", strconv.FormatInt(c.ID, 10), map[string]string{
			"agent_id": c.AgentID, "kind": c.Kind, "identity": c.Identity, "action": c.Action, "cleared_by": id})
	}
	resp := putDecisionResponse{Decision: s.decisionViews([]store.Decision{d}, hosts)[0]}
	if req.ClearServerWatches {
		if len(cleared) > 0 {
			all, err := s.agentHosts(ctx)
			if err != nil {
				// the decisions are written and audited; only the hosts are missing
				slog.Error("agent hosts for cleared decisions", "error", err)
			} else {
				hosts = all
			}
		}
		views := s.decisionViews(cleared, hosts)
		resp.Cleared = &views
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleDeleteDecision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid id"))
		return
	}
	action := r.URL.Query().Get("action")
	if action != "" && action != "watch" && action != "ignore" {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid action"))
		return
	}
	ctx := context.WithoutCancel(r.Context())
	d, err := s.st.DeleteDecision(ctx, id, action)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	cause := alert.QuietCauseConfig
	if d.Action == "watch" {
		cause = alert.QuietCauseIgnore
	}
	s.recomputeAgents(ctx, cause, d.Identity)
	s.audit(ctx, r, "discovery.undecide", "decision", strconv.FormatInt(id, 10), map[string]string{
		"agent_id": d.AgentID, "kind": d.Kind, "identity": d.Identity, "action": d.Action})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	out := []ServiceStatus{}
	rt := s.runtime()
	if rt == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	silent, err := s.manager.SilentAgents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	// A silent agent's checks are unknown, but its heartbeat keeps its own
	// (down) state.
	members := serviceMembers(s.liveChecks(), s.engine.SnapshotAll(), silent)

	names := make([]string, 0, len(rt.Config.Services))
	for _, svc := range rt.Config.Services {
		names = append(names, svc.Name)
	}
	slices.Sort(names)
	for _, name := range names {
		ms := members[name]
		roll := rt.Services.Rollup(name, ms)
		view := ServiceStatus{Name: roll.Name, Display: roll.Display, Status: roll.Status, Up: roll.Up,
			Total: roll.Total, Members: make([]MemberStatus, len(ms))}
		for i, m := range ms {
			view.Members[i] = MemberStatus{Check: m.Check, Status: m.Status}
		}
		out = append(out, view)
	}
	writeJSON(w, http.StatusOK, out)
}
