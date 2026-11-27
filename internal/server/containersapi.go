package server

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/agentproto"
	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/imageref"
)

// The containers inventory: GET /api/v1/inventory/containers lists every
// container item the agents report, one row per server and identity (a
// compose service with its replicas, or a standalone container), whatever
// its verdict, plus the watched ones no longer reported (state removed).
// Like GET /api/v1/java it reads the agents' last computed Outputs, so it
// never decodes stored inventory; a watched row's replicas, health and
// restarts come from its check's latest result (Engine.LatestInfo), which
// is blank after a restart or a failover until the check's next result.
// GET /api/v1/servers/{id} adds a containers block per server
// (ServerContainers).
//
// collectContainers gathers the rows from plain inputs; parseContainersQuery
// and buildContainers are pure.

const (
	// containersPerPage is the default page size of GET
	// /api/v1/inventory/containers; maxPerPage caps it.
	containersPerPage = 50
	// maxContainerFilter caps ?host=, ?q=, ?project= and ?image=, in bytes.
	maxContainerFilter = 256
)

// The states of a ContainerRow: the item's coarse state, or removed for a
// watched identity the agent no longer reports.
const (
	containerRemoved = "removed"
)

// The health values of a ContainerRow: Docker's, none (the container has
// no health check), or unknown (no detail yet: the item is not watched, or
// its check has no result since this node became leader).
const (
	healthNone    = "none"
	healthUnknown = "unknown"
)

var (
	containerSorts    = []string{"status", "host", "name", "image", "restarts"}
	containerStates   = []string{agentproto.ContainerStateRunning, agentproto.ContainerStateStopped, containerRemoved}
	containerHealths  = []string{"healthy", "unhealthy", "starting", healthNone, healthUnknown}
	containerVerdicts = []string{"watch", "ignore", "waiting"}

	errInvalidContainerFilter = errors.New("invalid filter: host, q, project and image are at most 256 bytes")
	errInvalidContainerServer = errors.New("invalid server: want an agent id")
	errInvalidContainerState  = errors.New("invalid state: want running, stopped or removed")
	errInvalidHealth          = errors.New("invalid health: want healthy, unhealthy, starting, none or unknown")
	errInvalidVerdict         = errors.New("invalid verdict: want watch, ignore or waiting")
)

// ContainersQuery is a parsed GET /api/v1/inventory/containers query.
type ContainersQuery struct {
	// Server keeps the rows of this one server (its agent id, exactly).
	Server string
	// Host keeps the rows whose display host starts with it
	// (case-insensitive).
	Host string
	// Q is matched case-insensitively against the host, identity, image,
	// project, service and check name.
	Q string
	// Project keeps the rows of this compose project (case-insensitive).
	Project string
	// Image keeps the rows whose image contains it (case-insensitive), or,
	// when it holds a "*" or "?", whose normalised image name it matches as
	// a discovery rule's image pattern does.
	Image string
	// States, Healths, Verdicts and Statuses keep the rows with one of
	// them; empty keeps all. Statuses keep watched rows only.
	States, Healths, Verdicts, Statuses []string
	// Sort is status (problems first, then unwatched), host, name, image or
	// restarts (most first).
	Sort          string
	Page, PerPage int
}

// oneOfList parses a comma list whose every value is in allowed.
func oneOfList(v string, allowed []string, bad error) ([]string, error) {
	list := commaList(v)
	for _, s := range list {
		if !slices.Contains(allowed, s) {
			return nil, bad
		}
	}
	return list, nil
}

// parseContainersQuery reads server, host, q, project, image, state,
// health, verdict, status, sort, page and per_page.
func parseContainersQuery(v url.Values) (ContainersQuery, error) {
	q := ContainersQuery{Server: strings.TrimSpace(v.Get("server")), Host: strings.TrimSpace(v.Get("host")),
		Q: strings.TrimSpace(v.Get("q")), Project: strings.TrimSpace(v.Get("project")),
		Image: strings.TrimSpace(v.Get("image")), Sort: v.Get("sort")}
	for _, s := range []string{q.Host, q.Q, q.Project, q.Image} {
		if len(s) > maxContainerFilter {
			return ContainersQuery{}, errInvalidContainerFilter
		}
	}
	if len(q.Server) > 64 || strings.ContainsFunc(q.Server, func(r rune) bool {
		return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && r != '-' && r != '_'
	}) {
		return ContainersQuery{}, errInvalidContainerServer
	}
	if q.Sort == "" {
		q.Sort = containerSorts[0]
	}
	if !slices.Contains(containerSorts, q.Sort) {
		return ContainersQuery{}, errInvalidSort
	}
	var err error
	if q.States, err = oneOfList(v.Get("state"), containerStates, errInvalidContainerState); err != nil {
		return ContainersQuery{}, err
	}
	if q.Healths, err = oneOfList(v.Get("health"), containerHealths, errInvalidHealth); err != nil {
		return ContainersQuery{}, err
	}
	if q.Verdicts, err = oneOfList(v.Get("verdict"), containerVerdicts, errInvalidVerdict); err != nil {
		return ContainersQuery{}, err
	}
	if q.Statuses, err = parseStatuses(v.Get("status")); err != nil {
		return ContainersQuery{}, err
	}
	if q.Page, err = positiveInt(v.Get("page"), 1, maxPage, errInvalidPage); err != nil {
		return ContainersQuery{}, err
	}
	if q.PerPage, err = positiveInt(v.Get("per_page"), containersPerPage, maxPerPage, errInvalidPerPage); err != nil {
		return ContainersQuery{}, err
	}
	return q, nil
}

// ContainerRow is one container item of GET /api/v1/inventory/containers.
type ContainerRow struct {
	// ServerID is the server's id (its agent id, as in GET
	// /api/v1/servers) and Host its display host.
	ServerID string `json:"server_id"`
	Host     string `json:"host"`
	// Identity is the item's identity (the uptight.name label, else
	// <project>/<service>, else the container name) and Display the
	// agent's label for it.
	Identity string `json:"identity"`
	Display  string `json:"display"`
	// State is running (any replica runs), stopped, or removed (a watched
	// identity whose containers are all gone).
	State string `json:"state"`
	// Runtime is the container engine (docker).
	Runtime string `json:"runtime"`
	// Image is the reference the containers were created from; Project and
	// Service the compose labels ("" for a standalone container).
	Image   string `json:"image"`
	Project string `json:"project"`
	Service string `json:"service"`
	// Replicas counts the containers the agent groups under the identity
	// (0 for a removed row), and RestartPolicy is always or unless-stopped
	// when any replica has it, else the first replica's.
	Replicas      int    `json:"replicas"`
	RestartPolicy string `json:"restart_policy"`
	// Verdict is the discovery verdict (watch, ignore or waiting) and
	// Reason what decided it: decision, rule, default or kept. Rule names
	// the deciding discovery rule; Note says why for a default verdict
	// ("label uptight.watch=true", "restart policy always or
	// unless-stopped").
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Rule    string `json:"rule"`
	Note    string `json:"note"`
	// Watched is true when a live check watches the item (its discovered
	// check, or an agent check of kind container naming it), and Check
	// names that check; "" when none. CheckSource is where that check
	// comes from: discovered (a discovery decision, rule, label or default
	// decides it, so Watch and Ignore apply) or agent_check (an agent_checks
	// entry of the config, which a decision does not change); "" when none.
	Watched     bool   `json:"watched"`
	Check       string `json:"check"`
	CheckSource string `json:"check_source"`
	// Status, StatusLabel, Message and LastResultAt are the check's; ""
	// (and null) when no check watches the item.
	Status       string     `json:"status"`
	StatusLabel  string     `json:"status_label"`
	Message      string     `json:"message"`
	LastResultAt *time.Time `json:"last_result_at"`
	// Health is the worst replica health of the latest result (healthy,
	// unhealthy or starting), none without a health check, or unknown
	// without a latest result.
	Health string `json:"health"`
	// Running and Total are the latest result's running and existing
	// replicas, Restarts the sum of their restart counts and Runs its
	// crash-loop runs; null without a latest result.
	Running  *int `json:"running"`
	Total    *int `json:"total"`
	Restarts *int `json:"restarts"`
	Runs     *int `json:"runs"`
	// OOMKilled is set when a replica's last exit was an out-of-memory
	// kill; ImageVersion is the image's org.opencontainers.image.version.
	OOMKilled    bool   `json:"oom_killed"`
	ImageVersion string `json:"image_version"`
}

// ContainersView is the GET /api/v1/inventory/containers response.
type ContainersView struct {
	Sort    string `json:"sort"`
	Page    int    `json:"page"`
	PerPage int    `json:"per_page"`
	// Total counts every row; Matched the rows every filter keeps, which
	// the pages split.
	Total   int `json:"total"`
	Matched int `json:"matched"`
	// States and Healths count the rows every other filter keeps (their own
	// filter left out, so each count says what choosing that value would
	// show), by value; every value is present.
	States     map[string]int `json:"states"`
	Healths    map[string]int `json:"healths"`
	Containers []ContainerRow `json:"containers"`
	// NeedsAgent lists the servers whose agent is too old for container
	// checks (the version gate), so their containers are neither listed
	// nor watched; [] when none. The server filter applies to it.
	NeedsAgent []ContainerAgentNote `json:"needs_agent"`
}

// ContainerAgentNote is a server whose agent needs upgrading to watch its
// containers.
type ContainerAgentNote struct {
	ServerID string `json:"server_id"`
	Host     string `json:"host"`
	// Version is the agent's version and Needs the release it needs.
	Version string `json:"version"`
	Needs   string `json:"needs"`
}

// containerServer is one server whose container items collectContainers
// lists.
type containerServer struct {
	ID, Host string
}

// containerSources are the inputs collectContainers reads.
type containerSources struct {
	servers []containerServer
	// outputs are the agents' last computed Outputs, by agent id.
	outputs map[string]agents.Output
	// checks are the live checks' rows by name.
	checks map[string]CheckStatus
	// latest returns a check's latest container detail.
	latest func(name string) (check.ContainerInfo, bool)
}

// containerWatcher is the live check watching a container identity.
type containerWatcher struct {
	name, source string
}

// containerWatchers maps each container identity of out to the live check
// watching it: its discovered check, or else an agent check of kind
// container naming it.
func containerWatchers(out agents.Output) map[string]containerWatcher {
	m := map[string]containerWatcher{}
	for _, src := range []string{"discovered", "agent_check"} {
		for _, c := range out.Checks { // sorted by name: the first one wins
			if c.Kind != agentproto.ContainerKind || c.Source != src {
				continue
			}
			if _, ok := m[c.Identity]; !ok {
				m[c.Identity] = containerWatcher{name: c.Name, source: c.Source}
			}
		}
	}
	return m
}

// containersGated is the release an agent's Output needs for its
// containers, or "" when the version gate removed none.
func containersGated(out agents.Output) string {
	return cmp.Or(out.Gated[agentproto.ContainerKind], out.Gated[agentproto.ContainerRuntimeKind])
}

// containersNeedsAgent lists, in the order of in.servers, the servers kept
// by server (all when "") whose agent the version gate stops from watching
// containers.
func containersNeedsAgent(in containerSources, server string) []ContainerAgentNote {
	notes := []ContainerAgentNote{}
	for _, s := range in.servers {
		out, ok := in.outputs[s.ID]
		if !ok || (server != "" && s.ID != server) {
			continue
		}
		if needs := containersGated(out); needs != "" {
			notes = append(notes, ContainerAgentNote{ServerID: s.ID, Host: s.Host, Version: out.Version, Needs: needs})
		}
	}
	return notes
}

// restartPolicyOf is always or unless-stopped when a replica has it, else
// the first replica's policy.
func restartPolicyOf(c *agentproto.ContainerItem) string {
	if c == nil || len(c.Replicas) == 0 {
		return ""
	}
	for _, r := range c.Replicas {
		if r.RestartPolicy == agentproto.RestartAlways || r.RestartPolicy == agentproto.RestartUnlessStopped {
			return r.RestartPolicy
		}
	}
	return c.Replicas[0].RestartPolicy
}

// withContainerCheck fills r's check fields from the check's row and latest
// detail, when a check watches it.
func withContainerCheck(r ContainerRow, in containerSources) ContainerRow {
	r.Health = healthUnknown
	if r.Check == "" {
		return r
	}
	r.Watched = true
	if cs, ok := in.checks[r.Check]; ok {
		r.Status, r.StatusLabel, r.Message, r.LastResultAt = cs.Status.String(), cs.StatusLabel, cs.Message, cs.LastResultAt
	}
	if in.latest == nil {
		return r
	}
	ci, ok := in.latest(r.Check)
	if !ok || ci.Kind != agentproto.ContainerKind {
		return r
	}
	r.Health = cmp.Or(ci.Health, healthNone)
	running, total, runs := ci.Running, ci.Total, ci.Runs
	restarts := 0
	for _, rep := range ci.Replicas {
		restarts += rep.RestartCount
	}
	r.Running, r.Total, r.Runs, r.Restarts = &running, &total, &runs, &restarts
	r.OOMKilled, r.ImageVersion = ci.OOMKilled, ci.ImageVersion
	r.Image, r.Project, r.Service = cmp.Or(r.Image, ci.Image), cmp.Or(r.Project, ci.Project), cmp.Or(r.Service, ci.Service)
	r.Runtime = cmp.Or(r.Runtime, ci.Runtime)
	return r
}

// collectContainers is one row per container item of each server's Output
// (servers without one are skipped), then one per watched identity the
// agent no longer reports, by server in the order of in.servers.
func collectContainers(in containerSources) []ContainerRow {
	rows := []ContainerRow{}
	for _, s := range in.servers {
		out, ok := in.outputs[s.ID]
		if !ok {
			continue
		}
		watchers := containerWatchers(out)
		seen := map[string]bool{}
		for _, it := range out.Items[agentproto.ContainerKind] {
			seen[it.Identity] = true
			why := out.Why[agentproto.ContainerKind+"|"+it.Identity]
			r := ContainerRow{ServerID: s.ID, Host: s.Host, Identity: it.Identity, Display: it.Display,
				State: it.State, Verdict: cmp.Or(why.Action, "waiting"), Reason: why.Reason, Rule: why.RuleName,
				Note: why.Note, Check: watchers[it.Identity].name, CheckSource: watchers[it.Identity].source}
			if c := it.Container; c != nil {
				r.Runtime, r.Image, r.Project, r.Service = c.Runtime, c.Image, c.Project, c.Service
				r.Replicas, r.RestartPolicy = len(c.Replicas), restartPolicyOf(c)
			}
			rows = append(rows, withContainerCheck(r, in))
		}
		// Watched identities no longer reported: a missing discovered item
		// kept watched, or an agent check whose target is gone.
		var gone []string
		for identity := range watchers {
			if !seen[identity] {
				gone = append(gone, identity)
			}
		}
		slices.Sort(gone)
		for _, identity := range gone {
			why := out.Why[agentproto.ContainerKind+"|"+identity]
			r := ContainerRow{ServerID: s.ID, Host: s.Host, Identity: identity, Display: identity,
				State: containerRemoved, Verdict: "watch", Reason: why.Reason, Rule: why.RuleName, Note: why.Note,
				Check: watchers[identity].name, CheckSource: watchers[identity].source}
			rows = append(rows, withContainerCheck(r, in))
		}
	}
	return rows
}

// containerFilter holds a query's text filters in lower case, and its
// server as is.
type containerFilter struct {
	server                  string
	host, q, project, image string
	imageGlob               bool
}

func newContainerFilter(q ContainersQuery) containerFilter {
	return containerFilter{server: q.Server, host: strings.ToLower(q.Host), q: strings.ToLower(q.Q),
		project: strings.ToLower(q.Project), image: strings.ToLower(q.Image),
		imageGlob: strings.ContainsAny(q.Image, "*?")}
}

// matchText reports whether r passes the server, host, q, project and
// image filters.
func (f containerFilter) matchText(r ContainerRow) bool {
	switch {
	case f.server != "" && r.ServerID != f.server:
		return false
	case f.host != "" && !strings.HasPrefix(strings.ToLower(r.Host), f.host):
		return false
	case f.project != "" && !strings.EqualFold(r.Project, f.project):
		return false
	case f.image != "" && f.imageGlob && !imageref.Match(f.image, r.Image):
		return false
	case f.image != "" && !f.imageGlob && !containsFold(r.Image, f.image):
		return false
	}
	return f.q == "" || containsFold(r.Host, f.q) || containsFold(r.Identity, f.q) || containsFold(r.Image, f.q) ||
		containsFold(r.Project, f.q) || containsFold(r.Service, f.q) || containsFold(r.Check, f.q)
}

// keepIn reports whether list is empty or holds v.
func keepIn(list []string, v string) bool { return len(list) == 0 || slices.Contains(list, v) }

// containerStatusRank orders by status, problems first: down, warning,
// unknown, up, then rows no check watches.
func containerStatusRank(status string) int {
	switch status {
	case check.StatusDown.String():
		return 0
	case check.StatusWarning.String():
		return 1
	case check.StatusUnknown.String():
		return 2
	case check.StatusUp.String():
		return 3
	}
	return 4
}

// compareContainerNames orders by host, server id, then identity.
func compareContainerNames(a, b ContainerRow) int {
	return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.ServerID, b.ServerID),
		strings.Compare(a.Identity, b.Identity))
}

// sortContainers orders rows for sort (see ContainersQuery.Sort); ties fall
// back to host, server id and identity.
func sortContainers(rows []ContainerRow, sort string) {
	slices.SortFunc(rows, func(a, b ContainerRow) int {
		switch sort {
		case "status":
			if c := cmp.Compare(containerStatusRank(a.Status), containerStatusRank(b.Status)); c != 0 {
				return c
			}
		case "name":
			if c := cmp.Or(strings.Compare(a.Identity, b.Identity), strings.Compare(a.Host, b.Host)); c != 0 {
				return c
			}
		case "image":
			if c := strings.Compare(a.Image, b.Image); c != 0 {
				return c
			}
		case "restarts":
			if c := compareOpt(a.Restarts, b.Restarts, true); c != 0 {
				return c
			}
		}
		return compareContainerNames(a, b)
	})
}

// facet returns a count of zero for each value.
func facet(values []string) map[string]int {
	m := make(map[string]int, len(values))
	for _, v := range values {
		m[v] = 0
	}
	return m
}

// buildContainers filters, counts, sorts and pages rows. It is pure.
func buildContainers(rows []ContainerRow, q ContainersQuery) ContainersView {
	view := ContainersView{Sort: q.Sort, Page: q.Page, PerPage: q.PerPage, Total: len(rows),
		States: facet(containerStates), Healths: facet(containerHealths), Containers: []ContainerRow{},
		NeedsAgent: []ContainerAgentNote{}}
	f := newContainerFilter(q)
	var kept []ContainerRow
	for _, r := range rows {
		if !f.matchText(r) || !keepIn(q.Verdicts, r.Verdict) || (len(q.Statuses) > 0 && !keepIn(q.Statuses, r.Status)) {
			continue
		}
		state, health := keepIn(q.States, r.State), keepIn(q.Healths, r.Health)
		if health {
			view.States[r.State]++
		}
		if state {
			view.Healths[r.Health]++
		}
		if state && health {
			kept = append(kept, r)
		}
	}
	view.Matched = len(kept)
	sortContainers(kept, q.Sort)
	view.Containers = append(view.Containers, pageOf(kept, q.Page, q.PerPage)...)
	return view
}

// ServerContainers is the containers block of GET /api/v1/servers/{id}:
// what the server's agent reports of containers. Absent for a server
// whose agent reports no container engine, no container and no builtin
// counts.
type ServerContainers struct {
	// Runtime is the container engine the agent reaches (docker), Version
	// its version and APIVersion the API version the agent speaks; Check is
	// the engine's check (<host>:docker-daemon) when one watches it. All ""
	// when the agent reports no engine item.
	Runtime    string `json:"runtime"`
	Version    string `json:"version"`
	APIVersion string `json:"api_version"`
	Check      string `json:"check"`
	// State is the engine item's state: running, stopped (the engine does
	// not answer) or disabled (containers.enabled: false on the agent: no
	// container is watched); "" without an engine item.
	State string `json:"state"`
	// NeedsAgent is the agent release this server's agent needs before
	// central assigns it container checks (the version gate), "" when it
	// runs them: its containers are then neither listed nor watched.
	NeedsAgent string `json:"needs_agent"`
	// Items counts the container items the agent reports, and Watched the
	// live checks watching a container identity (reported or removed).
	Items   int `json:"items"`
	Watched int `json:"watched"`
	// BuiltinCounts counts, by reason ("container:kubernetes",
	// "container:auto-remove", …), the containers the agent saw but never
	// inventories, from its last push to this node; {} when none.
	BuiltinCounts map[string]int `json:"builtin_counts"`
}

// serverContainers builds a server's containers block from its agent's
// Output and last builtin counts; nil when there is nothing to show.
func serverContainers(out agents.Output, builtins map[string]int) *ServerContainers {
	runtimes, items := out.Items[agentproto.ContainerRuntimeKind], out.Items[agentproto.ContainerKind]
	watchers := containerWatchers(out)
	needs := containersGated(out)
	if len(runtimes) == 0 && len(items) == 0 && len(watchers) == 0 && len(builtins) == 0 && needs == "" {
		return nil
	}
	sc := &ServerContainers{Items: len(items), Watched: len(watchers), BuiltinCounts: map[string]int{},
		NeedsAgent: needs}
	for k, n := range builtins {
		sc.BuiltinCounts[k] = n
	}
	if len(runtimes) > 0 {
		rt := runtimes[0]
		sc.Runtime, sc.State = rt.Identity, rt.State
		if c := rt.Container; c != nil {
			sc.Runtime, sc.Version, sc.APIVersion = cmp.Or(c.Runtime, rt.Identity), c.Version, c.APIVersion
		}
		for _, c := range out.Checks {
			if c.Kind == agentproto.ContainerRuntimeKind && c.Identity == rt.Identity {
				sc.Check = c.Name
				break
			}
		}
	}
	return sc
}

func (s *Server) containerRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/inventory/containers", s.handleContainers)
}

func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request) {
	q, err := parseContainersQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	list, err := s.manager.Agents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	in := containerSources{outputs: s.manager.Outputs(), checks: map[string]CheckStatus{},
		latest: func(name string) (check.ContainerInfo, bool) {
			return LatestInfoOf[check.ContainerInfo](s.engine, name)
		}}
	silent := make(map[string]bool, len(list))
	for _, a := range list {
		in.servers = append(in.servers, containerServer{ID: a.ID, Host: a.DisplayHost})
		silent[a.ID] = a.Silent
	}
	// The rows need no incidents: acked and held stay unset.
	lcs, rows := s.liveRows(silent, nil, time.Now())
	for i, lc := range lcs {
		if lc.AgentID != "" && lc.Check.Type == agentproto.ContainerKind {
			in.checks[lc.Name] = rows[i]
		}
	}
	view := buildContainers(collectContainers(in), q)
	view.NeedsAgent = containersNeedsAgent(in, q.Server)
	writeJSON(w, http.StatusOK, view)
}
