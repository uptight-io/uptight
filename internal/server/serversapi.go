package server

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/agents"
	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/store"
)

// The servers inventory: GET /api/v1/servers lists every server Uptight
// knows with its worst status, its check counts and its host facts, and GET
// /api/v1/servers/{id} adds the server's live checks and open incidents.
//
// Today every server is an enrolled, non-retired agent (source "agent").
// Other host sources (a push API, Prometheus, InfluxDB) are meant to add
// rows of their own later, with source "push:<name>" and the like. They
// plug in at two places:
//
//   - serverHosts appends the source's serverHosts to the agents'. A row of
//     such a source has a nil Agent: no enrollment, no fleet actions, and
//     Facts and Tags may be empty (never nil).
//   - serverKey maps a live check row to the key of the server it belongs
//     to; a source whose checks carry no agent id adds its own case there.
//
// Everything else (counting, the worst status, filtering, sorting, paging
// and the detail view) is pure and works on any source's rows.

const (
	// serversPerPage is the default page size of GET /api/v1/servers;
	// maxPerPage caps it.
	serversPerPage = 50
	// serverSourceAgent is the Source of a server known through its
	// enrolled uptight-agent.
	serverSourceAgent = "agent"
)

// serverSorts are the orders GET /api/v1/servers accepts; the first is the
// default.
var serverSorts = []string{"problems", "name", "last_seen"}

// errServerNotFound answers GET /api/v1/servers/{id} for an id no source
// knows (a retired agent included).
var errServerNotFound = errors.New("server not found")

// ServersQuery is a parsed GET /api/v1/servers query.
type ServersQuery struct {
	// Sort is problems (worst status first), name (display host) or
	// last_seen (least recently seen first, never-seen servers before all).
	Sort string
	// Statuses keeps the servers whose worst status is one of them; empty
	// keeps every server.
	Statuses []string
	// Q is matched case-insensitively against the display host, hostname,
	// id and IP facts.
	Q             string
	Page, PerPage int
}

// parseServersQuery reads sort, status, q, page and per_page. status is a
// comma list of up, warning, down and unknown, as on the dashboard
// (critical is a label: use down).
func parseServersQuery(v url.Values) (ServersQuery, error) {
	q := ServersQuery{Sort: v.Get("sort"), Q: strings.TrimSpace(v.Get("q"))}
	if q.Sort == "" {
		q.Sort = serverSorts[0]
	}
	if !slices.Contains(serverSorts, q.Sort) {
		return ServersQuery{}, errInvalidSort
	}
	var err error
	if q.Statuses, err = parseStatuses(v.Get("status")); err != nil {
		return ServersQuery{}, err
	}
	if q.Page, err = positiveInt(v.Get("page"), 1, maxPage, errInvalidPage); err != nil {
		return ServersQuery{}, err
	}
	if q.PerPage, err = positiveInt(v.Get("per_page"), serversPerPage, maxPerPage, errInvalidPerPage); err != nil {
		return ServersQuery{}, err
	}
	return q, nil
}

// ServerAgent is the enrolled uptight-agent behind a server. It is nil on
// a server another source reports: such a server has no enrollment and no
// fleet actions (revoke, retire, reset key, upgrade).
type ServerAgent struct {
	ID         string    `json:"id"`
	Version    string    `json:"version"`
	Revoked    bool      `json:"revoked"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

// ServerRow is one server of GET /api/v1/servers.
type ServerRow struct {
	// ID is unique across sources; for an agent's server it is the agent
	// id.
	ID string `json:"id"`
	// Source says where Uptight knows the server from: "agent", or
	// "<type>:<name>" for a host a data source reports (push:telegraf).
	Source      string     `json:"source"`
	DisplayHost string     `json:"display_host"`
	Hostname    string     `json:"hostname"`
	LastSeenAt  *time.Time `json:"last_seen_at"`
	// Silent is true while the server's source has stopped reporting (an
	// agent that missed its pushes): its checks read unknown, except the
	// agent heartbeat, which reads down.
	Silent bool `json:"silent"`
	// Status is the worst status of the server's checks (up, warning, down
	// or unknown; unknown with no checks), and StatusLabel reads critical
	// when it is down only through disk, cpu, memory or io checks.
	Status      string `json:"status"`
	StatusLabel string `json:"status_label"`
	// Facts are the host fact keys (agentproto.FactKeys) of Tags; never
	// nil, empty when the source reports none.
	Facts map[string]string `json:"facts"`
	// Tags are the server's effective tags, facts included (as in GET
	// /api/v1/agents); never nil.
	Tags map[string]string `json:"tags"`
	// Agent is the agent behind the server; nil for another source.
	Agent *ServerAgent `json:"agent"`
	// Counts counts the server's live checks by status, the vulnerability
	// alert checks left out (as on the dashboard).
	Counts StatusCounts `json:"counts"`
	// Vulnerabilities is the agent's open vulnerability matches when the
	// edition detects vulnerabilities and the agent sent a package report;
	// omitted otherwise (always in the Community edition).
	Vulnerabilities *AgentVulnCounts `json:"vulnerabilities,omitempty"`
}

// ServersView is the GET /api/v1/servers response.
type ServersView struct {
	Sort    string `json:"sort"`
	Page    int    `json:"page"`
	PerPage int    `json:"per_page"`
	// Total counts every server; Matched those the status and q filters
	// keep, which the pages split.
	Total   int `json:"total"`
	Matched int `json:"matched"`
	// Statuses counts every server (filters ignored) by its worst status:
	// Total is the server count and Critical the down servers whose label
	// is critical.
	Statuses StatusCounts `json:"statuses"`
	Servers  []ServerRow  `json:"servers"`
}

// ServerDetail is the GET /api/v1/servers/{id} response: the server's row
// with its live checks (problems first, each with its 24-hour history) and
// the open incidents of those checks (newest first). An incident's group
// is not filled here (GET /api/v1/incidents/{id} has it).
type ServerDetail struct {
	ServerRow
	Checks    []CheckStatus  `json:"checks"`
	Incidents []IncidentView `json:"incidents"`
	// Containers is what the server's agent reports of containers
	// (containersapi.go); absent when it reports none.
	Containers *ServerContainers `json:"containers,omitempty"`
}

// serverHost is one server as its source reports it: its row with Status,
// StatusLabel and Counts still to be computed, and the serverKey of its
// checks.
type serverHost struct {
	row ServerRow
	key string
}

// serverKey is the key of the server a live check row belongs to, "" when
// it belongs to none (a config check without run_from on an agent, an
// internal check). A source whose checks carry no agent id adds its case
// here.
func serverKey(r CheckStatus) string {
	switch {
	case r.AgentID != "":
		return "agent:" + r.AgentID
	case r.Source == sourceCheckSource && r.Host != "":
		return sourceHostKey(r.Host)
	}
	return ""
}

// agentServerHosts turns the non-retired agents into servers. tags returns
// an agent's effective tags and vulns its vulnerability counts (nil when
// the edition has none). The order of list is kept.
func agentServerHosts(list []agents.AgentStatus, tags func(store.Agent) map[string]string,
	vulns func(id string) *AgentVulnCounts) []serverHost {
	out := make([]serverHost, 0, len(list))
	for _, a := range list {
		t := tags(a.Agent)
		if t == nil {
			t = map[string]string{}
		}
		out = append(out, serverHost{key: "agent:" + a.ID, row: ServerRow{
			ID: a.ID, Source: serverSourceAgent, DisplayHost: a.DisplayHost, Hostname: a.Hostname,
			LastSeenAt: a.LastSeenAt, Silent: a.Silent, Facts: factsOf(t), Tags: t,
			Agent:           &ServerAgent{ID: a.ID, Version: a.Version, Revoked: a.RevokedAt != nil, EnrolledAt: a.EnrolledAt},
			Vulnerabilities: vulns(a.ID),
		}})
	}
	return out
}

// checksByServer groups rows by serverKey, keeping their order; rows of no
// server are dropped.
func checksByServer(rows []CheckStatus) map[string][]CheckStatus {
	out := map[string][]CheckStatus{}
	for _, r := range rows {
		if k := serverKey(r); k != "" {
			out[k] = append(out[k], r)
		}
	}
	return out
}

// withChecks is host's row with its status, label and counts from rows,
// the server's own checks. Nil Facts and Tags become empty maps.
func withChecks(host serverHost, rows []CheckStatus) ServerRow {
	row := host.row
	if row.Facts == nil {
		row.Facts = map[string]string{}
	}
	if row.Tags == nil {
		row.Tags = map[string]string{}
	}
	row.Status, row.Counts = worstStatus(rows), countStatuses(rows)
	row.StatusLabel = groupStatusLabel("server", row.Status, row.Counts)
	return row
}

// serverRows is every host's row with its checks counted from rows (the
// live check rows, vulnerability alert checks already left out), in the
// order of hosts.
func serverRows(hosts []serverHost, rows []CheckStatus) []ServerRow {
	by := checksByServer(rows)
	out := make([]ServerRow, len(hosts))
	for i, h := range hosts {
		out[i] = withChecks(h, by[h.key])
	}
	return out
}

// ipFactKeys are the facts q matches besides the names.
var ipFactKeys = []string{"ip", "ips", "ec2.local_ipv4", "ec2.public_ipv4"}

// matchServer reports whether r passes q's status and text filters; lq is
// q.Q in lower case.
func matchServer(r ServerRow, q ServersQuery, lq string) bool {
	if len(q.Statuses) > 0 && !slices.Contains(q.Statuses, r.Status) {
		return false
	}
	if lq == "" || containsFold(r.DisplayHost, lq) || containsFold(r.Hostname, lq) || containsFold(r.ID, lq) {
		return true
	}
	for _, k := range ipFactKeys {
		if containsFold(r.Facts[k], lq) {
			return true
		}
	}
	return false
}

// compareServerNames orders by display host, then id.
func compareServerNames(a, b ServerRow) int {
	return cmp.Or(strings.Compare(a.DisplayHost, b.DisplayHost), strings.Compare(a.ID, b.ID))
}

// sortServers orders rows for sort: problems (worst status first, a
// critical-only down after other downs, then more down and warning checks
// first), name, or last_seen (least recently seen first; never seen
// first of all). Ties fall back to the name.
func sortServers(rows []ServerRow, sort string) {
	slices.SortFunc(rows, func(a, b ServerRow) int {
		switch sort {
		case "problems":
			if d := groupRank(b.Status) - groupRank(a.Status); d != 0 {
				return d
			}
			// A down caused only by resources (critical) ranks after a
			// down service check: the label says less is broken.
			if ca, cb := a.StatusLabel == alert.LabelCritical, b.StatusLabel == alert.LabelCritical; ca != cb {
				if ca {
					return 1
				}
				return -1
			}
			if d := (b.Counts.Down + b.Counts.Warning) - (a.Counts.Down + a.Counts.Warning); d != 0 {
				return d
			}
		case "last_seen":
			switch {
			case a.LastSeenAt == nil && b.LastSeenAt != nil:
				return -1
			case a.LastSeenAt != nil && b.LastSeenAt == nil:
				return 1
			case a.LastSeenAt != nil:
				if c := a.LastSeenAt.Compare(*b.LastSeenAt); c != 0 {
					return c
				}
			}
		}
		return compareServerNames(a, b)
	})
}

// countServers counts rows by worst status: Total is len(rows) and
// Critical the down rows labelled critical.
func countServers(rows []ServerRow) StatusCounts {
	c := StatusCounts{Total: len(rows)}
	for _, r := range rows {
		switch r.Status {
		case check.StatusUp.String():
			c.Up++
		case check.StatusWarning.String():
			c.Warning++
		case check.StatusDown.String():
			c.Down++
			if r.StatusLabel == alert.LabelCritical {
				c.Critical++
			}
		default:
			c.Unknown++
		}
	}
	return c
}

// buildServers filters, sorts and pages rows. It is pure; Statuses and
// Total count every row, Matched the rows the filters keep.
func buildServers(rows []ServerRow, q ServersQuery) ServersView {
	view := ServersView{Sort: q.Sort, Page: q.Page, PerPage: q.PerPage, Total: len(rows),
		Statuses: countServers(rows), Servers: []ServerRow{}}
	lq := strings.ToLower(q.Q)
	var kept []ServerRow
	for _, r := range rows {
		if matchServer(r, q, lq) {
			kept = append(kept, r)
		}
	}
	view.Matched = len(kept)
	sortServers(kept, q.Sort) // kept is this call's own slice
	view.Servers = append(view.Servers, pageOf(kept, q.Page, q.PerPage)...)
	return view
}

// findServer returns the host with id.
func findServer(hosts []serverHost, id string) (serverHost, bool) {
	i := slices.IndexFunc(hosts, func(h serverHost) bool { return h.row.ID == id })
	if i < 0 {
		return serverHost{}, false
	}
	return hosts[i], true
}

// serverIncidents are the open incidents of rows (one server's checks),
// newest first: open maps check names to their open incident. Muted and
// the check's labels come from its row; Group is left nil.
func serverIncidents(rows []CheckStatus, open map[string]store.Incident, now time.Time) []IncidentView {
	out := []IncidentView{}
	for _, r := range rows {
		inc, ok := open[r.Name]
		if !ok {
			continue
		}
		channels := inc.Channels
		if channels == nil {
			channels = []string{}
		}
		v := IncidentView{ID: inc.ID, Check: r.Name, Type: r.Type, Env: r.Env, Severity: r.Severity,
			AgentID: r.AgentID, Host: r.Host, Level: inc.Level, LevelLabel: alert.LevelLabel(r.Type, inc.Level),
			OpenedAt: inc.OpenedAt, DurationMS: max(0, now.Sub(inc.OpenedAt).Milliseconds()), Message: inc.Message,
			Channels: channels, AckedAt: inc.AckedAt, AckedBy: inc.AckedBy, Held: inc.HeldEvent != "",
			Muted: r.Muted, Kind: incidentKindStatus}
		if inc.Intermittent {
			v.Kind = incidentKindIntermittent
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b IncidentView) int {
		return cmp.Or(b.OpenedAt.Compare(a.OpenedAt), cmp.Compare(b.ID, a.ID))
	})
	return out
}

// buildServerDetail is host's detail from the live rows (vulnerability
// alert checks already left out) and the open incidents by check name.
// History24h is left for the caller.
func buildServerDetail(host serverHost, rows []CheckStatus, open map[string]store.Incident, now time.Time) ServerDetail {
	mine := slices.Clone(checksByServer(rows)[host.key])
	sortRows(mine, "problems")
	if mine == nil {
		mine = []CheckStatus{}
	}
	return ServerDetail{ServerRow: withChecks(host, mine), Checks: mine, Incidents: serverIncidents(mine, open, now)}
}

func (s *Server) serverRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/servers", s.handleServers)
	api.HandleFunc("GET /api/v1/servers/{id}", s.handleServer)
}

// serverHosts lists the servers of every source, and the silence of each
// agent (by agent id) for liveRows. Another host source appends its hosts
// here.
func (s *Server) serverHosts(ctx context.Context) ([]serverHost, map[string]bool, error) {
	list, err := s.manager.Agents(ctx)
	if err != nil {
		return nil, nil, err
	}
	outs := s.manager.Outputs()
	silent := make(map[string]bool, len(list))
	for _, a := range list {
		silent[a.ID] = a.Silent
	}
	hosts := agentServerHosts(list, func(a store.Agent) map[string]string { return s.effectiveTags(outs, a) }, s.agentVulnCounts)
	hosts = append(hosts, s.sourceServerHosts(time.Now())...)
	return hosts, silent, nil
}

func (s *Server) handleServers(w http.ResponseWriter, r *http.Request) {
	q, err := parseServersQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	hosts, silent, err := s.serverHosts(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	// The counts need no incidents: acked and held stay unset.
	_, rows := s.liveRows(silent, nil, time.Now())
	writeJSON(w, http.StatusOK, buildServers(serverRows(hosts, withoutVulnChecks(rows)), q))
}

func (s *Server) handleServer(w http.ResponseWriter, r *http.Request) {
	hosts, silent, err := s.serverHosts(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	host, ok := findServer(hosts, r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, errorBody(errServerNotFound.Error()))
		return
	}
	open, err := s.st.OpenIncidents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	now := time.Now()
	_, rows := s.liveRows(silent, open, now)
	detail := buildServerDetail(host, withoutVulnChecks(rows), open, now)
	for i := range detail.Incidents {
		detail.Incidents[i].Value = s.incidentValue(detail.Incidents[i])
	}
	if err := s.fillServerHistory(r.Context(), detail.Checks, now); err != nil {
		writeAdminError(w, r, err)
		return
	}
	if host.row.Agent != nil {
		out, _ := s.manager.Output(host.row.ID)
		detail.Containers = serverContainers(out, s.manager.BuiltinCounts(host.row.ID))
	}
	writeJSON(w, http.StatusOK, detail)
}

// fillServerHistory fills History24h of the first store.MaxHistoryIDs
// rows; later rows keep it empty.
func (s *Server) fillServerHistory(ctx context.Context, rows []CheckStatus, now time.Time) error {
	n := min(len(rows), store.MaxHistoryIDs)
	if n == 0 {
		return nil
	}
	ids := make([]int64, n)
	for i := range n {
		ids[i] = rows[i].ID
	}
	bars, err := s.st.HistoryBars(ctx, ids, now)
	if err != nil {
		return err
	}
	for i := range n {
		rows[i].History24h = historyString(bars[rows[i].ID], now)
	}
	return nil
}
