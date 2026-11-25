package server

import (
	"cmp"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/brandonmc21/uptight/internal/agents"
)

// The Java inventory: GET /api/v1/java lists every java process the agents
// discovered, one row per server and identity, with the Java runtime the
// agent detected (vendor, version and how it knows) and whether a check
// watches it. It reads the agents' last computed Outputs, like GET
// /api/v1/discovered, so it never decodes stored inventory.

const (
	// javaPerPage is the default page size of GET /api/v1/java.
	javaPerPage = 100
	// javaUnknownVendor is the ?vendor= value of the rows whose vendor the
	// agent could not tell (vendor "").
	javaUnknownVendor = "unknown"
	// maxJavaFilter caps ?vendor=, ?host= and ?q=, in bytes.
	maxJavaFilter = 256
)

// errInvalidJavaFilter answers a vendor, host or q longer than
// maxJavaFilter.
var errInvalidJavaFilter = errors.New("invalid filter: vendor, host and q are at most 256 bytes")

// JavaRow is one java process of GET /api/v1/java: an identity on one
// server.
type JavaRow struct {
	// ServerID is the server's id (its agent id, as in GET
	// /api/v1/servers) and Host its display host.
	ServerID string `json:"server_id"`
	Host     string `json:"host"`
	Identity string `json:"identity"`
	Display  string `json:"display"`
	// State is the agent's state of the item: running, or ignored-builtin
	// for a build-tool daemon.
	State string `json:"state"`
	// Description is the agent's description (its pids).
	Description string `json:"description"`
	// Vendor is the runtime vendor label ("" when unknown), Version its
	// Java version ("" when unknown) and VendorSource "release", "path" or
	// "" (see agentproto.InventoryItem).
	Vendor       string `json:"vendor"`
	Version      string `json:"version"`
	VendorSource string `json:"vendor_source"`
	// Verdict is the discovery verdict: watch, ignore or waiting.
	Verdict string `json:"verdict"`
	// Watched is true when a live check watches the item (a discovered
	// check, or an agent check of kind java naming it), and Check names
	// that check; "" when none.
	Watched bool   `json:"watched"`
	Check   string `json:"check"`
}

// JavaVendorCount is one entry of JavaView.Vendors.
type JavaVendorCount struct {
	// Vendor is the label; "" for the rows whose vendor is unknown
	// (?vendor=unknown selects them).
	Vendor string `json:"vendor"`
	Count  int    `json:"count"`
}

// JavaView is the GET /api/v1/java response.
type JavaView struct {
	Page    int `json:"page"`
	PerPage int `json:"per_page"`
	// Total counts every row; Matched the rows every filter keeps, which
	// the pages split.
	Total   int `json:"total"`
	Matched int `json:"matched"`
	// Vendors counts the rows that pass the host and q filters (the vendor
	// filter is left out, so each count says what choosing that vendor
	// would show), by count descending, then by vendor; unknown is "".
	Vendors []JavaVendorCount `json:"vendors"`
	Rows    []JavaRow         `json:"rows"`
}

// JavaQuery is a parsed GET /api/v1/java query.
type JavaQuery struct {
	// Vendor keeps the rows of this vendor (case-insensitive), or with
	// javaUnknownVendor the rows whose vendor is unknown; "" keeps all.
	Vendor string
	// Host keeps the rows whose display host starts with it
	// (case-insensitive).
	Host string
	// Q is matched case-insensitively against the host, identity, vendor,
	// version and check name.
	Q             string
	Page, PerPage int
}

// parseJavaQuery reads vendor, host, q, page and per_page.
func parseJavaQuery(v url.Values) (JavaQuery, error) {
	q := JavaQuery{Vendor: strings.TrimSpace(v.Get("vendor")), Host: strings.TrimSpace(v.Get("host")),
		Q: strings.TrimSpace(v.Get("q"))}
	if len(q.Vendor) > maxJavaFilter || len(q.Host) > maxJavaFilter || len(q.Q) > maxJavaFilter {
		return JavaQuery{}, errInvalidJavaFilter
	}
	var err error
	if q.Page, err = positiveInt(v.Get("page"), 1, maxPage, errInvalidPage); err != nil {
		return JavaQuery{}, err
	}
	if q.PerPage, err = positiveInt(v.Get("per_page"), javaPerPage, maxPerPage, errInvalidPerPage); err != nil {
		return JavaQuery{}, err
	}
	return q, nil
}

// javaServer is one server whose java items javaRows lists.
type javaServer struct {
	ID, Host string
}

// javaWatchers maps each java identity of out to the live check watching
// it: its discovered check, or an agent check of kind java naming it.
func javaWatchers(out agents.Output) map[string]string {
	m := map[string]string{}
	for _, c := range out.Checks { // sorted by name: the first one wins
		if c.Kind != "java" || (c.Source != "discovered" && c.Source != "agent_check") {
			continue
		}
		if _, ok := m[c.Identity]; !ok {
			m[c.Identity] = c.Name
		}
	}
	return m
}

// javaRows is one row per java item of each server's Output (servers
// without one are skipped), sorted by host, server id, then identity. It
// is pure.
func javaRows(servers []javaServer, outs map[string]agents.Output) []JavaRow {
	rows := []JavaRow{}
	for _, s := range servers {
		out, ok := outs[s.ID]
		if !ok {
			continue
		}
		watchers := javaWatchers(out)
		for _, it := range out.Java {
			check := watchers[it.Identity]
			verdict := out.Why["java|"+it.Identity].Action
			if verdict == "" {
				verdict = "waiting"
			}
			rows = append(rows, JavaRow{
				ServerID: s.ID, Host: s.Host, Identity: it.Identity, Display: it.Display, State: it.State,
				Description: it.Description, Vendor: it.Vendor, Version: it.Version, VendorSource: it.VendorSource,
				Verdict: verdict, Watched: check != "", Check: check,
			})
		}
	}
	slices.SortFunc(rows, func(a, b JavaRow) int {
		return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.ServerID, b.ServerID),
			strings.Compare(a.Identity, b.Identity))
	})
	return rows
}

// matchJavaText reports whether r passes q's host and text filters; lhost
// and lq are q.Host and q.Q in lower case.
func matchJavaText(r JavaRow, lhost, lq string) bool {
	if lhost != "" && !strings.HasPrefix(strings.ToLower(r.Host), lhost) {
		return false
	}
	return lq == "" || containsFold(r.Host, lq) || containsFold(r.Identity, lq) || containsFold(r.Vendor, lq) ||
		containsFold(r.Version, lq) || containsFold(r.Check, lq)
}

// matchJavaVendor reports whether r passes the vendor filter v.
func matchJavaVendor(r JavaRow, v string) bool {
	switch {
	case v == "":
		return true
	case strings.EqualFold(v, javaUnknownVendor):
		return r.Vendor == ""
	}
	return strings.EqualFold(r.Vendor, v)
}

// vendorCounts turns counts by vendor into a list by count descending,
// then vendor ("" sorts first among equals). It never returns nil.
func vendorCounts(counts map[string]int) []JavaVendorCount {
	out := make([]JavaVendorCount, 0, len(counts))
	for v, n := range counts {
		out = append(out, JavaVendorCount{Vendor: v, Count: n})
	}
	slices.SortFunc(out, func(a, b JavaVendorCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), strings.Compare(a.Vendor, b.Vendor))
	})
	return out
}

// buildJava filters and pages rows (sorted by javaRows) and counts the
// vendors. It is pure.
func buildJava(rows []JavaRow, q JavaQuery) JavaView {
	view := JavaView{Page: q.Page, PerPage: q.PerPage, Total: len(rows), Vendors: []JavaVendorCount{}, Rows: []JavaRow{}}
	lhost, lq := strings.ToLower(q.Host), strings.ToLower(q.Q)
	counts := map[string]int{}
	var kept []JavaRow
	for _, r := range rows {
		if !matchJavaText(r, lhost, lq) {
			continue
		}
		counts[r.Vendor]++
		if matchJavaVendor(r, q.Vendor) {
			kept = append(kept, r)
		}
	}
	view.Vendors = vendorCounts(counts)
	view.Matched = len(kept)
	view.Rows = append(view.Rows, pageOf(kept, q.Page, q.PerPage)...)
	return view
}

func (s *Server) javaRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/java", s.handleJava)
}

func (s *Server) handleJava(w http.ResponseWriter, r *http.Request) {
	q, err := parseJavaQuery(r.URL.Query())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	list, err := s.manager.Agents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	servers := make([]javaServer, len(list))
	for i, a := range list {
		servers[i] = javaServer{ID: a.ID, Host: a.DisplayHost}
	}
	writeJSON(w, http.StatusOK, buildJava(javaRows(servers, s.manager.Outputs()), q))
}
