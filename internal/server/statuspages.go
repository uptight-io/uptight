package server

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/statuspage"
	"github.com/brandonmc21/uptight/internal/store"
)

const (
	// statusDays is the length of a status page's history, in days.
	statusDays = 90
	// historyTTL is how long a page's history is cached (within one UTC hour).
	historyTTL = 5 * time.Minute
	// maxNoteBytes caps an incident note's message.
	maxNoteBytes = 1000
	// detailNotes is the number of notes a status page's detail lists.
	detailNotes = 20
)

// noteLevels are the levels of an incident note.
var noteLevels = []string{"info", "degraded", "outage"}

// StatusNoteView is one incident note of a status page.
type StatusNoteView struct {
	ID        int64      `json:"id"`
	Page      string     `json:"page"`
	Level     string     `json:"level"`
	Message   string     `json:"message"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	ClearedAt *time.Time `json:"cleared_at"`
	ClearedBy string     `json:"cleared_by"`
}

func noteView(n store.StatusNote) StatusNoteView {
	return StatusNoteView{ID: n.ID, Page: n.Page, Level: n.Level, Message: n.Message, CreatedBy: n.CreatedBy,
		CreatedAt: n.CreatedAt, ClearedAt: n.ClearedAt, ClearedBy: n.ClearedBy}
}

// PublicNote is the active incident note of a public page.
type PublicNote struct {
	Message  string    `json:"message"`
	Level    string    `json:"level"`
	PostedAt time.Time `json:"posted_at"`
}

// PublicService is one service of a public page.
type PublicService struct {
	Display   string           `json:"display"`
	Status    string           `json:"status"` // operational|degraded|outage|unknown
	UptimePct *float64         `json:"uptime_pct"`
	Days      []statuspage.Day `json:"days"`
}

// PublicPage is the only shape the public endpoint returns: no check names,
// hosts, internal service names, ids or tags.
type PublicPage struct {
	Title       string          `json:"title"`
	LogoURL     string          `json:"logo_url"`
	Overall     string          `json:"overall"`
	Note        *PublicNote     `json:"note"`
	Services    []PublicService `json:"services"`
	GeneratedAt time.Time       `json:"generated_at"`
}

// StatusPageView is GET /api/v1/status-pages/{name}: the public data plus
// the internal names (ServiceNames[i] is the name of Services[i]) and the
// last notes, newest first.
type StatusPageView struct {
	PublicPage
	Name         string           `json:"name"`
	Owner        string           `json:"owner"` // git|ui
	File         string           `json:"file"`
	ServiceNames []string         `json:"service_names"`
	Notes        []StatusNoteView `json:"notes"`
}

// StatusPageItem is one entry of GET /api/v1/status-pages. Version is the UI
// object's version, 0 for git pages.
type StatusPageItem struct {
	Name     string          `json:"name"`
	Title    string          `json:"title"`
	Owner    string          `json:"owner"`
	File     string          `json:"file"`
	Overall  string          `json:"overall"`
	Version  int             `json:"version"`
	Services int             `json:"services"`
	Note     *StatusNoteView `json:"note"`
	// Inactive is why the page is not served (the edition's page limit);
	// empty for a served page.
	Inactive string `json:"inactive,omitempty"`
}

// historyCache holds the per-service histories of status pages, keyed by
// page and the Runtime they were computed from, so a config apply
// invalidates them. An entry lives historyTTL and never past the UTC hour it
// was computed in.
type historyCache struct {
	mu sync.Mutex
	m  map[string]historyEntry
}

type historyEntry struct {
	rt *Runtime
	at time.Time
	h  map[string]statuspage.History
}

func (c *historyCache) get(page string, rt *Runtime, now time.Time) (map[string]statuspage.History, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[page]
	if !ok || e.rt != rt || now.Sub(e.at) >= historyTTL || now.Before(e.at) ||
		!now.UTC().Truncate(time.Hour).Equal(e.at.UTC().Truncate(time.Hour)) {
		return nil, false
	}
	return e.h, true
}

func (c *historyCache) put(page string, rt *Runtime, now time.Time, h map[string]statuspage.History) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]historyEntry{}
	}
	c.m[page] = historyEntry{rt: rt, at: now, h: h}
}

func (s *Server) statusPageRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/status-pages", s.handleListStatusPages)
	api.HandleFunc("GET /api/v1/status-pages/{name}", s.handleStatusPage)
	api.HandleFunc("GET /api/v1/status-pages/{name}/public", s.handlePublicStatusPage)
	api.HandleFunc("POST /api/v1/status-pages/{name}/notes", s.handlePostNote)
	api.HandleFunc("DELETE /api/v1/status-pages/{name}/notes/{id}", s.handleClearNote)
}

// errPageNotServed is why a status page past the edition's limit is not
// served.
const errPageNotServed = "more than one status page needs the Pro edition"

// pageServed reports whether the status page at index i of the config
// order (git, then UI) is served: every page in the Pro edition, the first
// one otherwise.
func pageServed(i int) bool {
	n := statusPageLimit()
	return n == 0 || i < n
}

// findStatusPage returns the live page name and its runtime, or answers 404.
func (s *Server) findStatusPage(w http.ResponseWriter, r *http.Request) (*Runtime, config.StatusPage, bool) {
	name := r.PathValue("name")
	if rt := s.runtime(); rt != nil {
		for i, p := range rt.Config.StatusPages {
			if p.Name != name {
				continue
			}
			if !pageServed(i) {
				writeJSON(w, http.StatusNotFound, errorBody(errPageNotServed))
				return nil, config.StatusPage{}, false
			}
			return rt, p, true
		}
	}
	writeJSON(w, http.StatusNotFound, errorBody("status page not found"))
	return nil, config.StatusPage{}, false
}

// pageOwner is git or ui.
func pageOwner(p config.StatusPage) string {
	if p.File == config.UIFile {
		return "ui"
	}
	return "git"
}

// activeNote is the active note among notes, newest first: posting a note
// clears the previous one, so only the newest can be active.
func activeNote(notes []store.StatusNote) *store.StatusNote {
	if len(notes) > 0 && notes[0].ClearedAt == nil {
		return &notes[0]
	}
	return nil
}

func noteLevel(n *store.StatusNote) string {
	if n == nil {
		return ""
	}
	return n.Level
}

// currentMembers maps every service to its live members' effective
// statuses.
func (s *Server) currentMembers(ctx context.Context) (map[string][]agents.MemberStatus, error) {
	silent, err := s.manager.SilentAgents(ctx)
	if err != nil {
		return nil, err
	}
	return serviceMembers(s.liveChecks(), s.engine.SnapshotAll(), silent), nil
}

// currentStatuses is the public status of each service of p, in page order.
func currentStatuses(rt *Runtime, p config.StatusPage, members map[string][]agents.MemberStatus) []string {
	out := make([]string, len(p.Services))
	for i, ps := range p.Services {
		out[i] = statuspage.Public(rt.Services.Rollup(ps.Service, members[ps.Service]).Status)
	}
	return out
}

// publicPage is the public data of p at now, from the live runtime and the
// page's active note.
func (s *Server) publicPage(ctx context.Context, p config.StatusPage, now time.Time) (PublicPage, error) {
	notes, err := s.st.StatusNotes(ctx, p.Name, 1)
	if err != nil {
		return PublicPage{}, err
	}
	return s.buildPublic(ctx, s.runtime(), p, activeNote(notes), now)
}

// buildPublic is the public data of p (a page of rt) at now with the active
// note (nil: none).
func (s *Server) buildPublic(ctx context.Context, rt *Runtime, p config.StatusPage, note *store.StatusNote, now time.Time) (PublicPage, error) {
	members, err := s.currentMembers(ctx)
	if err != nil {
		return PublicPage{}, err
	}
	hist, err := s.pageHistory(ctx, rt, p, now)
	if err != nil {
		return PublicPage{}, err
	}
	statuses := currentStatuses(rt, p, members)
	out := PublicPage{Title: p.Title, LogoURL: p.LogoURL, Overall: statuspage.Overall(statuses, noteLevel(note)),
		Services: make([]PublicService, len(p.Services)), GeneratedAt: now.UTC()}
	for i, ps := range p.Services {
		display := ps.Display
		if display == "" {
			display = rt.Services.Rollup(ps.Service, nil).Display
		}
		h := hist[ps.Service]
		days := h.Days
		if days == nil {
			days = []statuspage.Day{}
		}
		out.Services[i] = PublicService{Display: display, Status: statuses[i], UptimePct: h.UptimePct, Days: days}
	}
	if note != nil {
		out.Note = &PublicNote{Message: note.Message, Level: note.Level, PostedAt: note.CreatedAt}
	}
	return out, nil
}

// pageHistory is the history of every service of p, from the cache or from
// one ServiceHours call over the members of all of them (each check once)
// since day0, the start of the oldest of statusDays UTC days ending today.
func (s *Server) pageHistory(ctx context.Context, rt *Runtime, p config.StatusPage, now time.Time) (map[string]statuspage.History, error) {
	if h, ok := s.history.get(p.Name, rt, now); ok {
		return h, nil
	}
	want := map[string]bool{}
	for _, ps := range p.Services {
		want[ps.Service] = true
	}
	members := map[string][]statuspage.Member{}
	var ids []int64
	for _, lc := range s.liveChecks() {
		if lc.ID == 0 {
			continue
		}
		in := false
		for _, svc := range lc.Services {
			if want[svc] {
				members[svc] = append(members[svc], statuspage.Member{Check: lc.Name, ID: lc.ID})
				in = true
			}
		}
		if in {
			ids = append(ids, lc.ID)
		}
	}
	day0 := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -(statusDays - 1))
	hours, err := s.st.ServiceHours(ctx, ids, day0, now)
	if err != nil {
		return nil, err
	}
	out := make(map[string]statuspage.History, len(want))
	for svc := range want {
		out[svc] = statuspage.Summarise(rt.Services, svc, members[svc], hours, day0, statusDays)
	}
	s.history.put(p.Name, rt, now, out)
	return out, nil
}

// handleListStatusPages lists the live status pages in config order (git,
// then UI).
func (s *Server) handleListStatusPages(w http.ResponseWriter, r *http.Request) {
	items := []StatusPageItem{}
	rt := s.runtime()
	if rt == nil || len(rt.Config.StatusPages) == 0 {
		writeJSON(w, http.StatusOK, listResponse[StatusPageItem]{Items: items})
		return
	}
	ctx := r.Context()
	members, err := s.currentMembers(ctx)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	active, err := s.st.ActiveStatusNotes(ctx)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	rows, err := s.st.ListUIObjects(ctx, "status_page")
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	versions := make(map[string]int, len(rows))
	for _, row := range rows {
		versions[row.Name] = row.Version
	}
	for i, p := range rt.Config.StatusPages {
		it := StatusPageItem{Name: p.Name, Title: p.Title, Owner: pageOwner(p), File: p.File, Services: len(p.Services)}
		if !pageServed(i) {
			it.Inactive = errPageNotServed
		}
		if it.Owner == "ui" {
			it.Version = versions[p.Name]
		}
		var note *store.StatusNote
		if n, ok := active[p.Name]; ok {
			note = &n
			v := noteView(n)
			it.Note = &v
		}
		it.Overall = statuspage.Overall(currentStatuses(rt, p, members), noteLevel(note))
		items = append(items, it)
	}
	writeJSON(w, http.StatusOK, listResponse[StatusPageItem]{Items: items})
}

// handleStatusPage answers a page's public data, internal names and last
// notes.
func (s *Server) handleStatusPage(w http.ResponseWriter, r *http.Request) {
	rt, p, ok := s.findStatusPage(w, r)
	if !ok {
		return
	}
	notes, err := s.st.StatusNotes(r.Context(), p.Name, detailNotes)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	pub, err := s.buildPublic(r.Context(), rt, p, activeNote(notes), time.Now())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	v := StatusPageView{PublicPage: pub, Name: p.Name, Owner: pageOwner(p), File: p.File,
		ServiceNames: make([]string, len(p.Services)), Notes: make([]StatusNoteView, len(notes))}
	for i, ps := range p.Services {
		v.ServiceNames[i] = ps.Service
	}
	for i, n := range notes {
		v.Notes[i] = noteView(n)
	}
	writeJSON(w, http.StatusOK, v)
}

// handlePublicStatusPage answers the public data of a page.
func (s *Server) handlePublicStatusPage(w http.ResponseWriter, r *http.Request) {
	_, p, ok := s.findStatusPage(w, r)
	if !ok {
		return
	}
	pub, err := s.publicPage(r.Context(), p, time.Now())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, pub)
}

// handlePostNote posts a page's incident note, replacing the active one.
func (s *Server) handlePostNote(w http.ResponseWriter, r *http.Request) {
	_, p, ok := s.findStatusPage(w, r)
	if !ok {
		return
	}
	var req struct {
		Message string `json:"message"`
		Level   string `json:"level"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	msg := strings.TrimSpace(check.CleanText(req.Message))
	if msg == "" || len(msg) > maxNoteBytes {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid message"))
		return
	}
	level := req.Level
	if level == "" {
		level = "info"
	}
	if !slices.Contains(noteLevels, level) {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid level"))
		return
	}
	n, err := s.st.PostStatusNote(r.Context(), store.StatusNote{Page: p.Name, Level: level, Message: msg,
		CreatedBy: actor(r), CreatedAt: time.Now()})
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, noteView(n))
}

// handleClearNote clears a page's active note.
func (s *Server) handleClearNote(w http.ResponseWriter, r *http.Request) {
	_, p, ok := s.findStatusPage(w, r)
	if !ok {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid id"))
		return
	}
	if err := s.st.ClearStatusNote(r.Context(), p.Name, id, actor(r), time.Now()); err != nil {
		writeAdminError(w, r, err) // ErrNoteNotFound: 404
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
