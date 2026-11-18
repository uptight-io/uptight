package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/configsrc"
	"github.com/brandonmc21/uptight/internal/statuspage"
	"github.com/brandonmc21/uptight/internal/store"
	"github.com/brandonmc21/uptight/internal/testutil"
)

// statusServices are the services and the page acme of the status page tests.
const statusServices = `services:
  - name: svc-portal
    display: Portal
    members:
      checks: [site]
  - name: svc-api
    display: API
    members:
      checks: [api1]
status_pages:
  - name: acme
    title: Acme Status
    services:
      - service: svc-portal
        display: Customer Portal
      - service: svc-api
`

// statusEnv is a server whose checks site and api1 run against their own
// targets, with the services and page of statusServices applied.
type statusEnv struct {
	s         *Server
	st        *store.Store
	site, api *target
	url       string
}

// newStatusEnvYAML applies content (from the site and api1 target URLs)
// without Run, so the scheduler and engine work and writes are unfenced.
func newStatusEnvYAML(t *testing.T, content func(site, api string) string) *statusEnv {
	t.Helper()
	e := &statusEnv{st: openStore(t, testutil.NewDB(t)), site: newTarget(t, http.StatusOK), api: newTarget(t, http.StatusOK)}
	dir := t.TempDir()
	writeConfig(t, dir, content(e.site.URL, e.api.URL))
	e.s = newTestServer(t, e.st, configsrc.Dir{Path: dir})
	res := e.s.Reload(context.Background(), true)
	require.True(t, res.Applied, res.Problems)
	hs := httptest.NewServer(e.s.Handler())
	t.Cleanup(hs.Close)
	e.url = hs.URL
	return e
}

func newStatusEnv(t *testing.T) *statusEnv {
	t.Helper()
	return newStatusEnvYAML(t, func(site, api string) string {
		return configYAML([]string{checkYAML("site", site), checkYAML("api1", api)}, "http://127.0.0.1:1", catchAll) +
			statusServices
	})
}

// public GETs the public data of page and returns the decoded page and the
// raw body.
func (e *statusEnv) public(t *testing.T, page string) (PublicPage, string) {
	t.Helper()
	code, body := admin(t, http.MethodGet, e.url+"/api/v1/status-pages/"+page+"/public", "")
	require.Equal(t, http.StatusOK, code, body)
	var p PublicPage
	require.NoError(t, json.Unmarshal([]byte(body), &p), body)
	return p, body
}

// postNote posts a note on page as alice and expects 201.
func (e *statusEnv) postNote(t *testing.T, page, message, level string) StatusNoteView {
	t.Helper()
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/status-pages/"+page+"/notes",
		string(mustJSON(t, map[string]string{"message": message, "level": level})), "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusCreated, code, body)
	var v StatusNoteView
	require.NoError(t, json.Unmarshal([]byte(body), &v), body)
	return v
}

// keys is the sorted keys of a JSON object.
func keys(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &m), string(raw))
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func TestPublicPageShape(t *testing.T) {
	e := newStatusEnv(t)
	p, body := e.public(t, "acme")

	require.Equal(t, []string{"generated_at", "logo_url", "note", "overall", "services", "title"}, keys(t, json.RawMessage(body)))
	var raw struct {
		Services []json.RawMessage `json:"services"`
	}
	require.NoError(t, json.Unmarshal([]byte(body), &raw))
	require.Len(t, raw.Services, 2)
	for _, s := range raw.Services {
		require.Equal(t, []string{"days", "display", "status", "uptime_pct"}, keys(t, s))
	}
	require.Equal(t, "Acme Status", p.Title)
	require.Nil(t, p.Note)
	require.Len(t, p.Services[0].Days, 90)
	require.Len(t, p.Services[1].Days, 90)
	require.Equal(t, "Customer Portal", p.Services[0].Display)
	require.Equal(t, "API", p.Services[1].Display)
	today := time.Now().UTC().Format("2006-01-02")
	require.Equal(t, today, p.Services[0].Days[89].Date, "the last day is today")
	for _, leak := range []string{"site", "api1", "svc-portal", "svc-api"} {
		require.NotContains(t, body, leak)
	}
}

func TestPublicPageStatusFollowsRollup(t *testing.T) {
	e := newStatusEnv(t)
	require.Eventually(t, func() bool {
		p, _ := e.public(t, "acme")
		return p.Overall == "operational"
	}, waitFor, tick)

	e.site.code.Store(http.StatusInternalServerError)
	require.Eventually(t, func() bool {
		p, _ := e.public(t, "acme")
		return p.Services[0].Status == "outage"
	}, waitFor, tick)
	p, _ := e.public(t, "acme")
	require.Equal(t, "outage", p.Overall)
	require.Equal(t, "operational", p.Services[1].Status)
}

func TestPublicPageNoteRaisesOverall(t *testing.T) {
	e := newStatusEnv(t)
	require.Eventually(t, func() bool {
		p, _ := e.public(t, "acme")
		return p.Overall == "operational"
	}, waitFor, tick)

	n := e.postNote(t, "acme", "Order processing is delayed. We're on it.", "degraded")
	require.Equal(t, "degraded", n.Level)
	p, _ := e.public(t, "acme")
	require.Equal(t, "degraded", p.Overall)
	require.NotNil(t, p.Note)
	require.Equal(t, "Order processing is delayed. We're on it.", p.Note.Message)
	require.Equal(t, "degraded", p.Note.Level)
	require.True(t, n.CreatedAt.Equal(p.Note.PostedAt))

	code, body := admin(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/status-pages/acme/notes/%d", e.url, n.ID), "")
	require.Equal(t, http.StatusNoContent, code, body)
	p, body = e.public(t, "acme")
	require.Nil(t, p.Note)
	require.Contains(t, body, `"note":null`)
	require.Equal(t, "operational", p.Overall)
}

func TestStatusPagesListAndDetail(t *testing.T) {
	e := newStatusEnv(t)
	spec := "name: ui-p\ntitle: UI Page\nservices:\n  - service: svc-api\n"
	code, body := admin(t, http.MethodPost, e.url+"/api/v1/config/status-pages", specBody(t, spec), "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusCreated, code, body)
	code, body = admin(t, http.MethodPut, e.url+"/api/v1/config/status-pages/ui-p",
		putBody(t, 1, strings.Replace(spec, "UI Page", "UI Page 2", 1)), "X-Forwarded-User", "alice")
	require.Equal(t, http.StatusOK, code, body)

	first := e.postNote(t, "acme", "first", "info")
	second := e.postNote(t, "acme", "second", "outage")

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/status-pages", "")
	require.Equal(t, http.StatusOK, code, body)
	require.Contains(t, body, `"next_cursor":null`)
	var list listResponse[StatusPageItem]
	require.NoError(t, json.Unmarshal([]byte(body), &list), body)
	require.Len(t, list.Items, 2)
	acme, ui := list.Items[0], list.Items[1]
	require.Equal(t, "acme", acme.Name)
	require.Equal(t, "Acme Status", acme.Title)
	require.Equal(t, 2, acme.Services)
	require.Equal(t, "git", acme.Owner)
	require.Equal(t, 0, acme.Version)
	require.Equal(t, "outage", acme.Overall, "the outage note raises overall")
	require.NotNil(t, acme.Note)
	require.Equal(t, second.ID, acme.Note.ID)
	require.Equal(t, "ui-p", ui.Name)
	require.Equal(t, "UI Page 2", ui.Title)
	require.Equal(t, "ui", ui.Owner)
	require.Equal(t, 2, ui.Version)
	require.Equal(t, 1, ui.Services)
	require.Nil(t, ui.Note)
	require.Contains(t, body, `"note":null`)

	code, body = admin(t, http.MethodGet, e.url+"/api/v1/status-pages/acme", "")
	require.Equal(t, http.StatusOK, code, body)
	var d StatusPageView
	require.NoError(t, json.Unmarshal([]byte(body), &d), body)
	require.Equal(t, "acme", d.Name)
	require.Equal(t, "git", d.Owner)
	require.Equal(t, "Acme Status", d.Title)
	require.Equal(t, []string{"svc-portal", "svc-api"}, d.ServiceNames)
	require.Len(t, d.Services, 2)
	require.Equal(t, "Customer Portal", d.Services[0].Display)
	require.Len(t, d.Notes, 2)
	require.Equal(t, second.ID, d.Notes[0].ID, "newest first")
	require.Equal(t, first.ID, d.Notes[1].ID)
	require.NotNil(t, d.Notes[1].ClearedAt)
	require.Equal(t, "alice", d.Notes[1].ClearedBy)
	require.NotNil(t, d.Note)
	require.Equal(t, "second", d.Note.Message)

	if !pageServed(1) {
		// The open source build serves one page: the second is listed as
		// inactive and is not served.
		require.Equal(t, errPageNotServed, ui.Inactive)
		code, body = admin(t, http.MethodGet, e.url+"/api/v1/status-pages/ui-p", "")
		require.Equal(t, http.StatusNotFound, code, body)
		require.Contains(t, body, errPageNotServed)
		return
	}
	require.Empty(t, ui.Inactive)
	var ud StatusPageView
	code, body = admin(t, http.MethodGet, e.url+"/api/v1/status-pages/ui-p", "")
	require.Equal(t, http.StatusOK, code, body)
	require.NoError(t, json.Unmarshal([]byte(body), &ud), body)
	require.Equal(t, "ui", ud.Owner)
	require.Equal(t, []string{"svc-api"}, ud.ServiceNames)
	require.NotNil(t, ud.Notes)
	require.Empty(t, ud.Notes)

	// Notes work for UI-owned pages too.
	e.postNote(t, "ui-p", "ui note", "")
	p, _ := e.public(t, "ui-p")
	require.Equal(t, "info", p.Note.Level, "empty level is info")
}

func TestPublicPageManyMembers(t *testing.T) {
	const n = 501
	e := newStatusEnvYAML(t, func(site, _ string) string {
		var checks []string
		for i := range n {
			checks = append(checks, fmt.Sprintf(`  - name: bulk-%03d
    type: http
    env: prod
    severity: critical
    url: %s/
    interval: 1h
`, i, site))
		}
		return configYAML(checks, "http://127.0.0.1:1", catchAll) + `services:
  - name: bulk
    display: Bulk
    members:
      match:
        - check: ["bulk-*"]
status_pages:
  - name: many
    title: Many
    services:
      - service: bulk
`
	})
	rt := e.s.runtime()
	now := time.Now()
	for i := range n {
		id := rt.CheckIDs[fmt.Sprintf("bulk-%03d", i)]
		require.NotZero(t, id)
		require.NoError(t, e.st.InsertResult(context.Background(), store.ResultRow{Time: now, CheckID: id, Status: check.StatusUp}))
	}
	p, _ := e.public(t, "many")
	require.Len(t, p.Services, 1)
	require.Len(t, p.Services[0].Days, 90)
	require.Equal(t, "up", p.Services[0].Days[89].State, "today has history")
	require.NotNil(t, p.Services[0].UptimePct)
}

func TestStatusNoteValidation(t *testing.T) {
	e := newStatusEnv(t)
	post := func(page, body string) (int, string) {
		return admin(t, http.MethodPost, e.url+"/api/v1/status-pages/"+page+"/notes", body)
	}
	note := func(message, level string) string {
		return string(mustJSON(t, map[string]string{"message": message, "level": level}))
	}
	for _, tc := range []struct {
		name, page, body string
		code             int
		err              string
	}{
		{"empty message", "acme", note("", "info"), http.StatusBadRequest, "invalid message"},
		{"blank message", "acme", note("  \n\t ", "info"), http.StatusBadRequest, "invalid message"},
		{"1001 bytes", "acme", note(strings.Repeat("x", 1001), "info"), http.StatusBadRequest, "invalid message"},
		{"bad level", "acme", note("hi", "bad"), http.StatusBadRequest, "invalid level"},
		{"malformed", "acme", "{", http.StatusBadRequest, "malformed request"},
		{"unknown page", "nope", note("hi", "info"), http.StatusNotFound, "status page not found"},
	} {
		code, body := post(tc.page, tc.body)
		require.Equal(t, tc.code, code, tc.name+": "+body)
		require.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tc.err), body, tc.name)
	}

	// 1000 bytes after trimming is accepted, and the message is stored trimmed.
	v := e.postNote(t, "acme", "  "+strings.Repeat("x", 1000)+"\n", "outage")
	require.Equal(t, strings.Repeat("x", 1000), v.Message)

	for _, tc := range []struct {
		method, path string
		code         int
		err          string
	}{
		{http.MethodDelete, "/api/v1/status-pages/acme/notes/x", http.StatusBadRequest, "invalid id"},
		{http.MethodDelete, "/api/v1/status-pages/acme/notes/999", http.StatusNotFound, "note not found"},
		{http.MethodDelete, "/api/v1/status-pages/nope/notes/1", http.StatusNotFound, "status page not found"},
		{http.MethodGet, "/api/v1/status-pages/nope", http.StatusNotFound, "status page not found"},
		{http.MethodGet, "/api/v1/status-pages/nope/public", http.StatusNotFound, "status page not found"},
	} {
		code, body := admin(t, tc.method, e.url+tc.path, "")
		require.Equal(t, tc.code, code, tc.path+": "+body)
		require.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tc.err), body, tc.path)
	}
}

func TestStatusNoteActor(t *testing.T) {
	e := newStatusEnv(t)
	v := e.postNote(t, "acme", "investigating", "info")
	require.Equal(t, "alice", v.CreatedBy)
	require.Equal(t, "acme", v.Page)
	require.Nil(t, v.ClearedAt)

	code, body := admin(t, http.MethodDelete, fmt.Sprintf("%s/api/v1/status-pages/acme/notes/%d", e.url, v.ID), "",
		"X-Forwarded-User", "bob")
	require.Equal(t, http.StatusNoContent, code, body)

	rows, err := e.st.ListAudit(context.Background(), store.AuditFilter{TargetKind: "status_page", Target: "acme", Limit: 10})
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.Equal(t, "status_note.clear", rows[0].Action)
	require.Equal(t, "bob", rows[0].Actor)
	require.Equal(t, "status_note.post", rows[1].Action)
	require.Equal(t, "alice", rows[1].Actor)
}

func TestHistoryCache(t *testing.T) {
	var c historyCache
	t0 := time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)
	rt1, rt2 := &Runtime{}, &Runtime{}
	h := map[string]statuspage.History{"svc": {Days: []statuspage.Day{{Date: "2026-11-10", State: "up"}}}}

	_, ok := c.get("p", rt1, t0)
	require.False(t, ok, "empty cache")
	c.put("p", rt1, t0, h)
	got, ok := c.get("p", rt1, t0.Add(4*time.Minute+59*time.Second))
	require.True(t, ok)
	require.Equal(t, h, got)
	_, ok = c.get("p", rt1, t0.Add(5*time.Minute))
	require.False(t, ok, "expired")
	_, ok = c.get("p", rt2, t0.Add(time.Minute))
	require.False(t, ok, "config applied")
	_, ok = c.get("q", rt1, t0.Add(time.Minute))
	require.False(t, ok, "another page")

	late := time.Date(2026, 11, 10, 10, 59, 0, 0, time.UTC)
	c.put("p", rt1, late, h)
	_, ok = c.get("p", rt1, late.Add(30*time.Second))
	require.True(t, ok)
	_, ok = c.get("p", rt1, time.Date(2026, 11, 10, 11, 0, 1, 0, time.UTC))
	require.False(t, ok, "new hour")
}

// TestPublicPageHidesDiskValues guards that the hourly maxima ServiceHours
// now carries never reach a public status page.
func TestPublicPageHidesDiskValues(t *testing.T) {
	e := newStatusEnv(t)
	ctx := context.Background()
	var id int64
	require.NoError(t, e.st.Pool().QueryRow(ctx, `SELECT id FROM checks WHERE name = 'site'`).Scan(&id))
	require.NoError(t, e.st.InsertResult(ctx, store.ResultRow{Time: time.Now(), CheckID: id, Status: check.StatusUp,
		Value: new(77), Value2: new(7)}))
	_, body := e.public(t, "acme")
	require.NotContains(t, body, "max_value")
}
