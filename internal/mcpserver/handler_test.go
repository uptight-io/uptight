package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/testutil"
)

const (
	aliceTok = "alice-token-0123456789"
	bobTok   = "bob-token-0123456789x"
)

type fakeResp struct {
	code   int
	header http.Header
	body   string
}

// fakeAPI is a bare API mux with GET <Route> for every tool. Each handler
// records its request and answers from resp (default 200 {"tool":"<name>"}).
type fakeAPI struct {
	mux *http.ServeMux

	mu   sync.Mutex
	reqs []*http.Request
	resp map[string]fakeResp
	hook map[string]http.HandlerFunc // replaces a tool's handler
}

func newFakeAPI(t *testing.T) *fakeAPI { return newFakeAPIExcept(t, "") }

// newFakeAPIExcept registers every tool's GET route but skip's.
func newFakeAPIExcept(t *testing.T, skip string) *fakeAPI {
	t.Helper()
	f := &fakeAPI{mux: http.NewServeMux(), resp: map[string]fakeResp{}, hook: map[string]http.HandlerFunc{}}
	for _, tl := range Tools {
		if tl.Name == skip {
			continue
		}
		f.mux.HandleFunc("GET "+tl.Route, func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			f.reqs = append(f.reqs, r)
			resp, ok := f.resp[tl.Name]
			hook := f.hook[tl.Name]
			f.mu.Unlock()
			if hook != nil {
				hook(w, r)
				return
			}
			if !ok {
				resp = fakeResp{code: 200, body: fmt.Sprintf("{\"tool\":%q}\n", tl.Name),
					header: http.Header{"Content-Type": {"application/json"}}}
				if tl.YAML {
					resp = fakeResp{code: 200, body: "name: x\n", header: http.Header{"Content-Type": {"text/yaml"}}}
				}
			}
			for k, v := range resp.header {
				w.Header()[k] = v
			}
			if resp.code == 0 {
				resp.code = 200
			}
			w.WriteHeader(resp.code)
			_, _ = io.WriteString(w, resp.body)
		})
	}
	return f
}

func (f *fakeAPI) set(tool string, r fakeResp) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resp[tool] = r
}

func (f *fakeAPI) setHook(tool string, h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hook[tool] = h
}

func (f *fakeAPI) requests() []*http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// records returns every JSON log record.
func (s *syncBuffer) records(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	sc := bufio.NewScanner(strings.NewReader(s.String()))
	for sc.Scan() {
		var m map[string]any
		require.NoError(t, json.Unmarshal(sc.Bytes(), &m))
		out = append(out, m)
	}
	return out
}

// withMsg returns the records whose msg is msg.
func (s *syncBuffer) withMsg(t *testing.T, msg string) []map[string]any {
	var out []map[string]any
	for _, r := range s.records(t) {
		if r["msg"] == msg {
			out = append(out, r)
		}
	}
	return out
}

type harness struct {
	api *fakeAPI
	hs  *httptest.Server
	log *syncBuffer
}

func newHarness(t *testing.T, api *fakeAPI) *harness {
	t.Helper()
	if api == nil {
		api = newFakeAPI(t)
	}
	buf := &syncBuffer{}
	h := New(Options{API: api.mux, Version: "test",
		Tokens: []config.MCPToken{{Name: "alice", Token: aliceTok}, {Name: "bob", Token: bobTok}},
		Logger: slog.New(slog.NewJSONHandler(buf, nil))})
	require.NotNil(t, h)
	hs := httptest.NewServer(h)
	t.Cleanup(hs.Close)
	return &harness{api: api, hs: hs, log: buf}
}

func (h *harness) session(t *testing.T) *sdk.ClientSession {
	return testutil.MCPSession(t, h.hs.URL, aliceTok)
}

func sampleArgs(tl Tool) map[string]any {
	args := map[string]any{}
	for _, p := range tl.Params {
		if !p.Required {
			continue
		}
		switch {
		case len(p.Enum) > 0:
			args[p.Name] = p.Enum[0]
		case p.Kind == KindInt:
			args[p.Name] = 1
		default:
			args[p.Name] = "x"
		}
	}
	return args
}

const initBody = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18",` +
	`"capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}`

func rawPost(t *testing.T, url, auth, body string, mod func(*http.Request)) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if mod != nil {
		mod(req)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestNewOffWithoutTokens(t *testing.T) {
	mux := newFakeAPI(t).mux
	require.Nil(t, New(Options{API: mux}))
	require.Nil(t, New(Options{API: mux, Tokens: []config.MCPToken{}}))
}

func TestTokenSetMatch(t *testing.T) {
	s := newTokenSet([]config.MCPToken{{Name: "alice", Token: aliceTok}, {Name: "bob", Token: bobTok}})
	name, ok := s.match("Bearer " + aliceTok)
	require.True(t, ok)
	require.Equal(t, "alice", name)
	name, ok = s.match("bearer  " + bobTok)
	require.True(t, ok)
	require.Equal(t, "bob", name)
	for _, h := range []string{"Bearer " + aliceTok + "x", "Bearer " + aliceTok[:10], "Bearer", "Bearer ", "",
		"Basic " + aliceTok, aliceTok} {
		name, ok := s.match(h)
		require.False(t, ok, h)
		require.Empty(t, name, h)
	}
}

func TestAuth401(t *testing.T) {
	h := newHarness(t, nil)
	for _, auth := range []string{"", "Bearer wrong-token-000000000", "Basic x"} {
		resp := rawPost(t, h.hs.URL, auth, initBody, nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, auth)
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.JSONEq(t, `{"error":"unauthorized"}`, string(b))
		require.Equal(t, `Bearer realm="uptight-mcp"`, resp.Header.Get("WWW-Authenticate"))
		require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	}
	require.Empty(t, h.api.requests())

	warns := h.log.withMsg(t, "mcp unauthorized")
	require.Len(t, warns, 1)
	require.Equal(t, "WARN", warns[0]["level"])
	require.NotEmpty(t, warns[0]["remote"])
	require.NotContains(t, h.log.String(), "wrong-token-000000000")
	require.NotContains(t, h.log.String(), "Basic x")

	req, err := http.NewRequest(http.MethodGet, h.hs.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
}

func TestWarnLimiter(t *testing.T) {
	l := newWarnLimiter(time.Minute)
	t0 := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	require.True(t, l.allow("a", t0))
	require.False(t, l.allow("a", t0.Add(30*time.Second)))
	require.True(t, l.allow("b", t0.Add(30*time.Second)))
	require.True(t, l.allow("a", t0.Add(61*time.Second)))
}

func TestSDKClientListAndCall(t *testing.T) {
	h := newHarness(t, nil)
	cs := testutil.MCPSession(t, h.hs.URL, aliceTok, "X-Forwarded-User", "mallory")

	init := cs.InitializeResult()
	require.Equal(t, "uptight", init.ServerInfo.Name)
	require.Equal(t, "test", init.ServerInfo.Version)
	require.Equal(t, instructions, init.Instructions)
	require.NotNil(t, init.Capabilities.Tools)
	require.Nil(t, init.Capabilities.Logging)

	list, err := cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	var got, want []string
	for _, lt := range list.Tools {
		got = append(got, lt.Name)
		tl := tool(t, lt.Name)
		require.Equal(t, tl.Description, lt.Description, lt.Name)
		require.NotNil(t, lt.Annotations, lt.Name)
		require.True(t, lt.Annotations.ReadOnlyHint, lt.Name)
		require.True(t, lt.Annotations.IdempotentHint, lt.Name)
		require.NotNil(t, lt.Annotations.DestructiveHint, lt.Name)
		require.False(t, *lt.Annotations.DestructiveHint, lt.Name)
		require.NotNil(t, lt.Annotations.OpenWorldHint, lt.Name)
		require.False(t, *lt.Annotations.OpenWorldHint, lt.Name)
	}
	for _, tl := range Tools {
		want = append(want, tl.Name)
	}
	slices.Sort(got)
	slices.Sort(want)
	require.Equal(t, want, got)

	for _, tl := range Tools {
		res := testutil.MCPCall(t, cs, tl.Name, sampleArgs(tl))
		require.False(t, res.IsError, "%s: %s", tl.Name, testutil.MCPText(t, res, 0))
		text := testutil.MCPText(t, res, 0)
		var v any
		if tl.YAML {
			require.NoError(t, yaml.Unmarshal([]byte(text), &v), tl.Name)
		} else {
			require.NoError(t, json.Unmarshal([]byte(text), &v), tl.Name)
		}
	}
	reqs := h.api.requests()
	require.Len(t, reqs, len(Tools))
	for _, r := range reqs {
		require.Equal(t, []string{"mcp:alice"}, r.Header.Values("X-Forwarded-User"), r.URL.Path)
		require.Empty(t, r.Header.Get("Authorization"), r.URL.Path)
	}

	cs2 := testutil.MCPSession(t, h.hs.URL, bobTok)
	testutil.MCPCall(t, cs2, "summary", nil)
	reqs = h.api.requests()
	require.Equal(t, "mcp:bob", reqs[len(reqs)-1].Header.Get("X-Forwarded-User"))
}

func TestToolOutputEqualsAPI(t *testing.T) {
	h := newHarness(t, nil)
	cs := h.session(t)
	h.api.set("summary", fakeResp{body: "{\"up\":1,\"down\":2}\n"})
	h.api.set("list_agents", fakeResp{body: "[{\"id\":\"a\"}]\n"})
	h.api.set("export_config", fakeResp{body: "name: x\nspec: 1\n"})

	res := testutil.MCPCall(t, cs, "summary", nil)
	require.Len(t, res.Content, 1)
	require.Equal(t, `{"up":1,"down":2}`, testutil.MCPText(t, res, 0))
	require.NotNil(t, res.StructuredContent)
	b, err := json.Marshal(res.StructuredContent)
	require.NoError(t, err)
	require.JSONEq(t, `{"up":1,"down":2}`, string(b))

	res = testutil.MCPCall(t, cs, "list_agents", nil)
	require.Len(t, res.Content, 1)
	require.Equal(t, `[{"id":"a"}]`, testutil.MCPText(t, res, 0))
	require.Nil(t, res.StructuredContent)

	res = testutil.MCPCall(t, cs, "export_config", map[string]any{"kind": "channels", "name": "x"})
	require.Len(t, res.Content, 1)
	require.Equal(t, "name: x\nspec: 1", testutil.MCPText(t, res, 0))
	require.Nil(t, res.StructuredContent)
}

func shape(t *testing.T, tool Tool, code int, body string) *sdk.CallToolResult {
	t.Helper()
	req, notes, err := BuildRequest(context.Background(), tool, json.RawMessage(sampleArgsJSON(t, tool)), "mcp:alice")
	require.NoError(t, err)
	rec := newRecorder(MaxResultBytes)
	rec.WriteHeader(code)
	_, _ = rec.Write([]byte(body))
	res, _ := shapeResult(tool, req, notes, rec)
	return res
}

func sampleArgsJSON(t *testing.T, tl Tool) []byte {
	b, err := json.Marshal(sampleArgs(tl))
	require.NoError(t, err)
	return b
}

func TestResultStructuredContent(t *testing.T) {
	sum := tool(t, "summary")
	require.NotNil(t, shape(t, sum, 200, "{\"a\":1}\n").StructuredContent)
	for _, body := range []string{"[1]", "null", `"s"`, `{"a":`} {
		require.Nil(t, shape(t, sum, 200, body).StructuredContent, body)
	}
	res := shape(t, sum, 404, `{"error":"x"}`)
	require.Nil(t, res.StructuredContent)
	require.True(t, res.IsError)
}

func TestResultAPIError(t *testing.T) {
	h := newHarness(t, nil)
	cs := h.session(t)
	h.api.set("get_check", fakeResp{code: 404, body: "{\"error\":\"check not found\"}\n"})
	res := testutil.MCPCall(t, cs, "get_check", map[string]any{"name": "nope"})
	require.True(t, res.IsError)
	require.Len(t, res.Content, 2)
	require.Equal(t, `{"error":"check not found"}`, testutil.MCPText(t, res, 0))
	require.Equal(t, "The Uptight API answered HTTP 404 Not Found for GET /api/v1/checks/nope.", testutil.MCPText(t, res, 1))
	recs := h.log.withMsg(t, "mcp tool call")
	require.Len(t, recs, 1)
	require.Equal(t, "error", recs[0]["status"])
	require.EqualValues(t, 404, recs[0]["http_status"])
}

func TestResultTruncated(t *testing.T) {
	h := newHarness(t, nil)
	cs := h.session(t)
	// [ "aaa…é…" ]: the é starts at byte 102,399, so byte 102,400 (index
	// 102,399 is the first, 102,400 the second byte) falls inside it.
	var b strings.Builder
	b.WriteString(`["`)
	b.WriteString(strings.Repeat("a", MaxResultBytes-1-b.Len()))
	b.WriteString("é")
	for b.Len() < 300000-2 {
		b.WriteString("b")
	}
	b.WriteString(`"]`)
	body := b.String()
	require.Len(t, body, 300000)
	require.False(t, utf8.ValidString(body[:MaxResultBytes]))
	h.api.set("list_agents", fakeResp{body: body, header: http.Header{"X-Total-Count": {"9999"}}})

	res := testutil.MCPCall(t, cs, "list_agents", nil)
	require.Len(t, res.Content, 2)
	cut := testutil.MCPText(t, res, 1)
	tl := tool(t, "list_agents")
	require.Equal(t, fmt.Sprintf("Result truncated: the API returned %d bytes and only the first %d are shown in the next item, "+
		"so that item is incomplete. Narrow the query: %s.", 300000, len(cut), tl.Narrow), testutil.MCPText(t, res, 0))
	require.True(t, strings.HasPrefix(body, cut))
	require.LessOrEqual(t, len(cut), MaxResultBytes)
	require.GreaterOrEqual(t, len(cut), MaxResultBytes-2)
	require.True(t, utf8.ValidString(cut))
	require.Nil(t, res.StructuredContent)
	require.False(t, res.IsError)

	recs := h.log.withMsg(t, "mcp tool call")
	require.Len(t, recs, 1)
	require.Equal(t, "truncated", recs[0]["status"])
	require.EqualValues(t, 300000, recs[0]["bytes"])
}

func TestResultClampNote(t *testing.T) {
	h := newHarness(t, nil)
	cs := h.session(t)
	res := testutil.MCPCall(t, cs, "list_checks", map[string]any{"limit": 0})
	require.False(t, res.IsError)
	require.Len(t, res.Content, 2)
	require.Equal(t, "limit 0 is outside 1..500; 50 was used.", testutil.MCPText(t, res, 1))
	reqs := h.api.requests()
	require.Len(t, reqs, 1)
	require.Equal(t, "50", reqs[0].URL.Query().Get("limit"))
}

func TestResultTotalNote(t *testing.T) {
	h := newHarness(t, nil)
	cs := h.session(t)
	rows := `[{"name":"a"},{"name":"b"}]`
	total := func(tool, n string) {
		h.api.set(tool, fakeResp{body: rows, header: http.Header{"X-Total-Count": {n}}})
	}

	total("list_checks", "7")
	res := testutil.MCPCall(t, cs, "list_checks", map[string]any{"offset": 2})
	require.Len(t, res.Content, 2)
	require.Equal(t, "Showing 2 of 7 matching checks (offset 2). Call list_checks again with offset=4 for more, "+
		"or narrow with status, type, env, owner, source, agent or q.", testutil.MCPText(t, res, 1))

	total("list_checks", "4")
	res = testutil.MCPCall(t, cs, "list_checks", map[string]any{"offset": 2})
	require.Len(t, res.Content, 1)

	total("list_checks", "2")
	res = testutil.MCPCall(t, cs, "list_checks", nil)
	require.Len(t, res.Content, 1)

	total("list_agents", "5")
	res = testutil.MCPCall(t, cs, "list_agents", nil)
	require.Len(t, res.Content, 2)
	require.Equal(t, "Showing 2 of 5 agents (offset 0). Call list_agents again with offset=2 for more, "+
		"or call list_checks with source=heartbeat,status=down for silent servers.", testutil.MCPText(t, res, 1))
}

func TestRouteGuard(t *testing.T) {
	// A GET request never matches a POST-only pattern (ServeMux.Handler
	// answers pattern ""), so the mismatch case uses a method-less pattern,
	// which would serve POST as well as GET.
	t.Run("POST-only route", func(t *testing.T) {
		api := newFakeAPIExcept(t, "get_check")
		var posts atomic.Int32
		api.mux.HandleFunc("POST /api/v1/checks/{name}", func(w http.ResponseWriter, r *http.Request) {
			posts.Add(1)
		})
		h := newHarness(t, api)
		res := testutil.MCPCall(t, h.session(t), "get_check", map[string]any{"name": "x"})
		require.True(t, res.IsError)
		require.Equal(t, "Invalid arguments for get_check: no API route matches these arguments", testutil.MCPText(t, res, 0))
		require.Zero(t, posts.Load())
		require.Empty(t, api.requests())
	})

	t.Run("non-GET route", func(t *testing.T) {
		api := newFakeAPIExcept(t, "get_check")
		var posts atomic.Int32
		api.mux.HandleFunc("/api/v1/checks/{name}", func(w http.ResponseWriter, r *http.Request) {
			posts.Add(1)
		})
		h := newHarness(t, api)
		res := testutil.MCPCall(t, h.session(t), "get_check", map[string]any{"name": "x"})
		require.True(t, res.IsError)
		require.Equal(t, "Internal error: the route of get_check is not a GET API route; nothing was called.",
			testutil.MCPText(t, res, 0))
		require.Zero(t, posts.Load())
		require.Empty(t, api.requests())
		errs := h.log.withMsg(t, "mcp tool route mismatch")
		require.Len(t, errs, 1)
		require.Equal(t, "ERROR", errs[0]["level"])
		require.Equal(t, "get_check", errs[0]["tool"])
		recs := h.log.withMsg(t, "mcp tool call")
		require.Len(t, recs, 1)
		require.Equal(t, "invalid", recs[0]["status"])
		require.EqualValues(t, 0, recs[0]["http_status"])
	})

	t.Run("no route", func(t *testing.T) {
		h := newHarness(t, nil)
		res := testutil.MCPCall(t, h.session(t), "get_check", map[string]any{"name": "/"})
		require.True(t, res.IsError)
		require.Equal(t, "Invalid arguments for get_check: no API route matches these arguments", testutil.MCPText(t, res, 0))
		require.Empty(t, h.api.requests())
		recs := h.log.withMsg(t, "mcp tool call")
		require.Len(t, recs, 1)
		require.Equal(t, "invalid", recs[0]["status"])
		for _, r := range h.log.records(t) {
			require.NotEqual(t, "ERROR", r["level"], r)
		}
	})

	t.Run("unclean path", func(t *testing.T) {
		api := newFakeAPI(t)
		r := httptest.NewRequest(http.MethodGet, "/api/v1/config/channels/../export", nil)
		require.ErrorIs(t, checkRoute(api.mux, tool(t, "export_config"), r), errRouteMismatch)
		require.Empty(t, api.requests())
	})

	t.Run("invalid arguments", func(t *testing.T) {
		h := newHarness(t, nil)
		res := testutil.MCPCall(t, h.session(t), "get_check", map[string]any{"name": ".."})
		require.True(t, res.IsError)
		require.Equal(t, "Invalid arguments for get_check: invalid name", testutil.MCPText(t, res, 0))
		require.Empty(t, h.api.requests())
	})
}

func TestCallBusy(t *testing.T) {
	h := newHarness(t, nil)
	cs := h.session(t)
	started := make(chan struct{}, 2*MaxConcurrentCalls)
	release := make(chan struct{})
	var entered atomic.Int32
	h.api.setHook("summary", func(w http.ResponseWriter, r *http.Request) {
		entered.Add(1)
		started <- struct{}{}
		<-release
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	var wg sync.WaitGroup
	results := make([]*sdk.CallToolResult, MaxConcurrentCalls)
	errs := make([]error, MaxConcurrentCalls)
	for i := range MaxConcurrentCalls {
		wg.Go(func() {
			results[i], errs[i] = cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "summary"})
		})
	}
	for range MaxConcurrentCalls {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
			close(release)
			t.Fatal("calls did not start")
		}
	}

	res := testutil.MCPCall(t, cs, "summary", nil)
	require.True(t, res.IsError)
	require.Equal(t, "Uptight is busy serving other MCP calls; retry in a few seconds.", testutil.MCPText(t, res, 0))
	require.EqualValues(t, MaxConcurrentCalls, entered.Load())
	busy := 0
	for _, r := range h.log.withMsg(t, "mcp tool call") {
		require.Equal(t, "busy", r["status"])
		require.EqualValues(t, 0, r["http_status"])
		busy++
	}
	require.Equal(t, 1, busy)

	close(release)
	wg.Wait()
	for i := range MaxConcurrentCalls {
		require.NoError(t, errs[i])
		require.False(t, results[i].IsError)
	}
	res = testutil.MCPCall(t, cs, "summary", nil)
	require.False(t, res.IsError)
}

func TestBehindSameHostProxy(t *testing.T) {
	h := newHarness(t, nil)
	resp := rawPost(t, h.hs.URL, "Bearer "+aliceTok, initBody, func(r *http.Request) { r.Host = "uptight.example.com" })
	require.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestLegacyProtocolRawJSON(t *testing.T) {
	h := newHarness(t, nil)
	h.api.set("summary", fakeResp{body: "{\"up\":3}\n"})
	auth := "Bearer " + aliceTok

	resp := rawPost(t, h.hs.URL, auth, initBody, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "application/json")
	require.Empty(t, resp.Header.Get("Mcp-Session-Id"))
	var init struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&init))
	require.Equal(t, "2025-06-18", init.Result.ProtocolVersion)

	legacy := func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "2025-06-18") }
	resp = rawPost(t, h.hs.URL, auth, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, legacy)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)

	resp = rawPost(t, h.hs.URL, auth,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"summary","arguments":{}}}`, legacy)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Content-Type"), "application/json")
	var call struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&call))
	require.NotEmpty(t, call.Result.Content)
	require.Equal(t, "text", call.Result.Content[0].Type)
	require.Equal(t, `{"up":3}`, call.Result.Content[0].Text)
}

func TestCallLog(t *testing.T) {
	h := newHarness(t, nil)
	testutil.MCPCall(t, h.session(t), "list_checks", map[string]any{"q": "needle-in-args"})
	recs := h.log.withMsg(t, "mcp tool call")
	require.Len(t, recs, 1)
	r := recs[0]
	require.Equal(t, "INFO", r["level"])
	require.Equal(t, "alice", r["token_name"])
	_, hasToken := r["token"]
	require.False(t, hasToken)
	require.Equal(t, "list_checks", r["tool"])
	require.Equal(t, "ok", r["status"])
	require.EqualValues(t, 200, r["http_status"])
	ms, ok := r["duration_ms"].(float64)
	require.True(t, ok)
	require.GreaterOrEqual(t, ms, 0.0)
	bytes, ok := r["bytes"].(float64)
	require.True(t, ok)
	require.Greater(t, bytes, 0.0)
	require.NotContains(t, h.log.String(), aliceTok)
	require.NotContains(t, h.log.String(), "needle-in-args")
}

func TestCallDeadline(t *testing.T) {
	h := newHarness(t, nil)
	dlc := make(chan time.Time, 1)
	h.api.setHook("summary", func(w http.ResponseWriter, r *http.Request) {
		dl, ok := r.Context().Deadline()
		if ok {
			dlc <- dl
		} else {
			dlc <- time.Time{}
		}
		_, _ = io.WriteString(w, `{}`)
	})
	testutil.MCPCall(t, h.session(t), "summary", nil)
	dl := <-dlc
	require.False(t, dl.IsZero())
	left := time.Until(dl)
	require.Greater(t, left, 25*time.Second)
	require.LessOrEqual(t, left, CallTimeout)
}

// TestAuthenticateAndAuthorize: with Authenticate, New serves without
// config tokens; every tool call runs as the caller's Principal, and
// Authorize can refuse it before the API is called.
func TestAuthenticateAndAuthorize(t *testing.T) {
	api := newFakeAPI(t)
	var patterns []string
	var mu sync.Mutex
	h := New(Options{API: api.mux, Version: "test",
		Authenticate: func(r *http.Request) (authz.Principal, bool) {
			switch r.Header.Get("Authorization") {
			case "Bearer viewer-token":
				return authz.Principal{Kind: authz.KindMCP, UserID: 7, Name: "vic", TokenID: 3,
					Perms: authz.RoleViewer.Perms()}, true
			}
			return authz.Principal{}, false
		},
		Authorize: func(ctx context.Context, pattern string) error {
			mu.Lock()
			patterns = append(patterns, pattern)
			mu.Unlock()
			p, ok := authz.From(ctx)
			if !ok {
				return fmt.Errorf("no principal")
			}
			if pattern == "GET /api/v1/audit" && !p.Can(authz.AuditRead) {
				return fmt.Errorf("this token lacks the %s permission", authz.AuditRead)
			}
			return nil
		}})
	require.NotNil(t, h)
	hs := httptest.NewServer(h)
	t.Cleanup(hs.Close)

	resp := rawPost(t, hs.URL, "Bearer "+aliceTok, initBody, nil)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "Authenticate replaces the token list")

	cs := testutil.MCPSession(t, hs.URL, "viewer-token")
	res := testutil.MCPCall(t, cs, "audit_log", nil)
	require.True(t, res.IsError)
	require.Contains(t, testutil.MCPText(t, res, 0), "Permission denied for audit_log: this token lacks the audit.read permission")
	require.Empty(t, api.requests(), "a refused call never reaches the API")

	res = testutil.MCPCall(t, cs, "summary", nil)
	require.False(t, res.IsError, testutil.MCPText(t, res, 0))
	reqs := api.requests()
	require.Len(t, reqs, 1)
	p, ok := authz.From(reqs[0].Context())
	require.True(t, ok, "the API request carries the Principal")
	require.Equal(t, "vic", p.Name)
	require.Equal(t, []string{"vic"}, reqs[0].Header.Values("X-Forwarded-User"), "a DB token acts as its owner")
	mu.Lock()
	require.Equal(t, []string{"GET /api/v1/audit", "GET /api/v1/summary"}, patterns)
	mu.Unlock()
}

// TestTokensPrincipal: without Authenticate, a config token's calls run as
// its Principal with authz.ConfigMCPPerms.
func TestTokensPrincipal(t *testing.T) {
	h := newHarness(t, nil)
	testutil.MCPCall(t, h.session(t), "summary", nil)
	reqs := h.api.requests()
	require.Len(t, reqs, 1)
	p, ok := authz.From(reqs[0].Context())
	require.True(t, ok)
	require.Equal(t, authz.Principal{Kind: authz.KindMCP, Name: "alice", Perms: authz.ConfigMCPPerms()}, p)
}
