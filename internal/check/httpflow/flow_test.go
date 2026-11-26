package httpflow

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
)

func status(codes ...int) config.StatusSet {
	var s config.StatusSet
	for _, c := range codes {
		s = append(s, config.StatusRange{Lo: c, Hi: c})
	}
	return s
}

func run(t *testing.T, steps []config.Step, opts Options) check.Result {
	t.Helper()
	f, err := New(steps, opts)
	require.NoError(t, err)
	return f.Run(context.Background())
}

func TestFlowLoginCarriesCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			require.NoError(t, r.ParseForm())
			require.Equal(t, "bob", r.PostForm.Get("user"))
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "1", Path: "/"})
			http.Redirect(w, r, "/home", http.StatusFound)
		case "/home":
			w.WriteHeader(200)
		case "/api/orders":
			if c, err := r.Cookie("sid"); err != nil || c.Value != "1" {
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()
	res := run(t, []config.Step{
		{Method: "POST", URL: srv.URL + "/login", Form: map[string]string{"user": "bob", "pass": "x"}, Expect: config.Expect{Status: status(200, 302)}},
		{Method: "GET", URL: srv.URL + "/api/orders", Expect: config.Expect{Status: status(200)}},
	}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	require.Len(t, res.Steps, 2)
	require.Equal(t, 1, res.Steps[0].Index)
	require.Equal(t, 2, res.Steps[1].Index)
	require.True(t, strings.HasPrefix(res.Message, "2 steps · 200 · "), res.Message)
}

// TestFlowHostHeaderSetsRequestHost checks that a configured Host header
// reaches the server as the request's Host, in any letter case, which
// net/http would otherwise drop.
func TestFlowHostHeaderSetsRequestHost(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Host)
		w.WriteHeader(200)
	}))
	defer srv.Close()
	res := run(t, []config.Step{
		{Method: "GET", URL: srv.URL + "/a", Headers: map[string]string{"Host": "analytics.example.com"}, Expect: config.Expect{Status: status(200)}},
		{Method: "GET", URL: srv.URL + "/b", Headers: map[string]string{"host": "other.example.com"}, Expect: config.Expect{Status: status(200)}},
		{Method: "GET", URL: srv.URL + "/c", Expect: config.Expect{Status: status(200)}},
	}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	require.Equal(t, []string{"analytics.example.com", "other.example.com", strings.TrimPrefix(srv.URL, "http://")}, got)
}

// TestFlowUserAgent: steps name Uptight as the client (sites such as
// Wikipedia refuse Go's default User-Agent), and a configured User-Agent
// header, in any letter case, replaces it.
func TestFlowUserAgent(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.UserAgent())
		w.WriteHeader(200)
	}))
	defer srv.Close()
	res := run(t, []config.Step{
		{Method: "GET", URL: srv.URL + "/a", Expect: config.Expect{Status: status(200)}},
		{Method: "GET", URL: srv.URL + "/b", Headers: map[string]string{"user-agent": "probe/2"}, Expect: config.Expect{Status: status(200)}},
	}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	require.Equal(t, []string{UserAgent, "probe/2"}, got)
}

func TestFlowVariablesInterpolated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-A") == "1" && string(b) == `{"k":["1"]}` {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(400)
	}))
	defer srv.Close()
	f, err := New([]config.Step{{
		Method: "POST", URL: srv.URL + "/", Headers: map[string]string{"X-A": "${v}"},
		JSON: map[string]any{"k": []any{"${v}"}},
	}}, Options{})
	require.NoError(t, err)
	// seed variables via the run-state hook used by extraction in later tasks
	res := f.run(context.Background(), map[string]string{"v": "1"})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
}

func TestFlowStatusMismatchStopsFlow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/orders" {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("boom"))
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	res := run(t, []config.Step{
		{Method: "GET", URL: srv.URL + "/a"},
		{Method: "GET", URL: srv.URL + "/api/orders", Expect: config.Expect{Status: status(200)}},
		{Method: "GET", URL: srv.URL + "/c"},
	}, Options{})
	require.Equal(t, check.StatusDown, res.Status)
	require.Len(t, res.Steps, 2)
	require.Equal(t, "step 2 GET /api/orders returned 500 (expected 200)", res.Message)
	require.Equal(t, "boom", res.Steps[1].Body)
}

func TestFlowBodyAndHeaderAssertions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<h1>Dashboard</h1> Error"))
	}))
	defer srv.Close()
	tests := []struct {
		name   string
		expect config.Expect
		want   string
	}{
		{"contains", config.Expect{BodyContains: "Account Settings"}, `step 1 GET / body does not contain "Account Settings"`},
		{"not contains", config.Expect{BodyNotContains: "Error"}, `step 1 GET / body contains "Error"`},
		{"regex", config.Expect{BodyRegex: `^\d+$`}, `step 1 GET / body does not match /^\d+$/`},
		{"header mismatch", config.Expect{Headers: map[string]string{"Content-Type": "application/json"}}, `step 1 GET / header Content-Type = "text/html" (expected "application/json")`},
		{"header missing", config.Expect{Headers: map[string]string{"X-Foo": "bar"}}, `step 1 GET / header X-Foo missing`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := run(t, []config.Step{{Method: "GET", URL: srv.URL, Expect: tc.expect}}, Options{})
			require.Equal(t, check.StatusDown, res.Status)
			require.Equal(t, tc.want, res.Message)
		})
	}
	t.Run("named step label", func(t *testing.T) {
		res := run(t, []config.Step{{Name: "home", Method: "GET", URL: srv.URL + "/x?a=1", Expect: config.Expect{BodyContains: "zzz"}}}, Options{})
		require.Equal(t, `step 1 (home) body does not contain "zzz"`, res.Message)
	})
	t.Run("all pass", func(t *testing.T) {
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL, Expect: config.Expect{
			BodyContains: "Dashboard", BodyRegex: `Dash\w+`, Headers: map[string]string{"content-type": "text/html"}}}}, Options{})
		require.Equal(t, check.StatusUp, res.Status, res.Message)
	})
}

func TestFlowSlowIsWarning(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()
	res := run(t, []config.Step{
		{Method: "GET", URL: srv.URL, Expect: config.Expect{MaxMS: 100}},
		{Method: "GET", URL: srv.URL},
	}, Options{})
	require.Equal(t, check.StatusWarning, res.Status)
	require.Len(t, res.Steps, 2, "warnings continue the flow")
	require.Equal(t, "step 1 GET / took 300ms (limit 100ms)", res.Message)
}

func TestFlowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer srv.Close()
	no := false
	res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/start", FollowRedirects: &no, Expect: config.Expect{Status: status(302)}}}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)

	three := 3
	res = run(t, []config.Step{{Method: "GET", URL: srv.URL + "/loop", MaxRedirects: &three}}, Options{})
	require.Equal(t, check.StatusDown, res.Status)
	require.Equal(t, "step 1 GET /loop stopped after 3 redirects", res.Message)
}

func TestFlowTimeoutAndBodyCap(t *testing.T) {
	t.Run("A hang times out", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		defer srv.Close()
		start := time.Now()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/hang"}}, Options{Timeout: 200 * time.Millisecond})
		require.Less(t, time.Since(start), time.Second)
		require.Equal(t, check.StatusDown, res.Status)
		require.Equal(t, "step 1 GET /hang timed out after 200ms", res.Message)
	})
	t.Run("B body cap applied", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("a", 1024) + "MARKER"))
		}))
		defer srv.Close()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL, Expect: config.Expect{BodyContains: "MARKER"}}}, Options{MaxBody: 1024})
		require.Equal(t, check.StatusDown, res.Status)
	})
	t.Run("C endless body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			chunk := []byte(strings.Repeat("x", 32<<10))
			for r.Context().Err() == nil {
				if _, err := w.Write(chunk); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}))
		defer srv.Close()
		start := time.Now()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL}}, Options{Timeout: 5 * time.Second})
		require.Less(t, time.Since(start), time.Second)
		require.Equal(t, check.StatusUp, res.Status, res.Message)
	})
}

func TestFlowScrubsSecrets(t *testing.T) {
	const secret = "s3cr3tvalue"
	sc := secrets.NewScrubber([]string{secret})
	t.Run("A body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.NoError(t, r.ParseForm())
			w.WriteHeader(500)
			_, _ = w.Write([]byte("bad password " + r.PostForm.Get("password")))
		}))
		defer srv.Close()
		res := run(t, []config.Step{{Method: "POST", URL: srv.URL, Form: map[string]string{"password": secret}}}, Options{Scrubber: sc})
		require.Contains(t, res.Steps[0].Body, "[redacted]")
		require.NotContains(t, res.Steps[0].Body, secret)
	})
	t.Run("B url", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
		defer srv.Close()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/fail?token=" + secret}}, Options{Scrubber: sc})
		require.Contains(t, res.Message, "[redacted]")
		require.NotContains(t, res.Message, secret)
		require.Contains(t, res.Steps[0].URL, "[redacted]")
		require.NotContains(t, res.Steps[0].URL, secret)
	})
	t.Run("C transport error", func(t *testing.T) {
		res := run(t, []config.Step{{Method: "GET", URL: "http://127.0.0.1:1/x?token=" + secret}}, Options{Scrubber: sc})
		require.Equal(t, check.StatusDown, res.Status)
		require.True(t, strings.HasPrefix(res.Message, "step 1 GET /x?token=[redacted] failed: "), res.Message)
		require.NotContains(t, res.Message, secret)
		require.NotContains(t, res.Steps[0].Message, secret)
		require.NotContains(t, res.Steps[0].URL, secret)
	})
}

func TestFlowUsesExtractedVariable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/login":
			_, _ = w.Write([]byte(`<form><input name="_csrf" value="tok123"></form>`))
		case r.Method == "POST" && r.URL.Path == "/login":
			_ = r.ParseForm()
			if r.PostForm.Get("_csrf") != "tok123" {
				w.WriteHeader(403)
				return
			}
			_, _ = w.Write([]byte("welcome"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	res := run(t, []config.Step{
		{Method: "GET", URL: srv.URL + "/login", Expect: config.Expect{Status: status(200)},
			Extract: map[string]string{"csrf": "input[name=_csrf] @value"}},
		{Method: "POST", URL: srv.URL + "/login", Form: map[string]string{"_csrf": "${csrf}"},
			Expect: config.Expect{Status: status(200)}},
	}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
}

func TestFlowExtractFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<form></form>`))
	}))
	defer srv.Close()
	res := run(t, []config.Step{
		{Method: "GET", URL: srv.URL + "/login", Expect: config.Expect{Status: status(200)},
			Extract: map[string]string{"csrf": "input[name=_csrf] @value"}},
		{Method: "GET", URL: srv.URL + "/next"},
	}, Options{})
	require.Equal(t, check.StatusDown, res.Status)
	require.Equal(t, "step 1 GET /login could not extract csrf (input[name=_csrf] @value)", res.Message)
	require.Len(t, res.Steps, 1)
}

func TestJSONAssertions(t *testing.T) {
	body := `{"status":"down","n":3,"list":[],"obj":{},"nul":null,"s":"","name":"x"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/html" {
			_, _ = w.Write([]byte("<html>"))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name, path string
		json       map[string]any
		want       string
	}{
		{"exists ok", "/", map[string]any{"$.name": "exists"}, ""},
		{"exists null ok", "/", map[string]any{"$.nul": "exists"}, ""},
		{"exists missing", "/", map[string]any{"$.nope": "exists"}, "step 1 GET / json $.nope missing"},
		{"not empty ok", "/", map[string]any{"$.name": "not empty"}, ""},
		{"not empty list", "/", map[string]any{"$.list": "not empty"}, "step 1 GET / json $.list is empty (expected not empty)"},
		{"not empty obj", "/", map[string]any{"$.obj": "not empty"}, "step 1 GET / json $.obj is empty (expected not empty)"},
		{"not empty null", "/", map[string]any{"$.nul": "not empty"}, "step 1 GET / json $.nul is empty (expected not empty)"},
		{"not empty string", "/", map[string]any{"$.s": "not empty"}, "step 1 GET / json $.s is empty (expected not empty)"},
		{"not empty missing", "/", map[string]any{"$.nope": "not empty"}, "step 1 GET / json $.nope is empty (expected not empty)"},
		{"equal mismatch", "/", map[string]any{"$.status": "ok"}, `step 1 GET / json $.status = "down" (expected "ok")`},
		{"equal match", "/", map[string]any{"$.status": "down"}, ""},
		{"int vs int", "/", map[string]any{"$.n": 3}, ""},
		{"int vs float", "/", map[string]any{"$.n": 3.0}, ""},
		{"number mismatch", "/", map[string]any{"$.n": 4}, "step 1 GET / json $.n = 3 (expected 4)"},
		{"equal missing", "/", map[string]any{"$.nope": "ok"}, "step 1 GET / json $.nope missing"},
		{"not json", "/html", map[string]any{"$.a": "exists"}, "step 1 GET /html body is not JSON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := run(t, []config.Step{{Method: "GET", URL: srv.URL + tc.path,
				Expect: config.Expect{Status: status(200), JSON: tc.json}}}, Options{})
			if tc.want == "" {
				require.Equal(t, check.StatusUp, res.Status, res.Message)
				return
			}
			require.Equal(t, check.StatusDown, res.Status)
			require.Equal(t, tc.want, res.Message)
		})
	}
}

func TestFlowBinaryFailBody(t *testing.T) {
	cases := map[string][]byte{
		"nul":     []byte("ab\x00cd"),
		"invalid": {'o', 'k', 0xff, 0xfe, '!'},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(500)
				_, _ = w.Write(body)
			}))
			defer srv.Close()
			res := run(t, []config.Step{{Method: "GET", URL: srv.URL, Expect: config.Expect{Status: status(200)}}}, Options{})
			require.Equal(t, check.StatusDown, res.Status)
			require.Equal(t, fmt.Sprintf("[binary body, %d bytes]", len(body)), res.Steps[0].Body)
		})
	}
}

func TestFlowDefaultCertWarnDays(t *testing.T) {
	f, err := New([]config.Step{{Method: "GET", URL: "https://example.com/"}}, Options{})
	require.NoError(t, err)
	require.Equal(t, config.DefaultCertWarnDays, f.opts.CertWarnDays)
	require.Equal(t, 5, f.CertWarnDays())
	g, err := New([]config.Step{{Method: "GET", URL: "https://example.com/"}}, Options{CertWarnDays: 14})
	require.NoError(t, err)
	require.Equal(t, 14, g.CertWarnDays())
}

func TestFlowBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); ok && u == "monitor" && p == "p@ss:word" {
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	res := run(t, []config.Step{{Method: "GET", URL: srv.URL,
		BasicAuth: &config.BasicAuth{Username: "monitor", Password: new("p@ss:word")}}}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)

	got := make(chan string, 2)
	rec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("Authorization")
	}))
	defer rec.Close()
	res = run(t, []config.Step{{Method: "GET", URL: rec.URL,
		BasicAuth: &config.BasicAuth{Username: "monitor", Password: new("")}}}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	require.Equal(t, "Basic bW9uaXRvcjo=", <-got)

	res = run(t, []config.Step{{Method: "GET", URL: rec.URL, Headers: map[string]string{"Authorization": "x"}}}, Options{})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	require.Equal(t, "x", <-got)
}

// recorder records the Authorization header each path receives.
type recorder struct {
	mu   sync.Mutex
	auth map[string]string
}

func (r *recorder) get(path string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.auth[path]
	return v, ok
}

func (r *recorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.auth == nil {
		r.auth = map[string]string{}
	}
	r.auth[req.URL.Path] = req.Header.Get("Authorization")
}

func TestFlowBasicAuthNotSentToOtherHost(t *testing.T) {
	recA, recB := &recorder{}, &recorder{}
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recA.record(r)
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "http://b.test/land", http.StatusFound)
		case "/same":
			http.Redirect(w, r, "http://a.test/land2", http.StatusFound)
		}
	}))
	defer a.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { recB.record(r) }))
	defer b.Close()
	addrs := map[string]string{"a.test:80": a.Listener.Addr().String(), "b.test:80": b.Listener.Addr().String()}
	var d net.Dialer
	opts := Options{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		target, ok := addrs[addr]
		if !ok {
			return nil, fmt.Errorf("unexpected dial %s", addr)
		}
		return d.DialContext(ctx, network, target)
	}}
	ba := &config.BasicAuth{Username: "monitor", Password: new("pw-1234")}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("monitor:pw-1234"))

	res := run(t, []config.Step{{Method: "GET", URL: "http://a.test/start", BasicAuth: ba}}, opts)
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	got, _ := recA.get("/start")
	require.Equal(t, want, got)
	got, ok := recB.get("/land")
	require.True(t, ok, "the redirect reached b.test")
	require.Equal(t, "", got, "credentials are not sent to another host")

	res = run(t, []config.Step{{Method: "GET", URL: "http://a.test/same", BasicAuth: ba}}, opts)
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	got, ok = recA.get("/land2")
	require.True(t, ok)
	require.Equal(t, want, got, "the same host keeps the credentials")
}

func TestFlowBasicAuthDroppedOnDowngrade(t *testing.T) {
	rec := &recorder{}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { rec.record(r) }))
	defer plain.Close()
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusFound)
	}))
	defer tlsSrv.Close()
	opts := Options{InsecureSkipVerify: true}

	res := run(t, []config.Step{{Method: "GET", URL: tlsSrv.URL + "/ba",
		BasicAuth: &config.BasicAuth{Username: "monitor", Password: new("pw-1234")}}}, opts)
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	got, ok := rec.get("/ba")
	require.True(t, ok)
	require.Equal(t, "", got, "basic_auth is not sent over http after an https redirect")

	res = run(t, []config.Step{{Method: "GET", URL: tlsSrv.URL + "/hdr",
		Headers: map[string]string{"Authorization": "Bearer t"}}}, opts)
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	got, ok = rec.get("/hdr")
	require.True(t, ok)
	require.Equal(t, "Bearer t", got, "a hand-written Authorization header is unchanged")
}

func TestNewNoProxy(t *testing.T) {
	steps := []config.Step{{Method: "GET", URL: "http://x/"}}
	f, err := New(steps, Options{NoProxy: true})
	require.NoError(t, err)
	require.Nil(t, f.transport.Proxy)
	g, err := New(steps, Options{})
	require.NoError(t, err)
	require.NotNil(t, g.transport.Proxy)
}

// stallAfter answers code, writes part of a page and then stalls until the
// client gives up: the server is reachable but too slow to finish.
func stallAfter(code int, part string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(part))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
}

func TestFlowSlowBodyIsDegraded(t *testing.T) {
	t.Run("headers arrived, body did not finish: warning", func(t *testing.T) {
		srv := stallAfter(http.StatusOK, "<html>partial")
		defer srv.Close()
		start := time.Now()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/search/max232dr"}}, Options{Timeout: 300 * time.Millisecond})
		require.Less(t, time.Since(start), 2*time.Second)
		require.Equal(t, check.StatusWarning, res.Status, res.Message)
		require.Equal(t, "step 1 GET /search/max232dr is slow: it answered 200 but did not finish loading within 300ms", res.Message)
		require.Len(t, res.Steps, 1)
		require.Equal(t, 200, res.Steps[0].HTTPStatus)
		require.Equal(t, check.StatusWarning, res.Steps[0].Status)
	})
	t.Run("an unexpected status is still down", func(t *testing.T) {
		srv := stallAfter(http.StatusBadGateway, "oops")
		defer srv.Close()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/x"}}, Options{Timeout: 300 * time.Millisecond})
		require.Equal(t, check.StatusDown, res.Status)
		require.Equal(t, "step 1 GET /x returned 502 (expected 2xx)", res.Message)
	})
	t.Run("no answer at all is still down", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
		defer srv.Close()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/x"}}, Options{Timeout: 300 * time.Millisecond})
		require.Equal(t, check.StatusDown, res.Status)
		require.Equal(t, "step 1 GET /x timed out after 300ms", res.Message)
	})
	t.Run("a flow stops at the slow step", func(t *testing.T) {
		slow := stallAfter(http.StatusOK, "partial")
		defer slow.Close()
		hits := 0
		next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
		defer next.Close()
		res := run(t, []config.Step{
			{Method: "GET", URL: slow.URL + "/login", Extract: map[string]string{"tok": "header:X-Tok"}},
			{Method: "GET", URL: next.URL + "/account"},
		}, Options{Timeout: 300 * time.Millisecond})
		require.Equal(t, check.StatusWarning, res.Status, res.Message)
		require.Len(t, res.Steps, 1, "later steps would act on a half-loaded page")
		require.Zero(t, hits)
		require.Contains(t, res.Message, "did not finish loading")
	})
}

func TestFlowSlowBodyEdges(t *testing.T) {
	t.Run("headers then nothing is a hang, down", func(t *testing.T) {
		srv := stallAfter(http.StatusOK, "")
		defer srv.Close()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/x"}}, Options{Timeout: 300 * time.Millisecond})
		require.Equal(t, check.StatusDown, res.Status, res.Message)
		require.Equal(t, "step 1 GET /x timed out after 300ms", res.Message)
	})
	t.Run("the caller's budget running out first is still slow", func(t *testing.T) {
		srv := stallAfter(http.StatusOK, "partial")
		defer srv.Close()
		f, err := New([]config.Step{{Method: "GET", URL: srv.URL + "/x"}}, Options{Timeout: 10 * time.Second})
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		res := f.Run(ctx)
		require.Equal(t, check.StatusWarning, res.Status, res.Message)
		require.Contains(t, res.Message, "did not finish loading within 300ms")
	})
	t.Run("a stopped caller is not called slow", func(t *testing.T) {
		srv := stallAfter(http.StatusOK, "partial")
		defer srv.Close()
		f, err := New([]config.Step{{Method: "GET", URL: srv.URL + "/x"}}, Options{Timeout: 10 * time.Second})
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		res := f.Run(ctx)
		require.Equal(t, check.StatusDown, res.Status, res.Message)
	})
	t.Run("the slow step's message wins over an earlier warning", func(t *testing.T) {
		fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(20 * time.Millisecond)
		}))
		defer fast.Close()
		slow := stallAfter(http.StatusOK, "partial")
		defer slow.Close()
		res := run(t, []config.Step{
			{Method: "GET", URL: fast.URL + "/a", Expect: config.Expect{MaxMS: 1}},
			{Method: "GET", URL: slow.URL + "/b"},
		}, Options{Timeout: 300 * time.Millisecond})
		require.Equal(t, check.StatusWarning, res.Status)
		require.Contains(t, res.Message, "step 2 GET /b is slow")
	})
}
