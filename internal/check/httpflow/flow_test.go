package httpflow

import (
	"archive/zip"
	"bytes"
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

func makeZip(t *testing.T, dirs []string, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, d := range dirs {
		_, err := zw.Create(strings.TrimSuffix(d, "/") + "/")
		require.NoError(t, err)
	}
	for name, content := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write(content)
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func TestFlowZipValidation(t *testing.T) {
	t.Run("valid multi-file zip with directory excludes dir from file count", func(t *testing.T) {
		z := makeZip(t, []string{"docs"}, map[string][]byte{
			"docs/readme.txt": []byte("hello"),
			"data.json":       []byte(`{"ok":true}`),
		})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(z)
		}))
		defer srv.Close()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/bundle.zip", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusUp, res.Status, res.Message)
		wantSummary := fmt.Sprintf("2 files, %d B", len(z))
		require.Equal(t, wantSummary, res.Steps[0].Message)
		require.Contains(t, res.Message, "200 · ")
		require.True(t, strings.HasSuffix(res.Message, " · "+wantSummary), res.Message)
	})

	t.Run("single file and empty zip formatting", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.CreateHeader(&zip.FileHeader{Name: "only.bin", Method: zip.Store})
		require.NoError(t, err)
		_, err = w.Write(bytes.Repeat([]byte("a"), 1536))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		one := buf.Bytes()
		empty := makeZip(t, nil, nil)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/one.zip" {
				_, _ = w.Write(one)
				return
			}
			_, _ = w.Write(empty)
		}))
		defer srv.Close()
		r1 := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/one.zip", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusUp, r1.Status, r1.Message)
		require.Equal(t, fmt.Sprintf("1 file, %.1f KiB", float64(len(one))/1024), r1.Steps[0].Message)

		r0 := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/empty.zip", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusUp, r0.Status, r0.Message)
		require.Equal(t, fmt.Sprintf("0 files, %d B", len(empty)), r0.Steps[0].Message)
	})

	t.Run("multi-step flow with one and multiple zips", func(t *testing.T) {
		z1 := makeZip(t, nil, map[string][]byte{"a.txt": []byte("a")})
		z2 := makeZip(t, nil, map[string][]byte{"b.txt": []byte("bb"), "c.txt": []byte("ccc")})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/auth":
				_, _ = w.Write([]byte("ok"))
			case "/1.zip":
				_, _ = w.Write(z1)
			case "/2.zip":
				_, _ = w.Write(z2)
			}
		}))
		defer srv.Close()
		oneStep := run(t, []config.Step{
			{Method: "GET", URL: srv.URL + "/auth"},
			{Method: "GET", URL: srv.URL + "/1.zip", Expect: config.Expect{Zip: true}},
		}, Options{})
		require.Equal(t, check.StatusUp, oneStep.Status, oneStep.Message)
		require.Contains(t, oneStep.Message, "2 steps · 200 · ")
		require.Contains(t, oneStep.Message, fmt.Sprintf("1 file, %d B", len(z1)))

		twoZips := run(t, []config.Step{
			{Method: "GET", URL: srv.URL + "/1.zip", Expect: config.Expect{Zip: true}},
			{Method: "GET", URL: srv.URL + "/2.zip", Expect: config.Expect{Zip: true}},
		}, Options{})
		require.Equal(t, check.StatusUp, twoZips.Status, twoZips.Message)
		require.Contains(t, twoZips.Message, fmt.Sprintf("2 zips, 3 files, %d B", len(z1)+len(z2)))
	})

	t.Run("zip larger than default 1 MiB MaxBody succeeds up to ZipMaxBytes", func(t *testing.T) {
		// Uncompressible-like pseudo-random payload > 1 MiB with stored mode or compressed > 1 MiB.
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		h := &zip.FileHeader{Name: "big.bin", Method: zip.Store}
		w, err := zw.CreateHeader(h)
		require.NoError(t, err)
		_, err = w.Write(bytes.Repeat([]byte{0xAB}, (1<<20)+4096))
		require.NoError(t, err)
		require.NoError(t, zw.Close())
		bigZip := buf.Bytes()
		require.Greater(t, len(bigZip), 1<<20)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bigZip)
		}))
		defer srv.Close()
		res := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/big.zip", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusUp, res.Status, res.Message)
		require.Contains(t, res.Message, "1 file, 1.0 MiB")
	})

	t.Run("invalid zips and HTTP errors fail down", func(t *testing.T) {
		valid := makeZip(t, nil, map[string][]byte{"a.txt": []byte("hello world")})
		corruptHeader := append([]byte(nil), valid...)
		corruptHeader[0] = 'X' // break local file header signature while leaving EOCD/CD intact
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/html":
				_, _ = w.Write([]byte("<html>maintenance</html>"))
			case "/empty":
				w.WriteHeader(200)
			case "/trunc":
				_, _ = w.Write(valid[:len(valid)/2])
			case "/corrupt-entry":
				_, _ = w.Write(corruptHeader)
			case "/500":
				w.WriteHeader(500)
				_, _ = w.Write([]byte("boom"))
			}
		}))
		defer srv.Close()

		rHTML := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/html", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusDown, rHTML.Status)
		require.Contains(t, rHTML.Message, "is not a valid zip")
		require.Equal(t, "<html>maintenance</html>", rHTML.Steps[0].Body)

		rEmpty := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/empty", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusDown, rEmpty.Status)
		require.Contains(t, rEmpty.Message, "is not a valid zip")

		rTrunc := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/trunc", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusDown, rTrunc.Status)
		require.Contains(t, rTrunc.Message, "is not a valid zip")
		require.Contains(t, rTrunc.Steps[0].Body, "[binary body,")

		rCorrupt := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/corrupt-entry", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusDown, rCorrupt.Status)
		require.Contains(t, rCorrupt.Message, `zip entry "a.txt" is invalid`)

		r500 := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/500", Expect: config.Expect{Zip: true}}}, Options{})
		require.Equal(t, check.StatusDown, r500.Status)
		require.Contains(t, r500.Message, "returned 500")
	})

	t.Run("oversized zip fails via Content-Length and streaming cap", func(t *testing.T) {
		var readByServer bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/sized" {
				w.Header().Set("Content-Length", "4096")
				w.WriteHeader(200)
				return
			}
			// Chunked (no Content-Length) exceeding ZipMaxBytes
			fl, _ := w.(http.Flusher)
			for range 10 {
				if _, err := w.Write(bytes.Repeat([]byte{0x00}, 512)); err != nil {
					return
				}
				if fl != nil {
					fl.Flush()
				}
				readByServer = true
			}
		}))
		defer srv.Close()

		rSized := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/sized", Expect: config.Expect{Zip: true}}}, Options{ZipMaxBytes: 1024})
		require.Equal(t, check.StatusDown, rSized.Status)
		require.Contains(t, rSized.Message, "zip download is 4.0 KiB (limit 1.0 KiB)")

		rChunked := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/chunked", Expect: config.Expect{Zip: true}}}, Options{ZipMaxBytes: 1024})
		require.Equal(t, check.StatusDown, rChunked.Status)
		require.Contains(t, rChunked.Message, "zip download exceeded 1.0 KiB limit")
		_ = readByServer
	})

	t.Run("corrupt zip stays down even when slower than max_ms; slow valid zip warns", func(t *testing.T) {
		valid := makeZip(t, nil, map[string][]byte{"a.txt": []byte("ok")})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(25 * time.Millisecond)
			if r.URL.Path == "/bad" {
				_, _ = w.Write([]byte("not a zip"))
				return
			}
			_, _ = w.Write(valid)
		}))
		defer srv.Close()

		badSlow := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/bad", Expect: config.Expect{Zip: true, MaxMS: 1}}}, Options{})
		require.Equal(t, check.StatusDown, badSlow.Status)
		require.Contains(t, badSlow.Message, "is not a valid zip")

		goodSlow := run(t, []config.Step{{Method: "GET", URL: srv.URL + "/good", Expect: config.Expect{Zip: true, MaxMS: 1}}}, Options{})
		require.Equal(t, check.StatusWarning, goodSlow.Status)
		require.Contains(t, goodSlow.Message, "took ")
	})
}

func TestHTTPPhaseTimingsAndSize(t *testing.T) {
	t.Run("measures wait, download, body bytes, and TLS", func(t *testing.T) {
		payload := bytes.Repeat([]byte("a"), 2048)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(25 * time.Millisecond)
			w.WriteHeader(200)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			time.Sleep(25 * time.Millisecond)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		res := run(t, []config.Step{{Method: "GET", URL: srv.URL}}, Options{InsecureSkipVerify: true})
		require.Equal(t, check.StatusUp, res.Status)
		require.NotNil(t, res.Timing)
		require.NotNil(t, res.Steps[0].Timing)
		require.Equal(t, res.Timing, res.Steps[0].Timing)
		require.EqualValues(t, len(payload), res.Timing.Bytes)
		require.GreaterOrEqual(t, res.Timing.WaitMS, 15)
		require.GreaterOrEqual(t, res.Timing.DownloadMS, 15)
		require.GreaterOrEqual(t, res.Timing.TLSMS, 0)
	})

	t.Run("multi-step flow sums phase timings and bytes across steps", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/one" {
				_, _ = w.Write([]byte("12345"))
				return
			}
			_, _ = w.Write([]byte("1234567890"))
		}))
		defer srv.Close()

		res := run(t, []config.Step{
			{Method: "GET", URL: srv.URL + "/one"},
			{Method: "GET", URL: srv.URL + "/two"},
		}, Options{})
		require.Equal(t, check.StatusUp, res.Status)
		require.Len(t, res.Steps, 2)
		require.NotNil(t, res.Timing)
		require.EqualValues(t, 5, res.Steps[0].Timing.Bytes)
		require.EqualValues(t, 10, res.Steps[1].Timing.Bytes)
		require.EqualValues(t, 15, res.Timing.Bytes)
	})

	t.Run("oversized Content-Length zip check reports zero downloaded bytes", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(200)
		}))
		defer srv.Close()

		res := run(t, []config.Step{{Method: "GET", URL: srv.URL, Expect: config.Expect{Zip: true}}}, Options{ZipMaxBytes: 1024})
		require.Equal(t, check.StatusDown, res.Status)
		require.NotNil(t, res.Timing)
		require.EqualValues(t, 0, res.Timing.Bytes)
		require.Equal(t, 0, res.Timing.DownloadMS)
	})
}
