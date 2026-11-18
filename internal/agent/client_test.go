package agent

import (
	"compress/gzip"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

func testCfg(url string) *Config {
	return &Config{CentralURL: url, AllowInsecureHTTP: true}
}

func newSession(t *testing.T, url string) *Session {
	t.Helper()
	c, err := NewClient(testCfg(url), "1.2.3")
	require.NoError(t, err)
	return &Session{
		Client: c, StateDir: t.TempDir(), AgentID: "agent1", Hostname: "h1",
		Version: "1.2.3", Token: "tok",
		Tags: func() map[string]string { return map[string]string{"env": "prod"} },
		Now:  func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
}

func writeJSONBody(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func TestClientGzipPush(t *testing.T) {
	var got agentproto.PushRequest
	var enc, auth, ua string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc, auth, ua = r.Header.Get("Content-Encoding"), r.Header.Get("Authorization"), r.Header.Get("User-Agent")
		zr, err := gzip.NewReader(r.Body)
		require.NoError(t, err)
		require.NoError(t, json.NewDecoder(zr).Decode(&got))
		writeJSONBody(w, 200, agentproto.PushResponse{AssignmentVersion: "v9", PushIntervalMS: 15000})
	}))
	defer srv.Close()
	c, err := NewClient(testCfg(srv.URL), "1.2.3")
	require.NoError(t, err)
	resp, err := c.Push(t.Context(), "key1", agentproto.PushRequest{AgentID: "a", Hostname: "h", SentAt: time.Unix(1700000000, 0).UTC()})
	require.NoError(t, err)
	require.Equal(t, "v9", resp.AssignmentVersion)
	require.Equal(t, "gzip", enc)
	require.Equal(t, "Bearer key1", auth)
	require.Equal(t, "uptight-agent/1.2.3", ua)
	require.Equal(t, "a", got.AgentID)
	require.False(t, got.SentAt.IsZero())
}

// Central may add response fields; the agent decodes what it knows and
// ignores the rest.
func TestClientPushToleratesUnknownResponseFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"assignment_version":"v","push_interval_ms":1000,"run_now":["x"],"some_future_field":{"a":1}}`))
	}))
	defer srv.Close()
	c, err := NewClient(testCfg(srv.URL), "1.2.3")
	require.NoError(t, err)
	resp, err := c.Push(t.Context(), "key1", agentproto.PushRequest{AgentID: "a", Hostname: "h"})
	require.NoError(t, err)
	require.Equal(t, []string{"x"}, resp.RunNow)
	require.Equal(t, 1000, resp.PushIntervalMS)
}

func TestClientReenrollsOn401Not403(t *testing.T) {
	t.Run("401 then enroll then push", func(t *testing.T) {
		var enrolls, pushes atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/agent/v1/enroll":
				enrolls.Add(1)
				var req agentproto.EnrollRequest
				require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
				require.Equal(t, "tok", req.Token)
				require.Equal(t, "agent1", req.AgentID)
				require.Equal(t, "prod", req.Tags["env"])
				writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "newkey", DisplayHost: "h1"})
			case "/agent/v1/push":
				if pushes.Add(1) == 1 {
					require.Equal(t, "Bearer oldkey", r.Header.Get("Authorization"))
					writeJSONBody(w, 401, map[string]string{"error": "unknown agent key"})
					return
				}
				require.Equal(t, "Bearer newkey", r.Header.Get("Authorization"))
				writeJSONBody(w, 200, agentproto.PushResponse{AssignmentVersion: "v1"})
			}
		}))
		defer srv.Close()
		s := newSession(t, srv.URL)
		require.NoError(t, SaveKey(s.StateDir, s.AgentID, "oldkey"))
		resp, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.NoError(t, err)
		require.Equal(t, "v1", resp.AssignmentVersion)
		require.EqualValues(t, 1, enrolls.Load())
		require.EqualValues(t, 2, pushes.Load())
		k, err := LoadKey(s.StateDir, s.AgentID)
		require.NoError(t, err)
		require.Equal(t, "newkey", k)
	})
	t.Run("403 revoked does not enroll", func(t *testing.T) {
		var enrolls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agent/v1/enroll" {
				enrolls.Add(1)
				return
			}
			writeJSONBody(w, 403, map[string]string{"error": "revoked"})
		}))
		defer srv.Close()
		s := newSession(t, srv.URL)
		require.NoError(t, SaveKey(s.StateDir, s.AgentID, "k"))
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.ErrorIs(t, err, ErrRevoked)
		require.Zero(t, enrolls.Load())
		k, _ := LoadKey(s.StateDir, s.AgentID)
		require.Equal(t, "k", k)
	})
	t.Run("401 then enroll retired keeps the key", func(t *testing.T) {
		var enrolls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agent/v1/enroll" {
				enrolls.Add(1)
				writeJSONBody(w, 403, map[string]string{"error": "retired"})
				return
			}
			writeJSONBody(w, 401, map[string]string{"error": "unknown agent key"})
		}))
		defer srv.Close()
		s := newSession(t, srv.URL)
		require.NoError(t, SaveKey(s.StateDir, s.AgentID, "k"))
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.ErrorIs(t, err, ErrRetired)
		require.EqualValues(t, 1, enrolls.Load())
		k, _ := LoadKey(s.StateDir, s.AgentID)
		require.Equal(t, "k", k)
	})
	t.Run("missing key enrolls and enroll errors pass through", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeJSONBody(w, 409, map[string]string{"error": "agent already enrolled"})
		}))
		defer srv.Close()
		s := newSession(t, srv.URL)
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.ErrorIs(t, err, ErrAlreadyEnrolled)
	})
	t.Run("sets SentAt on each attempt", func(t *testing.T) {
		var sent []time.Time
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/agent/v1/enroll" {
				writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "n"})
				return
			}
			zr, _ := gzip.NewReader(r.Body)
			var req agentproto.PushRequest
			require.NoError(t, json.NewDecoder(zr).Decode(&req))
			sent = append(sent, req.SentAt)
			if len(sent) == 1 {
				writeJSONBody(w, 401, map[string]string{"error": "unknown agent key"})
				return
			}
			writeJSONBody(w, 200, agentproto.PushResponse{})
		}))
		defer srv.Close()
		s := newSession(t, srv.URL)
		require.NoError(t, SaveKey(s.StateDir, s.AgentID, "k"))
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.NoError(t, err)
		require.Len(t, sent, 2)
		require.Equal(t, s.Now(), sent[0])
		require.Equal(t, s.Now(), sent[1])
	})
}

func TestClientErrorMapping(t *testing.T) {
	var code int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	c, err := NewClient(testCfg(srv.URL), "v")
	require.NoError(t, err)

	code, body = 409, `{"error":"agent already enrolled"}`
	_, err = c.Enroll(t.Context(), agentproto.EnrollRequest{})
	require.ErrorIs(t, err, ErrAlreadyEnrolled)

	code, body = 413, `{"error":"request body too large"}`
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.ErrorIs(t, err, ErrTooLarge)

	code, body = 400, `{"error":"malformed request"}`
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.ErrorIs(t, err, ErrBadRequest)

	// a proxy's 400/413 page is a generic error
	code, body = 413, `<html>413 Request Entity Too Large</html>`
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.NotErrorIs(t, err, ErrTooLarge)
	require.ErrorContains(t, err, "push: HTTP 413")
	code, body = 400, `<html>400 Bad Request</html>`
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.NotErrorIs(t, err, ErrBadRequest)
	require.ErrorContains(t, err, "push: HTTP 400")

	code, body = 503, `{"error":"not ready"}`
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.ErrorContains(t, err, "push: HTTP 503")
	for _, s := range []error{ErrUnknownKey, ErrBadToken, ErrRevoked, ErrRetired, ErrAlreadyEnrolled, ErrTooLarge, ErrBadRequest} {
		require.NotErrorIs(t, err, s)
	}

	code, body = 409, `{"error":"agent already enrolled"}`
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.ErrorContains(t, err, "push: HTTP 409")
	require.NotErrorIs(t, err, ErrAlreadyEnrolled)

	code, body = 503, `x`
	_, err = c.Enroll(t.Context(), agentproto.EnrollRequest{})
	require.ErrorContains(t, err, "enroll: HTTP 503")

	code, body = 401, `{"error":"unknown agent key"}`
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.ErrorIs(t, err, ErrUnknownKey)

	code, body = 401, `{"error":"invalid enrollment token"}`
	_, err = c.Enroll(t.Context(), agentproto.EnrollRequest{})
	require.ErrorIs(t, err, ErrBadToken)
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.NotErrorIs(t, err, ErrBadToken, "only an enroll maps to ErrBadToken")
	require.ErrorContains(t, err, "push: HTTP 401")
}

func TestClientCAFile(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSONBody(w, 200, agentproto.PushResponse{AssignmentVersion: "ok"})
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pemCert(srv), 0o600))

	c, err := NewClient(&Config{CentralURL: srv.URL, CAFile: ca}, "v")
	require.NoError(t, err)
	resp, err := c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.NoError(t, err)
	require.Equal(t, "ok", resp.AssignmentVersion)

	c, err = NewClient(&Config{CentralURL: srv.URL}, "v")
	require.NoError(t, err)
	_, err = c.Push(t.Context(), "k", agentproto.PushRequest{})
	require.ErrorContains(t, err, "certificate")

	_, err = NewClient(&Config{CentralURL: srv.URL, CAFile: filepath.Join(t.TempDir(), "missing.pem")}, "v")
	require.Error(t, err)
	bad := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("not pem"), 0o600))
	_, err = NewClient(&Config{CentralURL: srv.URL, CAFile: bad}, "v")
	require.Error(t, err)
}

func TestClientRefusesHTTPUnlessAllowed(t *testing.T) {
	_, err := NewClient(&Config{CentralURL: "http://central.example"}, "v")
	require.ErrorContains(t, err, "https")
	_, err = NewClient(&Config{CentralURL: "http://central.example", AllowInsecureHTTP: true}, "v")
	require.NoError(t, err)
}

func pemCert(srv *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// F1: only central's own "unknown agent key" 401 re-enrolls, and the old key
// stays on disk until a new one is saved.
func TestSessionReenrollOnlyOnUnknownKey(t *testing.T) {
	type call struct{ path, auth string }
	serve := func(t *testing.T, h func(w http.ResponseWriter, r *http.Request, n int)) (*Session, *[]call) {
		t.Helper()
		var mu sync.Mutex
		var calls []call
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			calls = append(calls, call{r.URL.Path, r.Header.Get("Authorization")})
			n := len(calls)
			mu.Unlock()
			h(w, r, n)
		}))
		t.Cleanup(srv.Close)
		s := newSession(t, srv.URL)
		require.NoError(t, SaveKey(s.StateDir, s.AgentID, "oldkey"))
		return s, &calls
	}
	key := func(t *testing.T, s *Session) string {
		k, err := LoadKey(s.StateDir, s.AgentID)
		require.NoError(t, err)
		return k
	}

	t.Run("a: 401 with a non-JSON body keeps the key and does not enroll", func(t *testing.T) {
		s, calls := serve(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			w.WriteHeader(401)
			_, _ = w.Write([]byte("<html>proxy says no</html>"))
		})
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrUnknownKey)
		require.ErrorContains(t, err, "push: HTTP 401")
		require.Equal(t, "oldkey", key(t, s))
		for _, c := range *calls {
			require.NotEqual(t, "/agent/v1/enroll", c.path)
		}
	})
	t.Run("b: unknown key then enroll 409 keeps the old key", func(t *testing.T) {
		s, calls := serve(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			if r.URL.Path == "/agent/v1/enroll" {
				writeJSONBody(w, 409, map[string]string{"error": "agent already enrolled"})
				return
			}
			writeJSONBody(w, 401, map[string]string{"error": "unknown agent key"})
		})
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.ErrorIs(t, err, ErrAlreadyEnrolled)
		require.Equal(t, "oldkey", key(t, s))
		_, _ = s.Push(t.Context(), agentproto.PushRequest{})
		require.Equal(t, call{"/agent/v1/push", "Bearer oldkey"}, (*calls)[2], "the next push sends the old key")
	})
	t.Run("c: unknown key then enroll 200 saves the new key", func(t *testing.T) {
		logs := captureLogs(t)
		s, _ := serve(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			if r.URL.Path == "/agent/v1/enroll" {
				writeJSONBody(w, 200, agentproto.EnrollResponse{AgentKey: "newkey"})
				return
			}
			if r.Header.Get("Authorization") == "Bearer newkey" {
				writeJSONBody(w, 200, agentproto.PushResponse{})
				return
			}
			writeJSONBody(w, 401, map[string]string{"error": "unknown agent key"})
		})
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.NoError(t, err)
		require.Equal(t, "newkey", key(t, s))
		require.Contains(t, logs.String(), `"msg":"enrolled with central","agent_id":"agent1"`)
	})
	t.Run("d: enroll 401 invalid enrollment token is ErrBadToken", func(t *testing.T) {
		s, _ := serve(t, func(w http.ResponseWriter, r *http.Request, _ int) {
			if r.URL.Path == "/agent/v1/enroll" {
				writeJSONBody(w, 401, map[string]string{"error": "invalid enrollment token"})
				return
			}
			writeJSONBody(w, 401, map[string]string{"error": "unknown agent key"})
		})
		_, err := s.Push(t.Context(), agentproto.PushRequest{})
		require.ErrorIs(t, err, ErrBadToken)
		require.Equal(t, "oldkey", key(t, s))
	})
}

// F24: a redirect is not followed, so the agent key never leaves for another
// URL, and a 3xx is a generic error.
func TestClientDoesNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	var targetAuth atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("/agent/v1/push", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	mux.HandleFunc("/elsewhere", func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		targetAuth.Store(r.Header.Get("Authorization"))
		writeJSONBody(w, 200, agentproto.PushResponse{})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c, err := NewClient(testCfg(srv.URL), "v")
	require.NoError(t, err)
	require.Equal(t, 45*time.Second, c.http.Timeout, "longer than central's 30s work timeout")
	_, err = c.Push(t.Context(), "secret-key", agentproto.PushRequest{})
	require.ErrorContains(t, err, "push: HTTP 302")
	require.Zero(t, targetHits.Load(), "the redirect is not followed")
	require.Nil(t, targetAuth.Load())
}
