package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/agents"
	"github.com/brandonmc21/uptight/internal/check"
)

const (
	// maxAgentBody limits an agent request body after decompression: a 4
	// MiB result batch, the inventory and its headroom (10 MiB in all, as
	// before 0.9.0), plus 3 MiB for a package report (the agent caps its
	// JSON there) and 1 MiB spare.
	maxAgentBody = 14 << 20
	// maxAgentBodyNoPackages limits a push that carries no package report:
	// the extra room of maxAgentBody is only for packages.
	maxAgentBodyNoPackages = 10 << 20
	// maxEnrollBody limits the unauthenticated enroll body (a token, an id,
	// a hostname, a version and tags).
	maxEnrollBody = 1 << 20
	// agentTimeout bounds the work behind one agent request. The work ignores
	// the client going away, so a push is never applied half way.
	agentTimeout = 30 * time.Second
)

func errorBody(msg string) map[string]string { return map[string]string{"error": msg} }

// decodeAgent decodes r's JSON body, of at most limit bytes after
// decompression, into v, gunzipping it when Content-Encoding is gzip. On
// failure it writes the response and returns false.
func decodeAgent(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	_, ok := decodeAgentCount(w, r, v, limit)
	return ok
}

// bodyCounter counts the bytes read through it.
type bodyCounter struct {
	r io.Reader
	n int64
}

func (c *bodyCounter) Read(p []byte) (int, error) {
	k, err := c.r.Read(p)
	c.n += int64(k)
	return k, err
}

// decodeAgentCount is decodeAgent that also returns how many body bytes
// (after decompression) were read.
func decodeAgentCount(w http.ResponseWriter, r *http.Request, v any, limit int64) (int64, bool) {
	var body io.Reader = r.Body
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		zr, err := gzip.NewReader(r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody("malformed request"))
			return 0, false
		}
		defer zr.Close()
		body = zr
	}
	cr := &bodyCounter{r: http.MaxBytesReader(w, io.NopCloser(body), limit)}
	if err := json.NewDecoder(cr).Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeJSON(w, http.StatusRequestEntityTooLarge, errorBody("request body too large"))
		} else {
			writeJSON(w, http.StatusBadRequest, errorBody("malformed request"))
		}
		return cr.n, false
	}
	return cr.n, true
}

// writeAgentError maps a Manager error to its response.
func writeAgentError(w http.ResponseWriter, r *http.Request, err error) {
	var reqErr *agents.RequestError
	switch {
	case errors.Is(err, agents.ErrNotReady):
		writeJSON(w, http.StatusServiceUnavailable, errorBody("not ready"))
	case errors.Is(err, agents.ErrBadToken):
		writeJSON(w, http.StatusUnauthorized, errorBody("invalid enrollment token"))
	case errors.Is(err, agents.ErrUnknownKey):
		writeJSON(w, http.StatusUnauthorized, errorBody("unknown agent key"))
	case errors.Is(err, agents.ErrAlreadyEnrolled):
		writeJSON(w, http.StatusConflict, errorBody("agent already enrolled"))
	case errors.Is(err, agents.ErrRevoked):
		writeJSON(w, http.StatusForbidden, errorBody("revoked"))
	case errors.Is(err, agents.ErrRetired):
		writeJSON(w, http.StatusForbidden, errorBody("retired"))
	case errors.As(err, &reqErr):
		writeJSON(w, http.StatusBadRequest, errorBody(reqErr.Msg))
	default:
		slog.Error("agent request", "path", r.URL.Path, "error", err)
		writeJSON(w, http.StatusInternalServerError, errorBody("internal error"))
	}
}

func agentContext(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.Context()), agentTimeout)
}

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req agentproto.EnrollRequest
	if !decodeAgent(w, r, &req, maxEnrollBody) {
		return
	}
	ctx, cancel := agentContext(r)
	defer cancel()
	resp, err := s.manager.Enroll(ctx, req)
	if err != nil {
		if errors.Is(err, agents.ErrBadToken) && s.enrollWarn.allow(r.RemoteAddr, time.Now()) {
			slog.Warn("rejected enrollment", "reason", "invalid enrollment token",
				"hostname", check.CleanText(req.Hostname), "remote", r.RemoteAddr)
		}
		writeAgentError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePush(w http.ResponseWriter, r *http.Request) {
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || key == "" {
		writeAgentError(w, r, agents.ErrUnknownKey)
		return
	}
	ctx, cancel := agentContext(r)
	defer cancel()
	// Authenticate before reading up to 14 MiB of body.
	if err := s.manager.CheckKey(ctx, key); err != nil {
		writeAgentError(w, r, err)
		return
	}
	var req agentproto.PushRequest
	n, ok := decodeAgentCount(w, r, &req, maxAgentBody)
	if !ok {
		return
	}
	if req.Packages == nil && n > maxAgentBodyNoPackages {
		writeJSON(w, http.StatusRequestEntityTooLarge, errorBody("request body too large"))
		return
	}
	resp, err := s.manager.Push(agents.WithRemoteAddr(ctx, r.RemoteAddr), key, req)
	if err != nil {
		writeAgentError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// logLimiter allows one log line per remote host per interval.
type logLimiter struct {
	every time.Duration

	mu   sync.Mutex
	last map[string]time.Time
}

func newLogLimiter(every time.Duration) *logLimiter {
	return &logLimiter{every: every, last: map[string]time.Time{}}
}

// allow reports whether a line for remoteAddr (host:port; the port is
// ignored) may be logged at now, and records it when so.
func (l *logLimiter) allow(remoteAddr string, now time.Time) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if last, ok := l.last[host]; ok && now.Sub(last) < l.every {
		return false
	}
	if len(l.last) >= 4096 { // bound the map: forget expired hosts
		for h, t := range l.last {
			if now.Sub(t) >= l.every {
				delete(l.last, h)
			}
		}
	}
	l.last[host] = now
	return true
}
