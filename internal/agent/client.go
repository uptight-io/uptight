package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
)

// Sentinel errors for the HTTP responses the agent reacts to.
var (
	ErrRevoked         = errors.New("agent revoked")
	ErrRetired         = errors.New("agent retired")
	ErrAlreadyEnrolled = errors.New("agent already enrolled")
	ErrTooLarge        = errors.New("request too large")
	ErrBadRequest      = errors.New("bad request")
	// ErrUnknownKey is central's own 401 for a push with a key it does not
	// know. It is the only error that makes a Session re-enroll.
	ErrUnknownKey = errors.New("unknown agent key")
	// ErrBadToken is central's 401 for an enroll with a wrong token.
	ErrBadToken = errors.New("enrollment token rejected")
)

// maxResponseBody bounds how much of a central response the client reads.
const maxResponseBody = 10 << 20

// Client talks to central's /agent/v1 endpoints.
type Client struct {
	base      string
	userAgent string
	http      *http.Client
}

// NewClient builds a client for cfg.CentralURL. TLS uses the system roots plus
// cfg.CAFile when set; http:// is refused unless cfg.AllowInsecureHTTP.
func NewClient(cfg *Config, version string) (*Client, error) {
	if !cfg.AllowInsecureHTTP && !strings.HasPrefix(strings.ToLower(cfg.CentralURL), "https://") {
		return nil, errors.New("central_url must use https (set allow_insecure_http: true to override)")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	pool, err := caPool(cfg)
	if err != nil {
		return nil, err
	}
	if pool != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{
		base:      strings.TrimRight(cfg.CentralURL, "/"),
		userAgent: "uptight-agent/" + version,
		http: &http.Client{
			// Longer than central's 30s work timeout, so a slow but successful
			// push is not abandoned and resent.
			Timeout:   45 * time.Second,
			Transport: tr,
			// A redirect is never followed: the agent key goes only to
			// central_url, and a 3xx is a generic error.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// caPool is the system roots plus ca_file's certificates, or nil without
// a ca_file.
func caPool(cfg *Config) (*x509.CertPool, error) {
	if cfg.CAFile == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pemBytes, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("ca_file: %w", err)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("ca_file %s: no certificates found", cfg.CAFile)
	}
	return pool, nil
}

// Enroll exchanges the enrollment token for an agent key.
func (c *Client) Enroll(ctx context.Context, req agentproto.EnrollRequest) (agentproto.EnrollResponse, error) {
	var resp agentproto.EnrollResponse
	body, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	err = c.do(ctx, "enroll", "/agent/v1/enroll", "", body, false, &resp)
	return resp, err
}

// Push sends one batch, gzip-compressed, authenticated with the agent key.
func (c *Client) Push(ctx context.Context, key string, req agentproto.PushRequest) (agentproto.PushResponse, error) {
	var resp agentproto.PushResponse
	raw, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return resp, err
	}
	if err := zw.Close(); err != nil {
		return resp, err
	}
	err = c.do(ctx, "push", "/agent/v1/push", key, buf.Bytes(), true, &resp)
	return resp, err
}

func (c *Client) do(ctx context.Context, op, path, key string, body []byte, gz bool, out any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", c.userAgent)
	if gz {
		r.Header.Set("Content-Encoding", "gzip")
	}
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := c.http.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBody))
	if err != nil {
		return err
	}
	if res.StatusCode == http.StatusOK {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("%s: decode response: %w", op, err)
		}
		return nil
	}
	var eb struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(data, &eb)
	switch {
	// A 401 that central did not write (a proxy, a WAF, a load balancer) is a
	// generic, retryable error: it must never cost the agent its key.
	case res.StatusCode == http.StatusUnauthorized && eb.Error == "unknown agent key":
		return ErrUnknownKey
	case res.StatusCode == http.StatusUnauthorized && op == "enroll" && eb.Error == "invalid enrollment token":
		return ErrBadToken
	case res.StatusCode == http.StatusForbidden && eb.Error == "revoked":
		return ErrRevoked
	case res.StatusCode == http.StatusForbidden && eb.Error == "retired":
		return ErrRetired
	case res.StatusCode == http.StatusConflict && op == "enroll":
		return ErrAlreadyEnrolled
	// 413 and 400 drop or split results, so they count only when central
	// wrote them; a proxy's 400 or 413 is retried with the results kept.
	case res.StatusCode == http.StatusRequestEntityTooLarge && eb.Error == "request body too large":
		return ErrTooLarge
	case res.StatusCode == http.StatusBadRequest && eb.Error != "":
		return ErrBadRequest
	}
	if len(data) > 200 {
		data = data[:200]
	}
	return &HTTPError{Op: op, Status: res.StatusCode, Body: strings.TrimSpace(string(data))}
}

// HTTPError is a response the agent has no special handling for. It is
// retryable.
type HTTPError struct {
	Op     string
	Status int
	Body   string // at most 200 bytes
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s: HTTP %d: %s", e.Op, e.Status, e.Body)
}

// Session pushes through a Client, enrolling when it has no valid key.
type Session struct {
	Client   *Client
	StateDir string
	AgentID  string
	Hostname string
	Version  string
	Token    string
	Tags     func() map[string]string
	Now      func() time.Time
}

func (s *Session) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Session) enroll(ctx context.Context) (string, error) {
	req := agentproto.EnrollRequest{Token: s.Token, AgentID: s.AgentID, Hostname: s.Hostname, Version: s.Version}
	if s.Tags != nil {
		req.Tags = s.Tags()
	}
	resp, err := s.Client.Enroll(ctx, req)
	if err != nil {
		return "", err
	}
	// SaveKey replaces agent.key atomically, so a failed save leaves the old
	// key in place and nothing is pushed with a key that is not on disk.
	if err := SaveKey(s.StateDir, s.AgentID, resp.AgentKey); err != nil {
		return "", err
	}
	slog.Info("enrolled with central", "agent_id", s.AgentID, "display_host", resp.DisplayHost)
	return resp.AgentKey, nil
}

// Push sends req, enrolling first when there is no key and once more when
// central answers 401 "unknown agent key". The old key stays on disk until an
// enroll succeeds and its new key is saved. A revoked agent (403) never
// re-enrolls by itself.
func (s *Session) Push(ctx context.Context, req agentproto.PushRequest) (agentproto.PushResponse, error) {
	key, err := LoadKey(s.StateDir, s.AgentID)
	if err != nil {
		return agentproto.PushResponse{}, err
	}
	if key == "" {
		if key, err = s.enroll(ctx); err != nil {
			return agentproto.PushResponse{}, err
		}
	}
	req.SentAt = s.now()
	resp, err := s.Client.Push(ctx, key, req)
	if !errors.Is(err, ErrUnknownKey) {
		return resp, err
	}
	if key, err = s.enroll(ctx); err != nil {
		return agentproto.PushResponse{}, err
	}
	req.SentAt = s.now()
	return s.Client.Push(ctx, key, req)
}
