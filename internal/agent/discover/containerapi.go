package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// The Docker Engine socket is root-equivalent: whoever can POST to it can
// start a privileged container. EngineClient is therefore read-only by
// construction. Every request goes through engineGuard, which lets through
// only GETs of these paths and refuses everything else before a byte is
// written to the socket:
//
//	/_ping
//	/version
//	/v<api>/containers/json         (optionally ?all=1)
//	/v<api>/containers/<64 hex>/json
//	/v<api>/events?filters=<the oom filter>&since=<unix>&until=<unix>
//
// The events path takes exactly one query: the container oom events
// between two times in the past, which the engine answers from its event
// buffer and then closes (never a stream that stays open). No exec,
// attach, logs, image, volume, network or system path, no other method,
// no request body, no redirect, and only a unix socket: the agent never
// reads DOCKER_HOST and never dials TCP.

const (
	// EngineTimeout bounds every request to the engine, from dial to the
	// last byte of the body.
	EngineTimeout = 5 * time.Second
	// maxEngineBody caps how much of one response is read.
	maxEngineBody = 16 << 20
	// engineHost is the Host every request names; the socket path decides
	// where it goes.
	engineHost = "docker"
)

// ErrNoSuchContainer is Inspect's error for a container the engine does not
// know (HTTP 404): it was removed since it was listed.
var ErrNoSuchContainer = errors.New("no such container")

// apiVersionRe is a Docker API version as /_ping reports it in Api-Version.
var apiVersionRe = regexp.MustCompile(`^1\.[0-9]{1,3}$`)

// containerPathRe is a versioned container path: the list or one inspect.
var containerPathRe = regexp.MustCompile(`^/v1\.[0-9]{1,3}/containers/(json|[0-9a-f]{64}/json)$`)

// oomFilter is the events query's filters: container oom events only.
var oomFilter = url.QueryEscape(`{"event":["oom"],"type":["container"]}`)

// eventsPathRe is the events path, and eventsQueryRe its only query.
var (
	eventsPathRe  = regexp.MustCompile(`^/v1\.[0-9]{1,3}/events$`)
	eventsQueryRe = regexp.MustCompile(`^filters=` + regexp.QuoteMeta(oomFilter) + `&since=[0-9]{1,12}&until=[0-9]{1,12}$`)
)

// maxOOMEvents caps the events OOMEvents keeps.
const maxOOMEvents = 1000

// EngineClient is a read-only Docker Engine API client over a unix socket.
// Its errors name the socket and the request path but never carry a byte
// of a response body.
type EngineClient struct {
	socket string
	hc     *http.Client
}

// SocketPath returns the filesystem path of a unix socket given as a path
// or as unix://<path>. Any other scheme (tcp://, npipe://, ssh://) or a
// relative path is refused.
func SocketPath(s string) (string, error) {
	p := s
	if strings.Contains(s, "://") {
		rest, ok := strings.CutPrefix(s, "unix://")
		if !ok {
			return "", fmt.Errorf("docker socket %q: only unix sockets are supported", s)
		}
		p = rest
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("docker socket %q: not an absolute path", s)
	}
	return p, nil
}

// NewEngineClient returns a client of the engine at socket (see
// SocketPath). timeout bounds each request; 0 means EngineTimeout.
func NewEngineClient(socket string, timeout time.Duration) (*EngineClient, error) {
	path, err := SocketPath(socket)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = EngineTimeout
	}
	tr := &http.Transport{
		// Never a proxy: Proxy is nil, so HTTP_PROXY and friends do not apply.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		DisableCompression:     true,
		MaxIdleConns:           2,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        30 * time.Second,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &EngineClient{
		socket: path,
		hc: &http.Client{
			Transport: engineGuard{next: tr},
			Timeout:   timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirect refused")
			},
		},
	}, nil
}

// Socket is the path of the client's socket.
func (c *EngineClient) Socket() string { return c.socket }

// Close drops the client's idle connections.
func (c *EngineClient) Close() { c.hc.CloseIdleConnections() }

// engineGuard is the allowlist: it refuses every request that is not a GET
// of an allowed path, before it reaches the transport.
type engineGuard struct{ next http.RoundTripper }

func (g engineGuard) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := EngineAllowed(r); err != nil {
		if r.Body != nil {
			r.Body.Close()
		}
		return nil, err
	}
	return g.next.RoundTrip(r)
}

// CloseIdleConnections closes the transport's idle connections (so that
// http.Client.CloseIdleConnections reaches them).
func (g engineGuard) CloseIdleConnections() {
	if c, ok := g.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

// EngineAllowed reports why the engine allowlist refuses r, or nil.
func EngineAllowed(r *http.Request) error {
	if r.Method != http.MethodGet {
		return fmt.Errorf("docker API: method %s refused", r.Method)
	}
	if r.Body != nil && r.Body != http.NoBody {
		return errors.New("docker API: request body refused")
	}
	u := r.URL
	if u == nil || u.Scheme != "http" || u.Host != engineHost || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return errors.New("docker API: request URL refused")
	}
	if !engineAllowedPath(u.EscapedPath(), u.RawQuery) {
		return fmt.Errorf("docker API: path %q refused", cutBytes(u.EscapedPath(), 120))
	}
	return nil
}

func engineAllowedPath(path, query string) bool {
	switch path {
	case "/_ping", "/version":
		return query == ""
	}
	if eventsPathRe.MatchString(path) {
		return eventsQueryRe.MatchString(query)
	}
	m := containerPathRe.FindStringSubmatch(path)
	if m == nil {
		return false
	}
	if m[1] == "json" {
		return query == "" || query == "all=1"
	}
	return query == ""
}

// get GETs path and returns the body (at most maxEngineBody bytes) and the
// response headers. A status other than 200 is an error; a 404 is
// ErrNoSuchContainer when notFound is set.
func (c *EngineClient) get(ctx context.Context, path string, notFound bool) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+engineHost+path, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop "Get <url>:"; the path is added below
		}
		return nil, nil, &EngineError{Socket: c.socket, Path: path, Err: err}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound && notFound {
		io.Copy(io.Discard, io.LimitReader(resp.Body, maxEngineBody))
		return nil, nil, ErrNoSuchContainer
	}
	if resp.StatusCode != http.StatusOK {
		// Only the code: the status text and the body are the engine's.
		io.Copy(io.Discard, io.LimitReader(resp.Body, maxEngineBody))
		return nil, nil, &EngineError{Socket: c.socket, Path: path, Err: fmt.Errorf("HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxEngineBody+1))
	if err != nil {
		return nil, nil, &EngineError{Socket: c.socket, Path: path, Err: err}
	}
	if len(body) > maxEngineBody {
		return nil, nil, &EngineError{Socket: c.socket, Path: path, Err: errors.New("response over 16 MiB")}
	}
	return body, resp.Header, nil
}

// getJSON GETs path and decodes it into v. A decoding error never quotes
// the body.
func (c *EngineClient) getJSON(ctx context.Context, path string, notFound bool, v any) error {
	body, _, err := c.get(ctx, path, notFound)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return &EngineError{Socket: c.socket, Path: path, Err: errors.New("malformed JSON response")}
	}
	return nil
}

// Ping checks the engine answers and returns its API version (the
// Api-Version header of /_ping), which every versioned path then uses: the
// engine's own maximum, so the agent never asks for a version the engine
// refuses as too old or too new.
func (c *EngineClient) Ping(ctx context.Context) (string, error) {
	_, h, err := c.get(ctx, "/_ping", false)
	if err != nil {
		return "", err
	}
	v := h.Get("Api-Version")
	if !apiVersionRe.MatchString(v) {
		return "", &EngineError{Socket: c.socket, Path: "/_ping", Err: errors.New("no valid Api-Version header")}
	}
	return v, nil
}

// EngineVersion is the narrow decode of GET /version.
type EngineVersion struct {
	Version       string `json:"Version"`
	APIVersion    string `json:"ApiVersion"`
	MinAPIVersion string `json:"MinAPIVersion"`
	Os            string `json:"Os"`
	Arch          string `json:"Arch"`
}

// Version returns the engine's version.
func (c *EngineClient) Version(ctx context.Context) (EngineVersion, error) {
	var v EngineVersion
	if err := c.getJSON(ctx, "/version", false, &v); err != nil {
		return EngineVersion{}, err
	}
	v.Version = cutBytes(v.Version, 64)
	v.APIVersion = cutBytes(v.APIVersion, 16)
	v.MinAPIVersion = cutBytes(v.MinAPIVersion, 16)
	return v, nil
}

// List lists the containers: the running ones, or all of them.
func (c *EngineClient) List(ctx context.Context, api string, all bool) ([]ContainerSummary, error) {
	if !apiVersionRe.MatchString(api) {
		return nil, fmt.Errorf("docker API version %q refused", cutBytes(api, 20))
	}
	path := "/v" + api + "/containers/json"
	if all {
		path += "?all=1"
	}
	var out []ContainerSummary
	if err := c.getJSON(ctx, path, false, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// Inspect inspects one container by its full ID (64 hex digits). A
// container the engine no longer knows is ErrNoSuchContainer.
func (c *EngineClient) Inspect(ctx context.Context, api, id string) (ContainerInspect, error) {
	if !apiVersionRe.MatchString(api) {
		return ContainerInspect{}, fmt.Errorf("docker API version %q refused", cutBytes(api, 20))
	}
	if !IsContainerID(id) {
		return ContainerInspect{}, fmt.Errorf("container id %q refused", cutBytes(id, 80))
	}
	var out ContainerInspect
	if err := c.getJSON(ctx, "/v"+api+"/containers/"+id+"/json", true, &out); err != nil {
		return ContainerInspect{}, err
	}
	return out, nil
}

// OOMEvent is one container's out-of-memory kill.
type OOMEvent struct {
	ID string    // the container's full ID
	At time.Time // when the engine saw it
}

// OOMEvents returns the containers' out-of-memory kills the engine saw
// from since to until (whole seconds, both in the past), oldest first, at
// most maxOOMEvents. The engine keeps a bounded buffer of recent events,
// so older ones may be gone. An OOM kill survives this way what the
// inspect loses: an engine restarting the container clears OOMKilled.
func (c *EngineClient) OOMEvents(ctx context.Context, api string, since, until time.Time) ([]OOMEvent, error) {
	if !apiVersionRe.MatchString(api) {
		return nil, fmt.Errorf("docker API version %q refused", cutBytes(api, 20))
	}
	s, u := since.Unix(), until.Unix()
	if s < 0 || u < s {
		return nil, nil
	}
	path := fmt.Sprintf("/v%s/events?filters=%s&since=%d&until=%d", api, oomFilter, s, u)
	body, _, err := c.get(ctx, path, false)
	if err != nil {
		return nil, err
	}
	var out []OOMEvent
	dec := json.NewDecoder(bytes.NewReader(body))
	for len(out) < maxOOMEvents {
		var ev struct {
			Type     string              `json:"Type"`
			Action   string              `json:"Action"`
			Actor    struct{ ID string } `json:"Actor"`
			Time     int64               `json:"time"`
			TimeNano int64               `json:"timeNano"`
		}
		if err := dec.Decode(&ev); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return out, &EngineError{Socket: c.socket, Path: "/v" + api + "/events", Err: errors.New("malformed JSON response")}
		}
		if ev.Type != "container" || ev.Action != "oom" || !IsContainerID(ev.Actor.ID) {
			continue
		}
		at := time.Unix(ev.Time, 0)
		if ev.TimeNano > 0 {
			at = time.Unix(0, ev.TimeNano)
		}
		out = append(out, OOMEvent{ID: ev.Actor.ID, At: at})
	}
	return out, nil
}

// IsContainerID reports whether id is a full container ID: 64 lower-case
// hex digits.
func IsContainerID(id string) bool {
	if len(id) != 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// EngineError is a failed request to the engine.
type EngineError struct {
	Socket string
	Path   string
	Err    error
}

func (e *EngineError) Error() string {
	return "docker " + e.Path + " at " + e.Socket + ": " + DescribeEngineError(e.Err)
}

func (e *EngineError) Unwrap() error { return e.Err }

// DescribeEngineError says shortly why the engine could not be reached:
// "socket not found", "connection refused", "permission denied", "timeout",
// or the error itself (cut to 200 bytes).
func DescribeEngineError(err error) string {
	if err == nil {
		return ""
	}
	var ee *EngineError
	if errors.As(err, &ee) && ee.Err != nil {
		err = ee.Err
	}
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ENOENT):
		return "socket not found"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "permission denied"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	}
	return cutBytes(err.Error(), 200)
}

// cutField cuts s to at most n bytes without splitting a UTF-8 sequence.
func cutBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}
