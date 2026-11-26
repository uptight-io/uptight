// Package dockertest is a fake Docker Engine API on a unix socket, for
// tests of the agent's container watching. It serves /_ping, /version and
// the container list and inspect paths, from containers a test adds or
// from captured fixtures, and records every request it receives.
package dockertest

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Container is one fake container.
type Container struct {
	ID            string // 64 hex digits
	Name          string // without the leading "/"
	Image         string // Config.Image
	Labels        map[string]string
	State         string // running|exited|paused|restarting|created|dead
	ExitCode      int
	OOMKilled     bool
	Health        string // healthy|unhealthy|starting|""
	HealthOutput  string
	RestartCount  int
	RestartPolicy string
	AutoRemove    bool
	Created       time.Time
	StartedAt     time.Time
	FinishedAt    time.Time
	// Env and Cmd are served in the inspect, as a real engine does, so a
	// test can show the agent never keeps them.
	Env []string
	Cmd []string
}

// Engine is a fake Docker Engine.
type Engine struct {
	Socket string

	t   testing.TB
	ln  *net.UnixListener
	srv *http.Server

	mu         sync.Mutex
	api        string
	version    string
	now        func() time.Time
	containers map[string]*Container
	requests   []string
	hang       bool
	status     int    // when set, every request answers with it
	body       string // and this body
	fixture    string // a fixture directory served instead of containers
	stopHang   chan struct{}
	ooms       []oomEvent
}

// oomEvent is one container oom event the engine saw.
type oomEvent struct {
	id string
	at time.Time
}

// New starts an engine speaking API api (such as "1.54") as Docker
// version, with the clock now (nil: time.Now). It stops at the end of the
// test.
func New(t testing.TB, api, version string, now func() time.Time) *Engine {
	t.Helper()
	// A short directory: a unix socket path is limited to 104 bytes.
	dir, err := os.MkdirTemp("", "dk")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if now == nil {
		now = time.Now
	}
	e := &Engine{
		Socket: filepath.Join(dir, "docker.sock"),
		t:      t, api: api, version: version, now: now,
		containers: map[string]*Container{},
		stopHang:   make(chan struct{}),
	}
	e.listen()
	t.Cleanup(e.Close)
	return e
}

// NewFixture starts an engine that serves a captured fixture directory:
// api (the Api-Version), version.json, list_all.json, list_running.json
// and inspect_*.json (by the Id inside each).
func NewFixture(t testing.TB, dir string) *Engine {
	t.Helper()
	api, err := os.ReadFile(filepath.Join(dir, "api"))
	if err != nil {
		t.Fatal(err)
	}
	e := New(t, strings.TrimSpace(string(api)), "", nil)
	e.mu.Lock()
	e.fixture = dir
	e.mu.Unlock()
	return e
}

func (e *Engine) listen() {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: e.Socket, Net: "unix"})
	if err != nil {
		e.t.Fatal(err)
	}
	e.ln = ln
	e.srv = &http.Server{Handler: http.HandlerFunc(e.serve), ReadHeaderTimeout: 5 * time.Second}
	go e.srv.Serve(ln)
}

// Close stops the engine and removes its socket.
func (e *Engine) Close() {
	e.mu.Lock()
	select {
	case <-e.stopHang:
	default:
		close(e.stopHang)
	}
	e.mu.Unlock()
	if e.srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		e.srv.Shutdown(ctx)
		e.srv.Close()
	}
}

// Refuse stops listening but leaves the socket file, so a connection is
// refused, as when dockerd died.
func (e *Engine) Refuse() {
	e.ln.SetUnlinkOnClose(false)
	// Close the listener itself: srv.Close does not close one its Serve
	// goroutine has not registered yet, and a connect to that listener
	// would then read EOF instead of being refused.
	e.ln.Close()
	e.srv.Close()
	e.srv = nil
}

// Restart listens again after Refuse.
func (e *Engine) Restart() {
	os.Remove(e.Socket)
	e.listen()
}

// Hang makes every request block until the client gives up (or until
// Hang(false)).
func (e *Engine) Hang(on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hang = on
	if !on {
		close(e.stopHang)
		e.stopHang = make(chan struct{})
	}
}

// Fail makes every request answer status with body (0: back to normal).
func (e *Engine) Fail(status int, body string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.status, e.body = status, body
}

// Add adds or replaces containers.
func (e *Engine) Add(cs ...Container) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range cs {
		cc := c
		e.containers[c.ID] = &cc
	}
}

// Update changes a container.
func (e *Engine) Update(id string, f func(c *Container)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if c := e.containers[id]; c != nil {
		f(c)
	}
}

// Remove removes containers.
func (e *Engine) Remove(ids ...string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, id := range ids {
		delete(e.containers, id)
	}
}

// OOM records an oom event for container id now, as a real engine does
// when the kernel kills one of its processes for memory: the event stays
// in the engine's buffer after a restart clears State.OOMKilled.
func (e *Engine) OOM(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ooms = append(e.ooms, oomEvent{id: id, at: e.now()})
}

// Requests returns the requests received ("GET /path?query"), and
// forgets them.
func (e *Engine) Requests() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.requests
	e.requests = nil
	return r
}

// ID returns a container ID made of seed: 64 hex digits.
func ID(seed string) string {
	h := fmt.Sprintf("%x", seed)
	for len(h) < 64 {
		h += h
	}
	return h[:64]
}

var (
	listRe    = regexp.MustCompile(`^/v1\.[0-9]+/containers/json$`)
	inspectRe = regexp.MustCompile(`^/v1\.[0-9]+/containers/([0-9a-f]{64})/json$`)
	eventsRe  = regexp.MustCompile(`^/v1\.[0-9]+/events$`)
)

func (e *Engine) serve(w http.ResponseWriter, r *http.Request) {
	line := r.Method + " " + r.URL.Path
	if r.URL.RawQuery != "" {
		line += "?" + r.URL.RawQuery
	}
	e.mu.Lock()
	e.requests = append(e.requests, line)
	hang, stop := e.hang, e.stopHang
	status, body := e.status, e.body
	fixture := e.fixture
	e.mu.Unlock()
	if hang {
		select {
		case <-r.Context().Done():
		case <-stop:
		}
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
		return
	}
	w.Header().Set("Api-Version", e.api)
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if fixture != "" {
		e.serveFixture(w, r, fixture)
		return
	}
	switch {
	case r.URL.Path == "/_ping":
		fmt.Fprint(w, "OK")
	case r.URL.Path == "/version":
		writeJSON(w, map[string]any{"Version": e.version, "ApiVersion": e.api, "MinAPIVersion": "1.24", "Os": "linux", "Arch": "amd64"})
	case listRe.MatchString(r.URL.Path):
		writeJSON(w, e.list(r.URL.Query().Get("all") == "1"))
	case inspectRe.MatchString(r.URL.Path):
		id := inspectRe.FindStringSubmatch(r.URL.Path)[1]
		e.mu.Lock()
		c := e.containers[id]
		var out map[string]any
		if c != nil {
			out = e.inspect(*c)
		}
		e.mu.Unlock()
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, `{"message":"No such container: %s"}`, id)
			return
		}
		writeJSON(w, out)
	case eventsRe.MatchString(r.URL.Path):
		e.serveEvents(w, r)
	default:
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"message":"page not found"}`)
	}
}

// serveEvents answers the oom events from since to until (unix seconds,
// both inclusive), one JSON object per line, as a real engine does for a
// query of past events.
func (e *Engine) serveEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since, err1 := strconv.ParseInt(q.Get("since"), 10, 64)
	until, err2 := strconv.ParseInt(q.Get("until"), 10, 64)
	if err1 != nil || err2 != nil || !strings.Contains(q.Get("filters"), `"oom"`) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	e.mu.Lock()
	ooms := append([]oomEvent(nil), e.ooms...)
	e.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	for _, ev := range ooms {
		if s := ev.at.Unix(); s < since || s > until {
			continue
		}
		enc.Encode(map[string]any{"Type": "container", "Action": "oom",
			"Actor": map[string]any{"ID": ev.id, "Attributes": map[string]string{"name": "x", "secret": "label"}},
			"scope": "local", "time": ev.at.Unix(), "timeNano": ev.at.UnixNano()})
	}
}

func (e *Engine) serveFixture(w http.ResponseWriter, r *http.Request, dir string) {
	serveFile := func(name string) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	}
	switch {
	case r.URL.Path == "/_ping":
		fmt.Fprint(w, "OK")
	case r.URL.Path == "/version":
		serveFile("version.json")
	case listRe.MatchString(r.URL.Path):
		if r.URL.Query().Get("all") == "1" {
			serveFile("list_all.json")
		} else {
			serveFile("list_running.json")
		}
	case inspectRe.MatchString(r.URL.Path):
		id := inspectRe.FindStringSubmatch(r.URL.Path)[1]
		files, _ := filepath.Glob(filepath.Join(dir, "inspect_*.json"))
		for _, f := range files {
			b, _ := os.ReadFile(f)
			var v struct{ Id string }
			if json.Unmarshal(b, &v) == nil && v.Id == id {
				w.Write(b)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// list renders the listing as a real engine does, with every label.
func (e *Engine) list(all bool) []map[string]any {
	e.mu.Lock()
	defer e.mu.Unlock()
	ids := make([]string, 0, len(e.containers))
	for id := range e.containers {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []map[string]any
	for _, id := range ids {
		c := e.containers[id]
		if !all && c.State != "running" && c.State != "paused" && c.State != "restarting" {
			continue
		}
		labels := c.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		out = append(out, map[string]any{
			"Id": c.ID, "Names": []string{"/" + c.Name}, "Image": c.Image, "ImageID": "sha256:" + ID("img"+c.Image),
			"Command": strings.Join(c.Cmd, " "), "Created": c.Created.Unix(), "Labels": labels,
			"State": c.State, "Status": e.statusText(c), "HostConfig": map[string]any{"NetworkMode": "bridge"},
			"Mounts": []any{map[string]any{"Type": "bind", "Source": "/srv/secret", "Destination": "/run/secret"}},
		})
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out
}

// statusText is the human Status of a listing: "Up 5 seconds (healthy)".
func (e *Engine) statusText(c *Container) string {
	switch c.State {
	case "running", "paused", "restarting":
		up := e.now().Sub(c.StartedAt)
		var s string
		switch {
		case up < time.Second:
			s = "Up Less than a second"
		case up < time.Minute:
			s = fmt.Sprintf("Up %d seconds", int(up/time.Second))
		case up < time.Hour:
			s = fmt.Sprintf("Up %d minutes", int(up/time.Minute))
		default:
			s = fmt.Sprintf("Up %d hours", int(up/time.Hour))
		}
		if c.State == "paused" {
			s += " (Paused)"
		}
		switch c.Health {
		case "healthy", "unhealthy":
			s += " (" + c.Health + ")"
		case "starting":
			s += " (health: starting)"
		}
		if c.State == "restarting" {
			s = "Restarting (1) 2 seconds ago"
		}
		return s
	case "exited":
		return fmt.Sprintf("Exited (%d) 1 minute ago", c.ExitCode)
	}
	return "Created"
}

// inspect renders a full inspect, Env, Cmd and mounts included.
func (e *Engine) inspect(c Container) map[string]any {
	ts := func(t time.Time) string {
		if t.IsZero() {
			return "0001-01-01T00:00:00Z"
		}
		return t.UTC().Format(time.RFC3339Nano)
	}
	state := map[string]any{
		"Status": c.State, "Running": c.State == "running" || c.State == "paused" || c.State == "restarting",
		"Paused": c.State == "paused", "Restarting": c.State == "restarting", "OOMKilled": c.OOMKilled,
		"Dead": c.State == "dead", "Pid": 4242, "ExitCode": c.ExitCode, "Error": "",
		"StartedAt": ts(c.StartedAt), "FinishedAt": ts(c.FinishedAt),
	}
	if c.Health != "" {
		state["Health"] = map[string]any{"Status": c.Health, "FailingStreak": 0,
			"Log": []any{map[string]any{"Start": ts(c.StartedAt), "End": ts(c.StartedAt), "ExitCode": 0, "Output": c.HealthOutput}}}
	}
	policy := c.RestartPolicy
	labels := c.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return map[string]any{
		"Id": c.ID, "Created": ts(c.Created), "Path": "/entrypoint.sh", "Args": c.Cmd,
		"State": state, "Image": "sha256:" + ID("img"+c.Image), "Name": "/" + c.Name,
		"RestartCount": c.RestartCount,
		"LogPath":      "/var/lib/docker/containers/" + c.ID + "/" + c.ID + "-json.log",
		"HostConfig": map[string]any{"RestartPolicy": map[string]any{"Name": policy, "MaximumRetryCount": 0},
			"AutoRemove": c.AutoRemove, "Binds": []string{"/srv/secret:/run/secret:ro"}},
		"Mounts": []any{map[string]any{"Type": "bind", "Source": "/srv/secret", "Destination": "/run/secret"}},
		"Config": map[string]any{"Hostname": c.ID[:12], "Env": c.Env, "Cmd": c.Cmd, "Image": c.Image,
			"Entrypoint": []string{"/entrypoint.sh"}, "Labels": labels},
	}
}
