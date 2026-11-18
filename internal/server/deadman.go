package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/brandonmc21/uptight/internal/store"
)

const (
	defaultDeadmanInterval = time.Minute
	defaultDeadmanTimeout  = 10 * time.Second
	// deadmanErrorAfter is the run of consecutive failures from which a
	// failed heartbeat is logged at ERROR instead of WARN.
	deadmanErrorAfter = 3
	// deadmanDrain bounds how much of a heartbeat response body is read.
	deadmanDrain = 64 << 10
)

// errDeadmanURL is the error of a dead-man URL that does not parse. It never
// names the URL, which is a secret.
var errDeadmanURL = errors.New("invalid url")

// deadmanStatus is the outcome of this node's dead-man heartbeats.
type deadmanStatus struct {
	// LastOKAt is when the last successful heartbeat was sent; zero if none.
	LastOKAt time.Time
	// LastError is the error of the last heartbeat, "" after a success.
	LastError string
	// Consecutive is the number of failed heartbeats in a row.
	Consecutive int
}

// DeadmanView is the dead-man's switch as this node reports it.
type DeadmanView struct {
	Configured          bool       `json:"configured"`
	LastOKAt            *time.Time `json:"last_ok_at"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastError           string     `json:"last_error"`
}

// deadmanView is this node's dead-man status.
func (s *Server) deadmanView() DeadmanView {
	v := DeadmanView{Configured: s.sc.Deadman.URL != ""}
	if st := s.deadman.Load(); st != nil {
		if !st.LastOKAt.IsZero() {
			at := st.LastOKAt.UTC()
			v.LastOKAt = &at
		}
		v.ConsecutiveFailures, v.LastError = st.Consecutive, st.LastError
	}
	return v
}

// deadmanHost is scheme://host of the dead-man URL, the only part of it that
// is ever logged, or "invalid url".
func deadmanHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return errDeadmanURL.Error()
	}
	return u.Scheme + "://" + u.Host
}

// deadmanInterval is the DeadmanInterval knob, then deadman.interval, then 1m.
func (s *Server) deadmanInterval() time.Duration {
	switch {
	case s.DeadmanInterval > 0:
		return s.DeadmanInterval
	case s.sc.Deadman.Interval.Duration > 0:
		return s.sc.Deadman.Interval.Duration
	}
	return defaultDeadmanInterval
}

// deadmanTimeout is deadman.timeout, then 10s.
func (s *Server) deadmanTimeout() time.Duration {
	if d := s.sc.Deadman.Timeout.Duration; d > 0 {
		return d
	}
	return defaultDeadmanTimeout
}

// deadmanMethod is deadman.method, then GET.
func (s *Server) deadmanMethod() string {
	if m := s.sc.Deadman.Method; m != "" {
		return m
	}
	return http.MethodGet
}

// pingDeadman sends one heartbeat for the leadership term f. A POST carries
// the node, epoch, version and time as JSON; GET and HEAD carry no body. Any
// 2xx answer is success; otherwise the error is "status <code>". No error it
// returns names the URL's path or query.
func (s *Server) pingDeadman(ctx context.Context, client *http.Client, f store.Fence, at time.Time) error {
	method := s.deadmanMethod()
	var body io.Reader
	if method == http.MethodPost {
		b, err := json.Marshal(struct {
			Node    string `json:"node"`
			Epoch   int64  `json:"epoch"`
			Version string `json:"version"`
			At      string `json:"at"`
		}{s.nodeID(), f.Epoch, s.version(), at.UTC().Format(time.RFC3339)})
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.sc.Deadman.URL, body)
	if err != nil {
		// A parse error quotes the URL.
		return errDeadmanURL
	}
	req.Header.Set("User-Agent", "uptight/"+s.version())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, deadmanDrain))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

// deadmanLoop sends the dead-man heartbeat for the leadership term f: at
// once, then every deadmanInterval, until ctx ends. A heartbeat is skipped
// while this node does not hold the lease. Redirects are not followed: a
// 3xx answer is a failure.
func (s *Server) deadmanLoop(ctx context.Context, f store.Fence) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   s.deadmanTimeout(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	host := deadmanHost(s.sc.Deadman.URL)
	slog.Info("dead-man heartbeat on", "host", host, "method", s.deadmanMethod(), "interval", s.deadmanInterval())
	t := time.NewTicker(s.deadmanInterval())
	defer t.Stop()
	for {
		if _, ok := s.leaderFence(); ok {
			s.deadmanOnce(ctx, client, f, host)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// deadmanOnce sends one heartbeat, records its outcome in s.deadman and logs a
// failure. A heartbeat cut short because ctx ended records nothing.
func (s *Server) deadmanOnce(ctx context.Context, client *http.Client, f store.Fence, host string) {
	err := s.pingDeadman(ctx, client, f, time.Now())
	if ctx.Err() != nil {
		return
	}
	prev := s.deadman.Load()
	next := deadmanStatus{}
	if prev != nil {
		next = *prev
	}
	if err == nil {
		if next.Consecutive > 0 {
			slog.Info("dead-man heartbeat recovered", "host", host, "failures", next.Consecutive)
		}
		next.LastOKAt, next.LastError, next.Consecutive = time.Now(), "", 0
		s.deadman.Store(&next)
		return
	}
	next.LastError = err.Error()
	next.Consecutive++
	s.deadman.Store(&next)
	level := slog.LevelWarn
	if next.Consecutive >= deadmanErrorAfter {
		level = slog.LevelError
	}
	slog.Log(ctx, level, "dead-man heartbeat failed", "host", host, "error", next.LastError,
		"consecutive", next.Consecutive)
}
