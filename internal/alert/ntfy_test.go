package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// ntfyRequest is one publish an ntfy test server received.
type ntfyRequest struct {
	method, path string
	header       http.Header
	body         ntfyMessage
	raw          map[string]any
}

// ntfyServer records every publish it receives and answers with status.
func ntfyServer(t *testing.T, status int) (*httptest.Server, func() []ntfyRequest) {
	t.Helper()
	var got []ntfyRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		req := ntfyRequest{method: r.Method, path: r.URL.Path, header: r.Header.Clone()}
		require.NoError(t, json.Unmarshal(b, &req.body), string(b))
		require.NoError(t, json.Unmarshal(b, &req.raw), string(b))
		got = append(got, req)
		w.WriteHeader(status)
		if status/100 != 2 {
			_, _ = io.WriteString(w, `{"code":40301,"http":403,"error":"forbidden"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []ntfyRequest { return got }
}

func buildNtfy(t *testing.T, ch config.Channel, linkBase string) Sender {
	t.Helper()
	ch.Name, ch.Type = "n", "ntfy"
	m, err := BuildSenders([]config.Channel{ch}, http.DefaultClient, linkBase)
	require.NoError(t, err)
	return m[ch.Name]
}

func TestNtfySenderPublish(t *testing.T) {
	srv, got := ntfyServer(t, http.StatusOK)
	s := buildNtfy(t, config.Channel{Server: srv.URL + "/", Topic: "uptight-alerts"}, "https://uptight.example/")
	n := testNotification()
	n.IncidentID = 42
	n.Link = "https://uptight.example/checks/c1"
	require.NoError(t, s.Send(context.Background(), n))

	r := got()[0]
	require.Equal(t, http.MethodPost, r.method)
	require.Equal(t, "/", r.path, "JSON publishes go to the server root")
	require.Equal(t, "application/json", r.header.Get("Content-Type"))
	require.Empty(t, r.header.Get("Authorization"))
	require.Equal(t, ntfyMessage{
		Topic: "uptight-alerts", Title: "DOWN: c1 [prod/critical]", Message: Body(n), Priority: 5,
		Tags: []string{"rotating_light"}, Click: "https://uptight.example/incidents/42",
	}, r.body)
	require.True(t, strings.HasSuffix(r.body.Message, "\nhttps://uptight.example/checks/c1"), r.body.Message)
	require.NotContains(t, r.raw, "markdown", "Markdown stays off: text shows literally")
}

func TestNtfySenderDefaultServer(t *testing.T) {
	var gotURL string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotURL = r.URL.String()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})}
	m, err := BuildSenders([]config.Channel{{Name: "n", Type: "ntfy", Topic: "t"}}, client, "")
	require.NoError(t, err)
	require.NoError(t, m["n"].Send(context.Background(), testNotification()))
	require.Equal(t, "https://ntfy.sh/", gotURL)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNtfySenderAuth(t *testing.T) {
	for _, tc := range []struct {
		name string
		ch   config.Channel
		want string
	}{
		{"token", config.Channel{Token: "tk_abc"}, "Bearer tk_abc"},
		{"username and password", config.Channel{Username: "uptight", Password: "s3cret"}, "Basic dXB0aWdodDpzM2NyZXQ="},
		{"none", config.Channel{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, got := ntfyServer(t, http.StatusOK)
			tc.ch.Server, tc.ch.Topic = srv.URL, "t"
			require.NoError(t, buildNtfy(t, tc.ch, "").Send(context.Background(), testNotification()))
			require.Equal(t, tc.want, got()[0].header.Get("Authorization"))
		})
	}
}

func TestNtfyPriorityAndTags(t *testing.T) {
	esc := &EscalationInfo{Name: "e", Step: 2, Steps: 3, UnackedMS: 15 * 60000}
	cases := []struct {
		name string
		mut  func(*Notification)
		prio *int
		want int
		tags []string
	}{
		{"critical down opened", func(n *Notification) {}, nil, 5, []string{"rotating_light"}},
		{"warning-severity down", func(n *Notification) { n.Severity = "warning" }, nil, 4, []string{"rotating_light"}},
		{"critical warning", func(n *Notification) { n.Level = check.StatusWarning }, nil, 3, []string{"warning"}},
		{"escalated to down", func(n *Notification) { n.Event = EventEscalated }, nil, 5, []string{"rotating_light"}},
		{"reminder", func(n *Notification) { n.Event = EventReminder }, nil, 5, []string{"rotating_light"}},
		{"warning reminder", func(n *Notification) { n.Event, n.Level = EventReminder, check.StatusWarning }, nil, 3, []string{"warning"}},
		{"escalation step", func(n *Notification) { n.Event, n.Escalation = EventEscalation, esc }, nil, 5, []string{"rotating_light"}},
		{"resolved", func(n *Notification) { n.Event = EventResolved }, nil, 2, []string{"white_check_mark"}},
		{"flapping", func(n *Notification) { n.Event = EventFlapping }, nil, 5, []string{"repeat"}},
		{"stable up", func(n *Notification) { n.Event, n.Level = EventStable, check.StatusUp }, nil, 2, []string{"white_check_mark"}},
		{"stable down", func(n *Notification) { n.Event = EventStable }, nil, 5, []string{"rotating_light"}},
		{"test", func(n *Notification) { n.Event, n.Severity, n.Level = EventTest, "info", check.StatusUp }, nil, 3, []string{"bell"}},
		{"channel priority", func(n *Notification) {}, new(4), 4, []string{"rotating_light"}},
		{"channel priority on resolved", func(n *Notification) { n.Event = EventResolved }, new(1), 1, []string{"white_check_mark"}},
		{"maintenance ignores channel priority", func(n *Notification) { *n = maintenanceNotification(fclStarted()) }, new(5), 2, []string{"wrench"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, got := ntfyServer(t, http.StatusOK)
			n := testNotification()
			tc.mut(&n)
			require.NoError(t, buildNtfy(t, config.Channel{Server: srv.URL, Topic: "t", Priority: tc.prio}, "").Send(context.Background(), n))
			r := got()[0]
			require.Equal(t, tc.want, r.body.Priority)
			require.Equal(t, tc.tags, r.body.Tags)
			require.Equal(t, Title(n), r.body.Title)
		})
	}
}

func TestNtfyClick(t *testing.T) {
	base := "https://uptight.example"
	opened := testNotification()
	opened.IncidentID, opened.Link = 7, base+"/checks/c1"
	resolved := opened
	resolved.Event = EventResolved
	resolved.At = resolved.OpenedAt.Add(5 * time.Minute)
	storm := stormNote(EventGrouped, 3, 3)
	maint := maintenanceNotification(fclStarted())
	maint.Link = base + "/settings?tab=maintenance"
	for _, tc := range []struct {
		name     string
		n        Notification
		linkBase string
		want     string
	}{
		{"opened", opened, base, base + "/incidents/7"},
		{"resolved", resolved, base, base + "/incidents/7"},
		{"no public_url", opened, "", base + "/checks/c1"},
		{"storm", storm, base, "https://uptight.example/incidents"},
		{"maintenance", maint, base, base + "/settings?tab=maintenance"},
		{"test", Notification{Event: EventTest, Message: "hi"}, base, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, got := ntfyServer(t, http.StatusOK)
			require.NoError(t, buildNtfy(t, config.Channel{Server: srv.URL, Topic: "t"}, tc.linkBase).Send(context.Background(), tc.n))
			r := got()[0]
			require.Equal(t, tc.want, r.body.Click)
			if tc.want == "" {
				require.NotContains(t, r.raw, "click")
			}
		})
	}
}

// Text from a monitored system is sent as is: JSON-encoded, plain text,
// with no Markdown switched on and no header to break out of.
func TestNtfyPlainText(t *testing.T) {
	srv, got := ntfyServer(t, http.StatusOK)
	n := testNotification()
	n.Check = "c1\r\nX-Evil: 1"
	n.Message = "**bold** [click](https://evil.example) <b>&amp;</b>"
	require.NoError(t, buildNtfy(t, config.Channel{Server: srv.URL, Topic: "t"}, "").Send(context.Background(), n))
	r := got()[0]
	require.Empty(t, r.header.Get("X-Evil"))
	require.Equal(t, Title(n), r.body.Title)
	require.True(t, strings.HasPrefix(r.body.Message, n.Message+"\n"), r.body.Message)
	require.NotContains(t, r.raw, "markdown")
}

func TestNtfyLengthLimits(t *testing.T) {
	srv, got := ntfyServer(t, http.StatusOK)
	s := buildNtfy(t, config.Channel{Server: srv.URL, Topic: "t"}, "")

	n := testNotification()
	n.Message = strings.Repeat("m", 3800)
	n.Steps[0].Body = strings.Repeat("b", 2000)
	require.Greater(t, len(Body(n)), ntfyMaxMessage)
	require.NoError(t, s.Send(context.Background(), n))
	msg := got()[0].body.Message
	require.NotContains(t, msg, "Response (step", "the excerpt goes first")
	require.Contains(t, msg, n.Message)

	n = testNotification()
	n.Check = strings.Repeat("ç", 300)
	n.Message = strings.Repeat("é", 3000) // 6000 bytes
	require.NoError(t, s.Send(context.Background(), n))
	r := got()[1]
	require.LessOrEqual(t, len(r.body.Message), ntfyMaxMessage)
	require.Greater(t, len(r.body.Message), ntfyMaxMessage-2)
	require.True(t, utf8.ValidString(r.body.Message))
	require.Equal(t, ntfyMaxTitle, utf8.RuneCountInString(r.body.Title))
}

func TestTruncateBytes(t *testing.T) {
	require.Equal(t, "abc", truncateBytes("abc", 5))
	require.Equal(t, "ab", truncateBytes("abc", 2))
	require.Equal(t, "a", truncateBytes("aé", 2), "a 2-byte rune is not split")
	require.Equal(t, "aé", truncateBytes("aéb", 3))
	require.Empty(t, truncateBytes("é", 1))
}

func TestNtfyErrors(t *testing.T) {
	srv, _ := ntfyServer(t, http.StatusForbidden)
	err := buildNtfy(t, config.Channel{Server: srv.URL, Topic: "t", Token: "bad"}, "").Send(context.Background(), testNotification())
	require.EqualError(t, err, `ntfy n: HTTP 403: {"code":40301,"http":403,"error":"forbidden"}`)

	// A redirect is not a delivery.
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://ntfy.example/", http.StatusFound)
	}))
	defer redir.Close()
	err = buildNtfy(t, config.Channel{Server: redir.URL, Topic: "t"}, "").Send(context.Background(), testNotification())
	require.ErrorContains(t, err, "HTTP 302")

	// A slow server is cut off by the caller's context.
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err = buildNtfy(t, config.Channel{Server: slow.URL, Topic: "t"}, "").Send(ctx, testNotification())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.ErrorContains(t, err, "ntfy n: ")
}
