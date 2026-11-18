package alert

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	smtpmock "github.com/mocktools/go-smtp-mock/v2"
	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
)

func testNotification() Notification {
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	return Notification{
		Event: EventOpened, IncidentID: 1, Check: "c1", Type: "http", Env: "prod",
		Severity: "critical", Level: check.StatusDown, Message: "boom",
		Steps:    []check.StepResult{{Index: 1, Method: "GET", URL: "https://x/a", Status: check.StatusDown}},
		OpenedAt: t0, At: t0,
	}
}

func build(t *testing.T, ch config.Channel) Sender {
	t.Helper()
	m, err := BuildSenders([]config.Channel{ch}, http.DefaultClient)
	require.NoError(t, err)
	return m[ch.Name]
}

func TestSlackSender(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
	}))
	defer srv.Close()
	s := build(t, config.Channel{Name: "s1", Type: "slack", WebhookURL: srv.URL})
	require.NoError(t, s.Send(context.Background(), testNotification()))
	require.True(t, strings.HasPrefix(got["text"], ":red_circle: *DOWN: c1 [prod/critical]*\n"), got["text"])

	n := testNotification()
	n.Event, n.Check = EventEscalation, "api"
	n.At = n.OpenedAt.Add(15 * time.Minute)
	n.Escalation = &EscalationInfo{Name: "prod-critical", Step: 2, Steps: 3, UnackedMS: 15 * 60000}
	require.NoError(t, s.Send(context.Background(), n))
	require.True(t, strings.HasPrefix(got["text"],
		":red_circle: *ESCALATION (step 2, not acknowledged after 15m): DOWN: api [prod/critical]*"), got["text"])
}

func TestWebhookSenderHeaders(t *testing.T) {
	var hdr http.Header
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
	}))
	defer srv.Close()
	s := build(t, config.Channel{Name: "w", Type: "webhook", URL: srv.URL, Headers: map[string]string{"X-Token": "abc"}})
	require.NoError(t, s.Send(context.Background(), testNotification()))
	require.Equal(t, "abc", hdr.Get("X-Token"))
	require.Equal(t, "application/json", hdr.Get("Content-Type"))
	require.Equal(t, "opened", body["event"])
	require.Equal(t, "down", body["level"])
	require.IsType(t, []any{}, body["steps"])
}

func TestPushoverPriority(t *testing.T) {
	two := 2
	cases := []struct {
		name string
		mut  func(*Notification)
		prio *int
		want string
	}{
		{"critical down opened", func(n *Notification) {}, nil, "1"},
		{"critical warning opened", func(n *Notification) { n.Level = check.StatusWarning }, nil, "0"},
		{"critical down resolved", func(n *Notification) { n.Event = EventResolved }, nil, "0"},
		{"channel priority", func(n *Notification) {}, &two, "2"},
		{"escalation critical down", func(n *Notification) {
			n.Event = EventEscalation
			n.Escalation = &EscalationInfo{Name: "e", Step: 2, Steps: 3, UnackedMS: 15 * 60000}
		}, nil, "1"},
		{"escalation warning", func(n *Notification) {
			n.Event, n.Level = EventEscalation, check.StatusWarning
			n.Escalation = &EscalationInfo{Name: "e", Step: 2, Steps: 3, UnackedMS: 15 * 60000}
		}, nil, "0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var form url.Values
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.NoError(t, r.ParseForm())
				form = r.PostForm
			}))
			defer srv.Close()
			s := build(t, config.Channel{Name: "p", Type: "pushover", Token: "tok", UserKey: "usr", Priority: tc.prio, APIURL: srv.URL})
			n := testNotification()
			tc.mut(&n)
			require.NoError(t, s.Send(context.Background(), n))
			require.Equal(t, tc.want, form.Get("priority"))
			require.Equal(t, "tok", form.Get("token"))
			require.Equal(t, "usr", form.Get("user"))
			require.Equal(t, Title(n), form.Get("title"))
			require.Equal(t, Body(n), form.Get("message"))
		})
	}
}

func TestHTTPSenderErrorText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = io.WriteString(w, "nope")
	}))
	defer srv.Close()
	s := build(t, config.Channel{Name: "s1", Type: "slack", WebhookURL: srv.URL})
	err := s.Send(context.Background(), testNotification())
	require.EqualError(t, err, "slack s1: HTTP 500: nope")
}

func TestEmailSender(t *testing.T) {
	srv := smtpmock.New(smtpmock.ConfigurationAttr{LogToStdout: false, LogServerActivity: false})
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()
	f := false
	s := build(t, config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: srv.PortNumber(),
		From: "uptight@example.com", To: config.StringList{"a@example.com", "b@example.com"}, StartTLS: &f})
	require.NoError(t, s.Send(context.Background(), testNotification()))
	msgs := srv.Messages()
	require.Len(t, msgs, 1)
	raw := msgs[0].MsgRequest()
	require.Contains(t, raw, "Subject: DOWN: c1 [prod/critical]")
	require.Contains(t, raw, "To: a@example.com, b@example.com")
	require.Contains(t, raw, "Content-Type: text/plain; charset=utf-8")
}

func TestEmailSenderSubjectIsOneLine(t *testing.T) {
	srv := smtpmock.New(smtpmock.ConfigurationAttr{LogToStdout: false, LogServerActivity: false})
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()
	f := false
	s := build(t, config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: srv.PortNumber(),
		From: "uptight@example.com", To: config.StringList{"a@example.com"}, StartTLS: &f})
	n := testNotification()
	n.Env = "prod\r\nBcc: evil@example.com\r\n\r\nforged body"
	require.NoError(t, s.Send(context.Background(), n))
	msgs := srv.Messages()
	require.Len(t, msgs, 1)
	raw := msgs[0].MsgRequest()
	headers, _, ok := strings.Cut(raw, "\r\n\r\n")
	require.True(t, ok)
	require.NotContains(t, headers, "\r\nBcc:")
	require.Equal(t, 1, strings.Count(headers, "Subject: "))
	require.Contains(t, headers, "Subject: DOWN: c1 [prod  Bcc: evil@example.com    forged body/critical]")
}

// TestEmailSenderEncodesNonASCIISubject sends an escalated disk alert, whose
// title carries U+2192: the Subject header is an RFC 2047 encoded word, so
// the header is pure ASCII and decodes back to the title.
func TestEmailSenderEncodesNonASCIISubject(t *testing.T) {
	srv := smtpmock.New(smtpmock.ConfigurationAttr{LogToStdout: false, LogServerActivity: false})
	require.NoError(t, srv.Start())
	defer func() { _ = srv.Stop() }()
	f := false
	s := build(t, config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: srv.PortNumber(),
		From: "uptight@example.com", To: config.StringList{"a@example.com"}, StartTLS: &f})
	n := diskNotification()
	n.Event = EventEscalated
	require.NoError(t, s.Send(context.Background(), n))
	msgs := srv.Messages()
	require.Len(t, msgs, 1)
	headers, _, ok := strings.Cut(msgs[0].MsgRequest(), "\r\n\r\n")
	require.True(t, ok)
	var subject string
	for _, line := range strings.Split(headers, "\r\n") {
		if v, ok := strings.CutPrefix(line, "Subject: "); ok {
			subject = v
		}
	}
	require.NotEmpty(t, subject, headers)
	for _, r := range subject {
		require.Less(t, r, rune(0x80), "subject %q is not ASCII", subject)
	}
	got, err := new(mime.WordDecoder).DecodeHeader(subject)
	require.NoError(t, err)
	require.Equal(t, "WARNING → CRITICAL: app-01:disk:var [prod/critical]", got)
	require.Contains(t, strings.Split(headers, "\r\n"), "MIME-Version: 1.0")
}

func TestBuildSendersUnknownType(t *testing.T) {
	_, err := BuildSenders([]config.Channel{{Name: "x", Type: "carrier-pigeon"}}, http.DefaultClient)
	require.Error(t, err)
}

// dropOnQuitSMTP is a minimal SMTP server that accepts every message and
// closes the connection without replying to QUIT. It returns its port and a
// function reporting how many messages it accepted.
func dropOnQuitSMTP(t *testing.T) (int, func() int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	accepted, _ := serveFakeSMTP(t, ln)
	return ln.Addr().(*net.TCPAddr).Port, accepted
}

// serveFakeSMTP runs a minimal SMTP server on ln that advertises AUTH PLAIN,
// accepts every message and drops the connection on QUIT. It returns
// functions reporting how many messages it accepted and the decoded AUTH
// PLAIN credentials it was sent.
func serveFakeSMTP(t *testing.T, ln net.Listener) (accepted func() int, auths func() []string) {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	n := 0
	var creds []string
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				reply := func(s string) { _, _ = io.WriteString(conn, s+"\r\n") }
				reply("220 localhost ESMTP")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
					case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
						reply("250-localhost")
						reply("250 AUTH PLAIN")
					case strings.HasPrefix(cmd, "AUTH PLAIN "):
						raw, err := base64.StdEncoding.DecodeString(strings.Fields(strings.TrimSpace(line))[2])
						if err != nil {
							reply("501 bad auth")
							continue
						}
						mu.Lock()
						creds = append(creds, strings.ReplaceAll(string(raw), "\x00", "|"))
						mu.Unlock()
						reply("235 ok")
					case strings.HasPrefix(cmd, "DATA"):
						reply("354 go ahead")
						for {
							l, err := r.ReadString('\n')
							if err != nil {
								return
							}
							if l == ".\r\n" {
								break
							}
						}
						mu.Lock()
						n++
						mu.Unlock()
						reply("250 queued")
					case strings.HasPrefix(cmd, "QUIT"):
						return // drop the connection
					default:
						reply("250 OK")
					}
				}
			}()
		}
	}()
	return func() int {
			mu.Lock()
			defer mu.Unlock()
			return n
		}, func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(creds)
		}
}

// selfSignedCert returns a TLS certificate for 127.0.0.1 and a pool that
// trusts it.
func selfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// tlsSMTP is serveFakeSMTP behind implicit TLS (SMTPS, as on port 465).
func tlsSMTP(t *testing.T) (port int, pool *x509.CertPool, accepted func() int, auths func() []string) {
	t.Helper()
	cert, pool := selfSignedCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	require.NoError(t, err)
	accepted, auths = serveFakeSMTP(t, ln)
	return ln.Addr().(*net.TCPAddr).Port, pool, accepted, auths
}

func TestEmailSenderImplicitTLS(t *testing.T) {
	port, pool, accepted, auths := tlsSMTP(t)
	on := true
	s := &emailSender{ch: config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: port,
		Username: "uptight", Password: "s3cret", From: "uptight@example.com", To: config.StringList{"a@example.com"},
		TLS: &on}, rootCAs: pool}
	require.NoError(t, s.Send(context.Background(), testNotification()))
	require.Equal(t, 1, accepted())
	require.Equal(t, []string{"|uptight|s3cret"}, auths())

	// The server certificate is verified: without the test pool it fails.
	s.rootCAs = nil
	require.ErrorContains(t, s.Send(context.Background(), testNotification()), "certificate")
	require.Equal(t, 1, accepted())
}

// A plain-text client against an implicit-TLS server fails rather than
// sending in the clear.
func TestEmailSenderPlainAgainstTLSServerFails(t *testing.T) {
	port, _, accepted, _ := tlsSMTP(t)
	off := false
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	s := &emailSender{ch: config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: port,
		From: "uptight@example.com", To: config.StringList{"a@example.com"}, StartTLS: &off, TLS: &off}}
	require.Error(t, s.Send(ctx, testNotification()))
	require.Equal(t, 0, accepted())
}

func TestEmailSenderTLSDefaults(t *testing.T) {
	on, off := true, false
	for _, tc := range []struct {
		name     string
		port     int
		tls      *bool
		wantTLS  bool
		wantPort int
	}{
		{name: "unset", wantTLS: false, wantPort: 587},
		{name: "port 465 defaults to tls", port: 465, wantTLS: true, wantPort: 465},
		{name: "port 587", port: 587, wantTLS: false, wantPort: 587},
		{name: "port 25", port: 25, wantTLS: false, wantPort: 25},
		{name: "tls defaults port to 465", tls: &on, wantTLS: true, wantPort: 465},
		{name: "tls on another port", port: 2465, tls: &on, wantTLS: true, wantPort: 2465},
		{name: "tls false on 465", port: 465, tls: &off, wantTLS: false, wantPort: 465},
		{name: "tls false, no port", tls: &off, wantTLS: false, wantPort: 587},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &emailSender{ch: config.Channel{SMTPPort: tc.port, TLS: tc.tls}}
			require.Equal(t, tc.wantTLS, s.implicitTLS())
			require.Equal(t, tc.wantPort, s.port())
		})
	}
}

func TestEmailSenderIgnoresQuitError(t *testing.T) {
	port, accepted := dropOnQuitSMTP(t)
	f := false
	s := build(t, config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: port,
		From: "uptight@example.com", To: config.StringList{"a@example.com"}, StartTLS: &f})
	require.NoError(t, s.Send(context.Background(), testNotification()))
	require.Equal(t, 1, accepted())
}

func TestPushoverLengthLimits(t *testing.T) {
	send := func(t *testing.T, n Notification) url.Values {
		t.Helper()
		var form url.Values
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.NoError(t, r.ParseForm())
			form = r.PostForm
		}))
		defer srv.Close()
		s := build(t, config.Channel{Name: "p", Type: "pushover", Token: "tok", UserKey: "usr", APIURL: srv.URL})
		require.NoError(t, s.Send(context.Background(), n))
		return form
	}
	t.Run("excerpt dropped first", func(t *testing.T) {
		n := testNotification()
		n.Message = strings.Repeat("m", 700)
		n.Steps[0].Body = strings.Repeat("b", 600)
		require.Greater(t, utf8.RuneCountInString(Body(n)), 1024)
		msg := send(t, n).Get("message")
		require.NotContains(t, msg, "Response (step")
		require.Contains(t, msg, n.Message)
		require.LessOrEqual(t, utf8.RuneCountInString(msg), 1024)
	})
	t.Run("then truncated", func(t *testing.T) {
		n := testNotification()
		n.Check = strings.Repeat("ç", 300)
		n.Message = strings.Repeat("é", 3000)
		form := send(t, n)
		require.Equal(t, 1024, utf8.RuneCountInString(form.Get("message")))
		require.True(t, strings.HasPrefix(form.Get("message"), "éé"))
		require.Equal(t, 250, utf8.RuneCountInString(form.Get("title")))
	})
}

// A redirected POST is not a delivery: Go would follow it as a GET without
// the body and report the final 200.
func TestHTTPSendersRefuseRedirects(t *testing.T) {
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer final.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusFound)
	}))
	defer srv.Close()
	for _, ch := range []config.Channel{
		{Name: "s1", Type: "slack", WebhookURL: srv.URL},
		{Name: "w1", Type: "webhook", URL: srv.URL},
	} {
		err := build(t, ch).Send(context.Background(), testNotification())
		require.ErrorContains(t, err, "HTTP 302", ch.Type)
	}
}

func TestPushoverStormKeepsLinkAndMore(t *testing.T) {
	t0 := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	g := &GroupInfo{ID: 3, Kind: "storm", Key: "dc", Value: "east", Count: 60}
	for i := range 60 {
		g.Members = append(g.Members, GroupMember{IncidentID: int64(i + 1),
			Check: fmt.Sprintf("agent-heartbeat-host-%02d.east.example.com", i), Env: "prod", Severity: "critical",
			Level: check.StatusDown, OpenedAt: t0})
	}
	link := "https://uptight.example/incidents"
	n := Notification{Event: EventGrouped, Type: "agent", Severity: "critical", Level: check.StatusDown,
		OpenedAt: t0, At: t0, Link: link, Group: g}
	require.Greater(t, utf8.RuneCountInString(Body(n)), pushoverMaxMessage)
	msg := pushoverMessage(n)
	require.LessOrEqual(t, utf8.RuneCountInString(msg), pushoverMaxMessage)
	require.True(t, strings.HasSuffix(msg, "\n"+link), msg)
	require.Contains(t, msg, "more")
	lines := strings.Split(msg, "\n")
	shown := len(lines) - 2
	require.Positive(t, shown)
	require.Equal(t, fmt.Sprintf("+%d more", 60-shown), lines[len(lines)-2])
	require.Equal(t, "- agent-heartbeat-host-00.east.example.com [prod/critical] DOWN since 12:00 UTC", lines[0])
	// The caller's notification is untouched.
	require.Len(t, g.Members, 60)

	// A short group body is sent whole.
	n.Group = &GroupInfo{ID: 3, Kind: "storm", Key: "dc", Value: "east", Count: 2, Members: g.Members[:2]}
	require.Equal(t, Body(n), pushoverMessage(n))
}

func TestSlackMaintenanceEscapes(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = nil
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
	}))
	defer srv.Close()
	s := build(t, config.Channel{Name: "s1", Type: "slack", WebhookURL: srv.URL})

	n := maintenanceNotification(fclStarted())
	n.Message = "Deploy <!channel> & <@U1>"
	require.NoError(t, s.Send(context.Background(), n))
	require.Equal(t, ":wrench: Deploy &lt;!channel&gt; &amp; &lt;@U1&gt;", got["text"])
	require.NotContains(t, got["text"], "<!channel>")
	require.Equal(t, false, got["mrkdwn"])

	m := fclStarted()
	m.Targets = []config.MaintenanceTarget{{Check: "web-*"}, {Server: "app-*"}}
	m.Summary, m.Reason = TargetsSummary(m.Targets), ""
	n = maintenanceNotification(m)
	require.True(t, strings.HasPrefix(n.Message, "Maintenance started: check web-*, server app-* (by jenkins)"), n.Message)
	require.NoError(t, s.Send(context.Background(), n))
	require.Contains(t, got["text"], "check web-*, server app-*")

	require.NoError(t, s.Send(context.Background(), testNotification()))
	require.True(t, strings.HasPrefix(got["text"].(string), ":red_circle: *DOWN: c1 [prod/critical]*\n"), got["text"])
	require.NotContains(t, got, "mrkdwn")
}

func TestPushoverMaintenanceLowPriority(t *testing.T) {
	var form url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		form = r.PostForm
	}))
	defer srv.Close()
	s := build(t, config.Channel{Name: "p", Type: "pushover", Token: "tok", UserKey: "usr", Priority: new(2), APIURL: srv.URL})

	n := maintenanceNotification(fclStarted())
	require.NoError(t, s.Send(context.Background(), n))
	require.Equal(t, "-1", form.Get("priority"))
	require.Equal(t, "Maintenance started: service shop", form.Get("title"))
	require.Equal(t, n.Message, form.Get("message"))

	require.NoError(t, s.Send(context.Background(), testNotification()))
	require.Equal(t, "2", form.Get("priority"))
}

func TestWebhookMaintenanceJSON(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
	}))
	defer srv.Close()
	s := build(t, config.Channel{Name: "w", Type: "webhook", URL: srv.URL})
	require.NoError(t, s.Send(context.Background(), maintenanceNotification(fclStarted())))
	require.Equal(t, "maintenance", body["event"])
	require.Contains(t, body, "incident_id")
	require.Equal(t, float64(0), body["incident_id"])
	mt, ok := body["maintenance"].(map[string]any)
	require.True(t, ok, body)
	require.Equal(t, "started", mt["phase"])
	require.Equal(t, "service shop", mt["summary"])
	targets := mt["targets"].([]any)
	require.Equal(t, "shop", targets[0].(map[string]any)["service"])
	require.NotContains(t, targets[0], "check")
	require.Equal(t, body["level"], body["level_label"])
}

// diskNotification is testNotification for a full disk.
func diskNotification() Notification {
	n := testNotification()
	n.Type, n.Check, n.Steps = "disk", "app-01:disk:var", nil
	n.Message = "/var 96% used (48.0 of 50.0 GiB, 2.0 GiB free)"
	return n
}

// slackText sends n to a Slack channel and returns the posted text.
func slackText(t *testing.T, n Notification) string {
	t.Helper()
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
	}))
	defer srv.Close()
	require.NoError(t, build(t, config.Channel{Name: "s", Type: "slack", WebhookURL: srv.URL}).Send(context.Background(), n))
	return got["text"]
}

// webhookBody sends n to a webhook channel and returns the decoded body.
func webhookBody(t *testing.T, n Notification) map[string]any {
	t.Helper()
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
	}))
	defer srv.Close()
	require.NoError(t, build(t, config.Channel{Name: "w", Type: "webhook", URL: srv.URL}).Send(context.Background(), n))
	return got
}

// pushoverForm sends n to a Pushover channel and returns the posted form.
func pushoverForm(t *testing.T, n Notification) url.Values {
	t.Helper()
	var form url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		form = r.PostForm
	}))
	defer srv.Close()
	s := build(t, config.Channel{Name: "p", Type: "pushover", Token: "tok", UserKey: "usr", APIURL: srv.URL})
	require.NoError(t, s.Send(context.Background(), n))
	return form
}

func TestResourceLabelPerChannel(t *testing.T) {
	t.Run("slack", func(t *testing.T) {
		text := slackText(t, diskNotification())
		require.True(t, strings.HasPrefix(text, ":red_circle: *CRITICAL: app-01:disk:var [prod/critical]*\n/var 96% used"), text)
	})
	t.Run("email", func(t *testing.T) {
		srv := smtpmock.New(smtpmock.ConfigurationAttr{LogToStdout: false, LogServerActivity: false})
		require.NoError(t, srv.Start())
		defer func() { _ = srv.Stop() }()
		f := false
		s := build(t, config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: srv.PortNumber(),
			From: "uptight@example.com", To: config.StringList{"a@example.com"}, StartTLS: &f})
		require.NoError(t, s.Send(context.Background(), diskNotification()))
		msgs := srv.Messages()
		require.Len(t, msgs, 1)
		headers, body, ok := strings.Cut(msgs[0].MsgRequest(), "\r\n\r\n")
		require.True(t, ok)
		require.Contains(t, strings.Split(headers, "\r\n"), "Subject: CRITICAL: app-01:disk:var [prod/critical]")
		require.True(t, strings.HasPrefix(body, "/var 96% used"), body)
	})
	t.Run("pushover", func(t *testing.T) {
		form := pushoverForm(t, diskNotification())
		require.Equal(t, "CRITICAL: app-01:disk:var [prod/critical]", form.Get("title"))
		require.Equal(t, "1", form.Get("priority"))
	})
	t.Run("webhook", func(t *testing.T) {
		body := webhookBody(t, diskNotification())
		require.Equal(t, "down", body["level"])
		require.Equal(t, "critical", body["level_label"])
		require.Equal(t, "disk", body["type"])
	})
	t.Run("http down", func(t *testing.T) {
		text := slackText(t, testNotification())
		require.True(t, strings.HasPrefix(text, ":red_circle: *DOWN: c1 [prod/critical]*"), text)
		require.Equal(t, "down", webhookBody(t, testNotification())["level_label"])
	})
	t.Run("disk warning", func(t *testing.T) {
		n := diskNotification()
		n.Level = check.StatusWarning
		text := slackText(t, n)
		require.True(t, strings.HasPrefix(text, ":large_orange_circle: *WARNING: app-01:disk:var"), text)
		require.Equal(t, "warning", webhookBody(t, n)["level_label"])
		require.Equal(t, "0", pushoverForm(t, n).Get("priority"))
	})
	t.Run("disk down, severity warning", func(t *testing.T) {
		n := diskNotification()
		n.Severity = "warning"
		text := slackText(t, n)
		require.True(t, strings.HasPrefix(text, ":red_circle: *CRITICAL: app-01:disk:var [prod/warning]*"), text)
		form := pushoverForm(t, n)
		require.Equal(t, "0", form.Get("priority"))
		require.Equal(t, "CRITICAL: app-01:disk:var [prod/warning]", form.Get("title"))
	})
	t.Run("disk resolved", func(t *testing.T) {
		n := diskNotification()
		n.Event = EventResolved
		n.At = n.OpenedAt.Add(12 * time.Minute)
		text := slackText(t, n)
		require.True(t, strings.HasPrefix(text, ":large_green_circle: *RESOLVED after"), text)
		body := webhookBody(t, n)
		require.Equal(t, "down", body["level"])
		require.Equal(t, "critical", body["level_label"])
	})
}

// diskStorm is a storm of three disk checks: down, warning, down.
func diskStorm() Notification {
	n := stormNote(EventGrouped, 3, 3)
	n.Type = "disk"
	n.Group.Members[1].Level = check.StatusWarning
	return n
}

func TestWebhookLevelLabels(t *testing.T) {
	body := webhookBody(t, diskStorm())
	require.Equal(t, "down", body["level"])
	require.Equal(t, "critical", body["level_label"])
	members := body["group"].(map[string]any)["members"].([]any)
	m0, m1 := members[0].(map[string]any), members[1].(map[string]any)
	require.Equal(t, "down", m0["level"])
	require.Equal(t, "critical", m0["level_label"])
	require.Equal(t, float64(1), m0["incident_id"])
	require.Equal(t, "warning", m1["level"])
	require.Equal(t, "warning", m1["level_label"])
}

func TestWebhookLevelLabelsDoNotMutate(t *testing.T) {
	n := diskStorm()
	_ = webhookBody(t, n)
	require.Empty(t, n.LevelLabel)
	for _, m := range n.Group.Members {
		require.Empty(t, m.LevelLabel)
	}

	c := withLevelLabels(n)
	require.Equal(t, "critical", c.LevelLabel)
	require.NotSame(t, n.Group, c.Group)
	c.Group.Members[0].Check = "changed"
	c.Group.Key = "changed"
	require.Equal(t, "agent-00", n.Group.Members[0].Check)
	require.Equal(t, "dc", n.Group.Key)
	require.Empty(t, n.Group.Members[0].LevelLabel)

	// No group: nothing to copy.
	require.Nil(t, withLevelLabels(diskNotification()).Group)
}

func TestNotificationJSONUnchanged(t *testing.T) {
	for _, n := range []Notification{testNotification(), diskStorm()} {
		b, err := json.Marshal(n)
		require.NoError(t, err)
		require.NotContains(t, string(b), "level_label")
	}
}
