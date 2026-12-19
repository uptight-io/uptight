package alert

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

func digestNote(incs []DigestIncident, errs []DigestSourceError) Notification {
	at := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
	return Notification{
		Event:    EventDigest,
		Type:     "internal",
		Severity: "info",
		Level:    check.StatusDown,
		At:       at,
		Link:     "https://uptight.example/incidents",
		Digest: &DigestInfo{
			Date:              "2026-12-19",
			At:                "09:00",
			Timezone:          "America/Los_Angeles",
			ScheduledAt:       at,
			IncidentsTotal:    len(incs),
			Incidents:         incs,
			SourceErrorsTotal: len(errs),
			SourceErrors:      errs,
		},
	}
}

func TestDigestTitleAndBody(t *testing.T) {
	at := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
	n := digestNote([]DigestIncident{
		{
			IncidentID: 1,
			Check:      "api",
			Type:       "http",
			Env:        "prod",
			Severity:   "critical",
			LevelLabel: "down",
			OpenedAt:   at.Add(-2*time.Hour - 15*time.Minute),
			Message:    "HTTP 502\r\nBad Gateway",
			GroupKind:  "storm",
			Muted:      true,
			Acked:      false,
		},
		{
			IncidentID: 2,
			Check:      "db-01:disk:/",
			Type:       "disk",
			Env:        "prod",
			Severity:   "critical",
			LevelLabel: "critical",
			OpenedAt:   at.Add(-48 * time.Hour),
			Message:    "/var 96% used",
			GroupKind:  "flapping",
			Silenced:   true,
			Acked:      true,
			AckedBy:    "alice",
		},
	}, []DigestSourceError{
		{Source: "telegraf", Type: "push", Error: "malformed\rJSON", At: at.Add(-30 * time.Minute)},
	})

	require.Equal(t, "DAILY DIGEST: 2 down, 1 source error", Title(n))
	body := Body(n)
	require.NotContains(t, body, "\r")
	require.Contains(t, body, "Daily digest for 2026-12-19 (09:00 America/Los_Angeles):")
	require.Contains(t, body, "Open down incidents (2):")
	require.Contains(t, body, "- api [prod/critical] DOWN for 2h15m (storm, muted, unacked) — HTTP 502 Bad Gateway")
	require.Contains(t, body, "- db-01:disk:/ [prod/critical] CRITICAL for 2d (flapping, silenced, acked by alice) — /var 96% used")
	require.Contains(t, body, "Open source errors (1):")
	require.Contains(t, body, "- telegraf (push): malformed JSON (30m ago)")
	require.True(t, strings.HasSuffix(body, "\nhttps://uptight.example/incidents"))

	// Incidents only vs source errors only vs empty.
	onlyInc := digestNote(n.Digest.Incidents[:1], nil)
	require.Equal(t, "DAILY DIGEST: 1 down", Title(onlyInc))
	require.NotContains(t, Body(onlyInc), "Open source errors")

	onlySrc := digestNote(nil, n.Digest.SourceErrors)
	onlySrc.Level = check.StatusWarning
	require.Equal(t, "DAILY DIGEST: 1 source error", Title(onlySrc))
	require.NotContains(t, Body(onlySrc), "Open down incidents")

	empty := digestNote(nil, nil)
	require.Equal(t, "DAILY DIGEST: all clear", Title(empty))
}

func TestDigestCapsItemsAndSenders(t *testing.T) {
	at := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
	var incs []DigestIncident
	for i := range 60 {
		incs = append(incs, DigestIncident{
			IncidentID: int64(i + 1),
			Check:      fmt.Sprintf("srv-%02d:http", i),
			Type:       "http",
			Env:        "prod",
			Severity:   "critical",
			LevelLabel: "down",
			OpenedAt:   at.Add(-time.Hour),
			Message:    "<!channel> connection refused <https://evil.test|click> & boom",
		})
	}
	errs := []DigestSourceError{
		{Source: "prom", Type: "prometheus", Error: "dial tcp 10.0.0.1:9090: refused <bad>", At: at.Add(-5 * time.Minute)},
	}
	n := digestNote(incs, errs)
	n.Digest.IncidentsTotal = 75

	body := Body(n)
	require.Contains(t, body, "Open down incidents (75):")
	require.Contains(t, body, "+25 more")

	// Slack escapes control characters and uses :clipboard:.
	var slackPayload map[string]string
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&slackPayload))
	}))
	defer slackSrv.Close()
	ss := build(t, config.Channel{Name: "s", Type: "slack", WebhookURL: slackSrv.URL})
	require.NoError(t, ss.Send(context.Background(), n))
	require.True(t, strings.HasPrefix(slackPayload["text"], ":clipboard: *DAILY DIGEST: 75 down, 1 source error*\n"))
	require.NotContains(t, slackPayload["text"], "<!channel>")
	require.Contains(t, slackPayload["text"], "&lt;!channel&gt;")

	// Pushover limits message to 1024 runes and uses priority 0 by default.
	var form url.Values
	poSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		form = r.PostForm
	}))
	defer poSrv.Close()
	ps := build(t, config.Channel{Name: "p", Type: "pushover", Token: "t", UserKey: "u", APIURL: poSrv.URL})
	require.NoError(t, ps.Send(context.Background(), n))
	require.Equal(t, "0", form.Get("priority"))
	require.LessOrEqual(t, len([]rune(form.Get("message"))), pushoverMaxMessage)
	require.Contains(t, form.Get("message"), "https://uptight.example/incidents")

	// ntfy uses default priority, clipboard tag, and incidents click URL.
	var ntfyGot ntfyMessage
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&ntfyGot))
	}))
	defer ntfySrv.Close()
	ns := build(t, config.Channel{Name: "n", Type: "ntfy", Server: ntfySrv.URL, Topic: "ops"})
	require.NoError(t, ns.Send(context.Background(), n))
	require.Equal(t, ntfyDefault, ntfyGot.Priority)
	require.Equal(t, []string{"clipboard"}, ntfyGot.Tags)
	require.Equal(t, "https://uptight.example/incidents", ntfyGot.Click)
	require.LessOrEqual(t, len(ntfyGot.Message), ntfyMaxMessage)

	// Webhook delivers structured digest JSON.
	var whGot map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&whGot))
	}))
	defer whSrv.Close()
	ws := build(t, config.Channel{Name: "w", Type: "webhook", URL: whSrv.URL})
	require.NoError(t, ws.Send(context.Background(), n))
	require.Equal(t, "digest", whGot["event"])
	dig, ok := whGot["digest"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "2026-12-19", dig["date"])
	require.EqualValues(t, 75, dig["incidents_total"])

	// Email delivers cleanly.
	port, pool, accepted, _ := tlsSMTP(t)
	on := true
	es := &emailSender{ch: config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: port,
		From: "uptight@example.com", To: config.StringList{"a@example.com"}, TLS: &on}, rootCAs: pool}
	require.NoError(t, es.Send(context.Background(), n))
	require.Equal(t, 1, accepted())
}
