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

func TestQuietResolveTitleAndBody(t *testing.T) {
	at := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
	n := Notification{
		Event: EventResolved,
		Level: check.StatusUp,
		At:    at,
		Link:  "https://uptight.example/incidents",
		QuietResolve: &QuietResolveInfo{
			Cause:  QuietCauseRetire,
			Target: "web-01",
			Count:  2,
			Reason: "agent retired",
			Items: []QuietResolveItem{
				{IncidentID: 1, Check: "web-01:cpu", Env: "prod", Severity: "warning"},
				{IncidentID: 2, Check: "web-01:disk:/", Env: "prod", Severity: "critical"},
			},
		},
	}

	require.Equal(t, "RESOLVED: 2 incidents after retiring web-01", Title(n))
	require.Equal(t, "Reason: agent retired\n- web-01:cpu [prod/warning]\n- web-01:disk:/ [prod/critical]\nhttps://uptight.example/incidents", Body(n))

	// Mixed per-item reasons render inline when shared Reason is empty.
	mixed := n
	mixed.QuietResolve = &QuietResolveInfo{
		Cause: QuietCauseConfig,
		Count: 2,
		Items: []QuietResolveItem{
			{IncidentID: 3, Check: "api", Env: "prod", Severity: "critical", Reason: "check removed from config"},
			{IncidentID: 4, Check: "web-01:disk:/var", Env: "prod", Severity: "warning", Reason: "thresholds raised in config"},
		},
	}
	require.Equal(t, "RESOLVED: 2 incidents after config change", Title(mixed))
	require.Equal(t, "- api [prod/critical] (check removed from config)\n- web-01:disk:/var [prod/warning] (thresholds raised in config)\nhttps://uptight.example/incidents", Body(mixed))

	// Verify all cause titles.
	require.Equal(t, "RESOLVED: 3 incidents after ignoring /var/log", Title(Notification{
		Event:        EventResolved,
		QuietResolve: &QuietResolveInfo{Cause: QuietCauseIgnore, Target: "/var/log", Count: 3},
	}))
	require.Equal(t, "RESOLVED: 4 incidents after revoking web-02", Title(Notification{
		Event:        EventResolved,
		QuietResolve: &QuietResolveInfo{Cause: QuietCauseRevoke, Target: "web-02", Count: 4},
	}))
	require.Equal(t, "RESOLVED: 5 incidents removed from web-03", Title(Notification{
		Event:        EventResolved,
		QuietResolve: &QuietResolveInfo{Cause: QuietCauseRemoved, Target: "web-03", Count: 5},
	}))
	require.Equal(t, "RESOLVED: 6 incidents after data source change", Title(Notification{
		Event:        EventResolved,
		QuietResolve: &QuietResolveInfo{Cause: QuietCauseSource, Count: 6},
	}))
	require.Equal(t, "RESOLVED: 7 incidents after vulnerability update", Title(Notification{
		Event:        EventResolved,
		QuietResolve: &QuietResolveInfo{Cause: QuietCauseVulns, Count: 7},
	}))
}

func TestQuietResolveCapsAndSenders(t *testing.T) {
	at := time.Date(2026, 12, 19, 17, 0, 0, 0, time.UTC)
	items := make([]QuietResolveItem, 65)
	for i := range items {
		items[i] = QuietResolveItem{
			IncidentID: int64(i + 1),
			Check:      fmt.Sprintf("srv-%02d:disk:/var/log/very/long/path", i),
			Type:       "disk",
			Env:        "prod",
			Severity:   "critical",
		}
	}
	n := Notification{
		Event: EventResolved,
		Level: check.StatusUp,
		At:    at,
		Link:  "https://uptight.example/incidents",
		QuietResolve: &QuietResolveInfo{
			Cause:  QuietCauseIgnore,
			Target: "/var/log/very/long/path <!channel>",
			Count:  65,
			Reason: "check removed from assignment",
			Items:  items,
		},
	}

	body := Body(n)
	require.Contains(t, body, "+15 more")

	// Slack uses :large_green_circle: and escapes control characters.
	var slackPayload map[string]string
	slackSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&slackPayload))
	}))
	defer slackSrv.Close()
	ss := build(t, config.Channel{Name: "s", Type: "slack", WebhookURL: slackSrv.URL})
	require.NoError(t, ss.Send(context.Background(), n))
	require.True(t, strings.HasPrefix(slackPayload["text"], ":large_green_circle: *RESOLVED: 65 incidents after ignoring "))
	require.Contains(t, slackPayload["text"], "&lt;!channel&gt;")
	require.NotContains(t, slackPayload["text"], "<!channel>")

	// Pushover trims items while keeping +N more and link within 1024 runes, priority 0.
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
	require.Contains(t, form.Get("message"), "more")

	// ntfy uses low priority, white_check_mark tag, and incidents click URL.
	var ntfyGot ntfyMessage
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&ntfyGot))
	}))
	defer ntfySrv.Close()
	ns := build(t, config.Channel{Name: "n", Type: "ntfy", Server: ntfySrv.URL, Topic: "ops"})
	require.NoError(t, ns.Send(context.Background(), n))
	require.Equal(t, ntfyLow, ntfyGot.Priority)
	require.Equal(t, []string{"white_check_mark"}, ntfyGot.Tags)
	require.Equal(t, "https://uptight.example/incidents", ntfyGot.Click)
	require.LessOrEqual(t, len(ntfyGot.Message), ntfyMaxMessage)

	// Webhook delivers structured quiet_resolve JSON.
	var whGot map[string]any
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&whGot))
	}))
	defer whSrv.Close()
	ws := build(t, config.Channel{Name: "w", Type: "webhook", URL: whSrv.URL})
	require.NoError(t, ws.Send(context.Background(), n))
	require.Equal(t, "resolved", whGot["event"])
	qr, ok := whGot["quiet_resolve"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, QuietCauseIgnore, qr["cause"])
	require.EqualValues(t, 65, qr["count"])

	// Email delivers cleanly.
	port, pool, accepted, _ := tlsSMTP(t)
	on := true
	es := &emailSender{ch: config.Channel{Name: "e", Type: "email", SMTPHost: "127.0.0.1", SMTPPort: port,
		From: "uptight@example.com", To: config.StringList{"a@example.com"}, TLS: &on}, rootCAs: pool}
	require.NoError(t, es.Send(context.Background(), n))
	require.Equal(t, 1, accepted())
}
