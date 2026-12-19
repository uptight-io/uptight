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

	"github.com/stretchr/testify/require"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// hostile is text Uptight does not control: a Slack broadcast, a user
// mention, a disguised link, an ampersand and backticks.
const hostile = "<!channel> <@U123> <https://evil.example/login|your bank> & `code` ```block```"

// hostileNotifications are notifications with hostile text in every place
// that carries outside text: the check name, the message, a response
// excerpt and storm member names.
func hostileNotifications() map[string]Notification {
	opened := testNotification()
	opened.Check = "app-01:container:<!here>"
	opened.Message = "exited: " + hostile
	opened.Steps[0].Body = "<!everyone> " + hostile
	opened.Link = "https://uptight.example/incidents/1?a=1&b=2"

	resolved := opened
	resolved.Event, resolved.At = EventResolved, opened.OpenedAt.Add(time.Hour)

	esc := opened
	esc.Event = EventEscalation
	esc.Escalation = &EscalationInfo{Name: "<!channel>", Step: 1, Steps: 2, UnackedMS: 60000}

	storm := stormNote(EventGrouped, 2, 2)
	storm.Group.Value = "<!channel>"
	storm.Group.Members[0].Check = "app-01:container:<https://evil.example|ok>"

	svc := serviceNote(EventGrouped, "down", 2, 2, check.StatusDown)
	svc.Group.Display = "DSA <!channel>"
	svc.Group.Members[0].Check = "dsa-check:<https://evil.example|ok>"

	quiet := Notification{
		Event: EventResolved,
		Level: check.StatusUp,
		At:    opened.At,
		Link:  "https://uptight.example/incidents?a=1&b=2",
		QuietResolve: &QuietResolveInfo{
			Cause:  QuietCauseIgnore,
			Target: "<!channel>",
			Count:  2,
			Reason: hostile,
			Items: []QuietResolveItem{
				{IncidentID: 1, Check: "h1:disk:<!here>", Env: "prod", Severity: "critical"},
				{IncidentID: 2, Check: "h2:disk:<https://evil.example|ok>", Env: "prod", Severity: "warning"},
			},
		},
	}

	flap := opened
	flap.Event = EventFlapping

	test := testNotification()
	test.Event, test.Message = EventTest, hostile

	return map[string]Notification{"opened": opened, "resolved": resolved, "escalation": esc,
		"storm": storm, "service": svc, "quiet": quiet, "flapping": flap, "test": test}
}

// slackUnescape reverses slackEscape.
func slackUnescape(s string) string {
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(s)
}

func TestSlackEscapesEveryAlert(t *testing.T) {
	for name, n := range hostileNotifications() {
		t.Run(name, func(t *testing.T) {
			text := slackText(t, n)
			// Slack control sequences all start with "<": none survives.
			require.NotContains(t, text, "<", text)
			require.NotContains(t, text, ">", text)
			// Only <, > and & change: unescaped, it is exactly the title and
			// body, so backticks (and their contents) pass through as-is.
			_, rest, ok := strings.Cut(text, " *")
			require.True(t, ok, text)
			require.Equal(t, Title(n)+"*\n"+Body(n), slackUnescape(rest))
		})
	}

	n := hostileNotifications()["opened"]
	text := slackText(t, n)
	require.True(t, strings.HasPrefix(text, ":red_circle: *DOWN: app-01:container:&lt;!here&gt; [prod/critical]*\n"), text)
	require.Contains(t, text, "exited: &lt;!channel&gt; &lt;@U123&gt; &lt;https://evil.example/login|your bank&gt; &amp; `code` ```block```")
	require.Contains(t, text, "&lt;!everyone&gt;")
	require.True(t, strings.HasSuffix(text, "\nhttps://uptight.example/incidents/1?a=1&amp;b=2"), text)

	storm := slackText(t, hostileNotifications()["storm"])
	require.Contains(t, storm, "in dc=&lt;!channel&gt;*")
	require.Contains(t, storm, "- app-01:container:&lt;https://evil.example|ok&gt; [prod/critical]")
}

func TestPushoverSendsAlertTextVerbatim(t *testing.T) {
	for name, n := range hostileNotifications() {
		t.Run(name, func(t *testing.T) {
			form := pushoverForm(t, n)
			// Plain text: no html=1, so nothing is markup and nothing is
			// escaped.
			require.NotContains(t, form, "html")
			require.Equal(t, Title(n), form.Get("title"))
			require.Equal(t, pushoverMessage(n), form.Get("message"))
		})
	}
	form := pushoverForm(t, hostileNotifications()["opened"])
	require.Contains(t, form.Get("message"), "exited: "+hostile)
	require.Equal(t, "DOWN: app-01:container:<!here> [prod/critical]", form.Get("title"))
}

func TestWebhookSendsAlertTextExactly(t *testing.T) {
	for name, n := range hostileNotifications() {
		t.Run(name, func(t *testing.T) {
			var raw []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var err error
				raw, err = io.ReadAll(r.Body)
				require.NoError(t, err)
			}))
			defer srv.Close()
			require.NoError(t, build(t, config.Channel{Name: "w", Type: "webhook", URL: srv.URL}).Send(context.Background(), n))

			// The raw body carries no live markup ...
			require.NotContains(t, string(raw), "<", string(raw))
			require.NotContains(t, string(raw), ">")
			require.NotContains(t, string(raw), "&")
			// ... and decodes to exactly what was sent.
			var got Notification
			require.NoError(t, json.Unmarshal(raw, &got))
			require.Equal(t, n.Check, got.Check)
			require.Equal(t, n.Message, got.Message)
			require.Equal(t, n.Link, got.Link)
			if n.Group != nil {
				require.Equal(t, n.Group.Value, got.Group.Value)
				require.Equal(t, n.Group.Display, got.Group.Display)
				require.Equal(t, n.Group.Members[0].Check, got.Group.Members[0].Check)
			}
			if len(n.Steps) > 0 {
				require.Equal(t, n.Steps[0].Body, got.Steps[0].Body)
			}
		})
	}
}
