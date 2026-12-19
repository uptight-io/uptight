package alert

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

const (
	// ntfyMaxMessage is ntfy's default message size limit, in bytes; a
	// longer message would become an attachment or be refused.
	ntfyMaxMessage = 4096
	ntfyMaxTitle   = 250 // characters, as for Pushover
)

// ntfy priorities.
const (
	ntfyLow     = 2
	ntfyDefault = 3
	ntfyHigh    = 4
	ntfyUrgent  = 5
)

type ntfySender struct {
	ch     config.Channel
	client *http.Client
	// linkBase is the web UI's public URL without a trailing slash; "" when
	// unknown. It builds the incident link a tap on the notification opens.
	linkBase string
}

// ntfyMessage is ntfy's JSON publish body.
type ntfyMessage struct {
	Topic    string   `json:"topic"`
	Title    string   `json:"title"`
	Message  string   `json:"message"`
	Priority int      `json:"priority"`
	Tags     []string `json:"tags,omitempty"`
	Click    string   `json:"click,omitempty"`
}

// Send publishes n with ntfy's JSON API (a POST to the server's root URL).
// Title and message are plain text: ntfy renders Markdown only when asked
// to (markdown: true, never sent here), so text from a monitored system
// cannot style the notification or hide a link. A tap opens the incident.
func (s *ntfySender) Send(ctx context.Context, n Notification) error {
	b, err := json.Marshal(ntfyMessage{
		Topic:    s.ch.Topic,
		Title:    truncateRunes(Title(n), ntfyMaxTitle),
		Message:  limitedBody(n, func(t string) bool { return len(t) <= ntfyMaxMessage }, func(t string) string { return truncateBytes(t, ntfyMaxMessage) }),
		Priority: ntfyPriority(s.ch, n),
		Tags:     ntfyTags(n),
		Click:    s.click(n),
	})
	if err != nil {
		return err
	}
	var headers map[string]string
	switch {
	case s.ch.Token != "":
		headers = map[string]string{"Authorization": "Bearer " + s.ch.Token}
	case s.ch.Username != "":
		headers = map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(s.ch.Username+":"+s.ch.Password))}
	}
	server := s.ch.Server
	if server == "" {
		server = config.DefaultNtfyServer
	}
	return postBody(ctx, s.client, strings.TrimRight(server, "/")+"/", "application/json", b, headers, "ntfy", s.ch.Name)
}

// click is the page a tap on the notification opens: the incident's page
// for a notification about one incident, else n's own link (the incidents
// page for a storm, the maintenance tab for a deploy notice).
func (s *ntfySender) click(n Notification) string {
	if s.linkBase != "" && n.IncidentID > 0 && n.Event != EventMaintenance && n.Event != EventTest {
		return s.linkBase + "/incidents/" + strconv.FormatInt(n.IncidentID, 10)
	}
	return n.Link
}

// ntfyPriority maps n to an ntfy priority: a deploy notice is low whatever
// the channel says; else the channel's priority when set; else urgent for
// a critical check down, high for another check down, default for a
// warning or a test, and low once resolved or stable at UP (a check that
// settled DOWN keeps the priority of its level).
func ntfyPriority(ch config.Channel, n Notification) int {
	switch {
	case n.Event == EventMaintenance:
		return ntfyLow
	case ch.Priority != nil:
		return *ch.Priority
	case n.Event == EventTest, n.Event == EventDigest:
		return ntfyDefault
	case n.Event == EventResolved, n.Event == EventStable && n.Level == check.StatusUp:
		return ntfyLow
	case n.Level == check.StatusDown && n.Severity == "critical":
		return ntfyUrgent
	case n.Level == check.StatusDown:
		return ntfyHigh
	}
	return ntfyDefault
}

// ntfyTags are the emoji tags ntfy shows before the title.
func ntfyTags(n Notification) []string {
	switch {
	case n.Event == EventMaintenance:
		return []string{"wrench"}
	case n.Event == EventDigest:
		return []string{"clipboard"}
	case n.Event == EventTest:
		return []string{"bell"}
	case n.Event == EventResolved, n.Event == EventStable && n.Level == check.StatusUp:
		return []string{"white_check_mark"}
	case n.Event == EventFlapping:
		return []string{"repeat"}
	case n.Level == check.StatusWarning:
		return []string{"warning"}
	}
	return []string{"rotating_light"}
}

// truncateBytes returns the longest prefix of s of at most limit bytes that
// does not split a UTF-8 sequence.
func truncateBytes(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit]
}
