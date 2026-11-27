package alert

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"unicode/utf8"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

const (
	defaultPushoverURL = "https://api.pushover.net/1/messages.json"
	// Pushover's limits, in characters.
	pushoverMaxTitle   = 250
	pushoverMaxMessage = 1024
)

type pushoverSender struct {
	ch     config.Channel
	client *http.Client
}

func (s *pushoverSender) Send(ctx context.Context, n Notification) error {
	prio := 0
	switch {
	case n.Event == EventMaintenance:
		// A deploy notice never pages, whatever the channel's priority.
		prio = -1
	case s.ch.Priority != nil:
		prio = *s.ch.Priority
	case n.Severity == "critical" && n.Level == check.StatusDown && n.Event != EventResolved:
		prio = 1
	}
	// Sent verbatim: without html=1 Pushover shows title and message as
	// plain text (linking bare URLs only), so "<", "&" and Slack-style
	// "<!channel>" read literally, and escaping would show entities.
	form := url.Values{
		"token":    {s.ch.Token},
		"user":     {s.ch.UserKey},
		"title":    {truncateRunes(Title(n), pushoverMaxTitle)},
		"message":  {pushoverMessage(n)},
		"priority": {strconv.Itoa(prio)},
	}
	u := s.ch.APIURL
	if u == "" {
		u = defaultPushoverURL
	}
	return postBody(ctx, s.client, u, "application/x-www-form-urlencoded", []byte(form.Encode()), nil, "pushover", s.ch.Name)
}

// pushoverMessage is Body(n) within Pushover's message limit: when it is too
// long the response excerpt is dropped first (for a group, member lines from
// the end, keeping "+N more" and the link), then the text is truncated.
func pushoverMessage(n Notification) string {
	body := Body(n)
	if utf8.RuneCountInString(body) <= pushoverMaxMessage {
		return body
	}
	if n.Group != nil {
		g := *n.Group
		g.Count = groupCount(&g)
		g.Members = g.Members[:min(len(g.Members), MaxGroupMembers)]
		n.Group = &g
		for len(g.Members) > 0 && utf8.RuneCountInString(body) > pushoverMaxMessage {
			g.Members = g.Members[:len(g.Members)-1]
			body = Body(n)
		}
		return truncateRunes(body, pushoverMaxMessage)
	}
	n.Steps = slices.Clone(n.Steps)
	for i := range n.Steps {
		n.Steps[i].Body = ""
	}
	return truncateRunes(Body(n), pushoverMaxMessage)
}

// truncateRunes returns at most limit runes of s.
func truncateRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	return string([]rune(s)[:limit])
}
