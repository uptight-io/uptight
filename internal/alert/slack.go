package alert

import (
	"context"
	"encoding/json"
	"net/http"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

type slackSender struct {
	ch     config.Channel
	client *http.Client
}

func (s *slackSender) Send(ctx context.Context, n Notification) error {
	if n.Event == EventMaintenance {
		// Escaped and posted without mrkdwn: a reason cannot ping anyone,
		// and "*" or "_" in target globs show literally.
		b, err := json.Marshal(map[string]any{"text": ":wrench: " + slackEscape(Body(n)), "mrkdwn": false})
		if err != nil {
			return err
		}
		return postBody(ctx, s.client, s.ch.WebhookURL, "application/json", b, nil, "slack", s.ch.Name)
	}
	emoji := ":red_circle:"
	switch {
	case n.Event == EventDigest:
		emoji = ":clipboard:"
	case n.Event == EventTest:
		emoji = ":large_blue_circle:"
	case n.Event == EventResolved, n.Event == EventStable && n.Level == check.StatusUp:
		emoji = ":large_green_circle:"
	case n.Level == check.StatusWarning:
		emoji = ":large_orange_circle:"
	}
	// Title and Body carry text Uptight does not control (check names
	// from discovered items, messages, response excerpts, later log
	// lines): escaped, they cannot mention @channel or a user, or forge a
	// link. mrkdwn stays on for the bold title, so "*", "_", "~" and
	// backticks in that text may still style it; Slack has no escape for
	// those, and styling cannot ping anyone or hide a link target.
	b, err := json.Marshal(map[string]string{"text": emoji + " *" + slackEscape(Title(n)) + "*\n" + slackEscape(Body(n))})
	if err != nil {
		return err
	}
	return postBody(ctx, s.client, s.ch.WebhookURL, "application/json", b, nil, "slack", s.ch.Name)
}
