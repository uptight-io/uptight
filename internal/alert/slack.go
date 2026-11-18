package alert

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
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
	case n.Event == EventTest:
		emoji = ":large_blue_circle:"
	case n.Event == EventResolved, n.Event == EventStable && n.Level == check.StatusUp:
		emoji = ":large_green_circle:"
	case n.Level == check.StatusWarning:
		emoji = ":large_orange_circle:"
	}
	b, err := json.Marshal(map[string]string{"text": emoji + " *" + Title(n) + "*\n" + Body(n)})
	if err != nil {
		return err
	}
	return postBody(ctx, s.client, s.ch.WebhookURL, "application/json", b, nil, "slack", s.ch.Name)
}
