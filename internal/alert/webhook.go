package alert

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/brandonmc21/uptight/internal/config"
)

type webhookSender struct {
	ch     config.Channel
	client *http.Client
}

func (s *webhookSender) Send(ctx context.Context, n Notification) error {
	b, err := json.Marshal(withLevelLabels(n))
	if err != nil {
		return err
	}
	return postBody(ctx, s.client, s.ch.URL, "application/json", b, s.ch.Headers, "webhook", s.ch.Name)
}

// withLevelLabels returns a copy of n with LevelLabel set to
// LevelLabel(n.Type, n.Level) and, when n.Group is set, a copied Group whose
// copied Members each have LevelLabel(n.Type, m.Level). n and its Group and
// Members are not modified.
func withLevelLabels(n Notification) Notification {
	n.LevelLabel = LevelLabel(n.Type, n.Level)
	if n.Group != nil {
		g := *n.Group
		g.Members = slices.Clone(g.Members)
		for i := range g.Members {
			g.Members[i].LevelLabel = LevelLabel(n.Type, g.Members[i].Level)
		}
		n.Group = &g
	}
	return n
}
