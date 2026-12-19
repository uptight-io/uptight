package alert

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"

	"uptight.io/uptight/internal/config"
)

type webhookSender struct {
	ch     config.Channel
	client *http.Client
}

// Send posts n as JSON. Text fields are data, sent exactly; rendering them
// safely is the receiver's job. json.Marshal also writes "<", ">" and "&"
// as \u003c, \u003e and \u0026, so a receiver that pastes the raw body
// into HTML or a chat message cannot be handed live markup.
func (s *webhookSender) Send(ctx context.Context, n Notification) error {
	b, err := json.Marshal(withLevelLabels(n))
	if err != nil {
		return err
	}
	return postBody(ctx, s.client, s.ch.URL, "application/json", b, s.ch.Headers, "webhook", s.ch.Name)
}

// withLevelLabels returns a copy of n with LevelLabel set to
// LevelLabel(n.Type, n.Level) and, when n.Group is set, a copied Group whose
// copied Members each have LevelLabel for m.Type (falling back to n.Type). n
// and its Group and Members are not modified.
func withLevelLabels(n Notification) Notification {
	n.LevelLabel = LevelLabel(n.Type, n.Level)
	if n.Group != nil {
		g := *n.Group
		g.Members = slices.Clone(g.Members)
		for i := range g.Members {
			typ := g.Members[i].Type
			if typ == "" {
				typ = n.Type
			}
			g.Members[i].LevelLabel = LevelLabel(typ, g.Members[i].Level)
		}
		n.Group = &g
	}
	return n
}
