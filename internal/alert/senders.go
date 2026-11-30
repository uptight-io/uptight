package alert

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"uptight.io/uptight/internal/config"
)

// Sender delivers a Notification to one channel.
type Sender interface {
	Send(ctx context.Context, n Notification) error
}

// BuildSenders builds one Sender per channel, keyed by channel name.
// linkBase is the web UI's public URL ("" when not set), from which a
// sender may link to an incident's page. The HTTP senders never follow
// redirects: Go would retry a redirected POST as a body-less GET and count
// its 2xx as delivered, so a 3xx is a failure.
func BuildSenders(chs []config.Channel, client *http.Client, linkBase string) (map[string]Sender, error) {
	linkBase = strings.TrimRight(linkBase, "/")
	client = noRedirects(client)
	out := make(map[string]Sender, len(chs))
	for _, ch := range chs {
		switch ch.Type {
		case "slack":
			out[ch.Name] = &slackSender{ch: ch, client: client}
		case "webhook":
			out[ch.Name] = &webhookSender{ch: ch, client: client}
		case "pushover":
			out[ch.Name] = &pushoverSender{ch: ch, client: client}
		case "ntfy":
			out[ch.Name] = &ntfySender{ch: ch, client: client, linkBase: linkBase}
		case "email":
			out[ch.Name] = &emailSender{ch: ch}
		default:
			return nil, fmt.Errorf("channel %s: unknown type %q", ch.Name, ch.Type)
		}
	}
	return out, nil
}

// noRedirects returns a copy of client (http.DefaultClient when nil) that
// returns a redirect response instead of following it.
func noRedirects(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

// doHTTP sends req and turns a non-2xx response into
// "<type> <name>: HTTP <code>: <first 200 bytes of body>".
func doHTTP(client *http.Client, req *http.Request, typ, name string) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", typ, name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("%s %s: HTTP %d: %s", typ, name, resp.StatusCode, b)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return nil
}

func postBody(ctx context.Context, client *http.Client, url, contentType string, body []byte, headers map[string]string, typ, name string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s %s: %w", typ, name, err)
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return doHTTP(client, req, typ, name)
}
