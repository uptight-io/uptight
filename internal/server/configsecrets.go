package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

// The config.secrets rule (section 4.3 of the auth plan): an editor must
// not be able to send a ${secret:name} value somewhere it was not already
// going. A config write or a draft test whose object adds a (secret,
// destination) pair that the saved object did not have needs the
// admin-only config.secrets permission. That covers a new reference, an
// existing reference on a changed URL or host, and a new object with any
// reference.

// pushoverURL is where a pushover channel without api_url sends
// (alert.defaultPushoverURL).
const pushoverURL = "https://api.pushover.net/1/messages.json"

// secretPair is one secret and one place its value can be sent to. dest is
// "" for an object with no known destination.
type secretPair struct{ secret, dest string }

// secretPairs returns every (secret, destination) pair of a config object
// value. Every secret referenced anywhere in the object can reach every
// destination of the object. In an email channel, the secrets of from and
// to also reach the recipients.
func secretPairs(v any) map[secretPair]bool {
	out := map[secretPair]bool{}
	add := func(refs, dests []string) {
		if len(dests) == 0 {
			dests = []string{""}
		}
		for _, s := range refs {
			for _, d := range dests {
				out[secretPair{s, d}] = true
			}
		}
	}
	switch o := v.(type) {
	case config.Check:
		add(secretRefs(o), checkDests(o))
	case config.Channel:
		add(secretRefs(o), channelDests(o))
		var refs, rcpts []string
		for _, a := range append([]string{o.From}, o.To...) {
			if a == "" {
				continue
			}
			refs = append(refs, secrets.Refs(a)...)
			rcpts = append(rcpts, "mailto:"+strings.ToLower(strings.TrimSpace(a)))
		}
		add(refs, rcpts)
	case nil:
	default:
		add(secretRefs(v), nil)
	}
	return out
}

// addedSecrets returns the sorted names of the secrets of next that are in
// a pair absent from prev; nil when next adds no pair. prev is the saved
// object's value, nil when there is none.
func addedSecrets(next, prev any) []string {
	old := secretPairs(prev)
	var out []string
	for p := range secretPairs(next) {
		if !old[p] && !slices.Contains(out, p.secret) {
			out = append(out, p.secret)
		}
	}
	slices.Sort(out)
	return out
}

// secretRefs returns the secret names referenced by any string of v, as
// config.Interpolate expands them: every exported string field, slice
// element and map value, whatever its YAML tag (a step's URL has none).
func secretRefs(v any) []string {
	var out []string
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			for _, n := range secrets.Refs(v.String()) {
				if !slices.Contains(out, n) {
					out = append(out, n)
				}
			}
		case reflect.Interface, reflect.Pointer:
			if !v.IsNil() {
				walk(v.Elem())
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				if v.Type().Field(i).IsExported() {
					walk(v.Field(i))
				}
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		case reflect.Map:
			for it := v.MapRange(); it.Next(); {
				walk(it.Value())
			}
		}
	}
	walk(reflect.ValueOf(v))
	slices.Sort(out)
	return out
}

// checkDests are the places a check sends to: its URL, each step URL, its
// host and port, and its DNS resolver.
func checkDests(c config.Check) []string {
	var out []string
	if c.URL != "" {
		out = append(out, urlDest(c.URL))
	}
	for _, st := range c.Steps {
		out = append(out, urlDest(st.URL))
	}
	if c.Host != "" {
		out = append(out, hostDest("host", c.Host, c.Port))
	}
	if c.Resolver != "" {
		out = append(out, "dns:"+strings.ToLower(strings.TrimSpace(c.Resolver)))
	}
	return out
}

// channelDests are the places a channel sends to: its webhook URL, its
// SMTP server, or its pushover API URL.
func channelDests(ch config.Channel) []string {
	var out []string
	for _, u := range []string{ch.WebhookURL, ch.URL} {
		if u != "" {
			out = append(out, urlDest(u))
		}
	}
	if ch.SMTPHost != "" {
		// The port as alert's emailSender picks it.
		port := ch.SMTPPort
		if port == 0 {
			port = 587
			if (ch.TLS != nil && *ch.TLS) || (ch.TLS == nil && ch.SMTPPort == 465) {
				port = 465
			}
		}
		out = append(out, hostDest("smtp", ch.SMTPHost, port))
	}
	if ch.Type == "pushover" {
		u := ch.APIURL
		if u == "" {
			u = pushoverURL
		}
		out = append(out, urlDest(u))
	}
	return out
}

// urlDest is the scheme, host and port of raw. A URL that does not parse
// or has no host (a whole ${secret:name}, a flow variable as host) is its
// own destination, as written: any change to it is a new destination.
func urlDest(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.Scheme == "" {
		return "raw:" + raw
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	host := strings.ToLower(u.Hostname())
	if port == "" {
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// hostDest is a host field (with its port when set) as a destination.
func hostDest(kind, host string, port int) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if port != 0 {
		host = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return kind + ":" + host
}

// savedValue decodes a saved spec of kind k into its one object's value;
// nil when it does not decode (then every pair of the new object is new).
func savedValue(k config.Kind, spec string) any {
	cfg, err := config.DecodeObject(k.DB, []byte(spec))
	if err != nil {
		return nil
	}
	objs := config.Objects(cfg, k.DB)
	if len(objs) != 1 {
		return nil
	}
	return objs[0].Value
}

// allowSecrets applies the config.secrets rule to a write or draft test of
// next over prev (nil when there is no saved object). It returns the
// secrets next adds, and true when the request may go on. Without
// config.secrets it has answered 403 needs_permission and audited
// authz.denied.
func (s *Server) allowSecrets(w http.ResponseWriter, r *http.Request, k config.Kind, name string, next, prev any) ([]string, bool) {
	added := addedSecrets(next, prev)
	if len(added) == 0 {
		return nil, true
	}
	if p, ok := authz.From(r.Context()); ok && p.Allows(authz.ConfigSecrets, authz.Object{Kind: k.DB, Name: name}) {
		return added, true
	}
	s.audit(context.WithoutCancel(r.Context()), r, "authz.denied", k.DB, name, map[string]any{
		"pattern": r.Pattern, "permission": string(authz.ConfigSecrets), "secrets": added})
	writeJSON(w, http.StatusForbidden, map[string]string{
		"error": "forbidden", "needs_permission": string(authz.ConfigSecrets)})
	return nil, false
}

// auditSecretsUsed records config.secrets_used for a write that passed the
// config.secrets rule with new pairs: the secret names, never the values.
func (s *Server) auditSecretsUsed(r *http.Request, k config.Kind, name string, added []string) {
	if len(added) == 0 {
		return
	}
	s.audit(context.WithoutCancel(r.Context()), r, "config.secrets_used", k.DB, name,
		map[string]any{"secrets": added})
}

// savedObject returns the value of the saved object of kind k named name:
// the UI row, else the git item of the live runtime; nil when there is
// neither. On a store error it has answered and returns false.
func (s *Server) savedObject(w http.ResponseWriter, r *http.Request, k config.Kind, name string) (any, bool) {
	row, err := s.st.UIObject(r.Context(), k.DB, name)
	if err == nil {
		return savedValue(k, row.Spec), true
	}
	if !errors.Is(err, store.ErrUIObjectNotFound) {
		writeAdminError(w, r, err)
		return nil, false
	}
	if rt := s.runtime(); rt != nil && rt.GitConfig != nil {
		for _, o := range config.Objects(rt.GitConfig, k.DB) {
			if o.Name == name {
				return o.Value, true
			}
		}
	}
	return nil, true
}
