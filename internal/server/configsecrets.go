package server

import (
	"context"
	"errors"
	"fmt"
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
// place, destination) pair that the saved object did not have needs the
// admin-only config.secrets permission. That covers a new reference, an
// existing reference moved to another field or flow step, an existing
// reference on a changed method, URL (path and query included) or host,
// and a new object with any reference.

// pushoverURL is where a pushover channel without api_url sends
// (alert.defaultPushoverURL).
const pushoverURL = "https://api.pushover.net/1/messages.json"

// secretPair is one secret, the place in the object that holds it, and
// one place its value can be sent to. at is the field path (Go field
// names, map keys lower-cased, slice indexes left out); dest is "" for an
// object with no known destination.
//
// A destination is a whole request: method, scheme, host, port, path and
// query. On a shared host (a code-hosting or chat API, a request bin) the
// path, the query and the body decide who can read what is sent, so
// moving a secret to another field, another path or another step of a
// flow is a new pair.
type secretPair struct{ secret, at, dest string }

// secretPairs returns every (secret, place, destination) pair of a config
// object value. A secret in a field of one request (an http check's
// request, or one step of a flow) reaches that request only. A secret in
// any other field can reach every destination of the object. In an email
// channel, the secrets of from and to also reach the recipients.
func secretPairs(v any) map[secretPair]bool {
	out := map[secretPair]bool{}
	add := func(refs []stringRef, dests []string) {
		if len(dests) == 0 {
			dests = []string{""}
		}
		for _, r := range refs {
			for _, d := range dests {
				out[secretPair{r.secret, r.at, d}] = true
			}
		}
	}
	switch o := v.(type) {
	case config.Check:
		all := checkDests(o)
		for _, r := range secretRefs(o) {
			add([]stringRef{r}, checkFieldDests(o, r, all))
		}
	case config.Channel:
		add(secretRefs(o), channelDests(o))
		var refs []stringRef
		var rcpts []string
		for _, a := range append([]string{o.From}, o.To...) {
			if a == "" {
				continue
			}
			for _, n := range secrets.Refs(a) {
				refs = append(refs, stringRef{secret: n, at: "Recipient"})
			}
			rcpts = append(rcpts, "mailto:"+strings.ToLower(strings.TrimSpace(a)))
		}
		add(refs, rcpts)
	case nil:
	default:
		add(secretRefs(v), nil)
	}
	return out
}

// requestFields are the Check and Step fields that belong to the HTTP
// request they are part of.
var requestFields = []string{"URL", "Method", "Headers", "Body", "Form", "JSON", "BasicAuth"}

// checkFieldDests are the destinations the secret reference r of c can
// reach. A reference in steps[i] reaches step i (and, in a field that is
// not part of the request, such as extract, the whole check). A reference
// in the request fields of an http check reaches its request; a
// check-level basic_auth of a flow reaches every step. Any other field
// reaches all of all.
func checkFieldDests(c config.Check, r stringRef, all []string) []string {
	field, _, _ := strings.Cut(r.at, ".")
	if r.step >= 0 && r.step < len(c.Steps) {
		sub := strings.TrimPrefix(r.at, "Steps.")
		sf, _, _ := strings.Cut(sub, ".")
		if slices.Contains(requestFields, sf) {
			st := c.Steps[r.step]
			return []string{requestDest(st.Method, st.URL)}
		}
		return all
	}
	if !slices.Contains(requestFields, field) {
		return all
	}
	switch c.Type {
	case "http":
		st := c.HTTPSteps()[0]
		return []string{requestDest(st.Method, st.URL)}
	case "http-flow":
		if field == "BasicAuth" {
			var out []string
			for _, st := range c.Steps {
				out = append(out, requestDest(st.Method, st.URL))
			}
			return out
		}
	}
	return all
}

// stringRef is one secret referenced at a place of an object. step is the
// index of the flow step the place is in, -1 outside the steps.
type stringRef struct {
	secret, at string
	step       int
}

// secretRefs returns the secret references of every string of v, as
// config.Interpolate expands them: every exported string field, slice
// element and map value, whatever its YAML tag (a step's URL has none).
func secretRefs(v any) []stringRef {
	var out []stringRef
	var walk func(v reflect.Value, at string, step int)
	walk = func(v reflect.Value, at string, step int) {
		switch v.Kind() {
		case reflect.String:
			for _, n := range secrets.Refs(v.String()) {
				r := stringRef{secret: n, at: at, step: step}
				if !slices.Contains(out, r) {
					out = append(out, r)
				}
			}
		case reflect.Interface, reflect.Pointer:
			if !v.IsNil() {
				walk(v.Elem(), at, step)
			}
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				f := v.Type().Field(i)
				if !f.IsExported() {
					continue
				}
				name := f.Name
				if at != "" && !f.Anonymous {
					name = at + "." + f.Name
				} else if f.Anonymous {
					name = at
				}
				walk(v.Field(i), name, step)
			}
		case reflect.Slice, reflect.Array:
			for i := 0; i < v.Len(); i++ {
				s := step
				if at == "Steps" && step < 0 {
					s = i
				}
				walk(v.Index(i), at, s)
			}
		case reflect.Map:
			for it := v.MapRange(); it.Next(); {
				walk(it.Value(), at+"."+strings.ToLower(fmt.Sprint(it.Key().Interface())), step)
			}
		}
	}
	walk(reflect.ValueOf(v), "", -1)
	slices.SortFunc(out, func(a, b stringRef) int {
		return strings.Compare(a.secret+"\x00"+a.at, b.secret+"\x00"+b.at)
	})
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

// checkDests are the places a check sends to: its request (an http
// check), each step's request, its host and port, and its DNS resolver.
func checkDests(c config.Check) []string {
	var out []string
	switch {
	case c.Type == "http" || (c.Type != "http-flow" && c.URL != ""):
		st := c.HTTPSteps()[0]
		out = append(out, requestDest(st.Method, st.URL))
	}
	for _, st := range c.Steps {
		out = append(out, requestDest(st.Method, st.URL))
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
// SMTP server, its pushover API URL, or its ntfy topic.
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
	if ch.Type == "ntfy" {
		out = append(out, ntfyDest(ch))
	}
	return out
}

// ntfyDest is an ntfy channel's destination: its topic's URL on its server
// (config.DefaultNtfyServer when unset). The token and password reach the
// server, and the topic decides who reads what is published, so another
// server or another topic is a new destination.
func ntfyDest(ch config.Channel) string {
	server := ch.Server
	if server == "" {
		server = config.DefaultNtfyServer
	}
	return urlDest(strings.TrimRight(server, "/") + "/" + ch.Topic)
}

// requestDest is an HTTP request as a destination: the method (GET when
// empty) and urlDest of raw.
func requestDest(method, raw string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	return method + " " + urlDest(raw)
}

// urlDest is the scheme, host, port, path and query of raw, with the
// scheme and host lower-cased and the default port of http and https made
// explicit. The fragment, which is never sent, is left out. A URL that
// does not parse or has no host (a whole ${secret:name}, a flow variable
// as host) is its own destination, as written: any change to it is a new
// destination.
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
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	out := scheme + "://" + host + u.EscapedPath()
	if u.RawQuery != "" || u.ForceQuery {
		out += "?" + u.RawQuery
	}
	return out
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
