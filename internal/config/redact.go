package config

import (
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"uptight.io/uptight/internal/secrets"
)

// Redacted stands for a hidden value in a view.
const Redacted = "[redacted]"

// shownPassword reports whether a basic_auth password may be shown as is:
// empty, exactly one ${secret:name}, or exactly one flow variable ${name}
// (neither reference holds the password itself).
func shownPassword(p string) bool {
	return p == "" || secrets.IsRef(p) || wholeFlowVarRe.MatchString(p)
}

var wholeFlowVarRe = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*\}$`)

// redactBasicAuth returns a copy of ba with a hidden password Redacted.
func redactBasicAuth(ba *BasicAuth) *BasicAuth {
	if ba == nil {
		return nil
	}
	out := *ba
	if ba.Password != nil {
		p := *ba.Password
		if !shownPassword(p) {
			p = Redacted
		}
		out.Password = &p
	}
	return &out
}

// RedactCheck returns a copy of c whose basic_auth passwords (check level
// and every step) are Redacted, unless empty, exactly one ${secret:name}
// or exactly one flow variable. c, its Steps and its BasicAuth values are
// not modified.
func RedactCheck(c Check) Check {
	c.BasicAuth = redactBasicAuth(c.BasicAuth)
	if c.Steps != nil {
		steps := slices.Clone(c.Steps)
		for i := range steps {
			steps[i].BasicAuth = redactBasicAuth(steps[i].BasicAuth)
		}
		c.Steps = steps
	}
	return c
}

// urlTarget is the scheme, host name and port of a URL.
type urlTarget struct{ scheme, host, port string }

// targetOf parses raw (as written, ${…} included). ok is false when it does
// not parse or has no host.
func targetOf(raw string) (urlTarget, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return urlTarget{}, false
	}
	return urlTarget{strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()}, true
}

// checkTargets is the set of targets a check-level basic_auth goes to: the
// URL of an http check, the URLs of every step of an http-flow.
func checkTargets(c Check) (map[urlTarget]bool, bool) {
	urls := []string{c.URL}
	if c.Type == "http-flow" {
		urls = urls[:0]
		for _, s := range c.Steps {
			urls = append(urls, s.URL)
		}
	}
	out := map[urlTarget]bool{}
	for _, u := range urls {
		t, ok := targetOf(u)
		if !ok {
			return nil, false
		}
		out[t] = true
	}
	return out, true
}

// keepOne returns next with prev's password when next's is exactly Redacted,
// prev has a password at that place for the same username and sameTarget.
func keepOne(next, prev *BasicAuth, sameTarget func() bool) *BasicAuth {
	if next == nil || next.Password == nil || *next.Password != Redacted {
		return next
	}
	if prev == nil || prev.Password == nil || prev.Username != next.Username || !sameTarget() {
		return next
	}
	p := *prev.Password
	return &BasicAuth{Username: next.Username, Password: &p}
}

// KeepRedactedPasswords returns a copy of next in which every basic_auth
// password that is exactly Redacted is replaced by prev's password at the
// same place (check level, or steps[i] with the same i) when prev has a
// basic_auth there with the same Username and a non-nil Password, and the
// target is the same: for an http check or a step, the URL's scheme,
// Hostname() and Port() (raw text, ${…} as written; an unparsable URL
// never matches); for a flow's check-level basic_auth, the set of
// (scheme, hostname, port) of all step URLs. A changed path or query
// still matches. Other placeholders are left for validation to report.
// next is not modified.
func KeepRedactedPasswords(next, prev Check) Check {
	out := next
	out.BasicAuth = keepOne(next.BasicAuth, prev.BasicAuth, func() bool {
		a, okA := checkTargets(next)
		b, okB := checkTargets(prev)
		return okA && okB && len(a) > 0 && maps.Equal(a, b)
	})
	if next.Steps != nil {
		out.Steps = slices.Clone(next.Steps)
		for i := range out.Steps {
			if i >= len(prev.Steps) {
				break
			}
			ns, ps := next.Steps[i], prev.Steps[i]
			out.Steps[i].BasicAuth = keepOne(ns.BasicAuth, ps.BasicAuth, func() bool {
				a, okA := targetOf(ns.URL)
				b, okB := targetOf(ps.URL)
				return okA && okB && a == b
			})
		}
	}
	return out
}

// passwordLineRe finds a password key in text that is not YAML; the rest of
// the line is its value.
var passwordLineRe = regexp.MustCompile(`(?i)(password\s*:[ \t]*)([^\n]*)`)

// RedactSpecText replaces the value of every password key in spec (block
// or flow style, quoted or not) with '[redacted]' unless it is exactly
// one ${secret:name} (or one flow variable, or empty). For stored specs
// that no longer decode. Text that does not parse as YAML loses the rest
// of each password line. Unchanged text is returned as is.
func RedactSpecText(spec string) string {
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(spec), &root); err != nil {
		return passwordLineRe.ReplaceAllStringFunc(spec, func(m string) string {
			sub := passwordLineRe.FindStringSubmatch(m)
			v := strings.Trim(strings.TrimSpace(sub[2]), `"'`)
			if shownPassword(v) {
				return m
			}
			return sub[1] + "'" + Redacted + "'"
		})
	}
	changed := false
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k, v := n.Content[i], n.Content[i+1]
				if k.Kind == yaml.ScalarNode && k.Value == "password" &&
					(v.Kind != yaml.ScalarNode || !shownPassword(v.Value)) {
					n.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str",
						Style: yaml.SingleQuotedStyle, Value: Redacted, Line: v.Line, Column: v.Column}
					changed = true
					continue
				}
			}
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(&root)
	if !changed {
		return spec
	}
	b, err := yaml.Marshal(&root)
	if err != nil {
		// Should not happen for a tree that parsed; never show the text.
		return Redacted
	}
	return string(b)
}

// refRe matches a ${secret:name} reference or a flow variable ${name}.
var refRe = regexp.MustCompile(`\$\{[^}]*\}`)

// authSchemeRe is what may be left of a header value once its references
// are removed and still be shown: nothing, or an auth scheme word such as
// "Bearer " or "Basic ".
var authSchemeRe = regexp.MustCompile(`^\s*([A-Za-z][A-Za-z0-9_-]*\s+)?$`)

// plainHeaders are request headers whose values are shown as written.
var plainHeaders = []string{"accept", "accept-encoding", "accept-language", "cache-control", "content-type",
	"pragma", "user-agent"}

// hideLiteral returns v, or Redacted when v holds literal text beyond its
// references (and, with scheme, an auth scheme word before them).
func hideLiteral(v string, scheme bool) string {
	rest := refRe.ReplaceAllString(v, "")
	if strings.TrimSpace(rest) == "" || (scheme && refRe.MatchString(v) && authSchemeRe.MatchString(rest)) {
		return v
	}
	return Redacted
}

// hideHeaders returns a copy of h with literal values Redacted, except the
// headers in plainHeaders.
func hideHeaders(h map[string]string) map[string]string {
	if h == nil {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, v := range h {
		if slices.Contains(plainHeaders, strings.ToLower(k)) {
			out[k] = v
		} else {
			out[k] = hideLiteral(v, true)
		}
	}
	return out
}

// hideMap returns a copy of m with literal values Redacted.
func hideMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = hideLiteral(v, false)
	}
	return out
}

// hideJSON returns a copy of v with every literal string Redacted; keys,
// numbers and booleans are kept.
func hideJSON(v any) any {
	switch o := v.(type) {
	case string:
		return hideLiteral(o, false)
	case map[string]any:
		out := make(map[string]any, len(o))
		for k, x := range o {
			out[k] = hideJSON(x)
		}
		return out
	case []any:
		out := make([]any, len(o))
		for i, x := range o {
			out[i] = hideJSON(x)
		}
		return out
	}
	return v
}

// hideURL returns raw with the userinfo password and every literal query
// value Redacted. A URL that does not parse is Redacted unless it holds
// no literal text.
func hideURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return hideLiteral(raw, false)
	}
	if u.User == nil && u.RawQuery == "" {
		return raw
	}
	if u.User != nil {
		if _, ok := u.User.Password(); ok {
			u.User = url.UserPassword(u.User.Username(), Redacted)
		}
	}
	if u.RawQuery != "" {
		parts := strings.Split(u.RawQuery, "&")
		for i, p := range parts {
			if k, v, ok := strings.Cut(p, "="); ok {
				parts[i] = k + "=" + hideLiteral(v, false)
			}
		}
		u.RawQuery = strings.Join(parts, "&")
	}
	out := u.String()
	// String escapes the braces of a reference in the userinfo and
	// path; keep them as written.
	return strings.NewReplacer("%7B", "{", "%7D", "}", "%5B", "[", "%5D", "]").Replace(out)
}

// RedactCheckLiterals returns RedactCheck(c) with every literal value that
// may be a credential Redacted as well: header values (except plain ones
// such as Accept), the body, form values, json strings, URL query values
// and passwords, of the check and of every step, and a tcp send. Values
// that are only references (${secret:name}, flow variables), with an
// optional auth scheme word in a header ("Bearer ${secret:tok}"), are
// kept. It is the view for readers who may not change the config.
func RedactCheckLiterals(c Check) Check {
	c = RedactCheck(c)
	if c.URL != "" {
		c.URL = hideURL(c.URL)
	}
	c.Headers = hideHeaders(c.Headers)
	if c.Body != "" {
		c.Body = hideLiteral(c.Body, false)
	}
	c.Form = hideMap(c.Form)
	c.JSON = hideJSON(c.JSON)
	if c.Send != "" {
		c.Send = hideLiteral(c.Send, false)
	}
	if c.Steps != nil {
		steps := slices.Clone(c.Steps)
		for i := range steps {
			st := &steps[i]
			st.URL = hideURL(st.URL)
			st.Headers = hideHeaders(st.Headers)
			if st.Body != "" {
				st.Body = hideLiteral(st.Body, false)
			}
			st.Form = hideMap(st.Form)
			st.JSON = hideJSON(st.JSON)
		}
		c.Steps = steps
	}
	return c
}
