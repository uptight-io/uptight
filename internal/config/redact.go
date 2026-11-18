package config

import (
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/brandonmc21/uptight/internal/secrets"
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
