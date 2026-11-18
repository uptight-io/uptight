package config

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Duration is a time.Duration that reads and writes YAML as "60s", "5m", "1h30m".
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a string like \"60s\"", n.Line)
	}
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: invalid duration %q", n.Line, n.Value)
	}
	d.Duration = v
	return nil
}

func (d Duration) MarshalYAML() (any, error) { return d.Duration.String(), nil }

// StringList accepts a scalar or a sequence of scalars.
type StringList []string

func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*l = StringList{n.Value}
		return nil
	case yaml.SequenceNode:
		out := make(StringList, 0, len(n.Content))
		for _, c := range n.Content {
			if c.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: expected a string", c.Line)
			}
			out = append(out, c.Value)
		}
		*l = out
		return nil
	}
	return fmt.Errorf("line %d: expected a string or a list of strings", n.Line)
}

// StatusRange is an inclusive range of HTTP status codes.
type StatusRange struct{ Lo, Hi int }

// StatusSet is a set of accepted status codes. An empty set means 2xx.
type StatusSet []StatusRange

func (s *StatusSet) UnmarshalYAML(n *yaml.Node) error {
	var nodes []*yaml.Node
	switch n.Kind {
	case yaml.ScalarNode:
		nodes = []*yaml.Node{n}
	case yaml.SequenceNode:
		nodes = n.Content
	default:
		return fmt.Errorf("line %d: status must be a code, \"2xx\" or a list of them", n.Line)
	}
	out := make(StatusSet, 0, len(nodes))
	for _, c := range nodes {
		if c.Kind != yaml.ScalarNode {
			return fmt.Errorf("line %d: invalid status", c.Line)
		}
		r, err := parseStatus(c.Value)
		if err != nil {
			return fmt.Errorf("line %d: %w", c.Line, err)
		}
		out = append(out, r)
	}
	*s = out
	return nil
}

func parseStatus(v string) (StatusRange, error) {
	if len(v) == 3 && (v[1:] == "xx" || v[1:] == "XX") && v[0] >= '1' && v[0] <= '5' {
		lo := int(v[0]-'0') * 100
		return StatusRange{lo, lo + 99}, nil
	}
	code, err := strconv.Atoi(v)
	if err != nil || code < 100 || code > 599 {
		return StatusRange{}, fmt.Errorf("invalid status %q (want a code like 200 or a class like \"2xx\")", v)
	}
	return StatusRange{code, code}, nil
}

// Contains reports whether code is accepted. An empty set accepts 2xx.
func (s StatusSet) Contains(code int) bool {
	if len(s) == 0 {
		return code >= 200 && code <= 299
	}
	for _, r := range s {
		if code >= r.Lo && code <= r.Hi {
			return true
		}
	}
	return false
}

func (s StatusSet) String() string {
	if len(s) == 0 {
		return "2xx"
	}
	parts := make([]string, len(s))
	for i, r := range s {
		if r.Lo == r.Hi {
			parts[i] = strconv.Itoa(r.Lo)
		} else {
			parts[i] = fmt.Sprintf("%dxx", r.Lo/100)
		}
	}
	return strings.Join(parts, ", ")
}

// Strings renders each range as "200" or "2xx"; nil for an empty set.
func (s StatusSet) Strings() []string {
	if len(s) == 0 {
		return nil
	}
	out := make([]string, len(s))
	for i, r := range s {
		if r.Lo == r.Hi {
			out[i] = strconv.Itoa(r.Lo)
		} else {
			out[i] = fmt.Sprintf("%dxx", r.Lo/100)
		}
	}
	return out
}

// MarshalYAML writes the set as a list such as [200, 2xx].
func (s StatusSet) MarshalYAML() (any, error) { return s.Strings(), nil }

// ParseStatusSet parses values like "200" or "2xx" (same rules as YAML).
func ParseStatusSet(vals []string) (StatusSet, error) {
	if len(vals) == 0 {
		return nil, nil
	}
	out := make(StatusSet, 0, len(vals))
	for _, v := range vals {
		r, err := parseStatus(v)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Timestamp is a time.Time that reads YAML only as an RFC 3339 string and
// writes it in UTC.
type Timestamp struct{ time.Time }

func (t *Timestamp) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		if v, err := time.Parse(time.RFC3339, n.Value); err == nil {
			t.Time = v
			return nil
		}
	}
	return fmt.Errorf("line %d: timestamp must be RFC 3339, like 2026-11-20T02:00:00Z", n.Line)
}

func (t Timestamp) MarshalYAML() (any, error) { return t.UTC().Format(time.RFC3339), nil }
