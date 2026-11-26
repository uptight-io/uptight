// Package mcpserver is Uptight's read-only MCP server. Every tool is a fixed
// allowlist entry that runs one GET /api/v1 route of the API mux in-process,
// so its output is the API's own output.
package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/config"
)

const (
	Path               = "/mcp"
	ActorPrefix        = "mcp:"
	DefaultLimit       = 50
	MaxLimit           = 500
	MaxResultBytes     = 100 * 1024
	CallTimeout        = 30 * time.Second
	MaxConcurrentCalls = 8
	maxArgLen          = 1024
	actorHeader        = "X-Forwarded-User" // read by server.actor
)

// Kind is the JSON type of a tool argument.
type Kind int

const (
	KindString  Kind = iota // a JSON string
	KindInt                 // a JSON integer, or a string of digits
	KindBool                // true sends "<name>=1"; false or absent sends nothing
	KindStrings             // a JSON array of strings, sent as repeated query keys
)

// Param is one typed argument of a tool. Its Name is the route's query key,
// or its path wildcard when Path is set.
type Param struct {
	Name        string
	Path        bool
	Kind        Kind
	Required    bool
	Enum        []string // KindString: the allowed values, when set
	Description string
	// KindInt with Clamp: an absent or null value, or one below Min, means
	// Default; one above Max means Max. A given value that was changed
	// yields the clamp note. Every clamped param has a Default.
	Clamp             bool
	Default, Min, Max int
}

// Tool is one allowlisted, read-only tool: a GET of Route on the API mux.
type Tool struct {
	Name, Title, Description string
	Route                    string // ServeMux path pattern, e.g. "/api/v1/checks/{name}"
	Params                   []Param
	Narrow                   string // how to narrow a truncated result (after "Narrow the query: ")
	YAML                     bool   // the route answers YAML (export_config)
	Total                    string // response header with the total match count, "" when none
	Paging                   string // with Total: fmt format of the paging note (shown, total, offset, next offset)
}

// Param descriptions shared by several tools.
const (
	descStatus    = "comma-separated statuses: up, warning, down, unknown. critical is a label, not a status: a disk, cpu, memory or io check whose status_label is critical has status down, so use status=down (add type=disk,cpu,memory,io for only those checks)"
	descLimit     = "maximum items to return (default 50, at most 500)"
	descOffset    = "items to skip, for the next page (the note gives it)"
	descBefore    = "RFC 3339 time cursor: next_cursor of the previous page"
	descBeforeID  = "id cursor: next_cursor of the previous page"
	descQ         = "case-insensitive text matched against check name, host and message"
	descCheckName = "exact check name, as in list_checks"
	descType      = "comma-separated check types, such as http,disk"
	descKind      = "config kind: checks, channels, alert-rules, escalations, oncall, services, discovery-rules, tag-rules, maintenance or status-pages"
)

func str(name, desc string) Param { return Param{Name: name, Kind: KindString, Description: desc} }

func enum(name, desc string, values ...string) Param {
	return Param{Name: name, Kind: KindString, Enum: values, Description: desc}
}

func pathStr(name, desc string) Param {
	return Param{Name: name, Path: true, Kind: KindString, Required: true, Description: desc}
}

func integer(name, desc string) Param { return Param{Name: name, Kind: KindInt, Description: desc} }

func boolean(name, desc string) Param { return Param{Name: name, Kind: KindBool, Description: desc} }

func strs(name, desc string) Param { return Param{Name: name, Kind: KindStrings, Description: desc} }

func clamped(name, desc string, def, lo, hi int) Param {
	return Param{Name: name, Kind: KindInt, Clamp: true, Default: def, Min: lo, Max: hi, Description: desc}
}

func limit() Param { return clamped("limit", descLimit, DefaultLimit, 1, MaxLimit) }

func kindSlugs() []string {
	s := make([]string, 0, len(config.UIKinds))
	for _, k := range config.UIKinds {
		s = append(s, k.Slug)
	}
	return s
}

func kindParam() Param {
	p := pathStr("kind", descKind)
	p.Enum = kindSlugs()
	return p
}

// Tools is the fixed allowlist, in this order: the fleet tools, each
// inventory feature's tools, then the operations tools. A feature keeps its
// tools in a slice of its own file (tools_<feature>.go) and adds that slice
// here once, so feature work never edits another feature's tools. The Pro
// edition appends its tools in an init function (tools_pro.go).
var Tools = slices.Concat(
	fleetTools,
	diskTools,
	packageTools,
	containerTools,
	operationsTools,
)

// ToolByName returns the allowlisted tool named name.
func ToolByName(name string) (Tool, bool) {
	for _, t := range Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// InputSchema is t's JSON Schema: {"type":"object","properties":{...},
// "required":[...],"additionalProperties":false}. Strings carry "enum"
// when set and "maxLength":1024. Clamped integers carry "minimum",
// "maximum" and "default" (when Default != 0). KindStrings is
// {"type":"array","items":{"type":"string"}}. Every property has its
// "description". "required" is omitted when empty.
func (t Tool) InputSchema() map[string]any {
	props := map[string]any{}
	var required []string
	for _, p := range t.Params {
		s := map[string]any{"description": p.Description}
		switch p.Kind {
		case KindString:
			s["type"] = "string"
			s["maxLength"] = maxArgLen
			if len(p.Enum) > 0 {
				s["enum"] = p.Enum
			}
		case KindInt:
			s["type"] = "integer"
			if p.Clamp {
				s["minimum"] = p.Min
				s["maximum"] = p.Max
				if p.Default != 0 {
					s["default"] = p.Default
				}
			}
		case KindBool:
			s["type"] = "boolean"
		case KindStrings:
			s["type"] = "array"
			s["items"] = map[string]any{"type": "string"}
		}
		props[p.Name] = s
		if p.Required {
			required = append(required, p.Name)
		}
	}
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

// BuildRequest returns the internal request of a call of t: GET, no body,
// RemoteAddr "mcp", the header X-Forwarded-User: actor and no other header,
// the path from t.Route with each wildcard replaced by url.PathEscape of its
// value, and the query from url.Values.Encode. args is a JSON object, or
// empty/null for none. It errors on an unknown argument, a wrong type, a
// missing required argument, a value outside Enum, a path value that is
// empty, "." or "..", over maxArgLen bytes or holds an ASCII control
// character, a query string value over maxArgLen bytes, or a string array
// whose values total over maxArgLen bytes. The limits are per argument: the
// encoded query string as a whole is not capped, since the route is fixed
// and every value is url.Values-encoded. notes holds one clamp note per
// given value that was changed, in param order.
func BuildRequest(ctx context.Context, t Tool, args json.RawMessage, actor string) (req *http.Request, notes []string, err error) {
	vals, err := decodeArgs(t, args)
	if err != nil {
		return nil, nil, err
	}
	route := t.Route
	query := url.Values{}
	for _, p := range t.Params {
		raw, given := vals[p.Name]
		if !given && p.Required {
			return nil, nil, fmt.Errorf("%s is required", p.Name)
		}
		switch p.Kind {
		case KindString:
			if !given {
				continue
			}
			s, err := decodeString(p, raw)
			if err != nil {
				return nil, nil, err
			}
			if p.Path {
				if err := checkPathValue(p, s); err != nil {
					return nil, nil, err
				}
				route = strings.Replace(route, "{"+p.Name+"}", url.PathEscape(s), 1)
				continue
			}
			if s != "" {
				query.Set(p.Name, s)
			}
		case KindInt:
			if !given {
				if p.Clamp {
					query.Set(p.Name, strconv.Itoa(p.Default))
				}
				continue
			}
			n, err := decodeInt(p, raw)
			if err != nil {
				return nil, nil, err
			}
			if p.Clamp {
				used := n
				switch {
				case n < int64(p.Min):
					used = int64(p.Default)
				case n > int64(p.Max):
					used = int64(p.Max)
				}
				if used != n {
					notes = append(notes, fmt.Sprintf("%s %d is outside %d..%d; %d was used.", p.Name, n, p.Min, p.Max, used))
				}
				n = used
			}
			v := strconv.FormatInt(n, 10)
			if p.Path {
				route = strings.Replace(route, "{"+p.Name+"}", url.PathEscape(v), 1)
				continue
			}
			query.Set(p.Name, v)
		case KindBool:
			if !given {
				continue
			}
			b, err := decodeBool(p, raw)
			if err != nil {
				return nil, nil, err
			}
			if b {
				query.Set(p.Name, "1")
			}
		case KindStrings:
			if !given {
				continue
			}
			ss, err := decodeStrings(p, raw)
			if err != nil {
				return nil, nil, err
			}
			for _, s := range ss {
				query.Add(p.Name, s)
			}
		}
	}
	target := route
	if q := query.Encode(); q != "" {
		target += "?" + q
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, "http://mcp"+target, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid arguments: %w", err)
	}
	req.Body = http.NoBody
	req.RemoteAddr = "mcp"
	req.RequestURI = req.URL.RequestURI()
	req.Header = http.Header{actorHeader: {actor}}
	return req, notes, nil
}

// decodeArgs returns the given arguments by name; null values are absent.
func decodeArgs(t Tool, args json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]json.RawMessage{}, nil
	}
	var m map[string]json.RawMessage
	if trimmed[0] != '{' || json.Unmarshal(trimmed, &m) != nil {
		return nil, errors.New("arguments must be a JSON object")
	}
	known := map[string]bool{}
	for _, p := range t.Params {
		known[p.Name] = true
	}
	for name, v := range m {
		if !known[name] {
			return nil, fmt.Errorf("unknown argument %q", name)
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			delete(m, name)
		}
	}
	return m, nil
}

func decodeString(p Param, raw json.RawMessage) (string, error) {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", fmt.Errorf("%s must be a string", p.Name)
	}
	if !p.Path && len(s) > maxArgLen {
		return "", fmt.Errorf("%s is too long", p.Name)
	}
	if len(p.Enum) > 0 && !(s == "" && !p.Path) {
		ok := false
		for _, e := range p.Enum {
			if s == e {
				ok = true
				break
			}
		}
		if !ok {
			return "", fmt.Errorf("%s must be one of %s", p.Name, strings.Join(p.Enum, ", "))
		}
	}
	return s, nil
}

func checkPathValue(p Param, s string) error {
	if s == "" || s == "." || s == ".." || len(s) > maxArgLen {
		return fmt.Errorf("invalid %s", p.Name)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return fmt.Errorf("invalid %s", p.Name)
		}
	}
	return nil
}

func decodeInt(p Param, raw json.RawMessage) (int64, error) {
	bad := fmt.Errorf("%s must be an integer", p.Name)
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) != nil || !isDigits(s) {
			return 0, bad
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, bad
		}
		return n, nil
	}
	var num json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&num) != nil {
		return 0, bad
	}
	if n, err := num.Int64(); err == nil {
		return n, nil
	}
	f, err := num.Float64()
	if err != nil || f != math.Trunc(f) || f < math.MinInt64 || f >= math.MaxInt64 {
		return 0, bad
	}
	return int64(f), nil
}

// isDigits reports whether s is an optional '-' and one or more ASCII digits.
func isDigits(s string) bool {
	s = strings.TrimPrefix(s, "-")
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func decodeBool(p Param, raw json.RawMessage) (bool, error) {
	switch string(bytes.TrimSpace(raw)) {
	case "true", `"true"`:
		return true, nil
	case "false", `"false"`:
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false", p.Name)
}

func decodeStrings(p Param, raw json.RawMessage) ([]string, error) {
	var ss []string
	if json.Unmarshal(raw, &ss) != nil {
		return nil, fmt.Errorf("%s must be an array of strings", p.Name)
	}
	n := 0
	for _, s := range ss {
		n += len(s)
	}
	if n > maxArgLen {
		return nil, fmt.Errorf("%s is too long", p.Name)
	}
	return ss, nil
}
