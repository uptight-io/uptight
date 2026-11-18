package httpflow

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/ohler55/ojg/jp"
	"github.com/ohler55/ojg/oj"
)

// response is what a step received, as seen by the assertions.
type response struct {
	label   string
	status  int
	headers http.Header
	body    []byte
	latency time.Duration
}

// evaluate checks e against resp in the documented order and returns the first
// failure: down for everything except max_ms, which is a warning.
func evaluate(e config.Expect, resp *response) (check.Status, string) {
	if !e.Status.Contains(resp.status) {
		return check.StatusDown, fmt.Sprintf("%s returned %d (expected %s)", resp.label, resp.status, e.Status.String())
	}
	body := string(resp.body)
	if e.BodyContains != "" && !strings.Contains(body, e.BodyContains) {
		return check.StatusDown, fmt.Sprintf("%s body does not contain %q", resp.label, e.BodyContains)
	}
	if e.BodyNotContains != "" && strings.Contains(body, e.BodyNotContains) {
		return check.StatusDown, fmt.Sprintf("%s body contains %q", resp.label, e.BodyNotContains)
	}
	if e.BodyRegex != "" {
		re, err := regexp.Compile(e.BodyRegex)
		if err != nil {
			return check.StatusDown, fmt.Sprintf("%s body_regex is invalid: %v", resp.label, err)
		}
		if !re.MatchString(body) {
			return check.StatusDown, fmt.Sprintf("%s body does not match /%s/", resp.label, e.BodyRegex)
		}
	}
	names := make([]string, 0, len(e.Headers))
	for n := range e.Headers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		got := resp.headers.Values(n)
		if len(got) == 0 {
			return check.StatusDown, fmt.Sprintf("%s header %s missing", resp.label, n)
		}
		if got[0] != e.Headers[n] {
			return check.StatusDown, fmt.Sprintf("%s header %s = %q (expected %q)", resp.label, n, got[0], e.Headers[n])
		}
	}
	if len(e.JSON) > 0 {
		if st, msg := evalJSON(e.JSON, resp); st != check.StatusUp {
			return st, msg
		}
	}
	if e.MaxMS > 0 {
		limit := time.Duration(e.MaxMS) * time.Millisecond
		if resp.latency > limit {
			return check.StatusWarning, fmt.Sprintf("%s took %s (limit %s)", resp.label,
				resp.latency.Round(100*time.Millisecond), limit.Round(100*time.Millisecond))
		}
	}
	return check.StatusUp, ""
}

// evalJSON checks every path -> expected pair (sorted by path) against the body.
func evalJSON(want map[string]any, resp *response) (check.Status, string) {
	doc, err := oj.Parse(resp.body)
	if err != nil {
		return check.StatusDown, fmt.Sprintf("%s body is not JSON", resp.label)
	}
	paths := make([]string, 0, len(want))
	for p := range want {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, path := range paths {
		expected := want[path]
		x, err := jp.ParseString(path)
		if err != nil {
			return check.StatusDown, fmt.Sprintf("%s json %s is invalid: %v", resp.label, path, err)
		}
		got := x.Get(doc)
		keyword, _ := expected.(string)
		if len(got) == 0 && keyword != "not empty" {
			return check.StatusDown, fmt.Sprintf("%s json %s missing", resp.label, path)
		}
		if keyword == "exists" {
			continue
		}
		var actual any
		if len(got) > 0 {
			actual = got[0]
		}
		if keyword == "not empty" {
			if len(got) == 0 || isEmptyJSON(actual) {
				return check.StatusDown, fmt.Sprintf("%s json %s is empty (expected not empty)", resp.label, path)
			}
			continue
		}
		if !jsonEqual(actual, expected) {
			return check.StatusDown, fmt.Sprintf("%s json %s = %s (expected %s)", resp.label, path, jsonText(actual), jsonText(expected))
		}
	}
	return check.StatusUp, ""
}

func isEmptyJSON(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, true
	}
	return 0, false
}

// jsonEqual compares scalars; numbers compare as float64.
func jsonEqual(actual, expected any) bool {
	if a, ok := toFloat(actual); ok {
		e, ok := toFloat(expected)
		return ok && a == e
	}
	switch a := actual.(type) {
	case string:
		e, ok := expected.(string)
		return ok && a == e
	case bool:
		e, ok := expected.(bool)
		return ok && a == e
	case nil:
		return expected == nil
	}
	return false
}

func jsonText(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}
