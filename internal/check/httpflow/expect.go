package httpflow

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ohler55/ojg/jp"
	"github.com/ohler55/ojg/oj"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
)

// response is what a step received, as seen by the assertions.
type response struct {
	label   string
	status  int
	headers http.Header
	body    []byte
	latency time.Duration
}

type zipStats struct {
	files int
	bytes int64
}

// evaluate checks e against resp in the documented order and returns the first
// failure: down for everything except max_ms, which is a warning. On Up with
// zip validation enabled, it returns the formatted zip summary and zip stats.
func evaluate(e config.Expect, resp *response) (check.Status, string, *zipStats) {
	if !e.Status.Contains(resp.status) {
		return check.StatusDown, fmt.Sprintf("%s returned %d (expected %s)", resp.label, resp.status, e.Status.String()), nil
	}
	body := string(resp.body)
	if e.BodyContains != "" && !strings.Contains(body, e.BodyContains) {
		return check.StatusDown, fmt.Sprintf("%s body does not contain %q", resp.label, e.BodyContains), nil
	}
	if e.BodyNotContains != "" && strings.Contains(body, e.BodyNotContains) {
		return check.StatusDown, fmt.Sprintf("%s body contains %q", resp.label, e.BodyNotContains), nil
	}
	if e.BodyRegex != "" {
		re, err := regexp.Compile(e.BodyRegex)
		if err != nil {
			return check.StatusDown, fmt.Sprintf("%s body_regex is invalid: %v", resp.label, err), nil
		}
		if !re.MatchString(body) {
			return check.StatusDown, fmt.Sprintf("%s body does not match /%s/", resp.label, e.BodyRegex), nil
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
			return check.StatusDown, fmt.Sprintf("%s header %s missing", resp.label, n), nil
		}
		if got[0] != e.Headers[n] {
			return check.StatusDown, fmt.Sprintf("%s header %s = %q (expected %q)", resp.label, n, got[0], e.Headers[n]), nil
		}
	}
	if len(e.JSON) > 0 {
		if st, msg := evalJSON(e.JSON, resp); st != check.StatusUp {
			return st, msg, nil
		}
	}
	var z *zipStats
	if e.Zip {
		zs, msg := evalZip(resp.label, resp.body)
		if zs == nil {
			return check.StatusDown, msg, nil
		}
		z = zs
	}
	if e.MaxMS > 0 {
		limit := time.Duration(e.MaxMS) * time.Millisecond
		if resp.latency > limit {
			return check.StatusWarning, fmt.Sprintf("%s took %s (limit %s)", resp.label,
				resp.latency.Round(100*time.Millisecond), limit.Round(100*time.Millisecond)), nil
		}
	}
	if z != nil {
		return check.StatusUp, formatZipSummary(z.files, z.bytes), z
	}
	return check.StatusUp, "", nil
}

// evalZip opens body as a zip archive and checks each entry's local header
// without decompressing entry payloads (avoiding zip-bomb expansion).
func evalZip(label string, body []byte) (*zipStats, string) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, fmt.Sprintf("%s is not a valid zip: %v", label, err)
	}
	files := 0
	for _, f := range zr.File {
		if _, err := f.DataOffset(); err != nil {
			return nil, fmt.Sprintf("%s zip entry %q is invalid: %v", label, cleanZipName(f.Name), err)
		}
		if !f.FileInfo().IsDir() {
			files++
		}
	}
	return &zipStats{files: files, bytes: int64(len(body))}, ""
}

func cleanZipName(name string) string {
	const maxLen = 120
	clean := check.CleanText(name)
	r := []rune(clean)
	if len(r) > maxLen {
		return string(r[:maxLen]) + "..."
	}
	return clean
}

func formatZipSummary(files int, sizeBytes int64) string {
	unit := "files"
	if files == 1 {
		unit = "file"
	}
	return fmt.Sprintf("%d %s, %s", files, unit, formatBytes(sizeBytes))
}

// formatBytes matches web/src/view.js bytes(): "<n> B" below 1024, else one
// decimal in IEC units (KiB, MiB, GiB, TiB, PiB).
func formatBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	units := [...]string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	v := float64(n) / 1024
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %s", v, units[i])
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
