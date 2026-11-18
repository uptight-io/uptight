// Package extract parses and evaluates the variable-extraction expressions of
// http-flow steps. It is a leaf package: it imports no uptight package.
package extract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/andybalholm/cascadia"
	"github.com/ohler55/ojg/jp"
	"github.com/ohler55/ojg/oj"
)

// Extractor pulls one string value out of a response.
type Extractor interface {
	Extract(body []byte, h http.Header) (string, bool)
}

// Parse compiles expr: "json:<jsonpath>", "regex:<re>", "header:<Name>", or a
// CSS selector optionally ending in " @<attr>".
func Parse(expr string) (Extractor, error) {
	switch {
	case strings.HasPrefix(expr, "json:"):
		x, err := jp.ParseString(strings.TrimPrefix(expr, "json:"))
		if err != nil {
			return nil, err
		}
		return jsonExtractor{x}, nil
	case strings.HasPrefix(expr, "regex:"):
		re, err := regexp.Compile(strings.TrimPrefix(expr, "regex:"))
		if err != nil {
			return nil, err
		}
		if re.NumSubexp() < 1 {
			return nil, errors.New("regex must have a capture group")
		}
		return regexExtractor{re}, nil
	case strings.HasPrefix(expr, "header:"):
		name := strings.TrimSpace(strings.TrimPrefix(expr, "header:"))
		if name == "" {
			return nil, errors.New("header name is empty")
		}
		return headerExtractor{name}, nil
	}
	sel, attr := strings.TrimSpace(expr), ""
	if i := strings.LastIndex(expr, " @"); i >= 0 {
		sel, attr = strings.TrimSpace(expr[:i]), strings.TrimSpace(expr[i+2:])
		if attr == "" {
			return nil, errors.New("attribute name is empty")
		}
	}
	if sel == "" {
		return nil, errors.New("selector is empty")
	}
	if _, err := cascadia.Compile(sel); err != nil {
		return nil, err
	}
	return cssExtractor{sel, attr}, nil
}

type jsonExtractor struct{ path jp.Expr }

func (e jsonExtractor) Extract(body []byte, _ http.Header) (string, bool) {
	doc, err := oj.Parse(body)
	if err != nil {
		return "", false
	}
	got := e.path.Get(doc)
	if len(got) == 0 {
		return "", false
	}
	switch v := got[0].(type) {
	case map[string]any, []any:
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return string(b), true
	default:
		return fmt.Sprint(v), true
	}
}

type regexExtractor struct{ re *regexp.Regexp }

func (e regexExtractor) Extract(body []byte, _ http.Header) (string, bool) {
	m := e.re.FindSubmatch(body)
	if m == nil {
		return "", false
	}
	return string(m[1]), true
}

type headerExtractor struct{ name string }

func (e headerExtractor) Extract(_ []byte, h http.Header) (string, bool) {
	if v := h.Values(e.name); len(v) > 0 {
		return v[0], true
	}
	return "", false
}

type cssExtractor struct{ sel, attr string }

func (e cssExtractor) Extract(body []byte, _ http.Header) (string, bool) {
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		return "", false
	}
	first := doc.Find(e.sel).First()
	if first.Length() == 0 {
		return "", false
	}
	if e.attr != "" {
		return first.Attr(e.attr)
	}
	return strings.TrimSpace(first.Text()), true
}
