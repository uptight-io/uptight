package extract_test

import (
	"net/http"
	"testing"

	"github.com/brandonmc21/uptight/internal/check/extract"
	"github.com/stretchr/testify/require"
)

func TestCSSExtractCSRF(t *testing.T) {
	ex, err := extract.Parse("input[name=_csrf] @value")
	require.NoError(t, err)
	v, ok := ex.Extract([]byte(`<form><input name="_csrf" value="tok123"></form>`), nil)
	require.True(t, ok)
	require.Equal(t, "tok123", v)
}

func TestExtractKinds(t *testing.T) {
	h := http.Header{}
	h.Set("X-Token", "hdr-1")
	for _, tc := range []struct {
		name, expr, body, want string
		ok                     bool
	}{
		{"json string", "json:$.token", `{"token":"abc"}`, "abc", true},
		{"json number", "json:$.n", `{"n":42}`, "42", true},
		{"json bool", "json:$.b", `{"b":true}`, "true", true},
		{"json object", "json:$.o", `{"o":{"a":1}}`, `{"a":1}`, true},
		{"json array", "json:$.a", `{"a":[1,2]}`, `[1,2]`, true},
		{"json first match", "json:$.items[*].id", `{"items":[{"id":"x"},{"id":"y"}]}`, "x", true},
		{"json missing", "json:$.nope", `{"a":1}`, "", false},
		{"json not json", "json:$.a", `<html>`, "", false},
		{"regex group", `regex:id=(\d+)`, "a id=77 b id=88", "77", true},
		{"regex no match", `regex:id=(\d+)`, "nothing", "", false},
		{"header", "header:X-Token", "", "hdr-1", true},
		{"header missing", "header:X-Other", "", "", false},
		{"css text", "h1", "<h1>  Hello \n</h1><h1>two</h1>", "Hello", true},
		{"css attr", "a.next @href", `<a class="next" href="/p2">n</a>`, "/p2", true},
		{"css no match", "h2", "<h1>x</h1>", "", false},
		{"css attr missing", "a @href", `<a>x</a>`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ex, err := extract.Parse(tc.expr)
			require.NoError(t, err)
			v, ok := ex.Extract([]byte(tc.body), h)
			require.Equal(t, tc.ok, ok)
			require.Equal(t, tc.want, v)
		})
	}
}

func TestParseErrors(t *testing.T) {
	_, err := extract.Parse("regex:abc")
	require.EqualError(t, err, "regex must have a capture group")
	_, err = extract.Parse("regex:(")
	require.Error(t, err)
	_, err = extract.Parse("json:$.[")
	require.Error(t, err)
	_, err = extract.Parse("header:")
	require.Error(t, err)
	_, err = extract.Parse("input[name=")
	require.Error(t, err)
	_, err = extract.Parse("")
	require.Error(t, err)
}
