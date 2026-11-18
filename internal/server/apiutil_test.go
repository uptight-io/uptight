package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/store"
)

func TestActor(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header *string
		want   string
	}{
		{"trimmed", ptr("  alice "), "alice"},
		{"absent", nil, "api"},
		{"blank", ptr("   "), "api"},
		{"capped", ptr(strings.Repeat("a", 300)), strings.Repeat("a", 256)},
		{"nul removed", ptr("b\x00ob"), "bob"},
		{"del and esc removed", ptr("\x7f\x1bx"), "x"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			if tc.header != nil {
				r.Header["X-Forwarded-User"] = []string{*tc.header}
			}
			require.Equal(t, tc.want, actor(r))
		})
	}
}

func ptr(s string) *string { return &s }

func TestActorAndTriggerContext(t *testing.T) {
	ctx := context.Background()
	require.Equal(t, "poll", actorFrom(ctx))
	require.Equal(t, "poll", triggerFrom(ctx))
	ctx = withTrigger(withActor(ctx, "startup"), "api")
	require.Equal(t, "startup", actorFrom(ctx))
	require.Equal(t, "api", triggerFrom(ctx))
}

func TestParseLimit(t *testing.T) {
	n, err := parseLimit(url.Values{}, 50, 500)
	require.NoError(t, err)
	require.Equal(t, 50, n)
	for _, bad := range []string{"0", "501", "x", "-1"} {
		_, err := parseLimit(url.Values{"limit": {bad}}, 50, 500)
		require.Error(t, err, bad)
	}
	n, err = parseLimit(url.Values{"limit": {"10"}}, 50, 500)
	require.NoError(t, err)
	require.Equal(t, 10, n)
	n, err = parseLimit(url.Values{"limit": {"500"}}, 50, 500)
	require.NoError(t, err)
	require.Equal(t, 500, n)
}

func TestDecodeJSON(t *testing.T) {
	var v struct{ A int }
	w := httptest.NewRecorder()
	require.True(t, decodeJSON(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"A":3}`)), &v))
	require.Equal(t, 3, v.A)

	w = httptest.NewRecorder()
	require.False(t, decodeJSON(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{`)), &v))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.JSONEq(t, `{"error":"malformed request"}`, w.Body.String())

	w = httptest.NewRecorder()
	big := `{"A":1,"B":"` + strings.Repeat("x", maxAdminBody) + `"}`
	require.False(t, decodeJSON(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(big)), &v))
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func TestIsSecretRef(t *testing.T) {
	for _, ok := range []string{"${secret:k}", "${secret:a.b_c-1}"} {
		require.True(t, isSecretRef(ok), ok)
	}
	for _, bad := range []string{"", "k", "${secret:}", "x${secret:k}", "${secret:k}x", "${secret:a b}", "${env:k}"} {
		require.False(t, isSecretRef(bad), bad)
	}
}

func TestWriteAdminErrorMappings(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		body string
	}{
		{store.ErrAgentNotFound, http.StatusNotFound, "agent not found"},
		{store.ErrCheckNotFound, http.StatusNotFound, "check not found"},
		{store.ErrIncidentNotFound, http.StatusNotFound, "incident not found"},
		{store.ErrMuteNotFound, http.StatusNotFound, "mute not found"},
		{fmt.Errorf("wrapped: %w", store.ErrUIObjectNotFound), http.StatusNotFound, "config object not found"},
		{store.ErrUIObjectExists, http.StatusConflict, "config object already exists"},
		{store.ErrVersionConflict, http.StatusConflict, "object changed since you opened it"},
		{store.ErrNoteNotFound, http.StatusNotFound, "note not found"},
		{errors.New("boom"), http.StatusInternalServerError, "internal error"},
	} {
		w := httptest.NewRecorder()
		writeAdminError(w, httptest.NewRequest(http.MethodGet, "/x", nil), tc.err)
		require.Equal(t, tc.code, w.Code, tc.err.Error())
		require.JSONEq(t, fmt.Sprintf(`{"error":%q}`, tc.body), w.Body.String())
	}
}
