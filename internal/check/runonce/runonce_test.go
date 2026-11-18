package runonce

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/stretchr/testify/require"
)

type mapResolver map[string]string

func (m mapResolver) Lookup(n string) (string, bool) { v, ok := m[n]; return v, ok }

func TestOnceRunsAndCapsTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(50 * time.Millisecond)
	}))
	defer srv.Close()
	start := time.Now()
	r, err := Once(context.Background(), config.Defaults{}, config.Check{
		Name: "slow", Type: "http", URL: srv.URL,
		Timeout: &config.Duration{Duration: 10 * time.Millisecond},
	}, mapResolver{}, false, nil)
	require.NoError(t, err)
	require.Equal(t, check.StatusDown, r.Status)
	require.Less(t, time.Since(start), time.Second)
	require.False(t, r.At.IsZero())

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	r, err = Once(context.Background(), config.Defaults{}, config.Check{Name: "closed", Type: "tcp", Host: addr}, mapResolver{}, false, nil)
	require.NoError(t, err)
	require.Equal(t, check.StatusDown, r.Status)
}

func TestOnceScrubsSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		fmt.Fprint(w, "bad s3cr3tvalue here")
	}))
	defer srv.Close()
	r, err := Once(context.Background(), config.Defaults{}, config.Check{
		Name: "x", Type: "http", URL: srv.URL + "/?k=${secret:tok}",
	}, mapResolver{"tok": "s3cr3tvalue"}, false, nil)
	require.NoError(t, err)
	require.NotEmpty(t, r.Steps)
	require.NotContains(t, r.Message, "s3cr3tvalue")
	for _, s := range r.Steps {
		require.NotContains(t, s.URL, "s3cr3tvalue")
		require.NotContains(t, s.Body, "s3cr3tvalue")
		require.NotContains(t, s.Message, "s3cr3tvalue")
	}
	require.Contains(t, r.Steps[0].URL, "[redacted]")
	require.Contains(t, r.Steps[0].Body, "[redacted]")
	require.Contains(t, r.Message, "[redacted]")
}

func TestOnceRefusesAgentTypes(t *testing.T) {
	for _, typ := range []string{"pm2", "internal"} {
		_, err := Once(context.Background(), config.Defaults{}, config.Check{Name: "a", Type: typ}, mapResolver{}, false, nil)
		require.ErrorIs(t, err, ErrNotRunnable, typ)
	}
}

func TestOnceScrubsBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		w.WriteHeader(500)
		fmt.Fprintf(w, "user=%s pass=%s raw=%s", u, p, r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	r, err := Once(context.Background(), config.Defaults{}, config.Check{
		Name: "x", Type: "http", URL: srv.URL,
		BasicAuth: &config.BasicAuth{Username: "monitor", Password: new("pw-7788-x")},
	}, mapResolver{}, false, nil)
	require.NoError(t, err)
	require.NotEmpty(t, r.Steps)
	body := r.Steps[0].Body
	require.Contains(t, body, "user=monitor")
	require.Contains(t, body, "[redacted]")
	require.NotContains(t, body, "pw-7788-x")
	require.NotContains(t, body, base64.StdEncoding.EncodeToString([]byte("monitor:pw-7788-x")))
}
