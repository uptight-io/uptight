package httpflow

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/stretchr/testify/require"
)

func TestEvalCert(t *testing.T) {
	now := time.Date(2026, 11, 6, 0, 0, 0, 0, time.UTC)
	c := &x509.Certificate{NotAfter: now.Add(9*24*time.Hour + time.Hour)}
	info, st, msg := EvalCert("a.example", c, now, 21)
	require.Equal(t, check.StatusWarning, st)
	require.Equal(t, "certificate for a.example expires in 9 days", msg)
	require.Equal(t, 9, info.DaysLeft)
	require.Equal(t, "a.example", info.Host)
	require.Equal(t, c.NotAfter, info.NotAfter)

	c.NotAfter = now.Add(-49 * time.Hour)
	info, st, msg = EvalCert("a.example", c, now, 21)
	require.Equal(t, check.StatusDown, st)
	require.Equal(t, "certificate for a.example expired 2 days ago", msg)
	require.Equal(t, -3, info.DaysLeft)

	c.NotAfter = now.Add(60 * 24 * time.Hour)
	info, st, msg = EvalCert("a.example", c, now, 21)
	require.Equal(t, check.StatusUp, st)
	require.Empty(t, msg)
	require.Equal(t, 60, info.DaysLeft)
}

func TestFlowCollectsCertsAcrossRedirects(t *testing.T) {
	b := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer b.Close()
	a := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, b.URL+"/final", http.StatusFound)
	}))
	defer a.Close()

	res := run(t, []config.Step{{Method: "GET", URL: a.URL, Expect: config.Expect{Status: status(200)}}},
		Options{InsecureSkipVerify: true})
	require.Equal(t, check.StatusUp, res.Status, res.Message)
	require.Len(t, res.Certs, 2)
	au, _ := url.Parse(a.URL)
	bu, _ := url.Parse(b.URL)
	require.Equal(t, au.Host, res.Certs[0].Host)
	require.Equal(t, bu.Host, res.Certs[1].Host)
	require.NotEqual(t, res.Certs[0].Host, res.Certs[1].Host)
}

func TestFlowExpiringCertWarns(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	// httptest certs expire in 2084, so a huge warning window forces a warning.
	res := run(t, []config.Step{{Method: "GET", URL: srv.URL, Expect: config.Expect{Status: status(200)}}},
		Options{InsecureSkipVerify: true, CertWarnDays: 100000})
	require.Equal(t, check.StatusWarning, res.Status)
	u, _ := url.Parse(srv.URL)
	require.Contains(t, res.Message, "certificate for "+u.Host+" expires in ")
}

func TestFlowDownStepBeatsCertWarning(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	res := run(t, []config.Step{{Method: "GET", URL: srv.URL, Expect: config.Expect{Status: status(200)}}},
		Options{InsecureSkipVerify: true, CertWarnDays: 100000})
	require.Equal(t, check.StatusDown, res.Status)
	require.Contains(t, res.Message, "returned 500")
}
