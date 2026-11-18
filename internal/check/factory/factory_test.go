package factory_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/factory"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
	"github.com/stretchr/testify/require"
)

func TestFactoryBuildsEachType(t *testing.T) {
	s := config.Settings{Timeout: 5 * time.Second, MaxRedirects: 10}
	cases := []config.Check{
		{Name: "a", Type: "http", URL: "http://127.0.0.1/", Method: "GET"},
		{Name: "b", Type: "http-flow", Steps: []config.Step{{URL: "http://127.0.0.1/"}}},
		{Name: "c", Type: "tcp", Host: "127.0.0.1", Port: 80},
		{Name: "d", Type: "ping", Host: "127.0.0.1"},
		{Name: "e", Type: "cert", Host: "example.com"},
		{Name: "f", Type: "dns", Host: "example.com"},
	}
	for _, c := range cases {
		ch, err := factory.Build(c, s, factory.Options{})
		require.NoError(t, err, c.Type)
		require.NotNil(t, ch, c.Type)
	}
	_, err := factory.Build(config.Check{Name: "uptight-config", Type: "internal"}, s, factory.Options{})
	require.EqualError(t, err, `type "internal" has no checker`)
}

// certWarner is what the http, http-flow and cert checkers expose about the
// warn days they evaluate certificates with.
type certWarner interface{ CertWarnDays() int }

func TestFactoryUsesSettingsCertWarnDays(t *testing.T) {
	for _, tc := range []struct {
		c    config.Check
		days int
	}{
		{config.Check{Type: "http", URL: "https://x.example/"}, 9},
		{config.Check{Type: "http-flow", Steps: []config.Step{{Method: "GET", URL: "https://x.example/"}}}, 9},
		{config.Check{Type: "cert", Host: "x.example"}, 12},
		// The check's own cert.warn_days reaches the checker only through
		// Settings: Build never reads c.Cert.
		{config.Check{Type: "http", URL: "https://x.example/", Cert: &config.CertOpts{WarnDays: new(30)}}, 9},
	} {
		chk, err := factory.Build(tc.c, config.Settings{Timeout: time.Second, CertWarnDays: tc.days}, factory.Options{})
		require.NoError(t, err, tc.c.Type)
		cw, ok := chk.(certWarner)
		require.True(t, ok, tc.c.Type)
		require.Equal(t, tc.days, cw.CertWarnDays(), tc.c.Type)
	}
	chk, err := factory.Build(config.Check{Type: "http", URL: "https://x.example/"}, config.Settings{Timeout: time.Second}, factory.Options{})
	require.NoError(t, err)
	require.Equal(t, config.DefaultCertWarnDays, chk.(certWarner).CertWarnDays(), "zero settings fall back to the default")
}

type dialRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *dialRecorder) dial(_ context.Context, network, addr string) (net.Conn, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, network+" "+addr)
	return nil, errors.New("nope")
}

func (r *dialRecorder) got() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

func TestBuildDialInjected(t *testing.T) {
	s := config.Settings{Timeout: 2 * time.Second, MaxRedirects: 10}
	for _, tc := range []struct {
		name string
		c    config.Check
		want string // exact recorded dial, or a suffix for dns; "" means none
	}{
		{"tcp", config.Check{Type: "tcp", Host: "db.internal", Port: 5432}, "tcp db.internal:5432"},
		{"cert", config.Check{Type: "cert", Host: "h.internal"}, "tcp h.internal:443"},
		{"http", config.Check{Type: "http", URL: "http://web.internal:8080/x"}, "tcp web.internal:8080"},
		{"http-flow", config.Check{Type: "http-flow", Steps: []config.Step{
			{Method: "GET", URL: "http://one.internal/a"},
			{Method: "GET", URL: "http://two.internal/b"},
		}}, "tcp one.internal:80"},
		{"dns resolver", config.Check{Type: "dns", Host: "x.example", Resolver: "10.0.0.2:53"}, "10.0.0.2:53"},
		{"dns system", config.Check{Type: "dns", Host: "localhost"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &dialRecorder{}
			chk, err := factory.Build(tc.c, s, factory.Options{Dial: rec.dial})
			require.NoError(t, err)
			r := chk.Run(t.Context())
			got := rec.got()
			switch {
			case tc.want == "":
				require.Empty(t, got)
			case tc.c.Type == "dns":
				require.NotEmpty(t, got)
				for _, g := range got {
					require.True(t, strings.HasSuffix(g, tc.want), got)
				}
			default:
				require.Equal(t, []string{tc.want}, got)
				require.Equal(t, check.StatusDown, r.Status, r.Message)
			}
		})
	}
}

func TestBuildPingHostGuard(t *testing.T) {
	s := config.Settings{Timeout: time.Second}
	var saw string
	guard := func(_ context.Context, host string) (string, error) {
		saw = host
		return "", errors.New("blocked")
	}
	chk, err := factory.Build(config.Check{Type: "ping", Host: "127.0.0.1"}, s, factory.Options{HostGuard: guard})
	require.NoError(t, err)
	r := chk.Run(t.Context())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "ping 127.0.0.1 not run: blocked", r.Message)
	require.Equal(t, "127.0.0.1", saw)

	chk, err = factory.Build(config.Check{Type: "ping", Host: "127.0.0.1"}, s, factory.Options{})
	require.NoError(t, err)
	require.NotNil(t, chk)
}

// A guard whose lookup fails reports down, as central's own ping does for a
// name that does not resolve: the target is gone, not unmeasured.
func TestBuildPingHostGuardLookupFailureDown(t *testing.T) {
	s := config.Settings{Timeout: time.Second}
	guard := func(_ context.Context, host string) (string, error) {
		return "", &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	chk, err := factory.Build(config.Check{Type: "ping", Host: "gone.internal"}, s, factory.Options{HostGuard: guard})
	require.NoError(t, err)
	r := chk.Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status)
	require.Equal(t, "ping gone.internal: lookup gone.internal: no such host", r.Message)
}

func secretsFile(t *testing.T, body string) secrets.Resolver {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	res, err := secrets.NewResolver(p)
	require.NoError(t, err)
	return res
}

func secretCheck(url string) config.Check {
	return config.Check{
		Name: "c", Type: "http", URL: url,
		Headers:   map[string]string{"X-Token": "${secret:tok}"},
		BasicAuth: &config.BasicAuth{Username: "u", Password: new("${secret:pw}")},
		RunFrom:   &config.RunFrom{Agents: config.Selector{Host: config.StringList{"a*"}}},
	}
}

func TestBuildWithSecretsExpands(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if r.Header.Get("X-Token") != "s3cret" || !ok || u != "u" || p != "pw1" {
			w.WriteHeader(401)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	res := secretsFile(t, "tok: s3cret\npw: pw1\n")
	chk, err := factory.BuildWithSecrets(secretCheck(srv.URL), config.Settings{Timeout: 2 * time.Second}, res, factory.Options{})
	require.NoError(t, err)
	r := chk.Run(t.Context())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
}

func TestBuildWithSecretsScrubs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("token=" + r.Header.Get("X-Token")))
	}))
	defer srv.Close()
	res := secretsFile(t, "tok: s3cret\npw: pw1\n")
	chk, err := factory.BuildWithSecrets(secretCheck(srv.URL+"/?t=${secret:tok}"), config.Settings{Timeout: 2 * time.Second}, res, factory.Options{})
	require.NoError(t, err)
	r := chk.Run(t.Context())
	require.Equal(t, check.StatusDown, r.Status)
	require.Len(t, r.Steps, 1)
	require.Contains(t, r.Steps[0].Body, "[redacted]")
	require.NotContains(t, r.Steps[0].Body, "s3cret")
	require.NotContains(t, r.Steps[0].URL, "s3cret")
	require.NotContains(t, r.Message, "s3cret")
}

func TestBuildWithSecretsMissing(t *testing.T) {
	res := secretsFile(t, "pw: pw1\n")
	_, err := factory.BuildWithSecrets(secretCheck("http://x/"), config.Settings{Timeout: time.Second}, res, factory.Options{})
	var me *factory.MissingSecretError
	require.ErrorAs(t, err, &me)
	require.Equal(t, "tok", me.Name)
	require.Equal(t, "secret tok not set", me.Error())
}

func TestBuildInheritsMaxMS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	ctx := context.Background()
	s := config.Settings{Timeout: 2 * time.Second, MaxMS: 100}

	ch, err := factory.Build(config.Check{Type: "http", URL: srv.URL + "/"}, s, factory.Options{})
	require.NoError(t, err)
	r := ch.Run(ctx)
	require.Equal(t, check.StatusWarning, r.Status, r.Message)
	require.Contains(t, r.Message, "(limit 100ms)")

	// The check's own expect.max_ms wins.
	ch, err = factory.Build(config.Check{Type: "http", URL: srv.URL + "/", Expect: config.Expect{MaxMS: 2000}}, s,
		factory.Options{})
	require.NoError(t, err)
	r = ch.Run(ctx)
	require.Equal(t, check.StatusUp, r.Status, r.Message)

	// A flow step without its own max_ms inherits; a step's own value wins.
	flow := config.Check{Type: "http-flow", Steps: []config.Step{
		{Method: "GET", URL: srv.URL + "/"},
		{Method: "GET", URL: srv.URL + "/", Expect: config.Expect{MaxMS: 2000}},
	}}
	ch, err = factory.Build(flow, s, factory.Options{})
	require.NoError(t, err)
	r = ch.Run(ctx)
	require.Equal(t, check.StatusWarning, r.Status, r.Message)
	require.Len(t, r.Steps, 2)
	require.Equal(t, check.StatusWarning, r.Steps[0].Status)
	require.Equal(t, check.StatusUp, r.Steps[1].Status)
	require.Equal(t, 0, flow.Steps[0].Expect.MaxMS, "the caller's steps are not modified")

	ch, err = factory.Build(flow, config.Settings{Timeout: 2 * time.Second}, factory.Options{})
	require.NoError(t, err)
	r = ch.Run(ctx)
	require.Equal(t, check.StatusUp, r.Status, r.Message)

	ch, err = factory.BuildWithSecrets(config.Check{Type: "http", URL: srv.URL + "/"}, s, secretsFile(t, "x: y\n"),
		factory.Options{})
	require.NoError(t, err)
	r = ch.Run(ctx)
	require.Equal(t, check.StatusWarning, r.Status, r.Message)
}
