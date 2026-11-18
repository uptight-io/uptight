package agent

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/secrets"
)

// F15: probes cannot reach link-local addresses (cloud metadata) unless
// allowed.
func TestProbeBlocksLinkLocal(t *testing.T) {
	for _, target := range []string{"http://169.254.169.254/latest/meta-data/", "http://[fe80::1]/", "http://[fd00:ec2::254]/"} {
		c, err := BuildChecker(agentproto.CheckSpec{Kind: "http", Target: target, TimeoutMS: 2000}, &Observer{}, noSecrets(t), ProbeConfig{})
		require.NoError(t, err)
		r := c.Run(context.Background())
		require.Equal(t, check.StatusDown, r.Status, target)
		require.Contains(t, r.Message, "blocked address", target)
	}
	// a tcp probe too
	c, err := BuildChecker(agentproto.CheckSpec{Kind: "tcp", Target: "169.254.169.254:80", TimeoutMS: 2000}, &Observer{}, noSecrets(t), ProbeConfig{})
	require.NoError(t, err)
	r := c.Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "blocked address")

	// a health URL on a process check too
	o := &Observer{}
	o.Update(nil, nil)
	c, err = BuildChecker(agentproto.CheckSpec{Kind: "pm2", Target: "w", HealthURL: "http://169.254.169.254/", TimeoutMS: 2000}, o, noSecrets(t), ProbeConfig{})
	require.NoError(t, err)
	require.Contains(t, c.Run(context.Background()).Message, "blocked address")

	// allow_link_local lifts the block
	c, err = BuildChecker(agentproto.CheckSpec{Kind: "http", Target: "http://169.254.169.254/", TimeoutMS: 300}, &Observer{}, noSecrets(t), ProbeConfig{AllowLinkLocal: true})
	require.NoError(t, err)
	require.NotContains(t, c.Run(context.Background()).Message, "blocked address")
}

// F15: probes.allow_hosts limits which hosts a probe may connect to.
func TestProbeAllowHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	pc := ProbeConfig{AllowHosts: []string{"*.example.com"}}
	r := build4(t, agentproto.CheckSpec{Kind: "http", Target: srv.URL}, nil, pc).Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "not in probes.allow_hosts")
	addr := srv.Listener.Addr().String()
	r = build4(t, agentproto.CheckSpec{Kind: "tcp", Target: addr}, nil, pc).Run(context.Background())
	require.Equal(t, check.StatusDown, r.Status)
	require.Contains(t, r.Message, "not in probes.allow_hosts")
	pc.AllowHosts = append(pc.AllowHosts, "127.0.0.1")
	r = build4(t, agentproto.CheckSpec{Kind: "http", Target: srv.URL}, nil, pc).Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	r = build4(t, agentproto.CheckSpec{Kind: "tcp", Target: addr}, nil, pc).Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
}

// F15: ${secret:x} is expanded only for loopback hosts and probes.secret_hosts.
func TestProbeSecretHosts(t *testing.T) {
	const token = "s3cr3t-token-value"
	var mu sync.Mutex
	var seen []string // every request URL that reached a server
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host+r.URL.String())
		mu.Unlock()
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(file, []byte("k: "+token+"\n"), 0o600))
	res, err := secrets.NewResolver(file)
	require.NoError(t, err)

	// loopback: expanded
	r := build4(t, agentproto.CheckSpec{Kind: "http", Target: srv.URL + "/?key=${secret:k}"}, res, ProbeConfig{}).Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	mu.Lock()
	require.Equal(t, []string{srv.Listener.Addr().String() + "/?key=" + token}, seen)
	seen = nil
	mu.Unlock()

	// another host: every connection is recorded at srv, whatever the name
	recording := ProbeConfig{dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}
	spec := agentproto.CheckSpec{Kind: "http", Target: "http://api.partner.example/?key=${secret:k}"}
	r = build4(t, spec, res, recording).Run(context.Background())
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "secret not allowed for host", r.Message)
	h := build4(t, agentproto.CheckSpec{Kind: "java", Target: "a.jar", HealthURL: "http://api.partner.example/h?key=${secret:k}"}, res, recording).Run(context.Background())
	require.Equal(t, check.StatusUnknown, h.Status)
	require.Equal(t, "secret not allowed for host", h.Message)
	mu.Lock()
	require.Empty(t, seen, "the secret never leaves")
	mu.Unlock()

	// listed in secret_hosts: expanded (positive control for the recorder)
	recording.SecretHosts = []string{"*.partner.example"}
	r = build4(t, spec, res, recording).Run(context.Background())
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	mu.Lock()
	require.Equal(t, []string{"api.partner.example/?key=" + token}, seen)
	mu.Unlock()
}

func build4(t *testing.T, spec agentproto.CheckSpec, res secrets.Resolver, pc ProbeConfig) check.Checker {
	t.Helper()
	if res == nil {
		res = noSecrets(t)
	}
	if spec.TimeoutMS == 0 {
		spec.TimeoutMS = 3000
	}
	o := &Observer{}
	o.Update(nil, nil)
	c, err := BuildChecker(spec, o, res, pc)
	require.NoError(t, err)
	return c
}
