package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
)

// probeSpec is the probe spec central sends for c.
func probeSpec(t *testing.T, c config.Check) agentproto.CheckSpec {
	t.Helper()
	if c.Name == "" {
		c.Name = "billing-internal"
	}
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	return agentproto.CheckSpec{Name: c.Name, Kind: probeKind, IntervalMS: 60000, TimeoutMS: 2000,
		Probe: &agentproto.ProbeSpec{Check: raw, MaxRedirects: 10, CertWarnDays: 5}}
}

// secretsRes is a resolver over a temp secrets file holding m.
func secretsRes(t *testing.T, m map[string]string) secrets.Resolver {
	t.Helper()
	var b strings.Builder
	for k, v := range m {
		fmt.Fprintf(&b, "%s: %q\n", k, v)
	}
	file := filepath.Join(t.TempDir(), "secrets.yaml")
	require.NoError(t, os.WriteFile(file, []byte(b.String()), 0o600))
	r, err := secrets.NewResolver(file)
	require.NoError(t, err)
	return r
}

func runProbe(t *testing.T, spec agentproto.CheckSpec, res secrets.Resolver, pc ProbeConfig) check.Result {
	t.Helper()
	if res == nil {
		res = noSecrets(t)
	}
	c, err := BuildChecker(spec, &Observer{}, res, pc)
	require.NoError(t, err)
	return c.Run(context.Background())
}

// routeTo is a pc.dial that sends each named host to its listener address
// and refuses every other host.
func routeTo(routes map[string]string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		to, ok := routes[host]
		if !ok {
			return nil, fmt.Errorf("no route to %s", host)
		}
		return (&net.Dialer{}).DialContext(ctx, network, to)
	}
}

func srvPort(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	require.NoError(t, err)
	return port
}

func TestProbeHTTPRunsFactoryChecker(t *testing.T) {
	var authed atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "u" || p != "pw1" || r.Header.Get("X-Token") != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		authed.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	c := config.Check{Type: "http", URL: srv.URL + "/",
		Expect:    config.Expect{BodyContains: "ok"},
		BasicAuth: &config.BasicAuth{Username: "u", Password: new("${secret:pw}")},
		Headers:   map[string]string{"X-Token": "${secret:tok}"}}
	res := secretsRes(t, map[string]string{"pw": "pw1", "tok": "s3cret"})
	r := runProbe(t, probeSpec(t, c), res, ProbeConfig{AllowLoopback: true})
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	require.EqualValues(t, 1, authed.Load())
}

func TestProbeSecretMissing(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := config.Check{Type: "http", URL: srv.URL + "/", Headers: map[string]string{"X-Token": "${secret:tok}"}}
	r := runProbe(t, probeSpec(t, c), secretsRes(t, map[string]string{"other": "1"}), ProbeConfig{AllowLoopback: true})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "secret tok not set on this agent", r.Message)
	require.Zero(t, hits.Load())
}

func TestProbeSecretHostRefused(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := config.Check{Type: "http", URL: "http://app.internal:" + srvPort(t, srv) + "/",
		Headers: map[string]string{"X-Token": "${secret:tok}"}}
	res := secretsRes(t, map[string]string{"tok": "s3cret"})
	pc := ProbeConfig{dial: routeTo(map[string]string{"app.internal": srv.Listener.Addr().String()})}

	r := runProbe(t, probeSpec(t, c), res, pc)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, `probes policy: probe carries a secret; host "app.internal" is not loopback or in probes.secret_hosts`, r.Message)
	require.Zero(t, hits.Load())

	pc.SecretHosts = []string{"*.internal"}
	r = runProbe(t, probeSpec(t, c), res, pc)
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	require.EqualValues(t, 1, hits.Load())
}

func TestProbeSecretRedirectRefused(t *testing.T) {
	var otherHits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { otherHits.Add(1) }))
	defer other.Close()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://other.internal/", http.StatusFound)
	}))
	defer app.Close()
	c := config.Check{Type: "http", URL: "http://app.internal/", Headers: map[string]string{"X-Token": "${secret:tok}"}}
	pc := ProbeConfig{SecretHosts: []string{"app.internal"}, dial: routeTo(map[string]string{
		"app.internal": app.Listener.Addr().String(), "other.internal": other.Listener.Addr().String()})}
	r := runProbe(t, probeSpec(t, c), secretsRes(t, map[string]string{"tok": "s3cret"}), pc)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, `probes policy: probe carries a secret; host "other.internal" is not loopback or in probes.secret_hosts`, r.Message)
	require.Zero(t, otherHits.Load())
}

func TestProbeRedirectPolicy(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.example/", http.StatusFound)
	}))
	defer app.Close()
	c := config.Check{Type: "http", URL: "http://app.internal/"}
	pc := ProbeConfig{AllowHosts: []string{"app.internal"},
		dial: routeTo(map[string]string{"app.internal": app.Listener.Addr().String(), "evil.example": app.Listener.Addr().String()})}
	r := runProbe(t, probeSpec(t, c), nil, pc)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, `probes policy: probe host "evil.example" not in probes.allow_hosts`, r.Message)
}

func TestProbeFlowStepPolicy(t *testing.T) {
	var evilHits atomic.Int64
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "evil.example" {
			evilHits.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"host":"evil.example"}`))
	}))
	defer app.Close()
	c := config.Check{Type: "http-flow", Steps: []config.Step{
		{Method: "GET", URL: "http://app.internal/", Extract: map[string]string{"host": "json:$.host"}},
		{Method: "GET", URL: "http://${host}/x"},
	}}
	pc := ProbeConfig{AllowHosts: []string{"app.internal"},
		dial: routeTo(map[string]string{"app.internal": app.Listener.Addr().String(), "evil.example": app.Listener.Addr().String()})}
	r := runProbe(t, probeSpec(t, c), nil, pc)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Contains(t, r.Message, "evil.example")
	require.True(t, strings.HasPrefix(r.Message, "probes policy: "), r.Message)
	require.Len(t, r.Steps, 2, "the steps are kept")
	require.Zero(t, evilHits.Load())
}

func TestProbeLinkLocalRefused(t *testing.T) {
	c := config.Check{Type: "tcp", Host: "169.254.169.254", Port: 80}
	r := runProbe(t, probeSpec(t, c), nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "probes policy: blocked address 169.254.169.254"), r.Message)

	pc := ProbeConfig{AllowLinkLocal: true, dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		_ = b.Close()
		return a, nil
	}}
	r = runProbe(t, probeSpec(t, c), nil, pc)
	require.False(t, strings.HasPrefix(r.Message, "probes policy:"), r.Message)
}

// countingListener accepts connections on 127.0.0.1 and closes them at once.
func countingListener(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var n atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			_ = c.Close()
		}
	}()
	return ln.Addr().String(), &n
}

func loopbackChecks(t *testing.T, addr string) []config.Check {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return []config.Check{
		{Name: "post", Type: "http", Method: "POST", URL: "http://" + addr + "/", Body: "FLUSHALL"},
		{Name: "send", Type: "tcp", Host: host, Port: port, Send: "PING\r\n"},
	}
}

func TestProbeLoopbackRefusedByDefault(t *testing.T) {
	addr, accepted := countingListener(t)
	for _, c := range loopbackChecks(t, addr) {
		r := runProbe(t, probeSpec(t, c), nil, ProbeConfig{})
		require.Equal(t, check.StatusUnknown, r.Status, c.Name)
		require.True(t, strings.HasPrefix(r.Message,
			"probes policy: blocked address 127.0.0.1 (loopback; set probes.allow_loopback to allow)"), r.Message)
	}
	_, port, _ := net.SplitHostPort(addr)
	r := runProbe(t, probeSpec(t, config.Check{Type: "http", URL: "http://localhost:" + port + "/"}), nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "probes policy:"), r.Message)
	// 0.0.0.0 reaches this host too
	p, _ := strconv.Atoi(port)
	r = runProbe(t, probeSpec(t, config.Check{Type: "tcp", Host: "0.0.0.0", Port: p}), nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "probes policy: blocked address 0.0.0.0 (loopback;"), r.Message)
	time.Sleep(100 * time.Millisecond)
	require.Zero(t, accepted.Load())
}

func TestProbeLoopbackAllowed(t *testing.T) {
	addr, accepted := countingListener(t)
	for _, c := range loopbackChecks(t, addr) {
		r := runProbe(t, probeSpec(t, c), nil, ProbeConfig{AllowLoopback: true})
		require.False(t, strings.HasPrefix(r.Message, "probes policy:"), r.Message)
	}
	require.Eventually(t, func() bool { return accepted.Load() == 2 }, 2*time.Second, 10*time.Millisecond)
}

func TestProbeDNSResolverPolicy(t *testing.T) {
	c := config.Check{Type: "dns", Host: "example.com", Resolver: "10.9.9.9:53"}
	r := runProbe(t, probeSpec(t, c), nil, ProbeConfig{AllowHosts: []string{"10.0.0.*"}})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, `probes policy: probe host "10.9.9.9" not in probes.allow_hosts`, r.Message)
}

func TestProbePingGuard(t *testing.T) {
	c := config.Check{Type: "ping", Host: "169.254.169.254", Count: 1}
	r := runProbe(t, probeSpec(t, c), nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "probes policy: blocked address"), r.Message)

	// loopback too, on the address the guard resolved
	r = runProbe(t, probeSpec(t, config.Check{Type: "ping", Host: "localhost", Count: 1}), nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "probes policy:"), r.Message)
}

// A name that does not resolve is the factory's down result, not a policy
// refusal.
func TestProbeGuardLookupFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx, note := withPolicyNote(ctx)
	_, err := ProbeConfig{}.probeGuard(false)(ctx, "nosuch.invalid")
	var dnsErr *net.DNSError
	require.ErrorAs(t, err, &dnsErr)
	require.Empty(t, note.get())
}

func TestProbeMisconfigured(t *testing.T) {
	r := runProbe(t, agentproto.CheckSpec{Name: "x", Kind: probeKind, TimeoutMS: 1000}, nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.Equal(t, "misconfigured: probe spec missing", r.Message)

	r = runProbe(t, probeSpec(t, config.Check{Name: "x", Type: "internal"}), nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, `misconfigured: type "internal" cannot run as a probe`), r.Message)

	spec := probeSpec(t, config.Check{Name: "x", Type: "http", URL: "http://a/"})
	spec.Probe.Check = json.RawMessage(`{"Name":`)
	r = runProbe(t, spec, nil, ProbeConfig{})
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "misconfigured: "), r.Message)
}

func TestProbeCertsCarried(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	c := config.Check{Name: "billing-internal", Type: "http", URL: srv.URL + "/", InsecureSkipVerify: true}
	r := runProbe(t, probeSpec(t, c), nil, ProbeConfig{AllowLoopback: true})
	require.Equal(t, check.StatusUp, r.Status, r.Message)
	require.Len(t, r.Certs, 1)

	captureLogs(t)
	fc := newFakeCentral(t)
	fc.intervalMS = 1000
	spec := probeSpec(t, c)
	spec.IntervalMS = 3600000
	fc.assignment = &agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{spec}}
	fc.runNow = []string{"billing-internal"} // delivered with the assignment
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	fx.cfg.Probes.AllowLoopback = true
	startAgent(t, fx)
	waitResults(t, fc, "billing-internal", 1, 5*time.Second)
	got := fc.results()["billing-internal"][0]
	require.Equal(t, check.StatusUp, got.Status, got.Message)
	require.Len(t, got.Certs, 1)
}

var commandTokens = map[string]bool{"cmd": true, "command": true, "exec": true, "script": true, "argv": true, "shell": true}

// tagTokens splits a field name and its yaml/json tags into lower-case words.
func tagTokens(f reflect.StructField) []string {
	var out []string
	split := func(s string) {
		for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return r == '_' || r == '-' || r == ',' || r == ' '
		}) {
			out = append(out, w)
		}
	}
	// CamelCase field names split into words.
	var word []rune
	for _, r := range f.Name {
		if r >= 'A' && r <= 'Z' && len(word) > 0 {
			out = append(out, strings.ToLower(string(word)))
			word = word[:0]
		}
		word = append(word, r)
	}
	out = append(out, strings.ToLower(string(word)), strings.ToLower(f.Name))
	split(f.Tag.Get("yaml"))
	split(f.Tag.Get("json"))
	return out
}

func TestProbeCheckNoCommandFields(t *testing.T) {
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type, string)
	walk = func(ty reflect.Type, path string) {
		switch ty.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(ty.Elem(), path+"[]")
			return
		case reflect.Map:
			walk(ty.Key(), path+"{key}")
			walk(ty.Elem(), path+"{}")
			return
		case reflect.Struct:
		default:
			return
		}
		if seen[ty] {
			return
		}
		seen[ty] = true
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			for _, tok := range tagTokens(f) {
				require.False(t, commandTokens[tok], "%s.%s carries %q", path, f.Name, tok)
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	walk(reflect.TypeOf(config.Check{}), "Check")
	require.True(t, seen[reflect.TypeOf(config.RunFrom{})], "the walk reaches nested structs")
}

func TestAgentRunNowProbe(t *testing.T) {
	logs := captureLogs(t)
	addr, accepted := countingListener(t)
	host, portStr, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portStr)
	spec := probeSpec(t, config.Check{Name: "billing-internal", Type: "tcp", Host: host, Port: port})
	spec.IntervalMS = 3600000
	fc := newFakeCentral(t)
	fc.intervalMS = 1000
	fc.assignment = &agentproto.Assignment{Version: "v1", Checks: []agentproto.CheckSpec{spec}}
	fx := newFixture(t, fc.srv.URL, fc.caFile)
	fx.cfg.Probes.AllowLoopback = true
	startAgent(t, fx)
	require.Eventually(t, func() bool { return len(fc.received()) >= 2 }, 5*time.Second, 20*time.Millisecond)
	before := len(fc.results()["billing-internal"])

	deliver(fc, "billing-internal")
	waitResults(t, fc, "billing-internal", before+1, 5*time.Second)
	got := fc.results()["billing-internal"][before]
	require.Equal(t, check.StatusUp, got.Status, got.Message)
	require.GreaterOrEqual(t, accepted.Load(), int64(1))
	require.Contains(t, logs.String(), `"checks":["billing-internal"]`)
}

// fakeDNS is a resolver whose every A query answers v4 and every AAAA query
// answers v6, served by a UDP server on loopback.
func fakeDNS(t *testing.T, v4, v6 []net.IP) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			if len(q) < 12 {
				continue
			}
			end := 12
			for end < len(q) && q[end] != 0 {
				end += int(q[end]) + 1
			}
			end += 5 // root label, qtype, qclass
			if end > len(q) {
				continue
			}
			qtype := uint16(q[end-4])<<8 | uint16(q[end-3])
			var ips []net.IP
			switch qtype {
			case 1:
				ips = v4
			case 28:
				ips = v6
			}
			resp := []byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, byte(len(ips)), 0, 0, 0, 0}
			resp = append(resp, q[12:end]...)
			for _, ip := range ips {
				rdata := []byte(ip.To4())
				if qtype == 28 {
					rdata = []byte(ip.To16())
				}
				resp = append(resp, 0xc0, 12, q[end-4], q[end-3], 0, 1, 0, 0, 0, 60, 0, byte(len(rdata)))
				resp = append(resp, rdata...)
			}
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
}

// TestProbeRefusedAddressFallsBack: a name resolving to a refused address
// and a reachable one (round-robin DNS including this host's own address,
// say) reports the reachable target's real status, not a policy note. Only
// a dial that every address fails is a policy refusal.
func TestProbeRefusedAddressFallsBack(t *testing.T) {
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	_, port, _ := net.SplitHostPort(ln6.Addr().String())
	ln4, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		_ = ln6.Close()
		t.Skip("port taken on IPv4 loopback")
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}), ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln4) }()
	go func() { _ = srv.Serve(ln6) }()
	t.Cleanup(func() { _ = srv.Close() })

	res := fakeDNS(t, []net.IP{net.ParseIP("127.0.0.1")}, []net.IP{net.ParseIP("::1")})
	c := config.Check{Type: "http", URL: "http://billing.qa.internal:" + port + "/"}
	tc := config.Check{Type: "tcp", Host: "billing.qa.internal"}
	tc.Port, _ = strconv.Atoi(port)

	// The first address the dialer tries is refused; the other serves 503.
	var mu sync.Mutex
	var refused []string
	pc := ProbeConfig{AllowLoopback: true, resolver: res, refuseAddr: func(_, address string) error {
		mu.Lock()
		defer mu.Unlock()
		if len(refused) == 0 || refused[0] == address {
			refused = append(refused, address)
			return fmt.Errorf("blocked address %s (test)", address)
		}
		return nil
	}}
	r := runProbe(t, probeSpec(t, c), nil, pc)
	require.Equal(t, check.StatusDown, r.Status, r.Message)
	require.NotContains(t, r.Message, "probes policy")
	require.Contains(t, r.Message, "503")
	mu.Lock()
	require.NotEmpty(t, refused, "an address was refused")
	mu.Unlock()

	// Every address refused: unknown, with the policy note.
	pc.refuseAddr = func(_, address string) error { return fmt.Errorf("blocked address %s (test)", address) }
	r = runProbe(t, probeSpec(t, c), nil, pc)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "probes policy: blocked address "), r.Message)
	r = runProbe(t, probeSpec(t, tc), nil, pc)
	require.Equal(t, check.StatusUnknown, r.Status)
	require.True(t, strings.HasPrefix(r.Message, "probes policy: blocked address "), r.Message)
}
