package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brandonmc21/uptight/internal/agentproto"
	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/factory"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
)

// ProbeConfig limits the tcp and http probes central assigns (agent.yaml
// probes).
type ProbeConfig struct {
	// AllowHosts, when set, are the host globs a probe may connect to.
	AllowHosts []string `yaml:"allow_hosts"`
	// AllowLinkLocal lets probes reach 169.254.0.0/16, fe80::/10 and
	// fd00:ec2::254 (cloud metadata). Off by default.
	AllowLinkLocal bool `yaml:"allow_link_local"`
	// SecretHosts are the host globs, besides loopback, a probe may send a
	// ${secret:x} value to.
	SecretHosts []string `yaml:"secret_hosts"`
	// AllowLoopback lets outside checks run from this agent (run_from)
	// reach loopback and this host's own addresses. Off by default: such a
	// probe sends whatever method, headers, body or tcp payload the config
	// holds, which on loopback reaches local services (a Docker API, Redis).
	// Only probe specs read it.
	AllowLoopback bool `yaml:"allow_loopback"`

	// pingPrivileged makes probe pings use raw ICMP (the agent runs as root).
	pingPrivileged bool
	// dial replaces the network dial in tests.
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// resolver and refuseAddr replace the dialer's resolver and the
	// address rules in tests.
	resolver   *net.Resolver
	refuseAddr func(network, address string) error
}

// awsIMDSv6 is the EC2 metadata service's IPv6 address.
var awsIMDSv6 = net.ParseIP("fd00:ec2::254")

func globMatch(globs []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, g := range globs {
		if ok, err := path.Match(strings.ToLower(g), host); err == nil && ok {
			return true
		}
	}
	return false
}

// refuseLinkLocal is a net.Dialer Control that refuses link-local and cloud
// metadata addresses.
func refuseLinkLocal(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip != nil && (ip.IsLinkLocalUnicast() || ip.Equal(awsIMDSv6)) {
		return fmt.Errorf("blocked address %s (link-local; set probes.allow_link_local to allow)", ip)
	}
	return nil
}

// dialContext is the dialer every agent http probe uses.
func (p ProbeConfig) dialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: timeout}
	if !p.AllowLinkLocal {
		d.Control = refuseLinkLocal
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if len(p.AllowHosts) > 0 && !globMatch(p.AllowHosts, host) {
			return nil, fmt.Errorf("probe host %q not in probes.allow_hosts", host)
		}
		if p.dial != nil {
			return p.dial(ctx, network, addr)
		}
		return d.DialContext(ctx, network, addr)
	}
}

// secretAllowed reports whether a probe to host may carry a secret: loopback
// or a probes.secret_hosts match.
func (p ProbeConfig) secretAllowed(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return globMatch(p.SecretHosts, host)
}

// urlHost returns the host of an http URL, or "".
func urlHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// tcpHost returns the host of a host:port target, or "".
func tcpHost(target string) string {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return ""
	}
	return host
}

// tcpGuard returns why a tcp probe to host must not run, or "": the host is
// not in allow_hosts, or it resolves to a link-local address. The tcp
// checker dials by itself, so the address is checked before it runs.
func (p ProbeConfig) tcpGuard(ctx context.Context, host string) string {
	if len(p.AllowHosts) > 0 && !globMatch(p.AllowHosts, host) {
		return fmt.Sprintf("probe host %q not in probes.allow_hosts", host)
	}
	if p.AllowLinkLocal {
		return ""
	}
	ips := []net.IP{net.ParseIP(host)}
	if ips[0] == nil {
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return "" // the tcp check reports the lookup failure itself
		}
		ips = ips[:0]
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
	}
	for _, ip := range ips {
		if err := refuseLinkLocal("tcp", net.JoinHostPort(ip.String(), "0"), nil); err != nil {
			return err.Error()
		}
	}
	return ""
}

// probeKind is the CheckSpec.Kind of an outside check run from this agent.
const probeKind = "probe"

// policyNote records the first probes-policy refusal of one probe run.
type policyNote struct {
	mu  sync.Mutex
	why string
}

func (n *policyNote) get() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.why
}

type policyNoteKey struct{}

// withPolicyNote returns ctx carrying a fresh policyNote.
func withPolicyNote(ctx context.Context) (context.Context, *policyNote) {
	n := &policyNote{}
	return context.WithValue(ctx, policyNoteKey{}, n), n
}

// notePolicy records why in ctx's policyNote, unless one is recorded
// already. It is a no-op without a note.
func notePolicy(ctx context.Context, why string) {
	n, ok := ctx.Value(policyNoteKey{}).(*policyNote)
	if !ok {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.why == "" {
		n.why = why
	}
}

// isLoopbackName reports whether host is localhost or a name under it.
func isLoopbackName(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// probeHostRefusal returns why a probe must not connect to host (a name or
// an IP literal, before any lookup), or "".
func (p ProbeConfig) probeHostRefusal(host string, secret bool) string {
	if len(p.AllowHosts) > 0 && !globMatch(p.AllowHosts, host) {
		return fmt.Sprintf("probe host %q not in probes.allow_hosts", host)
	}
	if !p.AllowLoopback && isLoopbackName(host) {
		return fmt.Sprintf("blocked host %s (loopback; set probes.allow_loopback to allow)", host)
	}
	if secret && !globMatch(p.SecretHosts, host) {
		loop := isLoopbackName(host)
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			loop = true
		}
		if !p.AllowLoopback || !loop {
			return fmt.Sprintf("probe carries a secret; host %q is not loopback or in probes.secret_hosts", host)
		}
	}
	return ""
}

// refuseLoopback refuses loopback, unspecified and this host's own
// addresses (address is ip:port).
func refuseLoopback(address string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	blocked := ip.IsLoopback() || ip.IsUnspecified()
	if !blocked {
		if addrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
					blocked = true
					break
				}
			}
		}
	}
	if blocked {
		return fmt.Errorf("blocked address %s (loopback; set probes.allow_loopback to allow)", ip)
	}
	return nil
}

// probeAddrRefusal checks one resolved address (ip:port) against the
// link-local and loopback rules.
func (p ProbeConfig) probeAddrRefusal(network, address string) error {
	if !p.AllowLinkLocal {
		if err := refuseLinkLocal(network, address, nil); err != nil {
			return err
		}
	}
	if !p.AllowLoopback {
		if err := refuseLoopback(address); err != nil {
			return err
		}
	}
	return nil
}

// probeDial dials for a probe: probes.allow_hosts on the address's host,
// link-local refusal (unless allow_link_local), loopback and own-address
// refusal (unless allow_loopback), and, when secret is true, a
// probes.secret_hosts host only (or loopback when allow_loopback). A refusal
// is returned as an error and noted in ctx's policyNote when it fails the
// dial.
//
// The host rules run before dialing; the address rules run on each resolved
// IP in the dialer's ControlContext, so a DNS answer cannot bypass them. A
// name may resolve to several addresses, and the dialer moves on to the next
// one when an address is refused: an address refusal is noted only when no
// address connects, so a refused address next to a reachable one does not
// turn the target's real status into a policy note.
func (p ProbeConfig) probeDial(timeout time.Duration, secret bool) check.DialFunc {
	refuse := p.refuseAddr
	if refuse == nil {
		refuse = p.probeAddrRefusal
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if why := p.probeHostRefusal(host, secret); why != "" {
			notePolicy(ctx, why)
			return nil, errors.New(why)
		}
		if p.dial != nil {
			return p.dial(ctx, network, addr)
		}
		// Dual-stack attempts run in parallel, hence the mutex.
		var mu sync.Mutex
		var refused error
		d := &net.Dialer{Timeout: timeout, Resolver: p.resolver,
			ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
				err := refuse(network, address)
				if err != nil {
					mu.Lock()
					if refused == nil {
						refused = err
					}
					mu.Unlock()
				}
				return err
			}}
		conn, err := d.DialContext(ctx, network, addr)
		if err != nil {
			mu.Lock()
			why := refused
			mu.Unlock()
			if why != nil {
				notePolicy(ctx, why.Error())
			}
			return nil, err
		}
		return conn, nil
	}
}

// probeGuard is the ping guard: the probeDial rules on the ping host, with
// the link-local and loopback rules applied to every address the host
// resolves to. It returns the first resolved IP, which the factory pings,
// so a second lookup cannot bypass the check. Refusals are noted; a failed
// lookup is returned as is (the factory reports it as down, like central).
func (p ProbeConfig) probeGuard(secret bool) func(ctx context.Context, host string) (string, error) {
	return func(ctx context.Context, host string) (string, error) {
		if why := p.probeHostRefusal(host, secret); why != "" {
			notePolicy(ctx, why)
			return "", errors.New(why)
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return "", err
			}
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return "", &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
		}
		for _, ip := range ips {
			if err := p.probeAddrRefusal("ip", net.JoinHostPort(ip.String(), "0")); err != nil {
				notePolicy(ctx, err.Error())
				return "", err
			}
		}
		return ips[0].String(), nil
	}
}

// buildProbe builds the checker of a probe spec: an outside check central
// runs from this agent, built with the same factory central uses, every
// connection under the probes policy. A policy refusal makes the run
// unknown "probes policy: <why>": the target was not measured.
func buildProbe(spec agentproto.CheckSpec, res secrets.Resolver, pc ProbeConfig) check.Checker {
	if spec.Probe == nil {
		return misconfigured(errors.New("probe spec missing"))
	}
	var c config.Check
	if err := json.Unmarshal(spec.Probe.Check, &c); err != nil {
		return misconfigured(err)
	}
	if !slices.Contains(config.KnownCheckTypes, c.Type) {
		return misconfigured(fmt.Errorf("type %q cannot run as a probe", c.Type))
	}
	names := config.SecretNames(c)
	values := make([]string, 0, len(names))
	for _, n := range names {
		v, ok := res.Lookup(n)
		if !ok {
			msg := "secret " + n + " not set on this agent"
			return checkerFunc(func(context.Context) check.Result { return unknown(msg) })
		}
		values = append(values, v)
	}
	// A policy note names hosts, which may come from an expanded secret.
	sc := secrets.NewScrubber(values)
	secret := len(names) > 0
	timeout := positive(time.Duration(spec.TimeoutMS)*time.Millisecond, defaultCheckTimeout)
	maxRedirects := spec.Probe.MaxRedirects
	if maxRedirects <= 0 {
		maxRedirects = 10
	}
	settings := config.Settings{
		Interval:     centralInterval(spec.IntervalMS, defaultCheckInterval),
		Timeout:      timeout,
		MaxRedirects: maxRedirects,
		CertWarnDays: spec.Probe.CertWarnDays,
	}
	inner, err := factory.BuildWithSecrets(c, settings, res, factory.Options{
		PingPrivileged: pc.pingPrivileged,
		Dial:           pc.probeDial(timeout, secret),
		HostGuard:      pc.probeGuard(secret),
		NoProxy:        true,
	})
	if err != nil {
		return misconfigured(err)
	}
	return checkerFunc(func(ctx context.Context) check.Result {
		ctx, note := withPolicyNote(ctx)
		r := inner.Run(ctx)
		if why := note.get(); why != "" && r.Status != check.StatusUp {
			r.Status = check.StatusUnknown
			r.Message = sc.Scrub("probes policy: " + why)
		}
		return r
	})
}
