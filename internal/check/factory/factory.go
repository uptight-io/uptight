// Package factory turns a config.Check into a runnable check.Checker.
package factory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/dns"
	"github.com/brandonmc21/uptight/internal/check/httpflow"
	"github.com/brandonmc21/uptight/internal/check/ping"
	"github.com/brandonmc21/uptight/internal/check/tcp"
	"github.com/brandonmc21/uptight/internal/check/tlscert"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
)

// Options carries process-wide settings the checkers need.
type Options struct {
	Scrubber       *secrets.Scrubber
	PingPrivileged bool
	// Dial, when set, opens every connection of tcp, cert, http, http-flow
	// and of dns with an explicit resolver.
	Dial check.DialFunc
	// HostGuard, when set, runs before a ping with the ping host and returns
	// the IP literal to ping (the address it checked, so a second DNS lookup
	// cannot bypass it); an error makes the run unknown
	// "ping <host> not run: <err>" without sending, except a *net.DNSError,
	// which is down "ping <host>: <err>" like an unguarded ping's lookup.
	HostGuard func(ctx context.Context, host string) (addr string, err error)
	// NoProxy makes http and http-flow ignore HTTP(S)_PROXY.
	NoProxy bool
}

// Build returns the checker for c using the effective settings s. The
// certificate warn days come from s.CertWarnDays (config.Effective), never
// from c.Cert, so defaults, by_type and overrides apply. Every latency
// expectation without its own max_ms gets s.MaxMS (config.Check.WithMaxMS).
func Build(c config.Check, s config.Settings, o Options) (check.Checker, error) {
	c = c.WithMaxMS(s.MaxMS)
	switch c.Type {
	case "http", "http-flow":
		return httpflow.New(c.HTTPSteps(), httpflow.Options{
			Timeout:            s.Timeout,
			MaxRedirects:       s.MaxRedirects,
			CertWarnDays:       s.CertWarnDays,
			InsecureSkipVerify: c.InsecureSkipVerify,
			Scrubber:           o.Scrubber,
			DialContext:        o.Dial,
			NoProxy:            o.NoProxy,
		})
	case "tcp":
		return tcp.New(c.Host, c.Port, c.Send, c.ExpectBanner, s.Timeout, c.Expect.MaxMS, o.Dial), nil
	case "ping":
		count := c.Count
		if count <= 0 {
			count = 3
		}
		if o.HostGuard != nil {
			return &guardedPing{host: c.Host, count: count, timeout: s.Timeout, maxMS: c.Expect.MaxMS,
				privileged: o.PingPrivileged, guard: o.HostGuard}, nil
		}
		return ping.New(c.Host, count, s.Timeout, c.Expect.MaxMS, o.PingPrivileged), nil
	case "cert":
		port := c.Port
		if port == 0 {
			port = 443
		}
		return tlscert.New(c.Host, port, c.ServerName, s.Timeout, s.CertWarnDays, o.Dial), nil
	case "dns":
		rec := c.Record
		if rec == "" {
			rec = "A"
		}
		return dns.New(c.Host, rec, c.Resolver, c.Expect.Values, s.Timeout, o.Dial), nil
	}
	return nil, fmt.Errorf("type %q has no checker", c.Type)
}

// guardedPing asks its guard for the address before every ping.
type guardedPing struct {
	host       string
	count      int
	timeout    time.Duration
	maxMS      int
	privileged bool
	guard      func(ctx context.Context, host string) (string, error)
}

func (g *guardedPing) Run(ctx context.Context) check.Result {
	addr, err := g.guard(ctx, g.host)
	if dnsErr := (*net.DNSError)(nil); errors.As(err, &dnsErr) {
		// The name does not resolve: down, as an unguarded ping reports it.
		return check.Result{Status: check.StatusDown, At: time.Now(),
			Message: fmt.Sprintf("ping %s: %v", g.host, err)}
	}
	if err != nil {
		return check.Result{Status: check.StatusUnknown, At: time.Now(),
			Message: fmt.Sprintf("ping %s not run: %v", g.host, err)}
	}
	return ping.NewAddr(g.host, addr, g.count, g.timeout, g.maxMS, g.privileged).Run(ctx)
}

// MissingSecretError names a ${secret:x} the resolver cannot resolve.
type MissingSecretError struct{ Name string }

func (e *MissingSecretError) Error() string { return "secret " + e.Name + " not set" }

// BuildWithSecrets expands every ${secret:x} in c with res (the first
// unresolvable name in sorted order is a *MissingSecretError), then
// builds it like Build with o, whose Scrubber is replaced by one over the
// expanded values plus config.BasicAuthScrubValues. Every Result it
// returns has Message, each step's Message/URL/Body and each cert Host
// scrubbed with that scrubber.
func BuildWithSecrets(c config.Check, s config.Settings, res secrets.Resolver, o Options) (check.Checker, error) {
	for _, n := range config.SecretNames(c) {
		if _, ok := res.Lookup(n); !ok {
			return nil, &MissingSecretError{Name: n}
		}
	}
	icfg, values, err := config.Interpolate(&config.Config{Checks: []config.Check{c}}, res)
	if err != nil {
		return nil, err
	}
	sc := secrets.NewScrubber(append(slices.Clone(values), config.BasicAuthScrubValues(icfg.Checks)...))
	o.Scrubber = sc
	chk, err := Build(icfg.Checks[0], s, o)
	if err != nil {
		return nil, err
	}
	return &scrubbed{inner: chk, sc: sc}, nil
}

// scrubbed scrubs every result of its inner checker.
type scrubbed struct {
	inner check.Checker
	sc    *secrets.Scrubber
}

func (s *scrubbed) Run(ctx context.Context) check.Result {
	r := s.inner.Run(ctx)
	r.Message = s.sc.Scrub(r.Message)
	r.Steps = slices.Clone(r.Steps)
	for i := range r.Steps {
		st := &r.Steps[i]
		st.Message, st.URL, st.Body = s.sc.Scrub(st.Message), s.sc.Scrub(st.URL), s.sc.Scrub(st.Body)
	}
	r.Certs = slices.Clone(r.Certs)
	for i := range r.Certs {
		r.Certs[i].Host = s.sc.Scrub(r.Certs[i].Host)
	}
	return r
}
