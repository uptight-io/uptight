// Package dns implements the DNS record check.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
)

type checker struct {
	host     string
	record   string
	resolver string
	values   []string
	timeout  time.Duration
	dial     check.DialFunc
}

// New returns a DNS checker. A non-empty resolver (ip:port) bypasses the
// system resolver and is reached with dial (nil means a net.Dialer). Without
// a resolver the system resolver is used and dial is not.
func New(host, record, resolver string, values []string, timeout time.Duration, dial check.DialFunc) check.Checker {
	if dial == nil {
		dial = (&net.Dialer{Timeout: timeout}).DialContext
	}
	return &checker{host, strings.ToUpper(record), resolver, values, timeout, dial}
}

func (c *checker) Run(ctx context.Context) check.Result {
	start := time.Now()
	res := check.Result{At: start}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	r := net.DefaultResolver
	if c.resolver != "" {
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return c.dial(ctx, network, c.resolver)
		}}
	}
	got, err := c.lookup(ctx, r)
	res.Latency = time.Since(start)
	if err != nil || len(got) == 0 {
		res.Status = check.StatusDown
		if err != nil && !isNotFound(err) {
			res.Message = fmt.Sprintf("%s %s: %v", c.record, c.host, err)
		} else {
			res.Message = fmt.Sprintf("%s %s: no records", c.record, c.host)
		}
		return res
	}
	norm := make([]string, len(got))
	have := map[string]bool{}
	for i, g := range got {
		norm[i] = strings.TrimSuffix(g, ".")
		have[norm[i]] = true
	}
	for _, want := range c.values {
		if !have[strings.TrimSuffix(want, ".")] {
			res.Status = check.StatusDown
			res.Message = fmt.Sprintf("%s %s = [%s] (missing %s)", c.record, c.host, strings.Join(norm, ", "), want)
			return res
		}
	}
	res.Status = check.StatusUp
	res.Message = fmt.Sprintf("%s %s = %s", c.record, c.host, norm[0])
	return res
}

// cnameIsSelf reports whether cname names host itself, ignoring case and a
// trailing dot.
func cnameIsSelf(host, cname string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), strings.TrimSuffix(cname, "."))
}

func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func (c *checker) lookup(ctx context.Context, r *net.Resolver) ([]string, error) {
	switch c.record {
	case "A", "AAAA":
		addrs, err := r.LookupIPAddr(ctx, c.host)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, a := range addrs {
			is4 := a.IP.To4() != nil
			if (c.record == "A") == is4 {
				out = append(out, a.IP.String())
			}
		}
		sort.Strings(out)
		return out, nil
	case "CNAME":
		s, err := r.LookupCNAME(ctx, c.host)
		// A host without a CNAME resolves to itself: that is no record.
		if err != nil || s == "" || cnameIsSelf(c.host, s) {
			return nil, err
		}
		return []string{s}, nil
	case "MX":
		mx, err := r.LookupMX(ctx, c.host)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, m := range mx {
			out = append(out, m.Host)
		}
		return out, nil
	case "TXT":
		return r.LookupTXT(ctx, c.host)
	}
	return nil, fmt.Errorf("unsupported record type %q", c.record)
}
