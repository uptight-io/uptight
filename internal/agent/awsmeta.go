package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const defaultIMDSBase = "http://169.254.169.254"

// IMDSClient returns an HTTP client that never uses a proxy.
func IMDSClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:             nil,
		DialContext:       (&net.Dialer{Timeout: time.Second}).DialContext,
		DisableKeepAlives: true,
	}}
}

// imdsReadTimeout bounds each IMDS request.
const imdsReadTimeout = time.Second

// imdsFacts are the IMDS host facts, read in this order. A non-200 answer or
// an empty value omits the key; a failed request fails the whole lookup. An
// ipv4 fact must parse as an IPv4 address and is stored in its canonical form.
var imdsFacts = []struct {
	key, path string
	ipv4      bool
}{
	{"instance_type", "/latest/meta-data/instance-type", false},
	{"availability_zone", "/latest/meta-data/placement/availability-zone", false},
	{"ec2.local_ipv4", "/latest/meta-data/local-ipv4", true},
	{"ec2.public_ipv4", "/latest/meta-data/public-ipv4", true},
}

// AWSTags reads EC2 IMDSv2 metadata: the instance id, region, instance type,
// availability zone, private and public IPv4 (ec2.local_ipv4, ec2.public_ipv4;
// a private instance has no public address and omits it) and instance tags.
// It returns nil when the host is not on AWS or when any read fails, so a
// caller never stores a partial tag set. Instance tags that are not exposed
// in metadata (403 or 404 on the tag list) are not a failure, and they are
// written after the facts, so an instance tag named local_ipv4 wins over the
// metadata address. Each request has its own 1s budget.
func AWSTags(ctx context.Context, client *http.Client, base string) map[string]string {
	if base == "" {
		base = defaultIMDSBase
	}
	base = strings.TrimRight(base, "/")

	tokenBody, code, ok := imdsRead(ctx, client, http.MethodPut, base+"/latest/api/token",
		"X-aws-ec2-metadata-token-ttl-seconds", "300")
	if !ok || code != http.StatusOK {
		return nil
	}
	token := strings.TrimSpace(tokenBody)
	get := func(path string) (string, int, bool) {
		return imdsRead(ctx, client, http.MethodGet, base+path, "X-aws-ec2-metadata-token", token)
	}

	id, code, ok := get("/latest/meta-data/instance-id")
	if !ok || code != http.StatusOK {
		return nil
	}
	region, code, ok := get("/latest/meta-data/placement/region")
	if !ok || code != http.StatusOK {
		return nil
	}
	out := map[string]string{"cloud": "aws", "instance_id": strings.TrimSpace(id), "region": strings.TrimSpace(region)}
	for _, f := range imdsFacts {
		v, code, ok := get(f.path)
		if !ok {
			return nil
		}
		if code != http.StatusOK {
			continue
		}
		if f.ipv4 {
			v = ipv4Value(v)
		}
		if v = SanitizeTagValue(v); v != "" {
			out[f.key] = v
		}
	}
	keys, code, ok := get("/latest/meta-data/tags/instance")
	switch {
	case !ok:
		return nil
	case code == http.StatusNotFound || code == http.StatusForbidden:
		return out // instance tags are not exposed in metadata
	case code != http.StatusOK:
		return nil
	}
	for _, k := range strings.Split(keys, "\n") {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		v, code, ok := get("/latest/meta-data/tags/instance/" + url.PathEscape(k))
		if !ok || code != http.StatusOK {
			return nil
		}
		out["ec2."+strings.ToLower(k)] = strings.TrimSpace(v)
	}
	return out
}

// ipv4Value returns s, trimmed, in canonical IPv4 form, or "" when it is not
// exactly one IPv4 address.
func ipv4Value(s string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !addr.Is4() {
		return ""
	}
	return addr.String()
}

// imdsRead makes one IMDS request with its own timeout and returns the body
// and status; ok is false when the request itself failed.
func imdsRead(ctx context.Context, client *http.Client, method, url, header, value string) (string, int, bool) {
	ctx, cancel := context.WithTimeout(ctx, imdsReadTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return "", 0, false
	}
	req.Header.Set(header, value)
	return doIMDS(client, req)
}

func doIMDS(client *http.Client, req *http.Request) (string, int, bool) {
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, false
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", 0, false
	}
	return string(b), resp.StatusCode, true
}
