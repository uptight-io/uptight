// Package httpflow runs single- and multi-step HTTP checks.
package httpflow

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/check/extract"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
)

const failBodyMax = 4096

const defaultZipMaxBytes int64 = 32 << 20

// UserAgent is the User-Agent every step sends unless the step sets one.
// Go's default (Go-http-client/1.1) gets a 403 from sites such as
// Wikipedia that refuse unnamed clients.
const UserAgent = "Uptight (+https://uptight.io)"

// Options tunes a Flow. Zero values take the documented defaults.
type Options struct {
	Timeout            time.Duration
	CertWarnDays       int
	InsecureSkipVerify bool
	Scrubber           *secrets.Scrubber
	MaxBody            int64
	ZipMaxBytes        int64
	MaxRedirects       int
	// DialContext, when set, replaces the transport's dialer (the agent uses
	// it to refuse link-local addresses).
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// NoProxy makes the transport ignore HTTP(S)_PROXY from the
	// environment, so DialContext sees the target, not a proxy.
	NoProxy bool
}

// Flow runs its steps in order, sharing cookies and variables within one Run.
type Flow struct {
	steps     []config.Step
	opts      Options
	transport *http.Transport
}

var _ check.Checker = (*Flow)(nil)

// CertWarnDays is the warn days f evaluates certificates with.
func (f *Flow) CertWarnDays() int { return f.opts.CertWarnDays }

var errTooManyRedirects = errors.New("too many redirects")

// New builds a Flow with one transport that is reused by every Run.
func New(steps []config.Step, opts Options) (*Flow, error) {
	if len(steps) == 0 {
		return nil, errors.New("http flow needs at least one step")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.CertWarnDays <= 0 {
		opts.CertWarnDays = config.DefaultCertWarnDays
	}
	if opts.MaxBody <= 0 {
		opts.MaxBody = 1 << 20
	}
	if opts.ZipMaxBytes <= 0 {
		opts.ZipMaxBytes = defaultZipMaxBytes
	}
	if opts.MaxRedirects <= 0 {
		opts.MaxRedirects = 10
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tr.TLSClientConfig.InsecureSkipVerify = opts.InsecureSkipVerify
	tr.DisableKeepAlives = true
	if opts.DialContext != nil {
		tr.DialContext = opts.DialContext
	}
	if opts.NoProxy {
		tr.Proxy = nil
	}
	return &Flow{steps: steps, opts: opts, transport: tr}, nil
}

// Run executes every step once.
func (f *Flow) Run(ctx context.Context) check.Result {
	return f.run(ctx, map[string]string{})
}

func (f *Flow) run(ctx context.Context, vars map[string]string) check.Result {
	jar, _ := cookiejar.New(nil)
	res := check.Result{Status: check.StatusUp, At: time.Now()}
	var worst *check.StepResult
	var lastHTTP int
	var zips []zipStats
	certs := &certSet{}
	for i, st := range f.steps {
		sr, stalled, zipInfo := f.runStep(ctx, jar, vars, certs, i+1, st)
		res.Steps = append(res.Steps, sr)
		res.Latency += sr.Latency
		if sr.Timing != nil {
			if res.Timing == nil {
				res.Timing = &check.HTTPTiming{}
			}
			res.Timing.Add(sr.Timing)
		}
		res.Status = check.Worst(res.Status, sr.Status)
		if sr.HTTPStatus != 0 {
			lastHTTP = sr.HTTPStatus
		}
		if zipInfo != nil {
			zips = append(zips, *zipInfo)
		}
		cur := &res.Steps[len(res.Steps)-1]
		if sr.Status != check.StatusUp && (worst == nil || stalled || check.Worst(worst.Status, sr.Status) != worst.Status) {
			worst = cur
		}
		// A step whose page never finished loading stops the flow too: later
		// steps would act on a half-loaded page.
		if sr.Status == check.StatusDown || stalled {
			break
		}
	}
	var certWorst check.Status
	var certMsg string
	for _, host := range certs.hosts {
		info, st, msg := EvalCert(host, certs.certs[host], time.Now(), f.opts.CertWarnDays)
		info.Host = f.opts.Scrubber.Scrub(info.Host)
		res.Certs = append(res.Certs, info)
		res.Status = check.Worst(res.Status, st)
		if check.Worst(certWorst, st) != certWorst {
			certWorst, certMsg = st, msg
		}
	}
	certWins := certWorst != check.StatusUp && certWorst != check.StatusUnknown &&
		(worst == nil || check.Worst(worst.Status, certWorst) != worst.Status)
	if res.Status == check.StatusUp {
		ms := res.Latency.Milliseconds()
		res.Message = fmt.Sprintf("%d · %dms", lastHTTP, ms)
		if len(f.steps) > 1 {
			res.Message = fmt.Sprintf("%d steps · %s", len(f.steps), res.Message)
		}
		if len(zips) == 1 {
			res.Message += " · " + formatZipSummary(zips[0].files, zips[0].bytes)
		} else if len(zips) > 1 {
			totalFiles, totalBytes := 0, int64(0)
			for _, z := range zips {
				totalFiles += z.files
				totalBytes += z.bytes
			}
			res.Message += fmt.Sprintf(" · %d zips, %s", len(zips), formatZipSummary(totalFiles, totalBytes))
		}
	} else if certWins {
		res.Message = certMsg
	} else if worst != nil {
		res.Message = worst.Message
	}
	res.Message = f.opts.Scrubber.Scrub(res.Message)
	return res
}

// runStep runs step n. stalled reports that the server answered (its status
// line and headers arrived) but the body did not finish within the timeout:
// the site is reachable but slow, so the step is a warning (degraded), not
// down, unless the status itself is unexpected. Body, header, JSON and extract
// checks are not evaluated on a half-loaded page.
func (f *Flow) runStep(ctx context.Context, jar http.CookieJar, vars map[string]string, certs *certSet, n int, st config.Step) (sr check.StepResult, stalled bool, zipInfo *zipStats) {
	scrub := f.opts.Scrubber.Scrub
	rawURL := interpolate(st.URL, vars)
	sr = check.StepResult{Index: n, Name: st.Name, Method: st.Method, URL: scrub(rawURL)}
	label := stepLabel(n, st, rawURL, scrub)
	fail := func(msg string) (check.StepResult, bool, *zipStats) {
		sr.Status, sr.Message = check.StatusDown, scrub(msg)
		return sr, false, nil
	}

	maxRedirects := f.opts.MaxRedirects
	if st.MaxRedirects != nil {
		maxRedirects = *st.MaxRedirects
	}
	follow := st.FollowRedirects == nil || *st.FollowRedirects
	client := &http.Client{
		Transport: f.transport,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.Response != nil && len(via) > 0 {
				certs.add(via[len(via)-1].URL.Host, req.Response.TLS)
			}
			// net/http keeps Authorization for the same hostname on any
			// scheme; basic_auth never goes out in clear text after https.
			if st.BasicAuth != nil && len(via) > 0 && via[0].URL.Scheme == "https" && req.URL.Scheme == "http" {
				req.Header.Del("Authorization")
			}
			if !follow {
				return http.ErrUseLastResponse
			}
			if len(via) > maxRedirects {
				return errTooManyRedirects
			}
			return nil
		},
	}

	reqCtx, cancel := context.WithTimeout(ctx, f.opts.Timeout)
	defer cancel()
	req, err := buildRequest(reqCtx, st, rawURL, vars)
	if err != nil {
		return fail(fmt.Sprintf("%s failed: %v", label, err))
	}
	tracer := &stepTracer{}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), tracer.clientTrace()))

	start := time.Now()
	resp, err := client.Do(req)
	var body []byte
	isZipCap := false
	readBody := false
	if err == nil {
		limit := f.opts.MaxBody
		if st.Expect.Zip && st.Expect.Status.Contains(resp.StatusCode) {
			if resp.ContentLength > f.opts.ZipMaxBytes {
				_ = resp.Body.Close()
				doneAt := time.Now()
				sr.Latency = doneAt.Sub(start)
				sr.HTTPStatus = resp.StatusCode
				sr.Timing = tracer.finish(doneAt, 0, false)
				certs.add(resp.Request.URL.Host, resp.TLS)
				return fail(fmt.Sprintf("%s zip download is %s (limit %s)",
					label, formatBytes(resp.ContentLength), formatBytes(f.opts.ZipMaxBytes)))
			}
			limit = f.opts.ZipMaxBytes + 1
			isZipCap = true
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, limit))
		_ = resp.Body.Close()
		readBody = true
		// A deadline (the step's timeout, or the caller's budget running out
		// first) ended a body that had started: slow, not down. A caller that
		// stopped (Canceled) is not a result, and headers followed by nothing
		// at all are a hang, not a slow page.
		if err != nil && len(body) > 0 && errors.Is(reqCtx.Err(), context.DeadlineExceeded) &&
			!errors.Is(ctx.Err(), context.Canceled) {
			err, stalled = nil, true
		}
	}
	doneAt := time.Now()
	sr.Latency = doneAt.Sub(start)
	sr.Timing = tracer.finish(doneAt, int64(len(body)), readBody && err == nil)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return fail(fmt.Sprintf("%s timed out after %s", label, f.opts.Timeout))
		case errors.Is(err, errTooManyRedirects):
			return fail(fmt.Sprintf("%s stopped after %d redirects", label, maxRedirects))
		}
		return fail(fmt.Sprintf("%s failed: %v", label, err))
	}

	sr.HTTPStatus = resp.StatusCode
	certs.add(resp.Request.URL.Host, resp.TLS)
	if stalled {
		if !st.Expect.Status.Contains(resp.StatusCode) {
			sr.Status, sr.Message = check.StatusDown,
				scrub(fmt.Sprintf("%s returned %d (expected %s)", label, resp.StatusCode, st.Expect.Status.String()))
			return sr, false, nil
		}
		within := f.opts.Timeout
		if ctx.Err() != nil { // the caller's budget ran out before the timeout
			within = sr.Latency.Round(100 * time.Millisecond)
		}
		sr.Status = check.StatusWarning
		sr.Message = scrub(fmt.Sprintf("%s is slow: it answered %d but did not finish loading within %s",
			label, resp.StatusCode, within))
		return sr, true, nil
	}
	if isZipCap && int64(len(body)) > f.opts.ZipMaxBytes {
		sr.Status = check.StatusDown
		sr.Message = scrub(fmt.Sprintf("%s zip download exceeded %s limit", label, formatBytes(f.opts.ZipMaxBytes)))
		sr.Body = stepFailBody(body, scrub)
		return sr, false, nil
	}
	status, msg, zs := evaluate(st.Expect, &response{
		label: label, status: resp.StatusCode, headers: resp.Header, body: body, latency: sr.Latency,
	})
	sr.Status, sr.Message = status, scrub(msg)
	if status != check.StatusDown {
		names := make([]string, 0, len(st.Extract))
		for name := range st.Extract {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			expr := st.Extract[name]
			ex, perr := extract.Parse(expr)
			var val string
			ok := false
			if perr == nil {
				val, ok = ex.Extract(body, resp.Header)
			}
			if !ok {
				status, msg = check.StatusDown, fmt.Sprintf("%s could not extract %s (%s)", label, name, expr)
				sr.Status, sr.Message = status, scrub(msg)
				zs = nil
				break
			}
			vars[name] = val
		}
	}
	if status == check.StatusDown {
		sr.Body = stepFailBody(body, scrub)
		return sr, false, nil
	}
	return sr, false, zs
}

func stepFailBody(body []byte, scrub func(string) string) string {
	if !utf8.Valid(body) || bytes.IndexByte(body, 0) >= 0 {
		return fmt.Sprintf("[binary body, %d bytes]", len(body))
	}
	b := scrub(string(body))
	if len(b) > failBodyMax {
		return b[:failBodyMax]
	}
	return b
}

func buildRequest(ctx context.Context, st config.Step, rawURL string, vars map[string]string) (*http.Request, error) {
	var body io.Reader
	contentType := ""
	switch {
	case st.Form != nil:
		v := url.Values{}
		for k, val := range st.Form {
			v.Set(k, interpolate(val, vars))
		}
		body, contentType = strings.NewReader(v.Encode()), "application/x-www-form-urlencoded"
	case st.JSON != nil:
		b, err := json.Marshal(interpolateAny(st.JSON, vars))
		if err != nil {
			return nil, err
		}
		body, contentType = bytes.NewReader(b), "application/json"
	case st.Body != "":
		body = strings.NewReader(interpolate(st.Body, vars))
	}
	req, err := http.NewRequestWithContext(ctx, st.Method, rawURL, body)
	if err != nil {
		return nil, err
	}
	// Some sites (Wikipedia, some CDNs) refuse Go's default User-Agent with
	// a 403; a configured User-Agent header replaces this one.
	req.Header.Set("User-Agent", UserAgent)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range st.Headers {
		// net/http ignores a Host header and sends req.Host instead, so a
		// configured Host (a virtual host on an IP or another name) goes there.
		if strings.EqualFold(k, "Host") {
			req.Host = interpolate(v, vars)
			continue
		}
		req.Header.Set(k, interpolate(v, vars))
	}
	if ba := st.BasicAuth; ba != nil {
		pass := ""
		if ba.Password != nil {
			pass = *ba.Password
		}
		req.SetBasicAuth(interpolate(ba.Username, vars), interpolate(pass, vars))
	}
	return req, nil
}

// stepLabel is "step <n> (<name>)" or "step <n> <METHOD> <path>[?query]".
func stepLabel(n int, st config.Step, rawURL string, scrub func(string) string) string {
	if st.Name != "" {
		return fmt.Sprintf("step %d (%s)", n, st.Name)
	}
	path := "/"
	if u, err := url.Parse(rawURL); err == nil {
		if u.Path != "" {
			path = u.Path
		}
		if u.RawQuery != "" {
			path += "?" + u.RawQuery
		}
	}
	return fmt.Sprintf("step %d %s %s", n, st.Method, scrub(path))
}

var varRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// interpolate replaces ${name} from vars; unknown names are left as written.
func interpolate(s string, vars map[string]string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	return varRe.ReplaceAllStringFunc(s, func(m string) string {
		if v, ok := vars[m[2:len(m)-1]]; ok {
			return v
		}
		return m
	})
}

// interpolateAny returns a copy of a decoded JSON/YAML value with every string interpolated.
func interpolateAny(v any, vars map[string]string) any {
	switch t := v.(type) {
	case string:
		return interpolate(t, vars)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = interpolateAny(x, vars)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = interpolateAny(x, vars)
		}
		return out
	}
	return v
}
