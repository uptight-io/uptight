package httpflow

import (
	"crypto/tls"
	"net/http/httptrace"
	"sync"
	"time"

	"uptight.io/uptight/internal/check"
)

// stepTracer collects HTTP request phase durations across redirect hops of a
// single step using net/http/httptrace.
type stepTracer struct {
	mu            sync.Mutex
	dnsStart      time.Time
	connectStart  time.Time
	connectActive int
	tlsStart      time.Time
	gotConnAt     time.Time
	waitStart     time.Time
	firstByteAt   time.Time
	dns           time.Duration
	connect       time.Duration
	tls           time.Duration
	wait          time.Duration
}

func (t *stepTracer) clientTrace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		GetConn: func(string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.gotConnAt = time.Time{}
			t.waitStart = time.Time{}
			t.firstByteAt = time.Time{}
		},
		DNSStart: func(httptrace.DNSStartInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.dnsStart = time.Now()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if !t.dnsStart.IsZero() {
				t.dns += time.Since(t.dnsStart)
				t.dnsStart = time.Time{}
			}
		},
		ConnectStart: func(string, string) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.connectActive == 0 {
				t.connectStart = time.Now()
			}
			t.connectActive++
		},
		ConnectDone: func(_, _ string, err error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if t.connectActive > 0 {
				t.connectActive--
			}
			if !t.connectStart.IsZero() && (err == nil || t.connectActive == 0) {
				t.connect += time.Since(t.connectStart)
				t.connectStart = time.Time{}
			}
		},
		TLSHandshakeStart: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.tlsStart = time.Now()
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if !t.tlsStart.IsZero() {
				t.tls += time.Since(t.tlsStart)
				t.tlsStart = time.Time{}
			}
		},
		GotConn: func(httptrace.GotConnInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.connectStart = time.Time{}
			t.gotConnAt = time.Now()
		},
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			t.mu.Lock()
			defer t.mu.Unlock()
			if info.Err == nil {
				t.waitStart = time.Now()
			}
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			now := time.Now()
			switch {
			case !t.waitStart.IsZero():
				t.wait += now.Sub(t.waitStart)
			case !t.gotConnAt.IsZero():
				t.wait += now.Sub(t.gotConnAt)
			}
			t.waitStart = time.Time{}
			t.firstByteAt = now
		},
	}
}

func (t *stepTracer) finish(doneAt time.Time, bodyBytes int64, readBody bool) *check.HTTPTiming {
	t.mu.Lock()
	defer t.mu.Unlock()
	var download time.Duration
	if readBody && !t.firstByteAt.IsZero() {
		download = max(0, doneAt.Sub(t.firstByteAt))
	}
	return (&check.HTTPTiming{
		DNSMS:      int(t.dns.Milliseconds()),
		ConnectMS:  int(t.connect.Milliseconds()),
		TLSMS:      int(t.tls.Milliseconds()),
		WaitMS:     int(t.wait.Milliseconds()),
		DownloadMS: int(download.Milliseconds()),
		Bytes:      max(0, bodyBytes),
	}).Sanitized()
}
