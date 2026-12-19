// Package check defines the result model shared by all check types.
package check

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// DialFunc opens a network connection, like net.Dialer.DialContext. The
// agent injects one that applies its probes policy to every connection.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Status is the outcome of a check or step.
type Status int

const (
	StatusUnknown Status = iota
	StatusUp
	StatusWarning
	StatusDown
)

var statusNames = [...]string{"unknown", "up", "warning", "down"}

func (s Status) String() string {
	if s < 0 || int(s) >= len(statusNames) {
		return "unknown"
	}
	return statusNames[s]
}

func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Status) UnmarshalText(b []byte) error {
	v, err := ParseStatus(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// ParseStatus parses "unknown", "up", "warning" or "down".
func ParseStatus(str string) (Status, error) {
	for i, n := range statusNames {
		if n == str {
			return Status(i), nil
		}
	}
	return StatusUnknown, fmt.Errorf("invalid status %q", str)
}

func rank(s Status) int {
	switch s {
	case StatusDown:
		return 3
	case StatusWarning:
		return 2
	case StatusUnknown:
		return 1
	}
	return 0
}

// Worst returns the more severe of a and b: Down > Warning > Unknown > Up.
func Worst(a, b Status) Status {
	if rank(b) > rank(a) {
		return b
	}
	return a
}

// HTTPTiming records HTTP request phase durations (in milliseconds) and the
// downloaded response body size (in bytes).
type HTTPTiming struct {
	DNSMS      int   `json:"dns_ms"`
	ConnectMS  int   `json:"connect_ms"`
	TLSMS      int   `json:"tls_ms"`
	WaitMS     int   `json:"wait_ms"`
	DownloadMS int   `json:"download_ms"`
	Bytes      int64 `json:"bytes"`
}

// Sanitized returns a non-negative copy of t, or nil when t is nil.
func (t *HTTPTiming) Sanitized() *HTTPTiming {
	if t == nil {
		return nil
	}
	return &HTTPTiming{
		DNSMS:      max(0, t.DNSMS),
		ConnectMS:  max(0, t.ConnectMS),
		TLSMS:      max(0, t.TLSMS),
		WaitMS:     max(0, t.WaitMS),
		DownloadMS: max(0, t.DownloadMS),
		Bytes:      max(0, t.Bytes),
	}
}

// Add adds other's non-negative phase timings and bytes to t.
func (t *HTTPTiming) Add(other *HTTPTiming) {
	if t == nil || other == nil {
		return
	}
	t.DNSMS += max(0, other.DNSMS)
	t.ConnectMS += max(0, other.ConnectMS)
	t.TLSMS += max(0, other.TLSMS)
	t.WaitMS += max(0, other.WaitMS)
	t.DownloadMS += max(0, other.DownloadMS)
	t.Bytes += max(0, other.Bytes)
}

// StepResult is the outcome of one step of an http-flow check.
// Index is 1-based, matching step labels.
type StepResult struct {
	Index      int
	Name       string
	Method     string
	URL        string
	HTTPStatus int
	Status     Status
	Latency    time.Duration
	Message    string
	Body       string
	Timing     *HTTPTiming
}

type stepJSON struct {
	Index      int         `json:"index"`
	Name       string      `json:"name,omitempty"`
	Method     string      `json:"method"`
	URL        string      `json:"url"`
	HTTPStatus int         `json:"http_status"`
	Status     Status      `json:"status"`
	LatencyMS  int64       `json:"latency_ms"`
	Message    string      `json:"message"`
	Body       string      `json:"body,omitempty"`
	Timing     *HTTPTiming `json:"timing,omitempty"`
}

func (s StepResult) MarshalJSON() ([]byte, error) {
	return json.Marshal(stepJSON{s.Index, s.Name, s.Method, s.URL, s.HTTPStatus, s.Status, s.Latency.Milliseconds(), s.Message, s.Body, s.Timing})
}

func (s *StepResult) UnmarshalJSON(b []byte) error {
	var j stepJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	*s = StepResult{j.Index, j.Name, j.Method, j.URL, j.HTTPStatus, j.Status, time.Duration(j.LatencyMS) * time.Millisecond, j.Message, j.Body, j.Timing}
	return nil
}

// CertInfo describes a TLS certificate seen during a check.
type CertInfo struct {
	Host     string    `json:"host"`
	NotAfter time.Time `json:"not_after"`
	DaysLeft int       `json:"days_left"`
}

// DiskInfo is one disk measurement. Percentages are df-style (rounded up).
type DiskInfo struct {
	Mount         string `json:"mount"`
	FSType        string `json:"fstype"`
	Device        string `json:"device"`
	SizeBytes     uint64 `json:"size_bytes"`
	UsedBytes     uint64 `json:"used_bytes"`
	AvailBytes    uint64 `json:"avail_bytes"`
	UsedPct       int    `json:"used_pct"`
	InodesUsedPct *int   `json:"inodes_used_pct,omitempty"`
}

// HostInfo is one cpu, memory or io measurement: averages over a window.
type HostInfo struct {
	Kind        string  `json:"kind"`                  // cpu|memory|io
	Source      string  `json:"source"`                // "host", "cgroup v2" or "cgroup v1"
	Pct         *int    `json:"pct"`                   // busy % (cpu, io) or used % (memory); nil when not measured
	PressurePct *int    `json:"pressure_pct"`          // PSI "some" % over the window; nil when unavailable
	WindowS     int     `json:"window_s"`              // the configured window
	CoveredS    int     `json:"covered_s"`             // seconds of samples behind the averages
	WarmingUp   bool    `json:"warming_up"`            // the window is not yet covered
	CPUs        float64 `json:"cpus,omitempty"`        // cpu: the CPUs the % is of
	Limited     bool    `json:"limited,omitempty"`     // cpu: CPUs is a quota; memory: TotalBytes is a cgroup limit
	UsedBytes   uint64  `json:"used_bytes,omitempty"`  // memory: window mean
	TotalBytes  uint64  `json:"total_bytes,omitempty"` // memory: newest
	OOMKills    *int    `json:"oom_kills,omitempty"`   // memory: kills in the window; nil when not readable
	Device      string  `json:"device,omitempty"`      // io: the busiest whole disk
	HostDevice  bool    `json:"host_device,omitempty"` // io in a container: Device is the host's
}

// Result is the outcome of one check run.
type Result struct {
	Status  Status
	Message string
	Latency time.Duration
	Steps   []StepResult
	Certs   []CertInfo
	Disk    *DiskInfo // set by disk checks
	Host    *HostInfo // set by cpu, memory and io checks
	// Container is set by container and container-runtime checks.
	Container *ContainerInfo
	// Timing is the HTTP phase durations and download size when measured.
	Timing *HTTPTiming
	At     time.Time
}

// Values are the numbers a result keeps in its history: a disk's used %
// and inode used %, a host check's main % and pressure %, or a container's
// CPU % and memory % (nil when not measured). A host result
// over a partial window (warming up, or an OOM warning before the window
// is covered) keeps none, so a boot spike never becomes an hourly peak.
// The returned pointers are copies.
func (r Result) Values() (v, v2 *int) {
	cp := func(p *int) *int {
		if p == nil {
			return nil
		}
		return new(*p)
	}
	switch {
	case r.Disk != nil:
		return new(r.Disk.UsedPct), cp(r.Disk.InodesUsedPct)
	case r.Host != nil:
		if r.Host.WarmingUp || r.Host.CoveredS < r.Host.WindowS {
			return nil, nil
		}
		return cp(r.Host.Pct), cp(r.Host.PressurePct)
	case r.Container != nil:
		return cp(r.Container.CPUPct), cp(r.Container.MemPct)
	}
	return nil, nil
}

// Checker runs a check once.
type Checker interface {
	Run(ctx context.Context) Result
}
