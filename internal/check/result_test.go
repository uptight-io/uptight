package check

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWorst(t *testing.T) {
	require.Equal(t, StatusDown, Worst(StatusUp, StatusDown))
	require.Equal(t, StatusWarning, Worst(StatusWarning, StatusUnknown))
	require.Equal(t, StatusUnknown, Worst(StatusUp, StatusUnknown))
	require.Equal(t, StatusUp, Worst(StatusUp, StatusUp))
}

func TestStatusText(t *testing.T) {
	for _, s := range []Status{StatusUnknown, StatusUp, StatusWarning, StatusDown} {
		b, _ := s.MarshalText()
		var got Status
		require.NoError(t, got.UnmarshalText(b))
		require.Equal(t, s, got)
	}
	_, err := ParseStatus("sideways")
	require.Error(t, err)
}

func TestStepResultJSON(t *testing.T) {
	in := StepResult{Index: 3, Method: "GET", URL: "/x", HTTPStatus: 500, Status: StatusDown, Latency: 40 * time.Millisecond}
	b, err := json.Marshal(in)
	require.NoError(t, err)
	require.JSONEq(t, `{"index":3,"method":"GET","url":"/x","http_status":500,"status":"down","latency_ms":40,"message":""}`, string(b))

	var out StepResult
	require.NoError(t, json.Unmarshal(b, &out))
	require.Equal(t, in, out)

	in.Name, in.Body = "login", "oops"
	b, _ = json.Marshal(in)
	require.Contains(t, string(b), `"name":"login"`)
	require.Contains(t, string(b), `"body":"oops"`)
	require.NotContains(t, string(b), `"timing"`)

	in.Timing = &HTTPTiming{DNSMS: 5, ConnectMS: 8, TLSMS: 12, WaitMS: 15, DownloadMS: 4, Bytes: 2048}
	b, err = json.Marshal(in)
	require.NoError(t, err)
	var withTiming StepResult
	require.NoError(t, json.Unmarshal(b, &withTiming))
	require.Equal(t, in, withTiming)

	var neg *HTTPTiming
	require.Nil(t, neg.Sanitized())
	san := (&HTTPTiming{DNSMS: -1, ConnectMS: 2, TLSMS: -3, WaitMS: 4, DownloadMS: -5, Bytes: -10}).Sanitized()
	require.Equal(t, &HTTPTiming{ConnectMS: 2, WaitMS: 4}, san)
}

func TestCleanText(t *testing.T) {
	require.Equal(t, "a�b\tc\nd\re��", CleanText("a\x00b\tc\nd\re\x01\x1f"))
	require.Equal(t, "ok�", CleanText("ok\xff"))
	require.Equal(t, "plain ü", CleanText("plain ü"))
}

func TestResultValues(t *testing.T) {
	val := func(p *int) any {
		if p == nil {
			return nil
		}
		return *p
	}
	cases := []struct {
		name  string
		r     Result
		v, v2 any
	}{
		{"disk", Result{Disk: &DiskInfo{UsedPct: 91, InodesUsedPct: new(12)}}, 91, 12},
		{"disk no inodes", Result{Disk: &DiskInfo{UsedPct: 91}}, 91, nil},
		{"host", Result{Host: &HostInfo{Pct: new(40), PressurePct: new(7)}}, 40, 7},
		{"host no pct", Result{Host: &HostInfo{PressurePct: new(7)}}, nil, 7},
		{"host warming up", Result{Host: &HostInfo{WarmingUp: true, Pct: new(99), PressurePct: new(50), WindowS: 300, CoveredS: 20}}, nil, nil},
		{"host partial window", Result{Host: &HostInfo{Pct: new(97), WindowS: 300, CoveredS: 60}}, nil, nil},
		{"host full window", Result{Host: &HostInfo{Pct: new(97), WindowS: 300, CoveredS: 305}}, 97, nil},
		{"container", Result{Container: &ContainerInfo{Kind: "container", CPUPct: new(12), MemPct: new(64)}}, 12, 64},
		{"container unmeasured", Result{Container: &ContainerInfo{Kind: "container", Running: 2, Total: 3}}, nil, nil},
		{"container runtime", Result{Container: &ContainerInfo{Kind: "container-runtime", Version: "29.5.2"}}, nil, nil},
		{"neither", Result{}, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v, v2 := c.r.Values()
			require.Equal(t, c.v, val(v))
			require.Equal(t, c.v2, val(v2))
		})
	}

	d := Result{Disk: &DiskInfo{UsedPct: 91, InodesUsedPct: new(12)}}
	v, v2 := d.Values()
	*v, *v2 = 1, 2
	require.Equal(t, 91, d.Disk.UsedPct)
	require.Equal(t, 12, *d.Disk.InodesUsedPct)

	h := Result{Host: &HostInfo{Pct: new(40), PressurePct: new(7)}}
	v, v2 = h.Values()
	*v, *v2 = 1, 2
	require.Equal(t, 40, *h.Host.Pct)
	require.Equal(t, 7, *h.Host.PressurePct)

	c := Result{Container: &ContainerInfo{CPUPct: new(12), MemPct: new(64)}}
	v, v2 = c.Values()
	*v, *v2 = 1, 2
	require.Equal(t, 12, *c.Container.CPUPct, "the returned pointers are copies")
	require.Equal(t, 64, *c.Container.MemPct)
}
