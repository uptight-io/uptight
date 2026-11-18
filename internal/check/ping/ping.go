// Package ping implements the ICMP echo check using pro-bing.
package ping

import (
	"context"
	"fmt"
	"time"

	probing "github.com/prometheus-community/pro-bing"

	"github.com/brandonmc21/uptight/internal/check"
)

type checker struct {
	host       string
	addr       string // the address pinged; messages name host
	count      int
	timeout    time.Duration
	maxMS      int
	privileged bool
}

// New returns a ping checker sending count echo requests within timeout.
func New(host string, count int, timeout time.Duration, maxMS int, privileged bool) check.Checker {
	return &checker{host, host, count, timeout, maxMS, privileged}
}

// NewAddr is New for a host already resolved to addr (an IP literal): it
// pings addr, and its messages name host.
func NewAddr(host, addr string, count int, timeout time.Duration, maxMS int, privileged bool) check.Checker {
	return &checker{host, addr, count, timeout, maxMS, privileged}
}

func (c *checker) Run(ctx context.Context) check.Result {
	res := check.Result{At: time.Now()}
	fail := func(err error) check.Result {
		res.Status = check.StatusDown
		res.Message = fmt.Sprintf("ping %s: %v", c.host, err)
		return res
	}
	p, err := probing.NewPinger(c.addr)
	if err != nil {
		return fail(err)
	}
	p.Count = c.count
	p.Timeout = c.timeout
	p.SetPrivileged(c.privileged)
	if err := p.RunWithContext(ctx); err != nil {
		return fail(err)
	}
	st := p.Statistics()
	res.Latency = st.AvgRtt
	switch {
	case st.PacketsRecv == 0:
		res.Status = check.StatusDown
		res.Message = fmt.Sprintf("no reply from %s (%d sent)", c.host, c.count)
	case st.PacketLoss > 0:
		res.Status = check.StatusWarning
		res.Message = fmt.Sprintf("%.0f%% packet loss to %s", st.PacketLoss, c.host)
	case c.maxMS > 0 && st.AvgRtt > time.Duration(c.maxMS)*time.Millisecond:
		res.Status = check.StatusWarning
		res.Message = fmt.Sprintf("average %s (limit %s)", st.AvgRtt.Round(time.Microsecond), time.Duration(c.maxMS)*time.Millisecond)
	default:
		res.Status = check.StatusUp
		res.Message = fmt.Sprintf("%s avg", st.AvgRtt.Round(time.Microsecond))
	}
	return res
}
