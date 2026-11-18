package httpflow

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
)

// EvalCert grades cert for host against now: down when expired, warning when
// fewer than warnDays remain, otherwise up.
func EvalCert(host string, cert *x509.Certificate, now time.Time, warnDays int) (check.CertInfo, check.Status, string) {
	hours := cert.NotAfter.Sub(now).Hours()
	days := int(math.Floor(hours / 24))
	info := check.CertInfo{Host: host, NotAfter: cert.NotAfter, DaysLeft: days}
	switch {
	case hours < 0:
		return info, check.StatusDown, fmt.Sprintf("certificate for %s expired %d days ago", host, int(math.Floor(-hours/24)))
	case days < warnDays:
		return info, check.StatusWarning, fmt.Sprintf("certificate for %s expires in %d days", host, days)
	}
	return info, check.StatusUp, ""
}

// certSet remembers the first leaf certificate seen per URL host, in order.
type certSet struct {
	hosts []string
	certs map[string]*x509.Certificate
}

func (c *certSet) add(host string, st *tls.ConnectionState) {
	if st == nil || len(st.PeerCertificates) == 0 {
		return
	}
	if c.certs == nil {
		c.certs = map[string]*x509.Certificate{}
	}
	if _, ok := c.certs[host]; ok {
		return
	}
	c.certs[host] = st.PeerCertificates[0]
	c.hosts = append(c.hosts, host)
}
