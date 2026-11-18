package eval

import (
	"fmt"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/brandonmc21/uptight/internal/check"
)

// CertHoldWindow is the shortest time a cert warning is held.
const CertHoldWindow = time.Hour

// certHoldMaxLen caps a held message, in runes.
const certHoldMaxLen = 200

// certWarnRe matches httpflow.EvalCert's warning text.
var certWarnRe = regexp.MustCompile(`certificate for (\S+) expires in (\d+) days`)

// CertHold is a check's sticky certificate warning. The zero value is no
// hold.
//
// A hostname served round-robin by several load balancers can present a
// certificate close to expiry on one connection and a renewed one on the
// next, so results alternate warning and up. While a hold is active, an up
// result is evaluated as the held warning, so the check keeps one warning
// incident instead of opening and resolving it on every flip.
type CertHold struct {
	Until    time.Time        // the hold ends at Until (exclusive)
	Seen     time.Time        // At of the newest cert warning
	Message  string           // that warning's cert text
	Certs    []check.CertInfo // its certs below WarnDays (from the message when r.Certs was empty)
	WarnDays int              // the effective warn_days it was made under
}

// Active reports whether h holds at at: Until is set and at < Until.
func (h CertHold) Active(at time.Time) bool {
	return !h.Until.IsZero() && at.Before(h.Until)
}

// CertHoldFor is the hold window of a check: max(CertHoldWindow,
// 2*interval+timeout).
func CertHoldFor(interval, timeout time.Duration) time.Duration {
	if w := 2*interval + timeout; w > CertHoldWindow {
		return w
	}
	return CertHoldWindow
}

// CertWarning reports whether r is a certificate-expiry warning under
// warnDays: r.Status is warning and some cert has 0 <= DaysLeft < warnDays
// (with no r.Certs: the first certWarnRe match in r.Message has 0 <= days <
// warnDays; a days group strconv.Atoi rejects is not a cert warning). msg is
// the base message: the first certWarnRe match in r.Message, otherwise built
// from the qualifying cert with the fewest days left. certs are the
// qualifying certs; a cert parsed from the message has a zero NotAfter.
func CertWarning(r check.Result, warnDays int) (msg string, certs []check.CertInfo, ok bool) {
	if r.Status != check.StatusWarning {
		return "", nil, false
	}
	if len(r.Certs) > 0 {
		best := -1
		for _, c := range r.Certs {
			if c.DaysLeft < 0 || c.DaysLeft >= warnDays {
				continue
			}
			certs = append(certs, c)
			if best < 0 || c.DaysLeft < certs[best].DaysLeft {
				best = len(certs) - 1
			}
		}
		if len(certs) == 0 {
			return "", nil, false
		}
		if m := certWarnRe.FindString(r.Message); m != "" {
			return m, certs, true
		}
		return fmt.Sprintf("certificate for %s expires in %d days", certs[best].Host, certs[best].DaysLeft), certs, true
	}
	m := certWarnRe.FindStringSubmatch(r.Message)
	if m == nil {
		return "", nil, false
	}
	days, err := strconv.Atoi(m[2])
	if err != nil || days < 0 || days >= warnDays {
		return "", nil, false
	}
	return m[0], []check.CertInfo{{Host: m[1], DaysLeft: days}}, true
}

// ApplyCertHold returns the result to evaluate and the new hold.
//  1. prev is dropped (zero) when prev.WarnDays != warnDays or
//     !prev.Active(r.At).
//  2. A cert warning returns r unchanged and a refreshed hold with
//     Until = max(prev.Until, r.At+window). Seen, Message and Certs are
//     replaced unless r is older than prev.Seen.
//  3. An up result under an active hold returns a copy of r with Status
//     warning and Message heldMessage(hold, r.At), other fields unchanged,
//     and the hold unchanged.
//  4. Anything else returns r and the (possibly dropped) prev.
//
// Time comes from r.At only, never the clock.
func ApplyCertHold(prev CertHold, r check.Result, warnDays int, window time.Duration) (check.Result, CertHold) {
	if prev.WarnDays != warnDays || !prev.Active(r.At) {
		prev = CertHold{}
	}
	if msg, certs, ok := CertWarning(r, warnDays); ok {
		next := prev
		if prev.Until.IsZero() || !r.At.Before(prev.Seen) {
			next = CertHold{Seen: r.At, Message: msg, Certs: certs}
		}
		next.Until = r.At.Add(window)
		if prev.Until.After(next.Until) {
			next.Until = prev.Until
		}
		next.WarnDays = warnDays
		return r, next
	}
	if r.Status == check.StatusUp && prev.Active(r.At) {
		held := r
		held.Status = check.StatusWarning
		held.Message = heldMessage(prev, r.At)
		return held, prev
	}
	return r, prev
}

// heldMessage is h.Message plus the hold suffix " (last seen
// <heldStamp(h.Seen, at)>; another connection served a newer certificate)",
// at most certHoldMaxLen runes. A long h.Message is cut to fit and ends in
// "…"; the suffix is always whole.
func heldMessage(h CertHold, at time.Time) string {
	suffix := " (last seen " + heldStamp(h.Seen, at) + "; another connection served a newer certificate)"
	base := h.Message
	room := certHoldMaxLen - utf8.RuneCountInString(suffix)
	if utf8.RuneCountInString(base) > room {
		if room < 1 {
			base = ""
		} else {
			base = string([]rune(base)[:room-1]) + "…"
		}
	}
	return base + suffix
}

// heldStamp formats seen in UTC as "15:04 UTC", prefixed "Jan 2 " when
// seen's UTC date differs from at's.
func heldStamp(seen, at time.Time) string {
	s, a := seen.UTC(), at.UTC()
	stamp := s.Format("15:04 UTC")
	sy, sm, sd := s.Date()
	ay, am, ad := a.Date()
	if sy != ay || sm != am || sd != ad {
		return s.Format("Jan 2 ") + stamp
	}
	return stamp
}
