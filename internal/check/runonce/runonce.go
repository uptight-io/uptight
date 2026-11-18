// Package runonce runs a single outside check once, with secrets scrubbed and
// the timeout capped. Used by `uptight test` and the central test-now API.
package runonce

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/factory"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
)

// MaxTimeout caps how long one run may take.
const MaxTimeout = 30 * time.Second

// ErrNotRunnable is returned for check types that only agents can run.
var ErrNotRunnable = errors.New("check type cannot run on central")

// Once interpolates secrets into c, runs it and returns the scrubbed result.
// The timeout is min(max(interval, timeout), MaxTimeout).
func Once(ctx context.Context, d config.Defaults, c config.Check, res secrets.Resolver, pingPrivileged bool, extraScrub []string) (check.Result, error) {
	if !slices.Contains(config.KnownCheckTypes, c.Type) {
		return check.Result{}, ErrNotRunnable
	}
	icfg, values, err := config.Interpolate(&config.Config{Defaults: d, Checks: []config.Check{c}}, res)
	if err != nil {
		return check.Result{}, err
	}
	ic := icfg.Checks[0]
	s := config.Effective(d, ic)
	values = append(slices.Clone(values), config.BasicAuthScrubValues(icfg.Checks)...)
	sc := secrets.NewScrubber(append(values, extraScrub...))
	chk, err := factory.Build(ic, s, factory.Options{Scrubber: sc, PingPrivileged: pingPrivileged})
	if err != nil {
		return check.Result{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, min(max(s.Interval, s.Timeout), MaxTimeout))
	defer cancel()
	r := chk.Run(ctx)

	if r.At.IsZero() {
		r.At = time.Now()
	}
	clean := func(s string) string { return check.CleanText(sc.Scrub(s)) }
	r.Message = clean(r.Message)
	r.Steps = slices.Clone(r.Steps)
	for i := range r.Steps {
		st := &r.Steps[i]
		st.Message, st.Body, st.URL = clean(st.Message), clean(st.Body), clean(st.URL)
		st.Name, st.Method = check.CleanText(st.Name), check.CleanText(st.Method)
	}
	return r, nil
}
