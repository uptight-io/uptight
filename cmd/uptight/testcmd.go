package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/brandonmc21/uptight/internal/check"
	"github.com/brandonmc21/uptight/internal/check/runonce"
	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
)

const testUsage = "usage: uptight test [--secrets-file F] [--ping-privileged] (--config <dir> <check-name> | <file.yaml>)"

// runTest implements `uptight test`. Exit codes: 0 up, 1 warning, 2 down,
// 3 config or usage error.
func runTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	secretsFile := fs.String("secrets-file", "", "YAML file of secrets")
	privileged := fs.Bool("ping-privileged", false, "use privileged ICMP sockets")
	configDir := fs.String("config", "", "config directory (then name one check)")
	if err := fs.Parse(args); err != nil {
		return 3
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, testUsage)
		return 3
	}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "error: "+err.Error())
		return 3
	}

	var cfg *config.Config
	var err error
	only := ""
	skipRefs := false
	if *configDir != "" {
		cfg, err = config.LoadDir(*configDir)
		only = fs.Arg(0)
	} else {
		cfg, err = config.LoadFile(fs.Arg(0), fs.Arg(0))
		skipRefs = true
	}
	if err != nil {
		return fail(err)
	}
	res, err := secrets.NewResolver(*secretsFile)
	if err != nil {
		return fail(err)
	}
	warnings, err := config.Validate(cfg, config.ValidateOptions{Secrets: res, StrictSecrets: true, SkipRefs: skipRefs})
	for _, w := range warnings {
		fmt.Fprintln(stderr, "warning: "+w)
	}
	var verr *config.ValidationError
	if errors.As(err, &verr) {
		for _, p := range verr.Problems {
			fmt.Fprintln(stderr, "error: "+p)
		}
		return 3
	}
	if err != nil {
		return fail(err)
	}

	checks := cfg.Checks
	if only != "" {
		checks = nil
		for _, c := range cfg.Checks {
			if c.Name == only {
				checks = append(checks, c)
			}
		}
		if len(checks) == 0 {
			return fail(fmt.Errorf("unknown check %q", only))
		}
	}

	worst := check.StatusUp
	for _, c := range checks {
		r, err := runonce.Once(context.Background(), cfg.Defaults, c, res, *privileged, nil)
		if err != nil {
			return fail(fmt.Errorf("check %q: %w", c.Name, err))
		}
		printResult(stdout, c.Name, c.Type, r)
		worst = check.Worst(worst, r.Status)
	}
	switch worst {
	case check.StatusUp:
		return 0
	case check.StatusWarning:
		return 1
	}
	return 2
}

// printResult writes the header line, the step table and the certificate
// lines for one check result.
func printResult(w io.Writer, name, typ string, r check.Result) {
	header := fmt.Sprintf("%s (%s): %s", name, typ, strings.ToUpper(r.Status.String()))
	if r.Message != "" {
		header += "  " + r.Message
	}
	fmt.Fprintln(w, header)
	if len(r.Steps) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		for _, s := range r.Steps {
			lat := fmt.Sprintf("%dms", s.Latency.Milliseconds())
			fmt.Fprintf(tw, "  %d\t%s\t%s\t%d\t%6s\t%s\n", s.Index, s.Method, s.URL, s.HTTPStatus, lat, s.Status)
		}
		tw.Flush()
	}
	for _, c := range r.Certs {
		if c.DaysLeft < 0 {
			fmt.Fprintf(w, "  cert %s: expired %d days ago\n", c.Host, -c.DaysLeft)
		} else {
			fmt.Fprintf(w, "  cert %s: expires in %d days\n", c.Host, c.DaysLeft)
		}
	}
}
