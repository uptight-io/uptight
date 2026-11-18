package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/brandonmc21/uptight/internal/config"
	"github.com/brandonmc21/uptight/internal/secrets"
)

// runValidate implements `uptight validate [--secrets-file F] [--strict-secrets] <dir>`.
func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	secretsFile := fs.String("secrets-file", "", "YAML file of secrets")
	strict := fs.Bool("strict-secrets", false, "treat unresolvable secrets as errors")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: uptight validate [--secrets-file F] [--strict-secrets] <dir>")
		return 2
	}

	res, err := secrets.NewResolver(*secretsFile)
	if err != nil {
		fmt.Fprintln(stdout, "error: "+err.Error())
		fmt.Fprintln(stdout, "invalid: 1 problems")
		return 1
	}
	cfg, err := config.LoadDir(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stdout, "error: "+err.Error())
		fmt.Fprintln(stdout, "invalid: 1 problems")
		return 1
	}
	warnings, err := config.Validate(cfg, config.ValidateOptions{Secrets: res, StrictSecrets: *strict})
	for _, w := range warnings {
		fmt.Fprintln(stdout, "warning: "+w)
	}
	var verr *config.ValidationError
	if errors.As(err, &verr) {
		for _, p := range verr.Problems {
			fmt.Fprintln(stdout, "error: "+p)
		}
		fmt.Fprintf(stdout, "invalid: %d problems\n", len(verr.Problems))
		return 1
	}
	if err != nil {
		fmt.Fprintln(stdout, "error: "+err.Error())
		fmt.Fprintln(stdout, "invalid: 1 problems")
		return 1
	}
	fmt.Fprintf(stdout, "ok: %d checks, %d channels, %d rules, %d services, %d agent checks\n",
		len(cfg.Checks), len(cfg.Channels), len(cfg.AlertRules), len(cfg.Services), len(cfg.AgentChecks))
	return 0
}
