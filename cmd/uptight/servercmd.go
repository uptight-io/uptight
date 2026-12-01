package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os/signal"
	"syscall"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/configsrc"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/logging"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/server"
	"uptight.io/uptight/internal/store"
)

// exitConfig is EX_CONFIG from sysexits.h. The units set
// RestartPreventExitStatus=78, so systemd does not restart a server whose
// server.yaml needs editing; database errors stay exit 1 and are retried.
const exitConfig = 78

// runServer implements `uptight server [-c server.yaml]`.
func runServer(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("c", "/etc/uptight/server.yaml", "path to server.yaml")
	logFile := fs.String("log-file", "", "also append logs to this file (e.g. /var/log/uptight/uptight.log)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: uptight server [-c server.yaml] [-log-file path]")
		return 2
	}
	closeLog, err := logging.Setup(stdout, *logFile)
	defer closeLog()
	if err != nil {
		slog.Error("logging to stdout only", "error", err)
	}

	sc, err := config.LoadServerConfig(*path)
	if err == nil {
		// secrets_file must exist when set; catch it here rather than as a
		// failed startup that systemd would retry.
		_, err = secrets.NewResolver(sc.SecretsFile)
	}
	if err != nil {
		slog.Error("server config error: "+err.Error()+"; fix "+*path+", then restart uptight", "file", *path)
		return exitConfig
	}
	// The auth block's warnings (UPTIGHT_WEB_ALLOW_HTTP no longer read,
	// header mode without a relay token, ...) are sc.Auth.Warnings(), which
	// Run logs at start.
	if sc.AuthModeImplicit() {
		slog.Info("server.yaml has no auth.mode, so built-in sign-in (native) is on; "+
			"set auth.mode: header if a sign-in proxy signs people in", "file", *path)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// A paid edition reads its licence here; the open source build has
	// nothing registered and stays the Community edition.
	edition.Start(ctx)
	if e := edition.Current(); e.Notice != "" {
		slog.Warn("edition: "+e.Notice, "edition", e.Edition)
	} else {
		slog.Info("edition", "edition", e.Edition)
	}

	st, err := store.Open(ctx, sc.DatabaseURL)
	if err != nil {
		slog.Error("open database", "error", err)
		return 1
	}
	defer st.Close()

	var src configsrc.Source = configsrc.Dir{Path: sc.Config.Dir}
	if g := sc.Config.Git; g != nil {
		src = configsrc.Git{URL: g.URL, Branch: g.Branch, WorkDir: g.WorkDir}
	}
	srv := server.New(sc, st, src)
	srv.Version = Version
	if err := srv.Run(ctx); err != nil {
		slog.Error("server failed", "error", err)
		if errors.Is(err, server.ErrSecondNode) {
			return exitConfig // restarting does not help
		}
		return 1
	}
	return 0
}
