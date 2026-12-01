package server

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// bootstrapLinkTTL is the lifetime of the first admin's setup link.
const bootstrapLinkTTL = time.Hour

// bootstrapRetry is how long the leader waits to try again after a
// database error while making the first admin's setup link.
var bootstrapRetry = 30 * time.Second

// noBootstrap turns off the first admin's setup link for every Server in
// this process. The server tests set it in TestMain, so the user it makes
// does not appear in unrelated tests; bootstrap_test turns it back on.
var noBootstrap bool

// bootstrapAdminFn is the store call bootstrapAdmin makes; tests replace it
// to inject database errors.
var bootstrapAdminFn = (*store.Store).BootstrapAdmin

// firstAdminLink reports whether the leader logs a setup link for the
// first admin: native mode with local accounts and auth.local.bootstrap on,
// and no auth.oidc admins (they make the first admin at their first
// sign-in instead).
func firstAdminLink(a config.AuthConfig) bool {
	return a.Native() && a.Local.On() && a.Local.Bootstrap.On() && !oidcAdmins(a)
}

// oidcAdmins reports whether any auth.oidc provider lists admins.
func oidcAdmins(a config.AuthConfig) bool {
	for _, p := range a.OIDC {
		if len(p.Admins) > 0 {
			return true
		}
	}
	return false
}

// bootstrapAdmin runs once per leadership term, on the leader's context:
// while no usable admin exists, it creates or reuses the bootstrap user and
// logs a one-time setup link at WARN. It retries every bootstrapRetry on a
// database error until it succeeds or ctx ends, and never holds up
// promotion. Nothing happens in header mode, with local accounts or the
// bootstrap off, or with auth.oidc admins configured.
func (s *Server) bootstrapAdmin(ctx context.Context) {
	a := s.sc.Auth
	if !a.Native() || !a.Local.On() || !a.Local.Bootstrap.On() {
		return
	}
	if oidcAdmins(a) {
		slog.Info("first admin comes from auth.oidc admins")
		return
	}
	for !s.bootstrapOnce(ctx) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(bootstrapRetry):
		}
	}
}

// bootstrapOnce makes one attempt and reports whether it is done (false
// after a database error, to be retried).
func (s *Server) bootstrapOnce(ctx context.Context) bool {
	a := s.sc.Auth
	username := a.Local.Bootstrap.Username
	if username == "" { // a config built in Go without its defaults
		username = "admin"
	}
	code := auth.NewToken()
	res, err := bootstrapAdminFn(s.st, ctx, username, a.HeaderAllowed(), auth.HashToken(code),
		bootstrapLinkTTL, s.nodeID())
	if err != nil {
		if ctx.Err() != nil {
			return true
		}
		slog.Error(fmt.Sprintf("cannot make the first admin's setup link; trying again in %s", bootstrapRetry), "error", err)
		return false
	}
	switch res.Status {
	case store.BootstrapCreated, store.BootstrapReused:
		base := s.sc.PublicOrigin()
		if base == "" {
			base = strings.TrimRight(s.sc.PublicURL, "/")
		}
		slog.Warn("no administrator yet: open this one-time setup link within 1h to set the first admin's password",
			"setup_url", base+setupPath+"#"+code, "username", res.User.Username, "expires_at", res.ExpiresAt.UTC())
	case store.BootstrapConflict:
		slog.Warn(fmt.Sprintf("cannot create the first admin's setup link: user %s %s; run sudo uptight users setup-link --admin <name>",
			res.User.Username, res.Reason))
	}
	return true
}

// setupPath is the web's page for setup and reset links.
const setupPath = "/auth/setup"

// bootstrapLinkRetired reports whether l is a bootstrap setup link that
// must no longer work because a usable admin other than its user exists
// (made through another setup link, OIDC or the CLI). It logs INFO when so.
func (s *Server) bootstrapLinkRetired(ctx context.Context, l store.AuthLink) (bool, error) {
	if l.CreatedBy != store.BootstrapActor {
		return false, nil
	}
	other, err := s.st.OtherUsableAdmin(ctx, s.sc.Auth.HeaderAllowed(), l.UserID)
	if err != nil {
		return false, err
	}
	if other {
		slog.Info("bootstrap link retired: an admin exists")
	}
	return other, nil
}
