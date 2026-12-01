package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/store"
)

// The users, tokens and auth commands run on a central host as root. They
// read server.yaml, open its database directly and work with central
// stopped or the IdP down: their trust anchor is root on that host, which
// already holds every secret. Every change is audited with the actor
// cli:<$SUDO_USER|$USER> and auth "cli".

// Default paths on a packaged central host.
const (
	defaultServerYAML = "/etc/uptight/server.yaml"
	defaultEnvFile    = "/etc/uptight/env"
)

// Link lifetimes (plan section 2). An admin's setup or reset link lasts 1h;
// anyone else's 24h. A break-glass link lasts 15 minutes.
const (
	adminLinkTTL     = time.Hour
	userLinkTTL      = 24 * time.Hour
	breakGlassTTL    = 15 * time.Minute
	inviteTTL        = 7 * 24 * time.Hour
	breakGlassMaxAge = time.Hour // the session a break-glass link creates (B2 enforces it)
)

// Web paths of the one-time links. The code is in the fragment, so it never
// reaches a proxy log; the page posts it to central.
const (
	setupPath = "/auth/setup" // setup and reset links: the person sets a password
	linkPath  = "/auth/link"  // break-glass: a one-time sign-in
)

// usernameRe is the rule for local and service usernames. Header usernames
// keep the proxy's value and are never checked against it.
var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

// cli is one run of a users, tokens or auth command.
type cli struct {
	path           string // server.yaml
	sc             *config.ServerConfig
	st             *store.Store
	actor          string // cli:<name>
	stdout, stderr io.Writer
}

// exitError carries a command's exit status and the message printed for it.
type exitError struct {
	code int
	msg  string
}

func (e *exitError) Error() string { return e.msg }

// fail is a refused or failed command: exit 1.
func fail(format string, a ...any) error { return &exitError{1, fmt.Sprintf(format, a...)} }

// usageErr is a command line error: exit 2.
func usageErr(format string, a ...any) error { return &exitError{2, fmt.Sprintf(format, a...)} }

// configErr is a server.yaml problem: exit 78, like uptight server.
func configErr(format string, a ...any) error {
	return &exitError{exitConfig, fmt.Sprintf(format, a...)}
}

// finish prints err and returns the exit status.
func finish(err error, stderr io.Writer) int {
	if err == nil {
		return 0
	}
	var ee *exitError
	if errors.As(err, &ee) {
		if ee.msg != "" {
			fmt.Fprintln(stderr, ee.msg)
		}
		return ee.code
	}
	fmt.Fprintln(stderr, "error: "+err.Error())
	return 1
}

// cliFlags adds -c and -env to fs.
func cliFlags(fs *flag.FlagSet) (path, envFile *string) {
	path = fs.String("c", defaultServerYAML, "path to server.yaml")
	envFile = fs.String("env", defaultEnvFile, "environment file to read UPTIGHT_* overrides from (missing is fine)")
	return
}

// parseArgs parses flags anywhere among the arguments, so both
// "create alice --role admin" and "create --role admin alice" work, and
// returns the positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageErr("")
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// loadEnvFile sets the UPTIGHT_* variables of a systemd environment file
// (central's /etc/uptight/env) that are empty or unset, so the CLI sees
// the database_url and tokens central sees. A missing file is fine.
func loadEnvFile(path string) error {
	if path == "" {
		return nil
	}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		if !ok || !strings.HasPrefix(k, "UPTIGHT_") {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' && v[len(v)-1] == '"' || v[0] == '\'' && v[len(v)-1] == '\'') {
			v = v[1 : len(v)-1]
		}
		if os.Getenv(k) == "" && v != "" {
			if err := os.Setenv(k, v); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// cliActor is the audit actor of a CLI change: cli:<$SUDO_USER|$USER>.
func cliActor() string {
	for _, k := range []string{"SUDO_USER", "USER", "LOGNAME"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return "cli:" + v
		}
	}
	return "cli:unknown"
}

// openCLI loads server.yaml (after the env file) and, with db, opens its
// database. The caller closes c.st.
func openCLI(ctx context.Context, path, envFile string, db bool, stdout, stderr io.Writer) (*cli, error) {
	if err := loadEnvFile(envFile); err != nil {
		return nil, configErr("read %s: %v", envFile, err)
	}
	sc, err := config.LoadServerConfig(path)
	if err != nil {
		return nil, configErr("server config error: %v; fix %s first", err, path)
	}
	c := &cli{path: path, sc: sc, actor: cliActor(), stdout: stdout, stderr: stderr}
	if !db {
		return c, nil
	}
	st, err := store.Open(ctx, sc.DatabaseURL)
	if err != nil {
		return nil, fail("open the database of %s: %v", path, err)
	}
	var ready bool
	if err := st.Pool().QueryRow(ctx, `SELECT to_regclass('users') IS NOT NULL`).Scan(&ready); err != nil {
		st.Close()
		return nil, fail("read the database schema: %v", err)
	}
	if !ready {
		st.Close()
		return nil, fail("the database has no users table yet. Start uptight 0.11 or later once, " +
			"so it migrates the database, then run this again")
	}
	c.st = st
	return c, nil
}

// audit is an audit row of a CLI change.
func (c *cli) audit(action string) *store.AuditEntry {
	return &store.AuditEntry{Actor: c.actor, Action: action, Auth: "cli"}
}

// recordAudit writes an audit row of a change the store does not audit.
func (c *cli) recordAudit(ctx context.Context, action, kind, target string, detail map[string]any) error {
	e := c.audit(action)
	e.TargetKind, e.Target = kind, target
	if len(detail) > 0 {
		b, err := jsonObject(detail)
		if err != nil {
			return err
		}
		e.Detail = b
	}
	return c.st.RecordAudit(ctx, *e)
}

// user finds a user by username (ignoring case) or by id.
func (c *cli) user(ctx context.Context, ref string) (store.User, error) {
	u, err := c.st.UserByUsername(ctx, ref)
	if errors.Is(err, store.ErrUserNotFound) {
		if id, perr := strconv.ParseInt(ref, 10, 64); perr == nil {
			u, err = c.st.UserByID(ctx, id)
		}
	}
	if errors.Is(err, store.ErrUserNotFound) {
		return store.User{}, fail("no user %q (list them with: uptight users list)", ref)
	}
	return u, err
}

// linkURL is the browser URL of a one-time link.
func (c *cli) linkURL(path, code string) string {
	return strings.TrimRight(c.sc.PublicURL, "/") + path + "#" + code
}

// createLink makes a one-time link of purpose for u and prints it.
func (c *cli) createLink(ctx context.Context, u store.User, purpose string, ttl time.Duration, action string) (string, error) {
	code := auth.NewToken()
	_, err := c.st.CreateAuthLink(ctx, store.AuthLink{TokenHash: auth.HashToken(code), UserID: u.ID, Purpose: purpose,
		CreatedBy: c.actor}, ttl, c.audit(action))
	if errors.Is(err, store.ErrUserDisabled) {
		return "", fail("%s is disabled. Enable them first: uptight users enable %s", u.Username, u.Username)
	}
	if err != nil {
		return "", err
	}
	path := setupPath
	if purpose == store.LinkBreakGlass {
		path = linkPath
	}
	url := c.linkURL(path, code)
	fmt.Fprintln(c.stdout, url)
	if c.sc.PublicURL == "" {
		fmt.Fprintln(c.stderr, "public_url is not set in "+c.path+": put uptight-web's address in front of the link.")
	}
	if !c.sc.Auth.Native() {
		fmt.Fprintln(c.stderr, "The link works once auth.mode is native and uptight-web runs with UPTIGHT_WEB_AUTH=native.")
	}
	return url, nil
}

// linkTTL is the lifetime of a setup or reset link for u.
func linkTTL(u store.User) time.Duration {
	if u.Role == authz.RoleAdmin {
		return adminLinkTTL
	}
	return userLinkTTL
}

// ttlText says a lifetime in words.
func ttlText(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return plural(int(d/(24*time.Hour)), "day")
	case d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour")
	}
	return plural(int(d/time.Minute), "minute")
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return strconv.Itoa(n) + " " + unit + "s"
}

// normalizeUsername lower-cases a new local or service username and checks
// it. Only ASCII is accepted, so no two names can look alike.
func normalizeUsername(s string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(s))
	if !usernameRe.MatchString(n) {
		return "", usageErr("username %q: use 1-64 characters of a-z, 0-9, '.', '_', '@' or '-', starting with a letter or digit", s)
	}
	if slices.Contains(store.ReservedUsernames, n) {
		return "", usageErr("username %q is reserved: the audit log uses it for something that is not a person", n)
	}
	return n, nil
}

// maxHeaderNameLen is the longest name central records from the identity
// header (server.maxActorLen).
const maxHeaderNameLen = 256

// headerUsername checks the name of a header user created ahead of their
// first request. It is kept as written, since central matches the proxy's
// name ignoring case, and must be what central records for it: no control
// characters, no spaces around it, at most 256 bytes.
func headerUsername(s string) (string, error) {
	if s == "" || s != strings.TrimSpace(s) || len(s) > maxHeaderNameLen ||
		strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", usageErr("username %q: a header user's name is the proxy's X-Forwarded-User value: "+
			"no control characters, no spaces around it, at most 256 bytes", s)
	}
	if l := strings.ToLower(s); slices.Contains(store.ReservedUsernames, l) && l != "web" {
		return "", usageErr("username %q is reserved: the audit log uses it for something that is not a person", s)
	}
	return s, nil
}

// parseRole reads a role name.
func parseRole(s string) (authz.Role, error) {
	r, err := authz.ParseRole(strings.ToLower(strings.TrimSpace(s)))
	if err != nil {
		return "", usageErr("unknown role %q: use none, viewer, responder, editor or admin", s)
	}
	return r, nil
}

// lastAdmin explains ErrLastAdmin.
func lastAdmin(u store.User) error {
	return fail("%s is the last active admin. Make another user admin first: uptight users set-role <name> admin", u.Username)
}

// cliContext is cancelled by SIGINT and SIGTERM.
func cliContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

const usersUsage = `usage: uptight users <command> [flags]

commands:
  list                      list users
  create <name> --role R    create a person or, with --service, a service account. In header mode
                            the person is a header user (the proxy names them); --origin native
                            makes a native user and prints a setup link
  disable <name>            disable a user: ends their sessions and stops their tokens
  enable <name>             enable a disabled user
  set-role <name> <role>    set a user's role (none, viewer, responder, editor, admin) and pin it
  setup-link [--admin] <name>
                            print a one-time link to set a password; --admin creates the user
                            as an admin if needed (the first admin)
  reset-password <name>     print a one-time link to choose a new password
  totp-reset <name>         remove a user's two-factor (TOTP) enrolment and recovery codes
  passkey-reset <name>      remove all of a user's passkeys and end the sessions made with them
  unlock <name>             clear a password lockout
  revoke-sessions <name>    sign a user out everywhere
  break-glass <name>        print a one-time sign-in link, valid 15 minutes
  import-actors [--all | <name>...]
                            create header users for names in the audit log
  invite-header --provider P [--all | <name>...]
                            invite header users to sign in with OIDC provider P
  purge <name>              blank a user's email and display name (privacy request)

<name> is a username or a user id. Every command takes -c server.yaml
(default /etc/uptight/server.yaml) and opens its database.`

// runUsers implements `uptight users <command>`.
func runUsers(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, usersUsage)
		return 2
	}
	cmds := map[string]func(context.Context, *cli, []string) error{
		"list":            usersList,
		"create":          usersCreate,
		"disable":         usersDisable,
		"enable":          usersEnable,
		"set-role":        usersSetRole,
		"setup-link":      usersSetupLink,
		"reset-password":  usersResetPassword,
		"totp-reset":      usersTOTPReset,
		"passkey-reset":   usersPasskeyReset,
		"unlock":          usersUnlock,
		"revoke-sessions": usersRevokeSessions,
		"break-glass":     usersBreakGlass,
		"import-actors":   usersImportActors,
		"invite-header":   usersInviteHeader,
		"purge":           usersPurge,
	}
	run, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "unknown command %q\n\n%s\n", args[0], usersUsage)
		return 2
	}
	return runCLICommand(args[1:], run, stdout, stderr)
}

// runCLICommand parses -c and -env, opens server.yaml and the database and
// runs fn with the remaining arguments (flags of fn's own are parsed by fn).
func runCLICommand(args []string, fn func(context.Context, *cli, []string) error, stdout, stderr io.Writer) int {
	path, envFile, rest, err := splitCLIFlags(args)
	if err != nil {
		return finish(err, stderr)
	}
	ctx, stop := cliContext()
	defer stop()
	if wantsHelp(rest) {
		// fn parses its flags before it touches server.yaml or the database.
		return finish(fn(ctx, &cli{stdout: stdout, stderr: stderr}, rest), stderr)
	}
	c, err := openCLI(ctx, path, envFile, true, stdout, stderr)
	if err != nil {
		return finish(err, stderr)
	}
	defer c.st.Close()
	return finish(fn(ctx, c, rest), stderr)
}

// wantsHelp reports a -h or --help among args.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "-help" || a == "--help" {
			return true
		}
	}
	return false
}

// jsonObject is the JSON of an audit detail.
func jsonObject(m map[string]any) (json.RawMessage, error) {
	b, err := json.Marshal(m)
	return b, err
}

// splitCLIFlags takes -c and -env (and their --forms) out of args, wherever
// they are, and returns the rest for the command's own flags.
func splitCLIFlags(args []string) (path, envFile string, rest []string, err error) {
	path, envFile = defaultServerYAML, defaultEnvFile
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if !strings.HasPrefix(a, "-") || (name != "c" && name != "env") {
			rest = append(rest, a)
			continue
		}
		if !hasVal {
			if i+1 >= len(args) {
				return "", "", nil, usageErr("flag -%s needs a value", name)
			}
			i++
			val = args[i]
		}
		if name == "c" {
			path = val
		} else {
			envFile = val
		}
	}
	return path, envFile, rest, nil
}

// newFlags is a command's flag set. Its usage names the command.
func newFlags(c *cli, name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.stderr)
	fs.Usage = func() {
		fmt.Fprintln(c.stderr, "usage: uptight "+usage)
		fs.PrintDefaults()
	}
	return fs
}

// oneUser parses a command that takes exactly one user and no flags.
func oneUser(ctx context.Context, c *cli, name string, args []string) (store.User, error) {
	fs := newFlags(c, name, name+" <name>")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return store.User{}, err
	}
	if len(pos) != 1 {
		fs.Usage()
		return store.User{}, usageErr("")
	}
	return c.user(ctx, pos[0])
}

func usersList(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "users list", "users list [--status S] [--role R] [--origin O] [--kind K] [-q text]")
	status := fs.String("status", "", "invited, active or disabled")
	role := fs.String("role", "", "only users with this role")
	origin := fs.String("origin", "", "native or header")
	kind := fs.String("kind", "", "person or service")
	query := fs.String("q", "", "part of the username, display name or email")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		fs.Usage()
		return usageErr("")
	}
	f := store.UserFilter{Status: *status, Origin: *origin, Kind: *kind, Query: *query}
	if *role != "" {
		if f.Role, err = parseRole(*role); err != nil {
			return err
		}
	}
	users, err := c.st.ListUsers(ctx, f)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Fprintln(c.stderr, "No users. Header users appear when the sign-in proxy first names them; "+
			"create one with: uptight users create <name> --role <role>")
		return nil
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tUSERNAME\tKIND\tORIGIN\tROLE\tSTATUS\tSIGN-IN\tLAST LOGIN")
	for _, u := range users {
		role := string(u.Role)
		if u.RoleSource != store.RoleSourceManual {
			role += " (" + u.RoleSource + ")"
		}
		status := u.Status
		if u.Locked {
			status += ", locked"
		}
		var signin []string
		if u.HasPassword {
			signin = append(signin, "password")
		}
		if u.TOTP {
			signin = append(signin, "totp")
		}
		if u.Passkeys > 0 {
			signin = append(signin, "passkey")
		}
		if u.Identities > 0 {
			signin = append(signin, "oidc")
		}
		if u.LiveTokens > 0 {
			signin = append(signin, plural(u.LiveTokens, "token"))
		}
		if len(signin) == 0 {
			signin = append(signin, "-")
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", u.ID, u.Username, u.Kind, u.Origin, role, status,
			strings.Join(signin, ","), when(u.LastLoginAt))
	}
	return tw.Flush()
}

// when formats an optional time for a table.
func when(t *time.Time) string {
	if t == nil {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func usersCreate(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "users create",
		"users create <name> --role R [--service] [--origin header|native] [--display-name D] [--email E]")
	role := fs.String("role", "", "none, viewer, responder, editor or admin (required)")
	service := fs.Bool("service", false, "a service account: it never signs in and only owns API tokens")
	origin := fs.String("origin", "", "header (the sign-in proxy names them; the default in header mode) or "+
		"native (they sign in to Uptight; the default in native mode)")
	display := fs.String("display-name", "", "display name")
	email := fs.String("email", "", "email address")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *role == "" {
		fs.Usage()
		return usageErr("")
	}
	o := *origin
	switch {
	case o == "" && (*service || c.sc.Auth.Native()):
		o = store.OriginNative
	case o == "":
		o = store.OriginHeader
	case o != store.OriginHeader && o != store.OriginNative:
		return usageErr("unknown --origin %q: use header or native", o)
	case o == store.OriginHeader && *service:
		return usageErr("a service account is always native: leave --origin out")
	}
	var name string
	if o == store.OriginHeader {
		name, err = headerUsername(pos[0])
	} else {
		name, err = normalizeUsername(pos[0])
	}
	if err != nil {
		return err
	}
	r, err := parseRole(*role)
	if err != nil {
		return err
	}
	kind := store.KindPerson
	if *service {
		kind = store.KindService
	}
	u, err := c.st.CreateUser(ctx, store.NewUser{Username: name, DisplayName: *display, Email: strings.TrimSpace(*email),
		Kind: kind, Origin: o, Role: r, CreatedBy: c.actor, CreatedVia: "cli"}, c.audit("user.create"))
	if errors.Is(err, store.ErrUserExists) {
		return fail("a user named %s exists already (usernames ignore case)", name)
	}
	if err != nil {
		return err
	}
	if *service {
		fmt.Fprintf(c.stderr, "Created service account %s (id %d, role %s). Give it a token with: "+
			"uptight tokens create --service %s\n", u.Username, u.ID, u.Role, u.Username)
		return nil
	}
	if o == store.OriginHeader {
		fmt.Fprintf(c.stderr, "Created header user %s (id %d, role %s). They sign in through your proxy, "+
			"which sends %s in X-Forwarded-User (ignoring case).\n", u.Username, u.ID, u.Role, u.Username)
		return nil
	}
	fmt.Fprintf(c.stderr, "Created %s (id %d, role %s). Send them this link to set a password. "+
		"It works once, within %s:\n", u.Username, u.ID, u.Role, ttlText(linkTTL(u)))
	_, err = c.createLink(ctx, u, store.LinkSetup, linkTTL(u), "auth.setup_link_created")
	return err
}

func usersDisable(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users disable", args)
	if err != nil {
		return err
	}
	if u.Status == store.StatusDisabled {
		fmt.Fprintf(c.stderr, "%s is disabled already.\n", u.Username)
		return nil
	}
	_, err = c.st.DisableUser(ctx, u.ID, c.actor, c.audit("user.disable"))
	if errors.Is(err, store.ErrLastAdmin) {
		return lastAdmin(u)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Disabled %s. Their sessions ended and their tokens stopped working.\n", u.Username)
	return nil
}

func usersEnable(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users enable", args)
	if err != nil {
		return err
	}
	if u.Status != store.StatusDisabled {
		fmt.Fprintf(c.stderr, "%s is not disabled.\n", u.Username)
		return nil
	}
	if _, err := c.st.EnableUser(ctx, u.ID, c.actor, c.audit("user.enable")); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Enabled %s.\n", u.Username)
	return nil
}

func usersSetRole(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "users set-role", "users set-role <name> <role>")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		fs.Usage()
		return usageErr("")
	}
	r, err := parseRole(pos[1])
	if err != nil {
		return err
	}
	u, err := c.user(ctx, pos[0])
	if err != nil {
		return err
	}
	before, after, err := c.st.SetUserRole(ctx, u.ID, r, store.RoleSourceManual, c.actor, c.audit("user.role_change"))
	switch {
	case errors.Is(err, store.ErrLastAdmin):
		return lastAdmin(u)
	case errors.Is(err, store.ErrConfigManaged):
		return fail("%s's role comes from server.yaml (auth.oidc admins). Change it there.", u.Username)
	case err != nil:
		return err
	}
	if before.Role == after.Role && before.RoleSource == after.RoleSource {
		fmt.Fprintf(c.stderr, "%s is %s already.\n", u.Username, r)
		return nil
	}
	fmt.Fprintf(c.stderr, "%s is now %s (was %s). The role is pinned: group mapping no longer changes it.\n",
		u.Username, after.Role, before.Role)
	return nil
}

// passwordUser refuses users who cannot have a password.
func passwordUser(u store.User) error {
	switch {
	case u.Kind == store.KindService:
		return fail("%s is a service account. Service accounts never sign in; they only own tokens.", u.Username)
	case u.Origin == store.OriginHeader:
		return fail("%s is a header user: the sign-in proxy names them, and they have no password.", u.Username)
	}
	return nil
}

func usersSetupLink(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "users setup-link", "users setup-link [--admin] <name>")
	admin := fs.Bool("admin", false, "create the user as an admin if needed, or make them admin")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		return usageErr("")
	}
	u, err := c.user(ctx, pos[0])
	var ee *exitError
	if errors.As(err, &ee) && *admin {
		name, nerr := normalizeUsername(pos[0])
		if nerr != nil {
			return nerr
		}
		u, err = c.st.CreateUser(ctx, store.NewUser{Username: name, Origin: store.OriginNative, Role: authz.RoleAdmin,
			CreatedBy: c.actor, CreatedVia: "cli"}, c.audit("user.create"))
		if err != nil {
			return err
		}
		fmt.Fprintf(c.stderr, "Created %s (id %d, role admin).\n", u.Username, u.ID)
	} else if err != nil {
		return err
	}
	if err := passwordUser(u); err != nil {
		return err
	}
	if _, err := c.st.PasswordOf(ctx, u.ID); err == nil {
		return fail("%s has a password already. To replace it: uptight users reset-password %s", u.Username, u.Username)
	} else if !errors.Is(err, store.ErrNoCredential) {
		return err
	}
	if *admin && u.Role != authz.RoleAdmin {
		_, after, err := c.st.SetUserRole(ctx, u.ID, authz.RoleAdmin, store.RoleSourceManual, c.actor, c.audit("user.role_change"))
		if errors.Is(err, store.ErrConfigManaged) {
			return fail("%s's role comes from server.yaml (auth.oidc admins). Change it there.", u.Username)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(c.stderr, "%s is now admin (was %s).\n", u.Username, u.Role)
		u = after
	}
	fmt.Fprintf(c.stderr, "Send %s this link to set a password. It works once, within %s:\n", u.Username, ttlText(linkTTL(u)))
	_, err = c.createLink(ctx, u, store.LinkSetup, linkTTL(u), "auth.setup_link_created")
	return err
}

func usersResetPassword(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users reset-password", args)
	if err != nil {
		return err
	}
	if err := passwordUser(u); err != nil {
		return err
	}
	if _, err := c.st.PasswordOf(ctx, u.ID); errors.Is(err, store.ErrNoCredential) {
		return fail("%s has no password yet. Send a setup link instead: uptight users setup-link %s", u.Username, u.Username)
	} else if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Send %s this link to choose a new password. It works once, within %s. "+
		"Their password works until then.\n", u.Username, ttlText(linkTTL(u)))
	_, err = c.createLink(ctx, u, store.LinkReset, linkTTL(u), "auth.password_reset_link")
	return err
}

func usersTOTPReset(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users totp-reset", args)
	if err != nil {
		return err
	}
	a := c.audit("auth.totp_removed")
	a.Target = u.Username
	err = c.st.DeleteTOTP(ctx, u.ID, a)
	if errors.Is(err, store.ErrNoCredential) {
		fmt.Fprintf(c.stderr, "%s has no two-factor enrolment.\n", u.Username)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Removed %s's two-factor enrolment and recovery codes. "+
		"They enrol again at their next sign-in when the policy requires it.\n", u.Username)
	return nil
}

// usersPasskeyReset removes all of a user's passkeys (a lost device, or
// after a suspected compromise: a password reset does not remove them).
func usersPasskeyReset(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users passkey-reset", args)
	if err != nil {
		return err
	}
	a := c.audit("auth.passkeys_reset")
	a.Target = u.Username
	removed, revoked, err := c.st.DeletePasskeys(ctx, u.ID, a)
	if err != nil {
		return err
	}
	if removed == 0 {
		fmt.Fprintf(c.stderr, "%s has no passkeys.\n", u.Username)
		return nil
	}
	fmt.Fprintf(c.stderr, "Removed %s of %s and ended %s made with them. "+
		"Their password and other sessions still work; end those with: uptight users revoke-sessions %s\n",
		plural(int(removed), "passkey"), u.Username, plural(int(revoked), "session"), u.Username)
	return nil
}

func usersUnlock(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users unlock", args)
	if err != nil {
		return err
	}
	if !u.Locked && u.FailedLogins == 0 {
		fmt.Fprintf(c.stderr, "%s is not locked.\n", u.Username)
		return nil
	}
	if _, err := c.st.UnlockUser(ctx, u.ID, c.actor, c.audit("user.unlock")); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Unlocked %s.\n", u.Username)
	return nil
}

func usersRevokeSessions(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users revoke-sessions", args)
	if err != nil {
		return err
	}
	n, err := c.st.DeleteUserSessions(ctx, u.ID, 0)
	if err != nil {
		return err
	}
	if err := c.recordAudit(ctx, "auth.session_revoked", "user", u.Username,
		map[string]any{"reason": "cli", "by": c.actor, "sessions_revoked": n}); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Ended %s of %s. Their tokens still work; revoke them with: uptight tokens revoke <id>\n",
		plural(int(n), "session"), u.Username)
	return nil
}

func usersBreakGlass(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users break-glass", args)
	if err != nil {
		return err
	}
	switch {
	case u.Kind == store.KindService:
		return fail("%s is a service account. Service accounts never sign in.", u.Username)
	case u.Origin == store.OriginHeader:
		return fail("%s is a header user: the sign-in proxy signs them in, not Uptight.", u.Username)
	}
	fmt.Fprintf(c.stderr, "This link signs %s in once, within %s, even when local passwords are off. "+
		"The session lasts at most %s. Admins see a notice for 7 days.\n", u.Username, ttlText(breakGlassTTL), ttlText(breakGlassMaxAge))
	_, err = c.createLink(ctx, u, store.LinkBreakGlass, breakGlassTTL, "auth.break_glass")
	return err
}

func usersImportActors(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "users import-actors", "users import-actors [--all | <name>...] [--role R]")
	all := fs.Bool("all", false, "import every listed name")
	role := fs.String("role", "", "role of the new users (default auth.header.default_role)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if *all && len(pos) > 0 {
		fs.Usage()
		return usageErr("")
	}
	var tokens []string
	for _, t := range c.sc.Maintenance.Tokens {
		tokens = append(tokens, t.Name)
	}
	actors, err := c.st.AuditActorsWithoutUser(ctx, tokens)
	if err != nil {
		return err
	}
	if !*all && len(pos) == 0 {
		if len(actors) == 0 {
			fmt.Fprintln(c.stderr, "Every person in the audit log is a user already.")
			return nil
		}
		tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tAUDIT ROWS\tLAST SEEN")
		for _, a := range actors {
			fmt.Fprintf(tw, "%s\t%d\t%s\n", a.Name, a.Rows, when(&a.LastAt))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(c.stderr, "These names acted before users were recorded. Create them as header users with: "+
			"uptight users import-actors --all, or name them: uptight users import-actors <name>...")
		return nil
	}
	r := c.sc.Auth.Header.DefaultRole
	source := store.RoleSourceDefault
	if *role != "" {
		if r, err = parseRole(*role); err != nil {
			return err
		}
		source = store.RoleSourceManual
	}
	known := map[string]string{}
	for _, a := range actors {
		known[strings.ToLower(a.Name)] = a.Name
	}
	names := pos
	if *all {
		names = nil
		for _, a := range actors {
			names = append(names, a.Name)
		}
	}
	created := 0
	for _, n := range names {
		name, ok := known[strings.ToLower(n)]
		if !ok {
			fmt.Fprintf(c.stderr, "Skipped %s: not an audit actor without a user.\n", n)
			continue
		}
		a := c.audit("user.create")
		a.Detail, _ = jsonObject(map[string]any{"import": "audit_actors"})
		u, err := c.st.CreateUser(ctx, store.NewUser{Username: name, Origin: store.OriginHeader, Role: r, RoleSource: source,
			CreatedBy: c.actor, CreatedVia: "cli"}, a)
		if errors.Is(err, store.ErrUserExists) {
			fmt.Fprintf(c.stderr, "Skipped %s: a user of that name exists.\n", name)
			continue
		}
		if err != nil {
			return err
		}
		created++
		fmt.Fprintf(c.stdout, "%s\t%s\n", u.Username, u.Role)
	}
	fmt.Fprintf(c.stderr, "Created %s.\n", plural(created, "header user"))
	return nil
}

func usersInviteHeader(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "users invite-header", "users invite-header --provider P [--all | <name>...] [--subject S] [--email E]")
	provider := fs.String("provider", "", "the auth.oidc provider name (required)")
	all := fs.Bool("all", false, "invite every active header user")
	subject := fs.String("subject", "", "the IdP subject (sub) of the one user named")
	email := fs.String("email", "", "the email of the one user named, when it is not set")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if *provider == "" || (*all && len(pos) > 0) || ((*subject != "" || *email != "") && len(pos) != 1) {
		fs.Usage()
		return usageErr("")
	}
	found := false
	var names []string
	for _, p := range c.sc.Auth.OIDC {
		names = append(names, p.Name)
		found = found || p.Name == *provider
	}
	if !found {
		if len(names) == 0 {
			return fail("server.yaml has no auth.oidc providers. Add the provider first.")
		}
		return fail("no auth.oidc provider %q in server.yaml (it has: %s)", *provider, strings.Join(names, ", "))
	}
	headers, err := c.st.ListUsers(ctx, store.UserFilter{Origin: store.OriginHeader})
	if err != nil {
		return err
	}
	if !*all && len(pos) == 0 {
		tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "USERNAME\tROLE\tEMAIL\tINVITE")
		n := 0
		for _, u := range headers {
			if u.Status == store.StatusDisabled {
				continue
			}
			n++
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Username, u.Role, inviteEmail(u.User), inviteState(u.User))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		if n == 0 {
			fmt.Fprintln(c.stderr, "There are no active header users to invite.")
			return nil
		}
		fmt.Fprintf(c.stderr, "Invite them with: uptight users invite-header --provider %s --all, "+
			"or name them. An invite is claimed at the user's first sign-in with %s, by subject or verified email, "+
			"within 7 days. The user keeps their username, role and history.\n", *provider, *provider)
		return nil
	}
	var targets []store.User
	if *all {
		for _, u := range headers {
			if u.Status != store.StatusDisabled {
				targets = append(targets, u.User)
			}
		}
	} else {
		for _, n := range pos {
			u, err := c.user(ctx, n)
			if err != nil {
				return err
			}
			targets = append(targets, u)
		}
	}
	invited := 0
	for _, u := range targets {
		switch {
		case u.Origin != store.OriginHeader:
			fmt.Fprintf(c.stderr, "Skipped %s: not a header user.\n", u.Username)
			continue
		case u.Status == store.StatusDisabled:
			fmt.Fprintf(c.stderr, "Skipped %s: disabled.\n", u.Username)
			continue
		}
		if *email != "" && u.Email == "" {
			if u, err = c.st.SetUserProfile(ctx, u.ID, store.UserProfile{DisplayName: u.DisplayName,
				Email: strings.TrimSpace(*email)}, c.actor); err != nil {
				return err
			}
		}
		if u.Email == "" && looksLikeEmail(u.Username) {
			if u, err = c.st.SetUserProfile(ctx, u.ID, store.UserProfile{DisplayName: u.DisplayName,
				Email: u.Username}, c.actor); err != nil {
				return err
			}
		}
		if *subject == "" && u.Email == "" {
			fmt.Fprintf(c.stderr, "Skipped %s: no email to match. Name them alone with --email or --subject.\n", u.Username)
			continue
		}
		if _, err := c.st.SetUserInvite(ctx, u.ID, *provider, *subject, inviteTTL, c.actor, c.audit("user.invite")); err != nil {
			return err
		}
		invited++
		match := "verified email " + u.Email
		if *subject != "" {
			match = "subject " + *subject
		}
		fmt.Fprintf(c.stdout, "%s\t%s\n", u.Username, match)
	}
	fmt.Fprintf(c.stderr, "Invited %s to sign in with %s, within 7 days.\n", plural(invited, "header user"), *provider)
	return nil
}

func inviteEmail(u store.User) string {
	switch {
	case u.Email != "":
		return u.Email
	case looksLikeEmail(u.Username):
		return u.Username + " (from the username)"
	}
	return "-"
}

func inviteState(u store.User) string {
	if u.InviteProvider == "" || u.InviteExpiresAt == nil || u.InviteExpiresAt.Before(time.Now()) {
		return "-"
	}
	return u.InviteProvider + " until " + when(u.InviteExpiresAt)
}

// looksLikeEmail reports a proxy username that is an email address.
func looksLikeEmail(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	return ok && local != "" && strings.Contains(domain, ".") && !strings.ContainsAny(s, " \t<>")
}

func usersPurge(ctx context.Context, c *cli, args []string) error {
	u, err := oneUser(ctx, c, "users purge", args)
	if err != nil {
		return err
	}
	if _, err := c.st.PurgeUserPII(ctx, u.ID, c.actor, c.audit("user.purge")); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Blanked the email and display name of %s, and the emails of their identities. "+
		"The user and their audit history stay.\n", u.Username)
	return nil
}
