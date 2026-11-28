package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

const tokensUsage = `usage: uptight tokens <command> [flags]

commands:
  create (--service S | --user U) [--role R] [--expires 90d] [--kind api|mcp] [--name N]
                  create an API or MCP token and print it once. --service creates
                  the service account when it does not exist
  list [--user U | --service S] [--kind K] [--all]
                  list live tokens (--all adds revoked and expired ones)
  revoke <id>     revoke a token

Every command takes -c server.yaml (default /etc/uptight/server.yaml) and
opens its database.`

// runTokens implements `uptight tokens <command>`.
func runTokens(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, tokensUsage)
		return 2
	}
	cmds := map[string]func(context.Context, *cli, []string) error{
		"create": tokensCreate,
		"list":   tokensList,
		"revoke": tokensRevoke,
	}
	run, ok := cmds[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "unknown command %q\n\n%s\n", args[0], tokensUsage)
		return 2
	}
	return runCLICommand(args[1:], run, stdout, stderr)
}

// parseLifetime reads a token lifetime: a Go duration (2160h) or whole
// days (90d).
func parseLifetime(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if d, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n <= 0 {
			return 0, usageErr("--expires %q: use days such as 90d, or hours such as 2160h", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, usageErr("--expires %q: use days such as 90d, or hours such as 2160h", s)
	}
	return d, nil
}

func tokensCreate(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "tokens create",
		"tokens create (--service S | --user U) [--role R] [--expires 90d] [--kind api|mcp] [--name N]")
	service := fs.String("service", "", "the service account that owns the token (created when missing)")
	user := fs.String("user", "", "the person who owns the token (a personal token)")
	role := fs.String("role", "", "the token's role, at most the owner's (default the owner's role)")
	expires := fs.String("expires", "", "lifetime, such as 90d (default auth.tokens.default_lifetime)")
	kind := fs.String("kind", auth.KindAPI, "api (opens /api/) or mcp (opens /mcp)")
	name := fs.String("name", "", "a name to tell the token apart (default cli-<date>)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || (*service == "") == (*user == "") {
		fs.Usage()
		return usageErr("")
	}
	if *kind != auth.KindAPI && *kind != auth.KindMCP {
		return usageErr("--kind %q: use api or mcp", *kind)
	}
	var r authz.Role
	if *role != "" {
		if r, err = parseRole(*role); err != nil {
			return err
		}
		if r == authz.RoleNone {
			return usageErr("a token needs a role above none")
		}
	}
	tokens := c.sc.Auth.Tokens
	lifetime := tokens.DefaultLifetime.Duration
	if *expires != "" {
		if lifetime, err = parseLifetime(*expires); err != nil {
			return err
		}
	}
	if max := tokens.MaxLifetime.Duration; max > 0 && lifetime > max {
		return fail("--expires is longer than auth.tokens.max_lifetime (%s). Tokens always expire.", ttlText(max))
	}
	if lifetime <= 0 {
		return fail("auth.tokens.default_lifetime is not set; pass --expires")
	}

	var owner store.User
	if *service != "" {
		owner, err = c.serviceAccount(ctx, *service, r)
	} else {
		owner, err = c.user(ctx, *user)
		if err == nil && owner.Kind == store.KindService {
			err = fail("%s is a service account: use --service %s", owner.Username, owner.Username)
		}
	}
	if err != nil {
		return err
	}
	if r == "" {
		r = owner.Role
	}
	switch {
	case owner.Status != store.StatusActive:
		return fail("%s is %s. Tokens need an active owner.", owner.Username, owner.Status)
	case owner.Origin == store.OriginHeader && !c.sc.Auth.Header.Tokens:
		return fail("%s signs in through the proxy, and header users cannot own tokens: a token would keep "+
			"working after the proxy drops them. Use --service, or set auth.header.tokens: true in server.yaml.",
			owner.Username)
	case owner.Role == authz.RoleNone:
		return fail("%s has no role yet (none). Give them one first: uptight users set-role %s <role>",
			owner.Username, owner.Username)
	case !owner.Role.AtLeast(r):
		return fail("%s is %s; their token cannot be %s. A token's role is at most its owner's.",
			owner.Username, owner.Role, r)
	}
	if *name == "" {
		*name = "cli-" + time.Now().UTC().Format("20060102-150405")
	}
	tok, display := auth.NewDBToken(*kind)
	t, err := c.st.CreateAPIToken(ctx, store.NewAPIToken{Name: *name, Kind: *kind, TokenHash: auth.HashToken(tok),
		Prefix: display, OwnerID: owner.ID, Role: r, CreatedBy: c.actor, Lifetime: lifetime}, c.audit("token.create"))
	if errors.Is(err, store.ErrTokenNameTaken) {
		return fail("%s has a live token named %q. Pick another --name.", owner.Username, *name)
	}
	if err != nil {
		return err
	}
	fmt.Fprintln(c.stdout, tok)
	fmt.Fprintf(c.stderr, "Created %s token %d %q for %s, role %s, expires %s. It is shown only now.\n",
		t.Kind, t.ID, t.Name, owner.Username, t.Role, t.ExpiresAt.Local().Format("2006-01-02 15:04"))
	return nil
}

// serviceAccount returns the service account name, creating it with role r
// when it does not exist (then r is required).
func (c *cli) serviceAccount(ctx context.Context, name string, r authz.Role) (store.User, error) {
	u, err := c.st.UserByUsername(ctx, name)
	if err == nil {
		if u.Kind != store.KindService {
			return store.User{}, fail("%s is a person, not a service account: use --user %s", u.Username, u.Username)
		}
		return u, nil
	}
	if !errors.Is(err, store.ErrUserNotFound) {
		return store.User{}, err
	}
	n, err := normalizeUsername(name)
	if err != nil {
		return store.User{}, err
	}
	if r == "" {
		return store.User{}, usageErr("service account %s does not exist. Pass --role to create it with that role", n)
	}
	u, err = c.st.CreateUser(ctx, store.NewUser{Username: n, Kind: store.KindService, Origin: store.OriginNative, Role: r,
		CreatedBy: c.actor, CreatedVia: "cli"}, c.audit("user.create"))
	if err != nil {
		return store.User{}, err
	}
	fmt.Fprintf(c.stderr, "Created service account %s (id %d, role %s).\n", u.Username, u.ID, u.Role)
	return u, nil
}

func tokensList(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "tokens list", "tokens list [--user U | --service S] [--kind api|mcp] [--all]")
	user := fs.String("user", "", "only this person's tokens")
	service := fs.String("service", "", "only this service account's tokens")
	kind := fs.String("kind", "", "api or mcp")
	all := fs.Bool("all", false, "include revoked and expired tokens")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 || (*user != "" && *service != "") {
		fs.Usage()
		return usageErr("")
	}
	f := store.APITokenFilter{Kind: *kind, All: *all}
	if owner := *user + *service; owner != "" {
		u, err := c.user(ctx, owner)
		if err != nil {
			return err
		}
		f.OwnerID = u.ID
	}
	list, err := c.st.ListAPITokens(ctx, f)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(c.stderr, "No tokens. Tokens from server.yaml (api_token, mcp.tokens, maintenance.tokens) are not listed.")
		return nil
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tKIND\tOWNER\tROLE\tTOKEN\tEXPIRES\tLAST USED\tSTATUS")
	for _, t := range list {
		prefix := auth.PrefixAPI
		if t.Kind == auth.KindMCP {
			prefix = auth.PrefixMCP
		}
		status := "live"
		switch {
		case t.RevokedAt != nil:
			status = "revoked"
		case t.Expired:
			status = "expired"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", t.ID, t.Name, t.Kind, t.Owner, t.Role,
			prefix+t.Prefix+"…", t.ExpiresAt.Local().Format("2006-01-02"), when(t.LastUsedAt), status)
	}
	return tw.Flush()
}

func tokensRevoke(ctx context.Context, c *cli, args []string) error {
	fs := newFlags(c, "tokens revoke", "tokens revoke <id>")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fs.Usage()
		return usageErr("")
	}
	id, err := strconv.ParseInt(pos[0], 10, 64)
	if err != nil {
		return usageErr("token id %q: use the number from: uptight tokens list", pos[0])
	}
	t, err := c.st.RevokeAPIToken(ctx, id, 0, c.actor, c.audit("token.revoke"))
	if errors.Is(err, store.ErrTokenNotFound) {
		return fail("no live token %d (list them with: uptight tokens list --all)", id)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Revoked %s token %d %q of %s.\n", t.Kind, t.ID, t.Name, t.Owner)
	return nil
}
