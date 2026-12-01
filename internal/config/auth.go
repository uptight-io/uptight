package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/secrets"
)

// The values of auth.mode.
const (
	// AuthModeHeader trusts the identity header that uptight-web forwards
	// from a sign-in proxy. It is the default when the auth block is absent.
	AuthModeHeader = "header"
	// AuthModeNative turns on Uptight's own sign-in (local accounts, OIDC).
	AuthModeNative = "native"
)

// MinWebTokenLen is the shortest relay token (auth.web_tokens).
const MinWebTokenLen = 32

// The session and token limits of section 5 of the sign-in design.
const (
	maxAbsoluteTimeout = 720 * time.Hour
	maxTokenLifetime   = 8760 * time.Hour
	maxClockSkew       = 5 * time.Minute
	minRevalidateEvery = time.Minute
)

// roleList is the roles in order, for error messages.
const roleList = "none, viewer, responder, editor or admin"

// providerNameRe is the rule for auth.oidc[].name, which is part of the
// callback path.
var providerNameRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// AuthConfig is server.yaml's auth block (README "Users and roles"). It is
// read at startup only. LoadServerConfig resolves every ${secret:name} in
// it, so SecretKey, PreviousSecretKeys, WebTokens[].Token and
// OIDC[].ClientSecret hold the secret values themselves.
type AuthConfig struct {
	// Mode is header (the default) or native.
	Mode string `yaml:"mode"`
	// SecretKey is base64 of 32 bytes. It seals TOTP seeds, IdP tokens and
	// push keys. UPTIGHT_AUTH_SECRET_KEY overrides it.
	SecretKey string `yaml:"secret_key"`
	// PreviousSecretKeys only decrypt, during a key rotation.
	PreviousSecretKeys []string `yaml:"previous_secret_keys"`
	// APITokenAccess says what api_token opens under /api/ in native mode:
	// off (the default; it stays the HA cluster secret) or admin. In
	// header mode it is always admin.
	APITokenAccess string `yaml:"api_token_access"`
	// WebTokens are the relay tokens uptight-web sends. UPTIGHT_WEB_TOKEN
	// adds one named "env".
	WebTokens []WebToken          `yaml:"web_tokens"`
	Header    HeaderAuthConfig    `yaml:"header"`
	Session   SessionConfig       `yaml:"session"`
	Local     LocalAuthConfig     `yaml:"local"`
	Tokens    TokenLifetimeConfig `yaml:"tokens"`
	OIDC      []OIDCProvider      `yaml:"oidc"`
	Push      PushConfig          `yaml:"push"`
}

// WebToken is one relay token. Alone it opens only the sign-in endpoints
// and public status pages.
type WebToken struct {
	Name  string `yaml:"name"`
	Token string `yaml:"token"`
}

// HeaderAuthConfig covers header users: the identity header uptight-web
// forwards from a sign-in proxy.
type HeaderAuthConfig struct {
	// Enabled accepts header users in native mode too (combined mode, for a
	// cutover from a proxy). Header mode always accepts them.
	Enabled bool `yaml:"enabled"`
	// DefaultRole is the role of a new header user: admin in header mode,
	// none in native mode. Combined mode allows only none or viewer.
	DefaultRole authz.Role `yaml:"default_role"`
	// RoleMapping maps the proxy's groups to roles (Team).
	RoleMapping []RoleMapping `yaml:"role_mapping"`
	// Tokens lets header users own API and MCP tokens. It is off by
	// default: a token works against central directly, so removing a
	// person at the proxy would no longer cut them off. Service accounts
	// own tokens either way.
	Tokens bool `yaml:"tokens"`
}

// RoleMapping gives members of Group the role Role (Team).
type RoleMapping struct {
	Group string     `yaml:"group"`
	Role  authz.Role `yaml:"role"`
}

// SessionConfig sets the session timeouts. A device session ("keep me
// signed in") exists only while both device timeouts are above 0.
type SessionConfig struct {
	IdleTimeout     Duration `yaml:"idle_timeout"`     // default 8h
	AbsoluteTimeout Duration `yaml:"absolute_timeout"` // default 24h, at most 720h
	// The device timeouts are pointers because 0 has a meaning: it removes
	// "keep me signed in". LoadServerConfig always sets them.
	DeviceIdleTimeout     *Duration `yaml:"device_idle_timeout"`     // default 336h
	DeviceAbsoluteTimeout *Duration `yaml:"device_absolute_timeout"` // default 720h
	ReauthWindow          Duration  `yaml:"reauth_window"`           // default 15m
}

// DeviceIdle is the device session idle timeout (0 when turned off).
func (s SessionConfig) DeviceIdle() time.Duration {
	if s.DeviceIdleTimeout == nil {
		return 336 * time.Hour
	}
	return s.DeviceIdleTimeout.Duration
}

// DeviceAbsolute is the device session absolute timeout (0 when turned off).
func (s SessionConfig) DeviceAbsolute() time.Duration {
	if s.DeviceAbsoluteTimeout == nil {
		return 720 * time.Hour
	}
	return s.DeviceAbsoluteTimeout.Duration
}

// DeviceSessions reports whether "keep me signed in" is offered.
func (s SessionConfig) DeviceSessions() bool { return s.DeviceIdle() > 0 && s.DeviceAbsolute() > 0 }

// LocalAuthConfig covers local accounts (username, password, TOTP,
// passkeys).
type LocalAuthConfig struct {
	Enabled *bool `yaml:"enabled"` // default true
	// RequireTOTP is none, admin (the default) or all.
	RequireTOTP       string        `yaml:"require_totp"`
	PasswordMinLength int           `yaml:"password_min_length"` // default 12, at least 8
	Lockout           LockoutConfig `yaml:"lockout"`
	// Passkeys lets local accounts add passkeys (WebAuthn) and sign in
	// with them. Default true; they also need a public_url PasskeyRP
	// accepts.
	Passkeys *bool `yaml:"passkeys"`
}

// On reports whether local accounts may sign in (the default).
func (l LocalAuthConfig) On() bool { return l.Enabled == nil || *l.Enabled }

// PasskeysOn reports whether local accounts may use passkeys (the
// default, while local accounts are on).
func (l LocalAuthConfig) PasskeysOn() bool { return l.On() && (l.Passkeys == nil || *l.Passkeys) }

// PasskeyRP derives the WebAuthn relying party of central from publicURL:
// the RP ID is its host, lowercased (never a parent domain), and the
// origin scheme://host[:port], without the scheme's default port, as a
// browser writes it. Passkeys need native mode, a host that is an ASCII
// DNS name (not an IP address, no trailing dot) and https, or plain http
// on localhost or a name under .localhost. err says in words why
// passkeys are not available; it is never a config error.
func PasskeyRP(a AuthConfig, publicURL string) (rpID, origin string, err error) {
	if !a.Native() {
		return "", "", errors.New("header mode")
	}
	if strings.TrimSpace(publicURL) == "" {
		return "", "", errors.New("public_url is not set")
	}
	u, perr := url.Parse(strings.TrimSpace(publicURL))
	if perr != nil {
		return "", "", errors.New("public_url is not a URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", "", errors.New("public_url is not http or https")
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "":
		return "", "", errors.New("public_url has no host")
	case strings.ContainsFunc(host, func(r rune) bool { return r >= 0x80 }):
		return "", "", errors.New("host is not ASCII; write it in punycode (xn--…)")
	case strings.HasSuffix(host, "."):
		return "", "", errors.New("host ends with a dot")
	case net.ParseIP(host) != nil || strings.Contains(host, ":"):
		return "", "", errors.New("host is an IP address")
	case !dnsName(host):
		return "", "", errors.New("host is not a DNS name")
	case scheme == "http" && host != "localhost" && !strings.HasSuffix(host, ".localhost"):
		return "", "", errors.New("plain http on a host that is not localhost")
	}
	origin = scheme + "://" + host
	if port := u.Port(); port != "" && !(scheme == "https" && port == "443") && !(scheme == "http" && port == "80") {
		origin += ":" + port
	}
	return host, origin, nil
}

// dnsName reports whether host is a DNS name of letters, digits and
// hyphens, with labels of 1 to 63 characters, at most 253 in all, and a
// last label that is not all digits (that is an IPv4 address).
func dnsName(host string) bool {
	if len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// LockoutConfig locks an account's password login for Duration after
// Attempts failures within Window.
type LockoutConfig struct {
	Attempts int      `yaml:"attempts"` // default 10
	Window   Duration `yaml:"window"`   // default 15m
	Duration Duration `yaml:"duration"` // default 15m
}

// TokenLifetimeConfig bounds the lifetime of DB API and MCP tokens. No
// token lives forever.
type TokenLifetimeConfig struct {
	DefaultLifetime Duration `yaml:"default_lifetime"` // default 2160h (90 days)
	MaxLifetime     Duration `yaml:"max_lifetime"`     // default and limit 8760h (365 days)
}

// PushConfig turns on the Web Push channel (a later release).
type PushConfig struct {
	Enabled bool `yaml:"enabled"`
}

// OIDCProvider is one OpenID Connect provider. Preset fills the defaults.
type OIDCProvider struct {
	// Name is [a-z0-9-]{1,32}; the callback path is
	// <public_url>/auth/oidc/<name>/callback.
	Name    string `yaml:"name"`
	Preset  string `yaml:"preset"` // okta | entra | google | keycloak | authentik | generic (default)
	Display string `yaml:"display"`
	Issuer  string `yaml:"issuer"`
	// ClientID and ClientSecret identify Uptight at the provider. The
	// secret is required (public clients are refused);
	// UPTIGHT_OIDC_<NAME>_CLIENT_SECRET overrides it.
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
	// ClientAuth is client_secret_basic (the default) or client_secret_post.
	ClientAuth  string   `yaml:"client_auth"`
	Scopes      []string `yaml:"scopes"`
	SigningAlgs []string `yaml:"signing_algs"` // RS256, PS256, ES256; default RS256
	// UsernameClaim names the claim that becomes the username. Empty means
	// the first of preferred_username, email and sub with a value.
	UsernameClaim string `yaml:"username_claim"`
	// GroupsClaim names the claim holding groups. Empty means none.
	GroupsClaim string   `yaml:"groups_claim"`
	ClockSkew   Duration `yaml:"clock_skew"` // default 60s, at most 5m
	// The access policy. JIT needs at least one of them.
	AllowedGroups        []string          `yaml:"allowed_groups"`
	AllowedEmailDomains  []string          `yaml:"allowed_email_domains"`
	RequiredClaims       map[string]string `yaml:"required_claims"`
	RequiredAMR          []string          `yaml:"required_amr"`
	JIT                  OIDCJIT           `yaml:"jit"`
	AllowAnyUserOfIssuer bool              `yaml:"allow_any_user_of_issuer"`
	// LinkExisting is off (the default), header_by_verified_email or
	// header_by_username.
	LinkExisting string `yaml:"link_existing"`
	// RoleMapping, RoleMappingDefault and RequireGroup map IdP groups to
	// roles (Team).
	RoleMapping        []RoleMapping `yaml:"role_mapping"`
	RoleMappingDefault authz.Role    `yaml:"role_mapping_default"`
	RequireGroup       bool          `yaml:"require_group"`
	// Admins are "sub:<subject>" or "email:<verified email>" entries made
	// admin at each login.
	Admins []string `yaml:"admins"`
	// Logout is none (the default) or rp_initiated.
	Logout string `yaml:"logout"`
	// RevalidateEvery refreshes the IdP tokens this often; 0 is off.
	RevalidateEvery Duration `yaml:"revalidate_every"`
	// InsecureHTTP allows an http issuer. For test containers only.
	InsecureHTTP bool `yaml:"insecure_http"`
}

// OIDCJIT creates users at their first sign-in.
type OIDCJIT struct {
	Enabled     bool       `yaml:"enabled"`
	DefaultRole authz.Role `yaml:"default_role"` // default none (pending)
}

// UsernameClaims is the claims tried in order for the username.
func (p OIDCProvider) UsernameClaims() []string {
	if p.UsernameClaim != "" {
		return []string{p.UsernameClaim}
	}
	return slices.Clone(defaultUsernameClaims)
}

// ClientSecretEnv is the environment variable that overrides the client
// secret of the provider named name.
func ClientSecretEnv(name string) string {
	return "UPTIGHT_OIDC_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_")) + "_CLIENT_SECRET"
}

// Native reports whether Uptight's own sign-in is on.
func (a AuthConfig) Native() bool { return a.Mode == AuthModeNative }

// Combined reports whether native mode also accepts header users.
func (a AuthConfig) Combined() bool { return a.Native() && a.Header.Enabled }

// HeaderAllowed reports whether X-Forwarded-User names a user: always in
// header mode, and in combined mode.
func (a AuthConfig) HeaderAllowed() bool { return !a.Native() || a.Header.Enabled }

// UsesRoleMapping reports whether any group to role mapping is configured.
// Mapping is a Team feature; without it the mapping is ignored with a
// warning, never refused.
func (a AuthConfig) UsesRoleMapping() bool {
	if len(a.Header.RoleMapping) > 0 {
		return true
	}
	for _, p := range a.OIDC {
		if len(p.RoleMapping) > 0 {
			return true
		}
	}
	return false
}

// Keys returns the decoded secret key and previous keys. current is nil
// when no secret_key is set.
func (a AuthConfig) Keys() (current []byte, previous [][]byte, err error) {
	if a.SecretKey != "" {
		if current, err = auth.DecodeKey(a.SecretKey); err != nil {
			return nil, nil, fmt.Errorf("auth.secret_key %w", err)
		}
	}
	for i, k := range a.PreviousSecretKeys {
		b, err := auth.DecodeKey(k)
		if err != nil {
			return nil, nil, fmt.Errorf("auth.previous_secret_keys[%d] %w", i, err)
		}
		previous = append(previous, b)
	}
	return current, previous, nil
}

// Warnings returns what central logs as WARN at start about the auth block.
// The Team check for role mapping is not here: see UsesRoleMapping.
func (a AuthConfig) Warnings() []string {
	var w []string
	if !a.Native() && len(a.OIDC) > 0 {
		w = append(w, "auth.oidc is ignored in header mode; set auth.mode: native to turn on sign-in")
	}
	if a.Combined() {
		w = append(w, "auth.header.enabled is on: header users are accepted next to sign-in. "+
			"It is meant for a cutover; turn it off once everyone signs in")
	}
	for _, p := range a.OIDC {
		if p.LinkExisting == "header_by_username" {
			w = append(w, fmt.Sprintf("auth.oidc %q: link_existing: header_by_username links a header user whose name equals "+
				"the username claim. It is safe only when users cannot edit that claim at the provider (Okta login, Entra UPN)", p.Name))
		}
		if p.InsecureHTTP {
			w = append(w, fmt.Sprintf("auth.oidc %q: insecure_http is on. Use it for tests only", p.Name))
		}
	}
	return w
}

// CanonicalHash is a hex SHA-256 of the auth block with defaults applied
// and every secret left out. Two nodes with the same settings give the
// same value, however the YAML was written.
func (a AuthConfig) CanonicalHash() string {
	sum := sha256.Sum256(a.canonical(false))
	return hex.EncodeToString(sum[:])
}

// AuthHMAC is HMAC-SHA256 keyed by apiToken over the canonical auth block
// including the secret values, in hex. HA nodes publish it as
// cluster_nodes.auth_hash: equal values mean identical auth blocks, secret
// key and relay tokens, and the value reveals nothing without the
// api_token.
func (a AuthConfig) AuthHMAC(apiToken string) string {
	m := hmac.New(sha256.New, []byte(apiToken))
	m.Write(a.canonical(true))
	return hex.EncodeToString(m.Sum(nil))
}

// canonical is the JSON of a copy of a with defaults applied, relay tokens
// sorted by name and, unless withSecrets, the secrets blanked.
func (a AuthConfig) canonical(withSecrets bool) []byte {
	n := a.clone()
	applyAuthDefaults(&n)
	sort.SliceStable(n.WebTokens, func(i, j int) bool { return n.WebTokens[i].Name < n.WebTokens[j].Name })
	if !withSecrets {
		n.SecretKey = ""
		n.PreviousSecretKeys = nil
		for i := range n.WebTokens {
			n.WebTokens[i].Token = ""
		}
		for i := range n.OIDC {
			n.OIDC[i].ClientSecret = ""
		}
	}
	b, err := json.Marshal(n)
	if err != nil { // only plain strings, numbers and maps of strings
		panic(err)
	}
	return append([]byte("uptight-auth-v1\n"), b...)
}

// clone copies the slices that applyAuthDefaults and canonical change.
func (a AuthConfig) clone() AuthConfig {
	n := a
	n.PreviousSecretKeys = slices.Clone(a.PreviousSecretKeys)
	n.WebTokens = slices.Clone(a.WebTokens)
	n.OIDC = slices.Clone(a.OIDC)
	return n
}

// applyAuthEnv applies UPTIGHT_AUTH_SECRET_KEY, the
// UPTIGHT_OIDC_<NAME>_CLIENT_SECRET overrides and the UPTIGHT_WEB_TOKEN
// relay token. It returns the index of that token in WebTokens, or -1.
func applyAuthEnv(a *AuthConfig) int {
	if v := os.Getenv("UPTIGHT_AUTH_SECRET_KEY"); v != "" {
		a.SecretKey = v
	}
	for i := range a.OIDC {
		if a.OIDC[i].Name == "" {
			continue
		}
		if v := os.Getenv(ClientSecretEnv(a.OIDC[i].Name)); v != "" {
			a.OIDC[i].ClientSecret = v
		}
	}
	if v := os.Getenv("UPTIGHT_WEB_TOKEN"); v != "" {
		a.WebTokens = append(a.WebTokens, WebToken{Name: "env", Token: v})
		return len(a.WebTokens) - 1
	}
	return -1
}

// resolveAuthSecrets expands ${secret:name} in the auth block's secrets
// using secretsFile and the UPTIGHT_SECRET_* variables. The secrets file
// is read only when a reference needs it.
func resolveAuthSecrets(a *AuthConfig, secretsFile string) error {
	var res secrets.Resolver
	expand := func(field string, s *string) error {
		if !strings.Contains(*s, "${secret:") {
			return nil
		}
		if res == nil {
			r, err := secrets.NewResolver(secretsFile)
			if err != nil {
				return err
			}
			res = r
		}
		v, err := secrets.Expand(*s, res)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		*s = v
		return nil
	}
	if err := expand("auth.secret_key", &a.SecretKey); err != nil {
		return err
	}
	for i := range a.PreviousSecretKeys {
		if err := expand(fmt.Sprintf("auth.previous_secret_keys[%d]", i), &a.PreviousSecretKeys[i]); err != nil {
			return err
		}
	}
	for i := range a.WebTokens {
		if err := expand(fmt.Sprintf("auth.web_tokens[%d].token", i), &a.WebTokens[i].Token); err != nil {
			return err
		}
	}
	for i := range a.OIDC {
		if err := expand(fmt.Sprintf("auth.oidc[%d].client_secret", i), &a.OIDC[i].ClientSecret); err != nil {
			return err
		}
	}
	return nil
}

// applyAuthDefaults fills every unset auth setting. It is idempotent and
// reads no environment.
func applyAuthDefaults(a *AuthConfig) {
	if a.Mode == "" {
		a.Mode = AuthModeHeader
	}
	native := a.Mode == AuthModeNative
	if a.Header.DefaultRole == "" {
		a.Header.DefaultRole = "admin" // today's behaviour
		if native {
			a.Header.DefaultRole = "none"
		}
	}
	if a.APITokenAccess == "" {
		a.APITokenAccess = "admin"
		if native {
			a.APITokenAccess = "off"
		}
	}
	setDur := func(d *Duration, def time.Duration) {
		if d.Duration == 0 {
			d.Duration = def
		}
	}
	s := &a.Session
	setDur(&s.IdleTimeout, 8*time.Hour)
	setDur(&s.AbsoluteTimeout, 24*time.Hour)
	setDur(&s.ReauthWindow, 15*time.Minute)
	if s.DeviceIdleTimeout == nil {
		s.DeviceIdleTimeout = &Duration{336 * time.Hour}
	}
	if s.DeviceAbsoluteTimeout == nil {
		s.DeviceAbsoluteTimeout = &Duration{720 * time.Hour}
	}
	l := &a.Local
	if l.Enabled == nil {
		on := true
		l.Enabled = &on
	}
	if l.RequireTOTP == "" {
		l.RequireTOTP = "admin"
	}
	if l.Passkeys == nil {
		on := true
		l.Passkeys = &on
	}
	if l.PasswordMinLength == 0 {
		l.PasswordMinLength = 12
	}
	if l.Lockout.Attempts == 0 {
		l.Lockout.Attempts = 10
	}
	setDur(&l.Lockout.Window, 15*time.Minute)
	setDur(&l.Lockout.Duration, 15*time.Minute)
	setDur(&a.Tokens.DefaultLifetime, 2160*time.Hour)
	setDur(&a.Tokens.MaxLifetime, maxTokenLifetime)
	for i := range a.OIDC {
		applyOIDCDefaults(&a.OIDC[i])
	}
}

// applyOIDCDefaults fills a provider's unset fields from its preset. An
// unknown preset is left for validation to refuse.
func applyOIDCDefaults(p *OIDCProvider) {
	if p.Preset == "" {
		p.Preset = "generic"
	}
	ps, ok := OIDCPresets[p.Preset]
	if ok {
		if p.Display == "" {
			p.Display = ps.Display
		}
		if len(p.Scopes) == 0 {
			p.Scopes = slices.Clone(ps.Scopes)
		}
		if p.UsernameClaim == "" {
			p.UsernameClaim = ps.UsernameClaim
		}
		if p.GroupsClaim == "" {
			p.GroupsClaim = ps.GroupsClaim
		}
	}
	if p.Display == "" {
		p.Display = p.Name
	}
	if len(p.SigningAlgs) == 0 {
		p.SigningAlgs = slices.Clone(defaultSigningAlgs)
	}
	if p.ClientAuth == "" {
		p.ClientAuth = "client_secret_basic"
	}
	if p.ClockSkew.Duration == 0 {
		p.ClockSkew.Duration = 60 * time.Second
	}
	if p.JIT.DefaultRole == "" {
		p.JIT.DefaultRole = "none"
	}
	if p.LinkExisting == "" {
		p.LinkExisting = "off"
	}
	if p.RoleMappingDefault == "" {
		p.RoleMappingDefault = "none"
	}
	if p.Logout == "" {
		p.Logout = "none"
	}
}

// loadAuth resolves the secrets of c.Auth, applies its defaults and
// validates it. envWebToken is the index of the UPTIGHT_WEB_TOKEN entry in
// c.Auth.WebTokens, or -1.
func loadAuth(c *ServerConfig, envWebToken int) error {
	if err := resolveAuthSecrets(&c.Auth, c.SecretsFile); err != nil {
		return err
	}
	applyAuthDefaults(&c.Auth)
	if err := validateWebTokens(c, envWebToken); err != nil {
		return err
	}
	return validateAuth(c)
}

// validateWebTokens checks auth.web_tokens against the final api_token and
// every enrollment, MCP and maintenance token. envIndex is the index of
// the UPTIGHT_WEB_TOKEN entry, or -1; errors about it name the env var
// instead of an index. Errors never include a token value.
func validateWebTokens(c *ServerConfig, envIndex int) error {
	others := map[string]string{}
	for _, t := range c.Agents.EnrollmentTokens {
		others[t.Token] = "every agents.enrollment_tokens token"
	}
	for _, t := range c.MCP.Tokens {
		others[t.Token] = "every mcp.tokens token"
	}
	for _, t := range c.Maintenance.Tokens {
		others[t.Token] = "every maintenance.tokens token"
	}
	names := map[string]bool{}
	values := map[string]bool{}
	for i, t := range c.Auth.WebTokens {
		prefix := fmt.Sprintf("auth.web_tokens[%d]", i)
		tokenPrefix := prefix + ".token"
		if i == envIndex {
			tokenPrefix = "auth.web_tokens: env token (UPTIGHT_WEB_TOKEN)"
			if names[t.Name] {
				return fmt.Errorf("%s is named %q, which server.yaml already uses", tokenPrefix, t.Name)
			}
		} else {
			switch {
			case t.Name == "":
				return fmt.Errorf("%s.name is required", prefix)
			case !nodeIDRe.MatchString(t.Name):
				return fmt.Errorf("%s.name must be 1-64 characters of letters, digits, '.', '_' or '-'", prefix)
			case names[t.Name]:
				return fmt.Errorf("%s.name %q is already used", prefix, t.Name)
			}
		}
		names[t.Name] = true
		switch {
		case t.Token == "":
			return fmt.Errorf("%s is required", tokenPrefix)
		case len(t.Token) < MinWebTokenLen:
			return fmt.Errorf("%s must be at least %d characters", tokenPrefix, MinWebTokenLen)
		case !printableNoSpace(t.Token):
			return fmt.Errorf("%s must be printable ASCII with no spaces", tokenPrefix)
		case t.Token == c.APIToken:
			return fmt.Errorf("%s must differ from api_token", tokenPrefix)
		case others[t.Token] != "":
			return fmt.Errorf("%s must differ from %s", tokenPrefix, others[t.Token])
		case values[t.Token]:
			return fmt.Errorf("%s duplicates another relay token", tokenPrefix)
		}
		values[t.Token] = true
	}
	return nil
}

// validRole reports whether r is one of the five roles.
func validRole(r authz.Role) bool { return r.Valid() }

// validateRoleMappings checks group to role mapping entries.
func validateRoleMappings(field string, m []RoleMapping) error {
	for i, e := range m {
		switch {
		case strings.TrimSpace(e.Group) == "":
			return fmt.Errorf("%s[%d].group is required", field, i)
		case !validRole(e.Role):
			return fmt.Errorf("%s[%d].role %q is unknown: use %s", field, i, e.Role, roleList)
		}
	}
	return nil
}

// validateAuth checks c.Auth after its defaults are applied (section 5 of
// the sign-in design).
func validateAuth(c *ServerConfig) error {
	a := &c.Auth
	native := false
	switch a.Mode {
	case AuthModeHeader:
	case AuthModeNative:
		native = true
	default:
		return fmt.Errorf("auth.mode %q is unknown: use header or native", a.Mode)
	}

	if a.SecretKey != "" {
		if _, err := auth.DecodeKey(a.SecretKey); err != nil {
			return fmt.Errorf("auth.secret_key %w", err)
		}
	}
	if len(a.PreviousSecretKeys) > 0 && a.SecretKey == "" {
		return errors.New("auth.previous_secret_keys needs auth.secret_key")
	}
	for i, k := range a.PreviousSecretKeys {
		if _, err := auth.DecodeKey(k); err != nil {
			return fmt.Errorf("auth.previous_secret_keys[%d] %w", i, err)
		}
		if k == a.SecretKey {
			return fmt.Errorf("auth.previous_secret_keys[%d] equals auth.secret_key", i)
		}
	}

	switch a.APITokenAccess {
	case "off", "admin":
	default:
		return fmt.Errorf("auth.api_token_access %q is unknown: use off or admin", a.APITokenAccess)
	}
	if !native && a.APITokenAccess != "admin" {
		return errors.New("auth.api_token_access applies to native mode only: in header mode api_token is always admin")
	}

	if !validRole(a.Header.DefaultRole) {
		return fmt.Errorf("auth.header.default_role %q is unknown: use %s", a.Header.DefaultRole, roleList)
	}
	if a.Combined() && a.Header.DefaultRole.AtLeast(authz.RoleResponder) {
		return fmt.Errorf("auth.header.default_role must be none or viewer when auth.header.enabled is on in native mode, not %q: "+
			"raise people one by one in Settings > Users", a.Header.DefaultRole)
	}
	if err := validateRoleMappings("auth.header.role_mapping", a.Header.RoleMapping); err != nil {
		return err
	}

	if err := validateSession(a.Session); err != nil {
		return err
	}
	if err := validateLocal(a.Local); err != nil {
		return err
	}
	if err := validateTokenLifetimes(a.Tokens); err != nil {
		return err
	}

	names := map[string]bool{}
	for i := range a.OIDC {
		if err := validateOIDC(i, a.OIDC[i], names); err != nil {
			return err
		}
	}

	if !native {
		return nil
	}
	if !a.Local.On() && len(a.OIDC) == 0 {
		return errors.New("auth.mode native needs a way to sign in: keep auth.local.enabled on or add an auth.oidc provider")
	}
	if err := checkPublicURL(c.PublicURL); err != nil {
		return err
	}
	if a.Local.On() && a.Local.RequireTOTP != "none" && a.SecretKey == "" {
		return fmt.Errorf("auth.local.require_totp: %s needs auth.secret_key, which seals the TOTP seeds", a.Local.RequireTOTP)
	}
	if a.SecretKey == "" {
		return errors.New("auth.secret_key is required in native mode (or set UPTIGHT_AUTH_SECRET_KEY); " +
			"generate one with: head -c 32 /dev/urandom | base64")
	}
	if len(a.WebTokens) == 0 {
		return errors.New("auth.web_tokens needs at least one relay token in native mode (or set UPTIGHT_WEB_TOKEN); " +
			"uptight-web sends it as UPTIGHT_WEB_TOKEN")
	}
	return nil
}

// checkPublicURL checks public_url in native mode: an https URL, or http
// on a loopback host or with UPTIGHT_WEB_ALLOW_HTTP set (the same escape
// hatch, parsed the same way, as uptight-web).
func checkPublicURL(s string) error {
	if s == "" {
		return errors.New("public_url is required in native mode: set it to uptight-web's address in the browser, such as https://uptight.example.com")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return errors.New("public_url must be an https URL with no query, such as https://uptight.example.com")
	}
	if u.Scheme == "http" && !loopbackHost(u.Hostname()) && !envTrue("UPTIGHT_WEB_ALLOW_HTTP") {
		return errors.New("public_url must be https in native mode, because session cookies are only safe over https " +
			"(set UPTIGHT_WEB_ALLOW_HTTP=1 to allow http anyway)")
	}
	return nil
}

// envTrue reports whether the environment variable name is set to 1, true,
// yes or on (any case, surrounding spaces ignored), as uptight-web's TRUE_RE
// (web/src/config.js) reads its boolean variables.
func envTrue(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// loopbackHost reports whether host (a URL's Hostname, as written) is
// localhost, a *.localhost name, or what net.ParseIP reads as a loopback
// address: 127.0.0.0/8 in dotted-quad form, ::1, or an IPv4-mapped
// 127.0.0.0/8 address such as ::ffff:127.0.0.1. Short or odd IPv4 forms
// (127.1, 0x7f.1, 127.0.0.01) are not loopback. uptight-web's isLocalHost
// (web/src/config.js) applies the same rule; both tests read the table in
// web/test/fixtures/loopback.json.
func loopbackHost(host string) bool {
	host = strings.ToLower(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateSession(s SessionConfig) error {
	switch {
	case s.IdleTimeout.Duration <= 0:
		return errors.New("auth.session.idle_timeout must be > 0")
	case s.AbsoluteTimeout.Duration <= 0:
		return errors.New("auth.session.absolute_timeout must be > 0")
	case s.AbsoluteTimeout.Duration > maxAbsoluteTimeout:
		return errors.New("auth.session.absolute_timeout must be <= 720h; use device sessions for screens that stay signed in")
	case s.IdleTimeout.Duration > s.AbsoluteTimeout.Duration:
		return errors.New("auth.session.idle_timeout must be <= auth.session.absolute_timeout")
	case s.DeviceIdle() < 0:
		return errors.New("auth.session.device_idle_timeout must be >= 0 (0 turns off \"keep me signed in\")")
	case s.DeviceAbsolute() < 0:
		return errors.New("auth.session.device_absolute_timeout must be >= 0 (0 turns off \"keep me signed in\")")
	case s.DeviceSessions() && s.DeviceIdle() > s.DeviceAbsolute():
		return errors.New("auth.session.device_idle_timeout must be <= auth.session.device_absolute_timeout")
	case s.ReauthWindow.Duration <= 0:
		return errors.New("auth.session.reauth_window must be > 0")
	}
	return nil
}

func validateLocal(l LocalAuthConfig) error {
	switch l.RequireTOTP {
	case "none", "admin", "all":
	default:
		return fmt.Errorf("auth.local.require_totp %q is unknown: use none, admin or all", l.RequireTOTP)
	}
	switch {
	case l.PasswordMinLength < 8:
		return errors.New("auth.local.password_min_length must be >= 8")
	case l.PasswordMinLength > 1024:
		return errors.New("auth.local.password_min_length must be <= 1024")
	case l.Lockout.Attempts < 1:
		return errors.New("auth.local.lockout.attempts must be >= 1")
	case l.Lockout.Window.Duration <= 0:
		return errors.New("auth.local.lockout.window must be > 0")
	case l.Lockout.Duration.Duration <= 0:
		return errors.New("auth.local.lockout.duration must be > 0")
	}
	return nil
}

func validateTokenLifetimes(t TokenLifetimeConfig) error {
	switch {
	case t.MaxLifetime.Duration <= 0 || t.MaxLifetime.Duration > maxTokenLifetime:
		return errors.New("auth.tokens.max_lifetime must be > 0 and <= 8760h (365 days); tokens always expire")
	case t.DefaultLifetime.Duration <= 0:
		return errors.New("auth.tokens.default_lifetime must be > 0")
	case t.DefaultLifetime.Duration > t.MaxLifetime.Duration:
		return errors.New("auth.tokens.default_lifetime must be <= auth.tokens.max_lifetime")
	}
	return nil
}

// validateOIDC checks provider i after its defaults are applied. names
// collects the provider names seen so far.
func validateOIDC(i int, p OIDCProvider, names map[string]bool) error {
	switch {
	case p.Name == "":
		return fmt.Errorf("auth.oidc[%d].name is required", i)
	case !providerNameRe.MatchString(p.Name):
		return fmt.Errorf("auth.oidc[%d].name %q must be 1-32 characters of a-z, 0-9 or '-' (it is part of the callback path)", i, p.Name)
	case names[p.Name]:
		return fmt.Errorf("auth.oidc[%d].name %q is already used", i, p.Name)
	}
	names[p.Name] = true
	f := fmt.Sprintf("auth.oidc %q: ", p.Name)

	if _, ok := OIDCPresets[p.Preset]; !ok {
		return fmt.Errorf("%spreset %q is unknown: use okta, entra, google, keycloak, authentik or generic", f, p.Preset)
	}
	if p.Issuer == "" {
		return fmt.Errorf("%sissuer is required", f)
	}
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && u.Scheme != "http") {
		return fmt.Errorf("%sissuer must be an https URL with no query", f)
	}
	if u.Scheme == "http" && !p.InsecureHTTP {
		return fmt.Errorf("%sissuer must be https (insecure_http: true is for test containers only)", f)
	}
	host := strings.ToLower(u.Hostname())
	tenant, _, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if entraMultiTenant[strings.ToLower(tenant)] && (p.Preset == "entra" || strings.Contains(host, "microsoftonline")) {
		return fmt.Errorf("%sissuer uses the multi-tenant %q endpoint, which lets any Microsoft account in: "+
			"use https://login.microsoftonline.com/<your tenant id>/v2.0", f, tenant)
	}
	if (p.Preset == "google" || strings.TrimSuffix(p.Issuer, "/") == googleIssuer) &&
		len(p.AllowedEmailDomains) == 0 && p.RequiredClaims["hd"] == "" {
		return fmt.Errorf("%sGoogle lets any Google account sign in: set allowed_email_domains or required_claims: {hd: <your domain>}", f)
	}

	switch {
	case p.ClientID == "":
		return fmt.Errorf("%sclient_id is required", f)
	case p.ClientSecret == "":
		return fmt.Errorf("%sclient_secret is required (or set %s); public clients are not supported", f, ClientSecretEnv(p.Name))
	}
	switch p.ClientAuth {
	case "client_secret_basic", "client_secret_post":
	default:
		return fmt.Errorf("%sclient_auth %q is unknown: use client_secret_basic or client_secret_post", f, p.ClientAuth)
	}
	if !slices.Contains(p.Scopes, "openid") {
		return fmt.Errorf("%sscopes must include openid", f)
	}
	for _, alg := range p.SigningAlgs {
		if !allowedSigningAlgs[alg] {
			return fmt.Errorf("%ssigning_algs: %q is not allowed: use RS256, PS256 or ES256", f, alg)
		}
	}
	if p.ClockSkew.Duration < 0 || p.ClockSkew.Duration > maxClockSkew {
		return fmt.Errorf("%sclock_skew must be between 0 and 5m", f)
	}

	for j, g := range p.AllowedGroups {
		if strings.TrimSpace(g) == "" {
			return fmt.Errorf("%sallowed_groups[%d] is empty", f, j)
		}
	}
	for j, d := range p.AllowedEmailDomains {
		if d == "" || strings.ContainsAny(d, "@ \t") || d != strings.ToLower(d) {
			return fmt.Errorf("%sallowed_email_domains[%d] must be a lower-case domain such as example.com", f, j)
		}
	}
	for k := range p.RequiredClaims {
		if k == "" {
			return fmt.Errorf("%srequired_claims has an empty claim name", f)
		}
	}
	needGroups := len(p.AllowedGroups) > 0 || len(p.RoleMapping) > 0 || p.RequireGroup
	if needGroups && p.GroupsClaim == "" {
		return fmt.Errorf("%sallowed_groups, role_mapping and require_group need groups_claim (preset %s has none)", f, p.Preset)
	}
	if p.RequireGroup && len(p.RoleMapping) == 0 {
		return fmt.Errorf("%srequire_group needs role_mapping", f)
	}

	if !validRole(p.JIT.DefaultRole) {
		return fmt.Errorf("%sjit.default_role %q is unknown: use %s", f, p.JIT.DefaultRole, roleList)
	}
	if p.JIT.Enabled && len(p.AllowedGroups) == 0 && len(p.AllowedEmailDomains) == 0 &&
		len(p.RequiredClaims) == 0 && !p.AllowAnyUserOfIssuer {
		return fmt.Errorf("%sjit would let every user of the issuer in: set allowed_groups, allowed_email_domains "+
			"or required_claims, or allow_any_user_of_issuer: true", f)
	}
	switch p.LinkExisting {
	case "off", "header_by_verified_email", "header_by_username":
	default:
		return fmt.Errorf("%slink_existing %q is unknown: use off, header_by_verified_email or header_by_username", f, p.LinkExisting)
	}
	if err := validateRoleMappings(f+"role_mapping", p.RoleMapping); err != nil {
		return err
	}
	if !validRole(p.RoleMappingDefault) {
		return fmt.Errorf("%srole_mapping_default %q is unknown: use %s", f, p.RoleMappingDefault, roleList)
	}
	for j, e := range p.Admins {
		kind, v, ok := strings.Cut(e, ":")
		if !ok || (kind != "sub" && kind != "email") || strings.TrimSpace(v) == "" {
			return fmt.Errorf("%sadmins[%d] must be sub:<subject> or email:<address>", f, j)
		}
	}
	switch p.Logout {
	case "none", "rp_initiated":
	default:
		return fmt.Errorf("%slogout %q is unknown: use none or rp_initiated", f, p.Logout)
	}
	if r := p.RevalidateEvery.Duration; r < 0 || (r > 0 && r < minRevalidateEvery) {
		return fmt.Errorf("%srevalidate_every must be 0 (off) or at least 1m", f)
	}
	return nil
}

// ApplyAuthDefaults fills every unset auth setting, as loading server.yaml
// does. Tests that build a ServerConfig by hand call it.
func ApplyAuthDefaults(a *AuthConfig) { applyAuthDefaults(a) }
