package config

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/net/idna"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"uptight.io/uptight/internal/auth"
	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/secrets"
)

// The values of auth.mode.
const (
	// AuthModeHeader trusts the identity header that uptight-web forwards
	// from a sign-in proxy. server.yaml must say it; a config built in Go
	// with no mode gets it (applyAuthDefaults).
	AuthModeHeader = "header"
	// AuthModeNative turns on Uptight's own sign-in (local accounts, OIDC).
	// It is the default of a server.yaml with no auth.mode (loadAuth).
	AuthModeNative = "native"
)

// The values of PublicURL.Transport: how the browser reaches uptight-web.
const (
	// TransportHTTPS is an https public_url.
	TransportHTTPS = "https"
	// TransportLocalhost is plain http on a loopback host.
	TransportLocalhost = "localhost"
	// TransportPlainHTTP is plain http on any other host.
	TransportPlainHTTP = "plain_http"
)

// DefaultIdentityHeader is auth.header.identity_header's default.
const DefaultIdentityHeader = "X-Forwarded-User"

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
	// Mode is native (the default in server.yaml) or header.
	Mode string `yaml:"mode"`
	// AllowHTTP lets native mode run over plain http on a host that is not
	// loopback: passwords and session cookies then cross the network
	// unencrypted. It has no effect in header mode.
	AllowHTTP bool `yaml:"allow_http"`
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

	// What loadAuth saw, for Warnings. They are unexported, so
	// CanonicalHash and AuthHMAC never include them.
	headerKeysSet []string // auth.header.{identity_header,...} keys server.yaml sets
	publicURLSet  bool     // server.yaml (or the code) sets public_url
	allowHTTPEnv  bool     // UPTIGHT_WEB_ALLOW_HTTP is set in central's environment
	publicURL     string   // public_url as loaded, for the plain-http warning
	loaded        bool     // loadAuth filled the fields above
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
	// IdentityHeader is the request header uptight-web reads the user from
	// (default X-Forwarded-User). uptight-web reads it, and the settings
	// below, from GET /api/v1/auth/config.
	IdentityHeader string `yaml:"identity_header"`
	// GroupsHeader is the request header holding the proxy's groups, for
	// role mapping. Empty means none.
	GroupsHeader string `yaml:"groups_header"`
	// DefaultUser is the user of a request without the identity header
	// (default web). With ProxyAddrs set, such requests are refused.
	DefaultUser string `yaml:"default_user"`
	// ProxyAddrs are the addresses or CIDRs of the sign-in proxy. When set,
	// uptight-web takes the identity header only from them. Combined mode
	// requires it.
	ProxyAddrs []string `yaml:"proxy_addrs"`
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
	// Bootstrap is the first admin: while no usable admin exists, the
	// leader creates (or reuses) this user and logs a one-time setup link.
	Bootstrap BootstrapConfig `yaml:"bootstrap"`
	// Passkeys lets local accounts add passkeys (WebAuthn) and sign in
	// with them. Default true; they also need a public_url PasskeyRP
	// accepts (https, or localhost, on a host name).
	Passkeys *bool `yaml:"passkeys"`
}

// On reports whether local accounts may sign in (the default).
func (l LocalAuthConfig) On() bool { return l.Enabled == nil || *l.Enabled }

// BootstrapConfig is auth.local.bootstrap.
type BootstrapConfig struct {
	Enabled  *bool  `yaml:"enabled"`  // default true
	Username string `yaml:"username"` // default admin
}

// On reports whether the leader logs the first admin's setup link (the
// default).
func (b BootstrapConfig) On() bool { return b.Enabled == nil || *b.Enabled }

// PasskeysOn reports whether local accounts may use passkeys (the
// default, while local accounts are on).
func (l LocalAuthConfig) PasskeysOn() bool { return l.On() && (l.Passkeys == nil || *l.Passkeys) }

// PasskeyRP derives the WebAuthn relying party of central from publicURL,
// read by ParsePublicURL as the config reads it, so the passkey origin is
// always ServerConfig.PublicOrigin: the RP ID is its host (never a parent
// domain) and the origin is PublicURL.Origin. Passkeys need native mode, a
// host that is a DNS name (not an IP address) and a secure context: https
// (TransportHTTPS), or plain http on localhost or a name under .localhost
// (TransportLocalhost). Plain http that auth.allow_http lets through is
// not one. err says in words why passkeys are not available; it is never a
// config error.
func PasskeyRP(a AuthConfig, publicURL string) (rpID, origin string, err error) {
	if !a.Native() {
		return "", "", errors.New("header mode")
	}
	if publicURL == "" {
		return "", "", errors.New("public_url is not set")
	}
	p, perr := ParsePublicURL(publicURL, a.AllowHTTP)
	if perr != nil {
		return "", "", perr
	}
	if p.Transport == TransportPlainHTTP {
		return "", "", errors.New("public_url is plain http on a host that is not localhost (auth.allow_http); " +
			"passkeys need https")
	}
	_, hostport, _ := strings.Cut(p.Origin, "://")
	host := hostport
	if strings.HasPrefix(hostport, "[") {
		return "", "", errors.New("public_url's host is an IP address")
	} else if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		host = hostport[:i]
	}
	switch {
	case net.ParseIP(host) != nil:
		return "", "", errors.New("public_url's host is an IP address")
	case !dnsName(host):
		return "", "", errors.New("public_url's host is not a DNS name (letters, digits and '-' only)")
	}
	return host, p.Origin, nil
}

// dnsName reports whether host (lower case) is a DNS name of letters,
// digits and hyphens, with labels of 1 to 63 characters, at most 253 in
// all, and a last label that is not all digits (that is an IPv4 address).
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
	if a.loaded {
		w = append(w, a.loadWarnings()...)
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

// loadWarnings are the warnings that need what loadAuth saw: the header
// keys server.yaml sets, whether public_url is set, and the environment.
func (a AuthConfig) loadWarnings() []string {
	var w []string
	native := a.Native()
	if native && !a.Header.Enabled && len(a.headerKeysSet) > 0 {
		verb := "are"
		if len(a.headerKeysSet) == 1 {
			verb = "is"
		}
		w = append(w, fmt.Sprintf("%s %s ignored unless auth.header.enabled: native mode takes no identity header",
			strings.Join(a.headerKeysSet, ", "), verb))
	}
	if !native && len(a.Header.ProxyAddrs) == 0 && !a.publicURLSet {
		w = append(w, fmt.Sprintf("anyone who can reach uptight-web acts as the default user %q (an admin unless central lowers "+
			"its role) and can name any user in %s; use built-in sign-in (auth.mode: native), or put uptight-web behind a "+
			"sign-in proxy and set auth.header.proxy_addrs to its address", a.Header.DefaultUser, a.Header.IdentityHeader))
	}
	if !native && len(a.WebTokens) == 0 {
		w = append(w, "uptight-web needs a relay token: auth.web_tokens or UPTIGHT_WEB_TOKEN; run sudo uptight auth init")
	}
	if !native && a.AllowHTTP {
		w = append(w, "auth.allow_http has no effect in header mode")
	}
	if a.allowHTTPEnv {
		w = append(w, "UPTIGHT_WEB_ALLOW_HTTP is no longer read; set auth.allow_http in server.yaml")
	}
	if native && a.AllowHTTP {
		if pu, err := ParsePublicURL(a.publicURL, true); err == nil && pu.Transport == TransportPlainHTTP {
			w = append(w, fmt.Sprintf("auth.allow_http: sign-in at %s runs over plain http, so passwords and session "+
				"cookies cross the network unencrypted; put https in front (or UPTIGHT_WEB_TLS) and set public_url to it",
				pu.Origin))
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
	n.Header.ProxyAddrs = slices.Clone(a.Header.ProxyAddrs)
	n.headerKeysSet = slices.Clone(a.headerKeysSet)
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
//
// An empty mode becomes header here: that is the case of a config built in
// Go (tests, the e2e configs, ApplyAuthDefaults). A loaded server.yaml
// never gets here with an empty mode, because loadAuth makes it native
// first, so CanonicalHash of a loaded config is unaffected.
func applyAuthDefaults(a *AuthConfig) {
	if a.Mode == "" {
		a.Mode = AuthModeHeader
	}
	if a.Header.IdentityHeader == "" {
		a.Header.IdentityHeader = DefaultIdentityHeader
	}
	if a.Header.DefaultUser == "" {
		a.Header.DefaultUser = "web"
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
	if l.Bootstrap.Enabled == nil {
		on := true
		l.Bootstrap.Enabled = &on
	}
	if l.Bootstrap.Username == "" {
		l.Bootstrap.Username = "admin"
	}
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

// loadAuth resolves the secrets of c.Auth, makes an absent auth.mode
// native, applies the defaults and validates it. envWebToken is the index
// of the UPTIGHT_WEB_TOKEN entry in c.Auth.WebTokens, or -1.
func loadAuth(c *ServerConfig, envWebToken int, opts LoadOptions) error {
	a := &c.Auth
	if err := resolveAuthSecrets(a, c.SecretsFile); err != nil {
		return err
	}
	a.headerKeysSet = nil
	for _, k := range []struct {
		name string
		set  bool
	}{{"auth.header.identity_header", a.Header.IdentityHeader != ""}, {"auth.header.groups_header", a.Header.GroupsHeader != ""},
		{"auth.header.default_user", a.Header.DefaultUser != ""}, {"auth.header.proxy_addrs", len(a.Header.ProxyAddrs) > 0}} {
		if k.set {
			a.headerKeysSet = append(a.headerKeysSet, k.name)
		}
	}
	a.publicURLSet = c.PublicURL != ""
	a.publicURL = c.PublicURL
	a.allowHTTPEnv = os.Getenv("UPTIGHT_WEB_ALLOW_HTTP") != ""
	a.loaded = true
	if a.Mode == "" {
		a.Mode = AuthModeNative
		c.authModeImplicit = true
	}
	applyAuthDefaults(a)
	if err := validateWebTokens(c, envWebToken); err != nil {
		return err
	}
	return validateAuth(c, opts)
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
// the sign-in design), and public_url in every mode.
func validateAuth(c *ServerConfig, opts LoadOptions) error {
	a := &c.Auth
	native := false
	switch a.Mode {
	case AuthModeHeader:
	case AuthModeNative:
		native = true
	default:
		return fmt.Errorf("auth.mode %q is unknown: use native or header", a.Mode)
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
	if err := validateHeaderSettings(a); err != nil {
		return err
	}

	if err := validateSession(a.Session); err != nil {
		return err
	}
	if err := validateLocal(&a.Local); err != nil {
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

	// public_url is checked in every mode when set; header mode accepts
	// plain http anywhere, because it has no sessions.
	var urlErr error
	if c.PublicURL != "" {
		_, urlErr = ParsePublicURL(c.PublicURL, a.AllowHTTP || !native)
	}
	if !native {
		return urlErr
	}
	if !a.Local.On() && len(a.OIDC) == 0 {
		return errors.New("auth.mode native needs a way to sign in: keep auth.local.enabled on or add an auth.oidc provider")
	}

	// Native mode: report everything that is missing at once.
	var missing []string
	if a.SecretKey == "" {
		missing = append(missing, "auth.secret_key (or UPTIGHT_AUTH_SECRET_KEY), which seals two-factor seeds")
	}
	if len(a.WebTokens) == 0 {
		missing = append(missing, "a relay token in auth.web_tokens (or UPTIGHT_WEB_TOKEN), which uptight-web sends as UPTIGHT_WEB_TOKEN")
	}
	switch {
	case urlErr != nil:
		missing = append(missing, "a valid public_url ("+urlErr.Error()+")")
	case c.PublicURL == "" && !opts.SkipPublicURLRequired:
		missing = append(missing, "public_url")
	}
	if len(missing) == 0 {
		return nil
	}
	list := strings.Join(missing, "; ")
	if c.authModeImplicit {
		return fmt.Errorf("server.yaml has no auth.mode, and built-in sign-in (native, the default) needs: %s. "+
			"Set public_url (the address people open, such as https://<host>:8091), then run `sudo uptight auth init`. "+
			"Or set auth.mode: header if a sign-in proxy signs people in; header mode also needs a relay token for uptight-web", list)
	}
	var fix []string
	if a.SecretKey == "" || len(a.WebTokens) == 0 {
		fix = append(fix, "`sudo uptight auth init` adds the secret key and a relay token")
	}
	if urlErr != nil || c.PublicURL == "" {
		fix = append(fix, "public_url is the address people open, such as https://<host>:8091")
	}
	return fmt.Errorf("auth.mode native (built-in sign-in) needs: %s. %s", list, strings.Join(fix, "; "))
}

// headerNameRe is an HTTP header name (RFC 9110 token), as uptight-web
// checks it.
var headerNameRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")

// reservedHeader reports whether name (lower case) is a header uptight-web
// or central give a meaning of their own, which a sign-in proxy must not
// set as the identity or groups.
func reservedHeader(name string) bool {
	switch name {
	case "authorization", "cookie", "host", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host":
		return true
	}
	return strings.HasPrefix(name, "x-uptight-")
}

// validateHeaderSettings checks auth.header's identity_header,
// groups_header, default_user and proxy_addrs, in every mode.
func validateHeaderSettings(a *AuthConfig) error {
	h := a.Header
	for _, f := range []struct{ key, v string }{{"identity_header", h.IdentityHeader}, {"groups_header", h.GroupsHeader}} {
		if f.v == "" && f.key == "groups_header" {
			continue
		}
		if !headerNameRe.MatchString(f.v) {
			return fmt.Errorf("auth.header.%s %q must be an HTTP header name: 1-64 letters, digits or !#$%%&'*+.^_`|~-", f.key, f.v)
		}
		if reservedHeader(strings.ToLower(f.v)) {
			return fmt.Errorf("auth.header.%s cannot be %s: uptight-web or central give it a meaning of its own", f.key, f.v)
		}
	}
	if h.GroupsHeader != "" && strings.EqualFold(h.GroupsHeader, h.IdentityHeader) {
		return errors.New("auth.header.groups_header must differ from auth.header.identity_header")
	}
	switch {
	case len(h.DefaultUser) > 256:
		return errors.New("auth.header.default_user must be at most 256 bytes")
	case !utf8.ValidString(h.DefaultUser):
		return errors.New("auth.header.default_user must be valid UTF-8")
	case strings.ContainsFunc(h.DefaultUser, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		return errors.New("auth.header.default_user must not contain control characters")
	}
	for i, p := range h.ProxyAddrs {
		if _, err := netip.ParsePrefix(p); err == nil {
			continue
		}
		if ad, err := netip.ParseAddr(p); err == nil && ad.Zone() == "" {
			continue
		}
		return fmt.Errorf("auth.header.proxy_addrs[%d] %q is not an address or CIDR such as 10.0.0.5 or 10.0.0.0/24", i, p)
	}
	if a.Combined() && len(h.ProxyAddrs) == 0 {
		return errors.New("auth.header.enabled in native mode needs auth.header.proxy_addrs: the sign-in proxy's addresses, " +
			"so only it can name a user in " + h.IdentityHeader)
	}
	return nil
}

// PublicURL is a checked public_url.
type PublicURL struct {
	// Origin is scheme://host[:port] as a browser writes it: the scheme and
	// host in lower case, IPv6 in its shortest form, no default port.
	Origin string
	// Transport is TransportHTTPS, TransportLocalhost or TransportPlainHTTP.
	Transport string
}

// labelRe is one label of a host name. '_' is allowed for compose service
// names such as web_1.
var labelRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,63}$`)

// numericLabelRe is a last label that a browser reads as an IPv4 number
// (decimal or hex), so the host would not stay a name.
var numericLabelRe = regexp.MustCompile(`^([0-9]+|0[xX][0-9A-Fa-f]*)$`)

// ParsePublicURL checks public_url: http or https, a host, an optional
// port and nothing else. The host grammar leaves out every form that Go
// and a browser (WHATWG URL) read differently, so central's Origin equals
// the browser's; web/test/fixtures/public_urls.json is the shared table.
// Plain http on a host that is not loopback needs allowHTTP. Errors never
// repeat the URL, which could hold a password.
func ParsePublicURL(s string, allowHTTP bool) (PublicURL, error) {
	const example = "such as https://uptight.example.com or https://192.168.1.10:8091"
	if s == "" {
		return PublicURL{}, errors.New("public_url is empty")
	}
	if strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f || r == '\\' }) {
		return PublicURL{}, errors.New("public_url must be a URL " + example + ", with no spaces or backslashes")
	}
	scheme, rest, ok := strings.Cut(s, "://")
	scheme = strings.ToLower(scheme)
	if !ok || (scheme != "https" && scheme != "http") {
		return PublicURL{}, errors.New("public_url must start with https:// or http://, " + example)
	}
	if strings.ContainsAny(rest, "?#") {
		return PublicURL{}, errors.New("public_url must have no query or fragment (? or #)")
	}
	authority, path, _ := strings.Cut(rest, "/")
	if path != "" {
		return PublicURL{}, errors.New("public_url must have no path: uptight-web serves at the root of its address, " + example)
	}
	if strings.Contains(authority, "@") {
		return PublicURL{}, errors.New("public_url must not contain a user name or password")
	}
	if strings.Contains(authority, "%") {
		return PublicURL{}, errors.New("public_url's host must not contain %")
	}
	for _, r := range authority {
		if r >= 0x80 {
			return PublicURL{}, errors.New("public_url's host must be ASCII: write it in punycode (xn--...)")
		}
	}

	host, port, hasPort, bracketed := authority, "", false, false
	if strings.HasPrefix(authority, "[") {
		end := strings.Index(authority, "]")
		if end < 0 {
			return PublicURL{}, errors.New("public_url has an IPv6 address without its closing ]")
		}
		host, bracketed = authority[1:end], true
		switch after := authority[end+1:]; {
		case after == "":
		case after[0] == ':':
			port, hasPort = after[1:], true
		default:
			return PublicURL{}, errors.New("public_url has text after the IPv6 address's ]")
		}
	} else if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		host, port, hasPort = authority[:i], authority[i+1:], true
	}
	if hasPort {
		n, err := strconv.Atoi(port)
		switch {
		case port == "":
			return PublicURL{}, errors.New("public_url has an empty port: remove the ':' or add the port")
		case err != nil || strings.TrimLeft(port, "0123456789") != "" || n < 1 || n > 65535:
			return PublicURL{}, errors.New("public_url's port must be a number from 1 to 65535")
		case port[0] == '0':
			return PublicURL{}, errors.New("public_url's port must not start with 0")
		}
	}
	if host == "" {
		return PublicURL{}, errors.New("public_url needs a host, " + example)
	}

	var canonical string
	loopback := false
	switch {
	case bracketed:
		ad, err := netip.ParseAddr(host)
		switch {
		case err != nil || !ad.Is6():
			return PublicURL{}, errors.New("public_url's [...] must hold an IPv6 address")
		case ad.Zone() != "":
			return PublicURL{}, errors.New("public_url's IPv6 address must have no zone")
		case ad.Is4In6():
			return PublicURL{}, errors.New("public_url must not use an IPv4-mapped IPv6 address such as [::ffff:127.0.0.1]: " +
				"write the IPv4 address")
		}
		canonical, loopback = "["+ad.String()+"]", ad.IsLoopback()
	case strings.Count(host, ".") == 3 && net.ParseIP(host) != nil && net.ParseIP(host).To4() != nil:
		ip := net.ParseIP(host).To4()
		canonical, loopback = ip.String(), ip.IsLoopback()
	default:
		if strings.HasSuffix(host, ".") {
			return PublicURL{}, errors.New("public_url's host must not end with a dot")
		}
		labels := strings.Split(host, ".")
		if len(host) > 253 {
			return PublicURL{}, errors.New("public_url's host must be at most 253 characters")
		}
		for _, l := range labels {
			if len(l) >= 4 && strings.EqualFold(l[:4], "xn--") && !validPunycodeLabel(l) {
				return PublicURL{}, fmt.Errorf("public_url's host label %q is not valid punycode (an xn-- name); "+
					"write the name as the browser shows it in its address bar", l)
			}
			if !labelRe.MatchString(l) {
				return PublicURL{}, fmt.Errorf("public_url's host %q must be a name made of labels of letters, digits, '-' or '_' "+
					"joined by dots, a dotted-quad IPv4 address, or an IPv6 address in [...]", host)
			}
		}
		if numericLabelRe.MatchString(labels[len(labels)-1]) {
			return PublicURL{}, fmt.Errorf("public_url's host %q is not a dotted-quad IPv4 address (a.b.c.d) "+
				"and not a name, since it ends in a number", host)
		}
		canonical = strings.ToLower(host)
		loopback = loopbackHost(canonical)
	}

	origin := scheme + "://" + canonical
	if hasPort && !(scheme == "http" && port == "80") && !(scheme == "https" && port == "443") {
		origin += ":" + port
	}
	out := PublicURL{Origin: origin, Transport: TransportHTTPS}
	if scheme == "http" {
		out.Transport = TransportPlainHTTP
		if loopback {
			out.Transport = TransportLocalhost
		}
	}
	if out.Transport == TransportPlainHTTP && !allowHTTP {
		p := port
		if !hasPort || p == "80" {
			p = "8091"
		}
		return PublicURL{}, fmt.Errorf("public_url is plain http on %s, which is not this machine, so passwords and session "+
			"cookies would cross the network unencrypted: use https://%s:%s (uptight-web serves https itself) "+
			"or auth.allow_http: true", canonical, canonical, p)
	}
	return out, nil
}

// loopbackHost reports whether host (lower case, as ParsePublicURL reads
// it) is localhost, a *.localhost name, or a loopback IP address.
func loopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// usernameRe is the rule for local and service usernames. Header usernames
// keep the proxy's value and are never checked against it.
var usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

// ReservedUsernames are actor names the audit log gives to things that are
// not people. It equals store.ReservedUsernames (store imports config, so
// config keeps its own copy; cmd/uptight's tests check they agree).
var ReservedUsernames = []string{"api", "git", "poll", "status-page", "system", "unknown", "uptight-web", "web"}

// NormalizeUsername lower-cases a new local or service username and checks
// it. Only ASCII is accepted, so no two names can look alike.
func NormalizeUsername(s string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(s))
	if !usernameRe.MatchString(n) {
		return "", fmt.Errorf("username %q: use 1-64 characters of a-z, 0-9, '.', '_', '@' or '-', starting with a letter or digit", s)
	}
	if slices.Contains(ReservedUsernames, n) {
		return "", fmt.Errorf("username %q is reserved: the audit log uses it for something that is not a person", n)
	}
	return n, nil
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

func validateLocal(l *LocalAuthConfig) error {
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
	n, err := NormalizeUsername(l.Bootstrap.Username)
	if err != nil {
		return fmt.Errorf("auth.local.bootstrap.%w", err)
	}
	l.Bootstrap.Username = n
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

// validPunycodeLabel reports whether an xn-- label decodes as an
// internationalised name that browsers accept, the same way WHATWG URL
// parsing does (UTS #46). Otherwise the browser refuses the URL while
// central would have accepted it.
func validPunycodeLabel(l string) bool {
	u, err := idna.Lookup.ToUnicode(strings.ToLower(l))
	if err != nil || u == strings.ToLower(l) {
		return false
	}
	back, err := idna.Lookup.ToASCII(u)
	return err == nil && strings.EqualFold(back, l)
}
