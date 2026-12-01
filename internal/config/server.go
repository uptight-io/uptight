package config

import (
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ServerConfig is the contents of server.yaml.
type ServerConfig struct {
	Listen         string            `yaml:"listen"`
	DatabaseURL    string            `yaml:"database_url"`
	APIToken       string            `yaml:"api_token"`
	PublicURL      string            `yaml:"public_url"`
	SecretsFile    string            `yaml:"secrets_file"`
	Config         ConfigSource      `yaml:"config"`
	Retention      RetentionConfig   `yaml:"retention"`
	Concurrency    int               `yaml:"concurrency"`
	PingPrivileged bool              `yaml:"ping_privileged"`
	Agents         AgentsConfig      `yaml:"agents"`
	HA             HAConfig          `yaml:"ha"`
	Deadman        DeadmanConfig     `yaml:"deadman"`
	MCP            MCPConfig         `yaml:"mcp"`
	Maintenance    MaintenanceConfig `yaml:"maintenance"`
	// Vulnerabilities configures vulnerability detection (README
	// "Vulnerabilities").
	Vulnerabilities VulnConfig `yaml:"vulnerabilities"`
	// Auth is sign-in and roles (README "Users and roles"). Without
	// auth.mode, central runs built-in sign-in (native), which needs
	// public_url, a secret key and a relay token; a sign-in proxy setup
	// says auth.mode: header. uptight-web reads the mode, public_url and
	// the header settings from GET /api/v1/auth/config.
	Auth AuthConfig `yaml:"auth"`

	// authModeImplicit is set when server.yaml has no auth.mode and
	// loadAuth made it native.
	authModeImplicit bool
}

// LoadOptions changes what LoadServerConfigWith requires.
type LoadOptions struct {
	// SkipPublicURLRequired loads a native config without public_url (its
	// form is still checked when set). Only uptight auth init uses it, so
	// it can run before public_url is set.
	SkipPublicURLRequired bool
}

// AuthModeImplicit reports whether server.yaml has no auth.mode, so the
// mode is native by default.
func (c *ServerConfig) AuthModeImplicit() bool { return c.authModeImplicit }

// publicURL is ParsePublicURL of public_url as the mode allows it, or the
// zero value when public_url is unset or does not parse.
func (c *ServerConfig) publicURL() PublicURL {
	if c.PublicURL == "" {
		return PublicURL{}
	}
	p, err := ParsePublicURL(c.PublicURL, c.Auth.AllowHTTP || !c.Auth.Native())
	if err != nil {
		return PublicURL{}
	}
	return p
}

// PublicOrigin is public_url's origin (scheme://host[:port], as a browser
// writes it), or "" when public_url is unset. LoadServerConfig has checked
// it; a config built in Go gets "" for a public_url that does not parse.
func (c *ServerConfig) PublicOrigin() string { return c.publicURL().Origin }

// PublicTransport is how the browser reaches uptight-web: TransportHTTPS,
// TransportLocalhost, TransportPlainHTTP, or "" when public_url is unset.
func (c *ServerConfig) PublicTransport() string { return c.publicURL().Transport }

// The official vulnerability feeds (verified 2026-11-13), the defaults of
// vulnerabilities.feeds.
const (
	DefaultUbuntuFeed = "https://osv-vulnerabilities.storage.googleapis.com/Ubuntu/all.zip"
	DefaultNVDFeed    = "https://nvd.nist.gov/feeds/json/cve/2.0/"
	DefaultKEVFeed    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSFeed   = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// VulnConfig is server.yaml's vulnerabilities block. The defaults (the
// four feed URLs, refresh 24h) are applied only by LoadServerConfig: an
// empty feed URL means that feed is not configured and never fetched.
type VulnConfig struct {
	Enabled *bool    `yaml:"enabled"` // default true
	Refresh Duration `yaml:"refresh"` // default 24h, >= 1h
	// NVDAPIKey is a literal or a ${secret:name} reference; a secret.
	// UPTIGHT_NVD_API_KEY overrides it.
	NVDAPIKey string        `yaml:"nvd_api_key"`
	Feeds     VulnFeeds     `yaml:"feeds"`
	NixOS     VulnNixConfig `yaml:"nixos"`
}

// VulnFeeds are the feed URLs. NVD is the base URL of the JSON 2.0 data
// feeds (it ends with /).
type VulnFeeds struct {
	Ubuntu string `yaml:"ubuntu"`
	NVD    string `yaml:"nvd"`
	KEV    string `yaml:"kev"`
	EPSS   string `yaml:"epss"`
}

// VulnNixConfig tunes NixOS matching against NVD CPEs.
type VulnNixConfig struct {
	// Aliases maps a nix package name to the CPE "vendor:product" pairs it
	// is matched against (added to the built-in ones).
	Aliases map[string][]string `yaml:"aliases"`
	// Ignore lists nix package names that never match.
	Ignore []string `yaml:"ignore"`
}

// On reports whether vulnerability detection is enabled (the default).
func (v VulnConfig) On() bool { return v.Enabled == nil || *v.Enabled }

// AnyFeed reports whether at least one feed URL is set.
func (v VulnConfig) AnyFeed() bool {
	f := v.Feeds
	return f.Ubuntu != "" || f.NVD != "" || f.KEV != "" || f.EPSS != ""
}

// vulnPairRe is a CPE vendor:product pair.
var vulnPairRe = regexp.MustCompile(`^[^:\s]+:[^:\s]+$`)

// applyVulnDefaults sets the vulnerabilities defaults and the
// UPTIGHT_NVD_API_KEY override.
func applyVulnDefaults(v *VulnConfig) {
	if k := os.Getenv("UPTIGHT_NVD_API_KEY"); k != "" {
		v.NVDAPIKey = k
	}
	if v.Refresh.Duration == 0 {
		v.Refresh.Duration = 24 * time.Hour
	}
	for _, f := range []struct {
		p   *string
		def string
	}{{&v.Feeds.Ubuntu, DefaultUbuntuFeed}, {&v.Feeds.NVD, DefaultNVDFeed}, {&v.Feeds.KEV, DefaultKEVFeed},
		{&v.Feeds.EPSS, DefaultEPSSFeed}} {
		if *f.p == "" {
			*f.p = f.def
		}
	}
}

// validateVuln checks the vulnerabilities block.
func validateVuln(v VulnConfig) error {
	if v.Refresh.Duration < time.Hour {
		return errors.New("vulnerabilities.refresh must be >= 1h")
	}
	for _, f := range []struct{ name, url string }{{"ubuntu", v.Feeds.Ubuntu}, {"nvd", v.Feeds.NVD},
		{"kev", v.Feeds.KEV}, {"epss", v.Feeds.EPSS}} {
		if f.url != "" && !isHTTPURL(f.url) {
			return fmt.Errorf("vulnerabilities.feeds.%s must be an http(s) URL", f.name)
		}
	}
	if v.Feeds.NVD != "" && !strings.HasSuffix(v.Feeds.NVD, "/") {
		return errors.New("vulnerabilities.feeds.nvd must end with /")
	}
	names := make([]string, 0, len(v.NixOS.Aliases))
	for n := range v.NixOS.Aliases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, p := range v.NixOS.Aliases[n] {
			if !vulnPairRe.MatchString(p) {
				return fmt.Errorf("vulnerabilities.nixos.aliases.%s: %q must be vendor:product", n, p)
			}
		}
	}
	return nil
}

// MaintenanceConfig holds the scoped tokens that may only open, change,
// end and list maintenance windows (README "Deploy windows").
type MaintenanceConfig struct {
	Tokens []MaintenanceToken `yaml:"tokens"`
}

// MaintenanceToken is one scoped bearer token. Name is the actor of its
// windows and audit rows; Token is a secret.
type MaintenanceToken struct {
	Name  string `yaml:"name"`
	Token string `yaml:"token"`
}

// MinMaintenanceTokenLen is the shortest maintenance token: it is stored in
// CI systems many people can read, so it must not be guessable.
const MinMaintenanceTokenLen = 32

// MCPConfig turns on the read-only MCP server at /mcp. It is on when
// enabled is true or, with enabled unset, when at least one token is set;
// when off, /mcp answers 404.
type MCPConfig struct {
	// Enable is server.yaml's mcp.enabled. True serves the DB MCP tokens
	// even with no mcp.tokens; false turns /mcp off even with tokens.
	Enable *bool      `yaml:"enabled"`
	Tokens []MCPToken `yaml:"tokens"`
}

// MCPToken is one bearer token of the MCP server. Name appears in logs and
// in the actor "mcp:<name>"; Token is a secret.
type MCPToken struct {
	Name  string `yaml:"name"`
	Token string `yaml:"token"`
}

// Enabled reports whether the MCP server is on: mcp.enabled when set, else
// whether at least one token is set.
func (m MCPConfig) Enabled() bool {
	if m.Enable != nil {
		return *m.Enable
	}
	return len(m.Tokens) > 0
}

// HAConfig identifies this node in a cluster and tunes its leader lease.
type HAConfig struct {
	NodeID       string   `yaml:"node_id"`
	AdvertiseURL string   `yaml:"advertise_url"`
	LeaseTTL     Duration `yaml:"lease_ttl"`
	RenewEvery   Duration `yaml:"renew_every"`
}

// DeadmanConfig is the dead-man's switch heartbeat the leader sends. An
// empty URL turns it off. The URL is a secret.
type DeadmanConfig struct {
	URL      string   `yaml:"url"`
	Method   string   `yaml:"method"`
	Interval Duration `yaml:"interval"`
	Timeout  Duration `yaml:"timeout"`
}

// nodeIDRe is the rule for ha.node_id.
var nodeIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// EnrollmentToken lets an agent enroll. Tags become the agent's
// lowest-precedence tags, below AWS tags.
type EnrollmentToken struct {
	Name  string            `yaml:"name"`
	Token string            `yaml:"token"`
	Tags  map[string]string `yaml:"tags"`
}

// AgentsConfig configures agent enrollment and liveness.
type AgentsConfig struct {
	EnrollmentTokens []EnrollmentToken `yaml:"enrollment_tokens"`
	PushInterval     Duration          `yaml:"push_interval"`
	SilentAfter      Duration          `yaml:"silent_after"`
	LateResultAge    Duration          `yaml:"late_result_age"`
}

// ConfigSource says where the monitoring config comes from: exactly one of
// Dir or Git.
type ConfigSource struct {
	Dir  string     `yaml:"dir"`
	Git  *GitSource `yaml:"git"`
	Poll Duration   `yaml:"poll"`
}

// GitSource is a git repository holding the monitoring config.
type GitSource struct {
	URL     string `yaml:"url"`
	Branch  string `yaml:"branch"`
	WorkDir string `yaml:"workdir"`
}

// RetentionConfig sets how long raw and hourly results are kept.
type RetentionConfig struct {
	Raw    Duration `yaml:"raw"`
	Hourly Duration `yaml:"hourly"`
}

// LoadServerConfig reads server.yaml strictly, applies the UPTIGHT_DATABASE_URL,
// UPTIGHT_API_TOKEN, UPTIGHT_NODE_ID, UPTIGHT_ADVERTISE_URL and
// UPTIGHT_DEADMAN_URL overrides and defaults, adds the UPTIGHT_ENROLLMENT_TOKEN,
// UPTIGHT_MCP_TOKEN, UPTIGHT_MAINTENANCE_TOKEN and UPTIGHT_WEB_TOKEN tokens
// (each named "env"), applies UPTIGHT_AUTH_SECRET_KEY and
// UPTIGHT_OIDC_<NAME>_CLIENT_SECRET, resolves the auth block's
// ${secret:name} references, and validates it. A server.yaml with no
// auth.mode runs native.
func LoadServerConfig(path string) (*ServerConfig, error) {
	return LoadServerConfigWith(path, LoadOptions{})
}

// LoadServerConfigWith is LoadServerConfig with opts.
func LoadServerConfigWith(path string, opts LoadOptions) (*ServerConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c ServerConfig
	if err := DecodeStrict(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if v := os.Getenv("UPTIGHT_DATABASE_URL"); v != "" {
		c.DatabaseURL = v
	}
	if v := os.Getenv("UPTIGHT_API_TOKEN"); v != "" {
		c.APIToken = v
	}
	if v := os.Getenv("UPTIGHT_NODE_ID"); v != "" {
		c.HA.NodeID = v
	}
	if v := os.Getenv("UPTIGHT_ADVERTISE_URL"); v != "" {
		c.HA.AdvertiseURL = v
	}
	if v := os.Getenv("UPTIGHT_DEADMAN_URL"); v != "" {
		c.Deadman.URL = v
	}
	if c.Listen == "" {
		c.Listen = ":8090"
	}
	if c.HA.NodeID == "" || c.HA.AdvertiseURL == "" {
		host, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("ha: hostname: %w", err)
		}
		if c.HA.NodeID == "" {
			c.HA.NodeID = host
		}
		if c.HA.AdvertiseURL == "" {
			_, port, err := net.SplitHostPort(c.Listen)
			if err != nil {
				return nil, fmt.Errorf("listen: %w", err)
			}
			c.HA.AdvertiseURL = "http://" + net.JoinHostPort(host, port)
		}
	}
	if c.HA.LeaseTTL.Duration == 0 {
		c.HA.LeaseTTL.Duration = 10 * time.Second
	}
	if c.HA.RenewEvery.Duration == 0 {
		c.HA.RenewEvery.Duration = 2 * time.Second
	}
	if c.Deadman.Method == "" {
		c.Deadman.Method = "GET"
	}
	if c.Deadman.Interval.Duration == 0 {
		c.Deadman.Interval.Duration = time.Minute
	}
	if c.Deadman.Timeout.Duration == 0 {
		c.Deadman.Timeout.Duration = 10 * time.Second
	}
	if c.Config.Poll.Duration == 0 {
		c.Config.Poll.Duration = 60 * time.Second
	}
	if c.Retention.Raw.Duration == 0 {
		c.Retention.Raw.Duration = 720 * time.Hour
	}
	if c.Retention.Hourly.Duration == 0 {
		c.Retention.Hourly.Duration = 9600 * time.Hour
	}
	envToken := -1 // index of the token from UPTIGHT_ENROLLMENT_TOKEN
	if v := os.Getenv("UPTIGHT_ENROLLMENT_TOKEN"); v != "" {
		envToken = len(c.Agents.EnrollmentTokens)
		c.Agents.EnrollmentTokens = append(c.Agents.EnrollmentTokens, EnrollmentToken{Name: "env", Token: v})
	}
	envMCPToken := -1 // index of the token from UPTIGHT_MCP_TOKEN
	if v := os.Getenv("UPTIGHT_MCP_TOKEN"); v != "" {
		envMCPToken = len(c.MCP.Tokens)
		c.MCP.Tokens = append(c.MCP.Tokens, MCPToken{Name: "env", Token: v})
	}
	envMaintenanceToken := -1 // index of the token from UPTIGHT_MAINTENANCE_TOKEN
	if v := os.Getenv("UPTIGHT_MAINTENANCE_TOKEN"); v != "" {
		envMaintenanceToken = len(c.Maintenance.Tokens)
		c.Maintenance.Tokens = append(c.Maintenance.Tokens, MaintenanceToken{Name: "env", Token: v})
	}
	envWebToken := applyAuthEnv(&c.Auth) // index of the token from UPTIGHT_WEB_TOKEN, or -1
	if c.Agents.PushInterval.Duration == 0 {
		c.Agents.PushInterval.Duration = 15 * time.Second
	}
	if c.Agents.SilentAfter.Duration == 0 {
		c.Agents.SilentAfter.Duration = 45 * time.Second
	}
	if c.Agents.LateResultAge.Duration == 0 {
		c.Agents.LateResultAge.Duration = 5 * time.Minute
	}
	if c.Concurrency == 0 {
		c.Concurrency = 256
	}
	applyVulnDefaults(&c.Vulnerabilities)
	if g := c.Config.Git; g != nil {
		if g.Branch == "" {
			g.Branch = "main"
		}
		if g.WorkDir == "" {
			g.WorkDir = "/var/lib/uptight/config"
		}
	}
	if c.DatabaseURL == "" {
		return nil, errors.New("database_url is required")
	}
	if c.APIToken == "" {
		return nil, errors.New("api_token is required")
	}
	if (c.Config.Dir == "") == (c.Config.Git == nil) {
		return nil, errors.New("config: exactly one of dir or git is required")
	}
	if c.Retention.Raw.Duration < 24*time.Hour {
		return nil, errors.New("retention.raw must be >= 24h")
	}
	if c.Retention.Hourly.Duration < c.Retention.Raw.Duration {
		return nil, errors.New("retention.hourly must be >= retention.raw")
	}
	if c.Agents.SilentAfter.Duration < 2*c.Agents.PushInterval.Duration {
		return nil, errors.New("agents.silent_after must be >= 2 x push_interval")
	}
	seen := map[string]bool{}
	for i, t := range c.Agents.EnrollmentTokens {
		if t.Token == "" {
			return nil, fmt.Errorf("agents.enrollment_tokens[%d].token is required", i)
		}
		if i == envToken {
			if len(t.Token) < 16 {
				return nil, errors.New("agents.enrollment_tokens: env token (UPTIGHT_ENROLLMENT_TOKEN) must be at least 16 characters")
			}
			if seen[t.Token] {
				return nil, errors.New("agents.enrollment_tokens: env token (UPTIGHT_ENROLLMENT_TOKEN) duplicates another token")
			}
		}
		if len(t.Token) < 16 {
			return nil, fmt.Errorf("agents.enrollment_tokens[%d].token must be at least 16 characters", i)
		}
		if seen[t.Token] {
			return nil, errors.New("agents.enrollment_tokens: duplicate token")
		}
		seen[t.Token] = true
	}
	if err := validateMCPTokens(&c, envMCPToken); err != nil {
		return nil, err
	}
	if err := validateMaintenanceTokens(&c, envMaintenanceToken); err != nil {
		return nil, err
	}
	if err := loadAuth(&c, envWebToken, opts); err != nil {
		return nil, err
	}
	if !nodeIDRe.MatchString(c.HA.NodeID) {
		return nil, errors.New("ha.node_id must be 1-64 characters of letters, digits, '.', '_' or '-'")
	}
	if !isHTTPURL(c.HA.AdvertiseURL) {
		return nil, errors.New("ha.advertise_url must be an http(s) URL")
	}
	if c.HA.LeaseTTL.Duration <= 0 {
		return nil, errors.New("ha.lease_ttl must be > 0")
	}
	if c.HA.RenewEvery.Duration <= 0 {
		return nil, errors.New("ha.renew_every must be > 0")
	}
	if c.HA.LeaseTTL.Duration > 30*time.Second {
		return nil, errors.New("ha.lease_ttl must be <= 30s")
	}
	if 3*c.HA.RenewEvery.Duration > c.HA.LeaseTTL.Duration {
		return nil, errors.New("ha.renew_every x 3 must be <= ha.lease_ttl")
	}
	if c.Deadman.URL != "" && !isHTTPURL(c.Deadman.URL) {
		return nil, errors.New("deadman.url must be an http(s) URL")
	}
	switch c.Deadman.Method {
	case "GET", "HEAD", "POST":
	default:
		return nil, errors.New("deadman.method must be GET, HEAD or POST")
	}
	if c.Deadman.Interval.Duration < 10*time.Second {
		return nil, errors.New("deadman.interval must be >= 10s")
	}
	if c.Deadman.Timeout.Duration <= 0 {
		return nil, errors.New("deadman.timeout must be > 0")
	}
	if c.Deadman.Timeout.Duration >= c.Deadman.Interval.Duration {
		return nil, errors.New("deadman.timeout must be < deadman.interval")
	}
	if err := validateVuln(c.Vulnerabilities); err != nil {
		return nil, err
	}
	return &c, nil
}

// validateMCPTokens checks mcp.tokens against the final api_token and every
// enrollment token. envIndex is the index of the UPTIGHT_MCP_TOKEN entry, or
// -1; errors about it name the env var instead of an index.
func validateMCPTokens(c *ServerConfig, envIndex int) error {
	enrollment := make(map[string]bool, len(c.Agents.EnrollmentTokens))
	for _, t := range c.Agents.EnrollmentTokens {
		enrollment[t.Token] = true
	}
	names := map[string]bool{}
	values := map[string]bool{}
	for i, t := range c.MCP.Tokens {
		prefix := fmt.Sprintf("mcp.tokens[%d]", i)
		tokenPrefix := prefix + ".token"
		if i == envIndex {
			tokenPrefix = "mcp.tokens: env token (UPTIGHT_MCP_TOKEN)"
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
		case len(t.Token) < 16:
			return fmt.Errorf("%s must be at least 16 characters", tokenPrefix)
		case !printableNoSpace(t.Token):
			return fmt.Errorf("%s must be printable ASCII with no spaces", tokenPrefix)
		case t.Token == c.APIToken:
			return fmt.Errorf("%s must differ from api_token", tokenPrefix)
		case enrollment[t.Token]:
			return fmt.Errorf("%s must differ from every agents.enrollment_tokens token", tokenPrefix)
		case values[t.Token]:
			return fmt.Errorf("%s duplicates another MCP token", tokenPrefix)
		}
		values[t.Token] = true
	}
	return nil
}

// validateMaintenanceTokens checks maintenance.tokens against the final
// api_token, every enrollment token and every MCP token. envIndex is the
// index of the UPTIGHT_MAINTENANCE_TOKEN entry, or -1; errors about it name
// the env var instead of an index.
func validateMaintenanceTokens(c *ServerConfig, envIndex int) error {
	enrollment := make(map[string]bool, len(c.Agents.EnrollmentTokens))
	for _, t := range c.Agents.EnrollmentTokens {
		enrollment[t.Token] = true
	}
	mcp := make(map[string]bool, len(c.MCP.Tokens))
	for _, t := range c.MCP.Tokens {
		mcp[t.Token] = true
	}
	names := map[string]bool{}
	values := map[string]bool{}
	for i, t := range c.Maintenance.Tokens {
		prefix := fmt.Sprintf("maintenance.tokens[%d]", i)
		tokenPrefix := prefix + ".token"
		if i == envIndex {
			tokenPrefix = "maintenance.tokens: env token (UPTIGHT_MAINTENANCE_TOKEN)"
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
		case len(t.Token) < MinMaintenanceTokenLen:
			return fmt.Errorf("%s must be at least %d characters", tokenPrefix, MinMaintenanceTokenLen)
		case !printableNoSpace(t.Token):
			return fmt.Errorf("%s must be printable ASCII with no spaces", tokenPrefix)
		case t.Token == c.APIToken:
			return fmt.Errorf("%s must differ from api_token", tokenPrefix)
		case enrollment[t.Token]:
			return fmt.Errorf("%s must differ from every agents.enrollment_tokens token", tokenPrefix)
		case mcp[t.Token]:
			return fmt.Errorf("%s must differ from every mcp.tokens token", tokenPrefix)
		case values[t.Token]:
			return fmt.Errorf("%s duplicates another maintenance token", tokenPrefix)
		}
		values[t.Token] = true
	}
	return nil
}

// printableNoSpace reports whether s is only ASCII 0x21-0x7E, so it survives
// an Authorization header unchanged.
func printableNoSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
