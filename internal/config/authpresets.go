package config

// OIDCPreset holds the defaults a provider's `preset:` fills in. Every field
// stays overridable in server.yaml.
type OIDCPreset struct {
	Display       string
	Scopes        []string
	UsernameClaim string // "" means the chain preferred_username, email, sub
	GroupsClaim   string // "" means the ID token carries no groups
}

// OIDCPresets are the known `preset:` values (README "Built-in sign-in").
var OIDCPresets = map[string]OIDCPreset{
	// Okta: add a groups claim filter on the authorization server.
	"okta": {Display: "Okta", Scopes: []string{"openid", "profile", "email", "groups"},
		UsernameClaim: "preferred_username", GroupsClaim: "groups"},
	// Entra ID: app roles arrive in "roles" and avoid the 200-group
	// overage. Its email is unverified, so it is never used to link.
	"entra": {Display: "Microsoft", Scopes: []string{"openid", "profile", "email"},
		UsernameClaim: "preferred_username", GroupsClaim: "roles"},
	// Google: the ID token has no groups, so validation requires
	// allowed_email_domains or required_claims.hd.
	"google": {Display: "Google", Scopes: []string{"openid", "profile", "email"},
		UsernameClaim: "email"},
	// Keycloak: a Group Membership mapper with "full group path" off.
	"keycloak": {Display: "Keycloak", Scopes: []string{"openid", "profile", "email"},
		UsernameClaim: "preferred_username", GroupsClaim: "groups"},
	// Authentik: the default profile mapping includes groups.
	"authentik": {Display: "Authentik", Scopes: []string{"openid", "profile", "email"},
		UsernameClaim: "preferred_username", GroupsClaim: "groups"},
	// Any other OpenID Connect provider (Dex in the tests).
	"generic": {Scopes: []string{"openid", "profile", "email"}, GroupsClaim: "groups"},
}

// defaultUsernameClaims is the generic preset's username chain: the first
// claim with a value wins.
var defaultUsernameClaims = []string{"preferred_username", "email", "sub"}

// defaultSigningAlgs is signing_algs when unset. RS256, PS256 and ES256 are
// the only ones accepted; none and HS* never are.
var defaultSigningAlgs = []string{"RS256"}

// allowedSigningAlgs is the ID token algorithm allowlist.
var allowedSigningAlgs = map[string]bool{"RS256": true, "PS256": true, "ES256": true}

// googleIssuer is Google's OpenID Connect issuer.
const googleIssuer = "https://accounts.google.com"

// entraMultiTenant are the Entra ID tenant segments that accept any
// tenant's users; they are refused as issuers.
var entraMultiTenant = map[string]bool{"common": true, "organizations": true, "consumers": true}
