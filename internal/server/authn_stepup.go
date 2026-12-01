package server

import (
	"net/http"
	"time"

	"uptight.io/uptight/internal/authz"
)

// Step-up (section 3.7 of the sign-in design): a browser session must have
// proved who it is within auth.session.reauth_window before it manages
// users or tokens, creates a token of its own, or changes its own
// two-factor. Central answers 403 reauthenticate and uptight-web sends the
// person to /auth/reauth. Header users, tokens and the api_token have no
// session to re-prove, so step-up applies to sessions only.

// stepUpPatterns are the self routes that need a recent sign-in.
var stepUpPatterns = map[string]bool{
	"POST /api/v1/me/tokens":              true,
	"POST /api/v1/me/totp":                true,
	"DELETE /api/v1/me/totp":              true,
	"POST /api/v1/me/totp/recovery-codes": true,
	// Adding a passkey needs a recent sign-in at begin only: its pending
	// row lives 5 minutes and is bound to this session, so finish is
	// already proven.
	"POST /api/v1/me/passkeys/begin":  true,
	"DELETE /api/v1/me/passkeys/{id}": true,
}

// needsStepUp reports whether p must re-authenticate before calling
// pattern, which needs perm.
func (s *Server) needsStepUp(r *http.Request, p authz.Principal, pattern string, perm authz.Perm) bool {
	if p.Kind != authz.KindSession {
		return false
	}
	switch {
	case stepUpPatterns[pattern]:
	case (perm == authz.UserManage || perm == authz.TokenManage) && isUnsafe(r.Method):
	default:
		return false
	}
	window := s.sc.Auth.Session.ReauthWindow.Duration
	if window <= 0 {
		window = 15 * time.Minute
	}
	return time.Since(p.AuthAt) > window
}
