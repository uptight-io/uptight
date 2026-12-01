package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/store"
)

// inviteTTL is how long an OIDC invite can be claimed.
const inviteTTL = 7 * 24 * time.Hour

// Limits on the user fields an admin types.
const (
	maxDisplayNameLen = 256
	maxEmailLen       = 254
	maxSubjectLen     = 256
)

// nativeUsernameRe is the rule for the username of a native user or a
// service account: lower case, so no two users differ only by case or by a
// look-alike letter.
var nativeUsernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

// reservedUsernames are the names no user may take (store.ReservedUsernames).
var reservedUsernames = store.ReservedUsernames

// serviceActors are the fixed actors an uptight-web sends with the
// api_token on behalf of no person: the public status listener and the
// startup check of a web older than 0.11. They act as the api_token (with
// that actor in the audit log, as before) and never become header users,
// which would add admins that no person uses.
var serviceActors = []string{"status-page", "uptight-web"}

// isServiceActor reports whether name is one of serviceActors, ignoring
// case.
func isServiceActor(name string) bool {
	return slices.ContainsFunc(serviceActors, func(a string) bool { return strings.EqualFold(a, name) })
}

// userRoutes registers the users API (user.manage).
func (s *Server) userRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/users", s.handleListUsers)
	api.HandleFunc("POST /api/v1/users", s.handleCreateUser)
	api.HandleFunc("GET /api/v1/users/{id}", s.handleGetUser)
	api.HandleFunc("POST /api/v1/users/{id}/disable", s.handleDisableUser)
	api.HandleFunc("POST /api/v1/users/{id}/enable", s.handleEnableUser)
	api.HandleFunc("POST /api/v1/users/{id}/invite", s.handleInviteUser)
	api.HandleFunc("PUT /api/v1/users/{id}/role", s.handleSetUserRole)
	api.HandleFunc("POST /api/v1/users/{id}/unpin", s.handleUnpinUser)
	api.HandleFunc("GET /api/v1/users/{id}/sessions", s.handleUserSessions)
	api.HandleFunc("DELETE /api/v1/users/{id}/sessions", s.handleRevokeUserSessions)
}

// principalOf is the request's principal. Central's middleware sets one on
// every /api/ request; without one the handler answers 401 and does
// nothing, so a route served without authentication fails closed.
func principalOf(w http.ResponseWriter, r *http.Request) (authz.Principal, bool) {
	p, ok := authz.From(r.Context())
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "reason": "no_credentials"})
		return authz.Principal{}, false
	}
	return p, true
}

// roleCeiling is the highest role p may grant, assign or act on: the
// highest role whose every permission p holds, and no higher than p's own
// role when p has one. "" means none at all.
func roleCeiling(p authz.Principal) authz.Role {
	var top authz.Role
	for _, r := range authz.Roles() {
		if p.Perms.Contains(r.Perms()) {
			top = r
		}
	}
	if top != "" && p.Role.Valid() {
		return authz.MinRole(top, p.Role)
	}
	return top
}

// actorName is the audit actor of p: its name, or the request's actor
// when the principal has none.
func actorName(p authz.Principal, r *http.Request) string {
	if p.Name != "" {
		return p.Name
	}
	return actor(r)
}

// auditOf is the audit row of an action by p, for the store to write in
// the same transaction as the change.
func auditOf(p authz.Principal, r *http.Request, action string, detail map[string]any) *store.AuditEntry {
	e := &store.AuditEntry{At: time.Now(), Actor: actorName(p, r), Action: action,
		ActorUserID: p.UserID, Auth: p.Auth()}
	if len(detail) > 0 {
		e.Detail = mustDetail(detail)
	}
	return e
}

// mustDetail is detail as an audit row's JSON object; {} when it cannot be
// encoded, which a map of plain values never fails.
func mustDetail(detail map[string]any) json.RawMessage {
	b, err := json.Marshal(detail)
	if err != nil {
		slog.Error("audit detail", "error", err)
		return json.RawMessage(`{}`)
	}
	return b
}

// recordAudit writes an audit row of an action by p after it succeeded. A
// failure is logged and never fails the request.
func (s *Server) recordAudit(ctx context.Context, p authz.Principal, r *http.Request, action, kind, target string, detail map[string]any) {
	e := auditOf(p, r, action, detail)
	e.TargetKind, e.Target = kind, target
	if err := s.st.RecordAudit(ctx, *e); err != nil {
		slog.Error("record audit", "action", action, "target", target, "error", err)
	}
}

// via is how a user or token was created, for created_via: "ui" through
// uptight-web (a session or a header user), else "api".
func via(p authz.Principal) string {
	if p.Kind == authz.KindSession || p.Kind == authz.KindHeader {
		return "ui"
	}
	return "api"
}

// refusal is the body of a refused change: a sentence for people and a
// fixed reason code for programs.
func refusal(msg, reason string) map[string]string {
	return map[string]string{"error": msg, "reason": reason}
}

// Reasons of the refusals in the users and tokens APIs.
const (
	reasonOwnAccount     = "own_account"
	reasonLastAdmin      = "last_admin"
	reasonConfigManaged  = "config_managed"
	reasonRoleAboveOwn   = "role_above_own"
	reasonNoUser         = "no_user"
	reasonTokenByToken   = "token_cannot_create_tokens"
	reasonOthersPersonal = "personal_token_of_another_user"
	reasonHeaderTokens   = "header_user_tokens_off"
)

// headerTokensOff reports whether owner is a header user while
// auth.header.tokens is off: then owner may not own tokens.
func (s *Server) headerTokensOff(owner store.User) bool {
	return owner.Origin == store.OriginHeader && !s.sc.Auth.Header.Tokens
}

// headerTokensRefusal is the body of a token refused by headerTokensOff.
func headerTokensRefusal(owner store.User) map[string]string {
	return refusal(owner.Username+" signs in through the proxy, and header users cannot own tokens: "+
		"a token would keep working after the proxy drops them. Use a service account, or set "+
		"auth.header.tokens: true in server.yaml", reasonHeaderTokens)
}

// writeUserError maps an error of the users and tokens APIs to its
// response.
func writeUserError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrUserNotFound):
		writeJSON(w, http.StatusNotFound, errorBody("user not found"))
	case errors.Is(err, store.ErrUserExists):
		writeJSON(w, http.StatusConflict, refusal("a user with this username exists", "user_exists"))
	case errors.Is(err, store.ErrLastAdmin):
		writeJSON(w, http.StatusConflict, refusal(
			"this is the last active admin; make another user admin first", reasonLastAdmin))
	case errors.Is(err, store.ErrConfigManaged):
		writeJSON(w, http.StatusConflict, refusal(
			"this user's role is set in server.yaml; change it there", reasonConfigManaged))
	case errors.Is(err, store.ErrUserDisabled):
		writeJSON(w, http.StatusConflict, refusal("the user is disabled", reasonUserDisabled))
	case errors.Is(err, store.ErrTokenNotFound):
		writeJSON(w, http.StatusNotFound, errorBody("token not found or already revoked"))
	case errors.Is(err, store.ErrTokenNameTaken):
		writeJSON(w, http.StatusConflict, refusal("a live token of this name exists for this user", "token_name_taken"))
	case errors.Is(err, store.ErrSessionNotFound):
		writeJSON(w, http.StatusNotFound, errorBody("session not found"))
	default:
		writeAdminError(w, r, err)
	}
}

// pathInt64 reads the path value name as a positive id; on error it answers
// 400 and returns false.
func pathInt64(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		writeJSON(w, http.StatusBadRequest, errorBody("invalid "+name))
		return 0, false
	}
	return id, true
}

// UserView is a user in the users API. Pinned is a role set by hand
// (role_source manual): group mapping (Team) leaves it alone.
type UserView struct {
	ID            int64       `json:"id"`
	Username      string      `json:"username"`
	DisplayName   string      `json:"display_name"`
	Email         string      `json:"email"`
	EmailVerified bool        `json:"email_verified"`
	Kind          string      `json:"kind"`
	Origin        string      `json:"origin"`
	Role          authz.Role  `json:"role"`
	RoleSource    string      `json:"role_source"`
	Pinned        bool        `json:"pinned"`
	Status        string      `json:"status"`
	Invite        *InviteView `json:"invite"`
	Locked        bool        `json:"locked"`
	LockedUntil   *time.Time  `json:"locked_until"`
	CreatedAt     time.Time   `json:"created_at"`
	CreatedBy     string      `json:"created_by"`
	CreatedVia    string      `json:"created_via"`
	UpdatedAt     time.Time   `json:"updated_at"`
	UpdatedBy     string      `json:"updated_by"`
	LastLoginAt   *time.Time  `json:"last_login_at"`
	LastSeenAt    *time.Time  `json:"last_seen_at"`
	DisabledAt    *time.Time  `json:"disabled_at"`
	DisabledBy    string      `json:"disabled_by"`
}

// InviteView is a user's open OIDC invite.
type InviteView struct {
	Provider  string     `json:"provider"`
	Subject   string     `json:"subject"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// UserListView is a user with the facts the Users page shows next to it.
type UserListView struct {
	UserView
	HasPassword  bool       `json:"has_password"`
	TOTP         bool       `json:"totp"`
	Identities   int        `json:"identities"`
	LiveTokens   int        `json:"live_tokens"`
	LastTokenUse *time.Time `json:"last_token_use"`
	Passkeys     int        `json:"passkeys"`
}

// IdentityView is one IdP identity of a user.
type IdentityView struct {
	ID          int64      `json:"id"`
	Provider    string     `json:"provider"`
	Issuer      string     `json:"issuer"`
	Subject     string     `json:"subject"`
	Email       string     `json:"email"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func userView(u store.User) UserView {
	v := UserView{ID: u.ID, Username: u.Username, DisplayName: u.DisplayName, Email: u.Email,
		EmailVerified: u.EmailVerified, Kind: u.Kind, Origin: u.Origin, Role: u.Role, RoleSource: u.RoleSource,
		Pinned: u.RoleSource == store.RoleSourceManual, Status: u.Status, Locked: u.Locked,
		LockedUntil: utcPtr(u.LockedUntil), CreatedAt: u.CreatedAt.UTC(), CreatedBy: u.CreatedBy,
		CreatedVia: u.CreatedVia, UpdatedAt: u.UpdatedAt.UTC(), UpdatedBy: u.UpdatedBy,
		LastLoginAt: utcPtr(u.LastLoginAt), LastSeenAt: utcPtr(u.LastSeenAt), DisabledAt: utcPtr(u.DisabledAt),
		DisabledBy: u.DisabledBy}
	if !u.Locked {
		v.LockedUntil = nil
	}
	if u.InviteProvider != "" {
		v.Invite = &InviteView{Provider: u.InviteProvider, Subject: u.InviteSubject,
			ExpiresAt: utcPtr(u.InviteExpiresAt)}
	}
	return v
}

// userResponse is the answer of every call that returns one user.
type userResponse struct {
	User UserView `json:"user"`
}

// usersResponse is GET /api/v1/users. Pending counts the active users
// waiting for a role (none), whatever the filter, for the admins' badge.
type usersResponse struct {
	Items      []UserListView `json:"items"`
	NextCursor *string        `json:"next_cursor"`
	Pending    int            `json:"pending"`
}

// handleListUsers lists the users, by username. The query parameters
// status, role, origin and kind filter exactly; q matches part of the
// username, display name or email.
func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := principalOf(w, r); !ok {
		return
	}
	q := r.URL.Query()
	f := store.UserFilter{Status: q.Get("status"), Origin: q.Get("origin"), Kind: q.Get("kind"),
		Query: strings.TrimSpace(q.Get("q"))}
	for _, c := range []struct {
		name, value string
		ok          []string
	}{
		{"status", f.Status, []string{store.StatusInvited, store.StatusActive, store.StatusDisabled}},
		{"origin", f.Origin, []string{store.OriginNative, store.OriginHeader}},
		{"kind", f.Kind, []string{store.KindPerson, store.KindService}},
	} {
		if c.value != "" && !slices.Contains(c.ok, c.value) {
			writeJSON(w, http.StatusBadRequest, errorBody("unknown "+c.name+" "+strconv.Quote(c.value)+
				": use "+strings.Join(c.ok, ", ")))
			return
		}
	}
	if v := q.Get("role"); v != "" {
		role, err := authz.ParseRole(v)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
			return
		}
		f.Role = role
	}
	items, err := s.st.ListUsers(r.Context(), f)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	pending, err := s.st.CountPendingUsers(r.Context())
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	resp := usersResponse{Items: make([]UserListView, 0, len(items)), Pending: pending}
	for _, it := range items {
		resp.Items = append(resp.Items, UserListView{UserView: userView(it.User), HasPassword: it.HasPassword,
			TOTP: it.TOTP, Identities: it.Identities, LiveTokens: it.LiveTokens,
			LastTokenUse: utcPtr(it.LastTokenUse), Passkeys: it.Passkeys})
	}
	writeJSON(w, http.StatusOK, resp)
}

// userDetailResponse is GET /api/v1/users/{id}: the user, their IdP
// identities and their live tokens.
type userDetailResponse struct {
	User UserView `json:"user"`
	// HasPassword and TOTP are the user's local credentials (a confirmed
	// two-factor enrolment), as on the Users list.
	HasPassword bool           `json:"has_password"`
	TOTP        bool           `json:"totp"`
	Identities  []IdentityView `json:"identities"`
	Tokens      []TokenView    `json:"tokens"`
	// Passkeys are the user's passkeys: an admin removes them after a
	// lost device or a suspected compromise (a reset link does not).
	Passkeys []passkeyView `json:"passkeys"`
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := principalOf(w, r); !ok {
		return
	}
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return
	}
	ctx := r.Context()
	u, err := s.st.UserByID(ctx, id)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	ids, err := s.st.IdentitiesOf(ctx, id)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	toks, err := s.st.ListAPITokens(ctx, store.APITokenFilter{OwnerID: id})
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	resp := userDetailResponse{User: userView(u), Identities: make([]IdentityView, 0, len(ids)),
		Tokens: make([]TokenView, 0, len(toks))}
	for _, i := range ids {
		resp.Identities = append(resp.Identities, IdentityView{ID: i.ID, Provider: i.Provider, Issuer: i.Issuer,
			Subject: i.Subject, Email: i.Email, CreatedAt: i.CreatedAt.UTC(), LastLoginAt: utcPtr(i.LastLoginAt)})
	}
	for _, t := range toks {
		resp.Tokens = append(resp.Tokens, tokenView(t, u))
	}
	if _, err := s.st.PasswordOf(ctx, id); err == nil {
		resp.HasPassword = true
	} else if !errors.Is(err, store.ErrNoCredential) {
		writeUserError(w, r, err)
		return
	}
	if t, err := s.st.TOTPOf(ctx, id); err == nil {
		resp.TOTP = t.Confirmed()
	} else if !errors.Is(err, store.ErrNoCredential) {
		writeUserError(w, r, err)
		return
	}
	pks, err := s.st.PasskeysOf(ctx, id)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	resp.Passkeys = s.passkeyViews(pks)
	writeJSON(w, http.StatusOK, resp)
}

// createUserRequest is POST /api/v1/users.
//
// Kind is person (the default) or service. A service account never signs
// in; it only owns tokens. Origin is header (a person who arrives through
// the sign-in proxy, created ahead so an admin can set their role) or
// native; it defaults to header in header mode and to native otherwise,
// and is always native for a service account or an invite.
type createUserRequest struct {
	Username    string         `json:"username"`
	DisplayName string         `json:"display_name"`
	Email       string         `json:"email"`
	Kind        string         `json:"kind"`
	Origin      string         `json:"origin"`
	Role        string         `json:"role"`
	Invite      *inviteRequest `json:"invite"`
}

// inviteRequest is an OIDC invite: the configured provider, and the IdP's
// subject of the person. Without a subject the invite is claimed by the
// user's email, when the IdP says it is verified. Email, on
// POST /api/v1/users/{id}/invite, replaces the user's email first.
type inviteRequest struct {
	Provider string `json:"provider"`
	Subject  string `json:"subject"`
	Email    string `json:"email,omitempty"`
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	var req createUserRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	n, msg := s.newUser(req)
	if msg != "" {
		writeJSON(w, http.StatusBadRequest, errorBody(msg))
		return
	}
	if ceiling := roleCeiling(p); !ceiling.AtLeast(n.Role) {
		writeJSON(w, http.StatusForbidden, roleAboveOwn(ceiling))
		return
	}
	n.CreatedBy, n.CreatedVia = actorName(p, r), via(p)
	detail := map[string]any{"kind": n.Kind, "origin": n.Origin}
	if n.InviteProvider != "" {
		detail["invite_provider"] = n.InviteProvider
	}
	u, err := s.st.CreateUser(context.WithoutCancel(r.Context()), n, auditOf(p, r, "user.create", detail))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, userResponse{User: userView(u)})
}

// roleAboveOwn is the refusal of a role above the caller's own.
func roleAboveOwn(ceiling authz.Role) map[string]string {
	if ceiling == "" {
		return refusal("you cannot grant a role", reasonRoleAboveOwn)
	}
	return refusal("you cannot grant or change a role above your own ("+string(ceiling)+")", reasonRoleAboveOwn)
}

// newUser checks a create request and returns the user to create, or a
// message saying what is wrong.
func (s *Server) newUser(req createUserRequest) (store.NewUser, string) {
	n := store.NewUser{Kind: req.Kind, Origin: req.Origin, Status: store.StatusActive,
		RoleSource: store.RoleSourceManual}
	if n.Kind == "" {
		n.Kind = store.KindPerson
	}
	switch n.Kind {
	case store.KindPerson:
	case store.KindService:
		if req.Invite != nil {
			return n, "a service account cannot be invited: it never signs in"
		}
	default:
		return n, "unknown kind " + strconv.Quote(req.Kind) + ": use person or service"
	}
	if n.Origin == "" {
		n.Origin = store.OriginNative
		if n.Kind == store.KindPerson && req.Invite == nil && !s.sc.Auth.Native() {
			n.Origin = store.OriginHeader
		}
	}
	switch n.Origin {
	case store.OriginNative:
	case store.OriginHeader:
		if n.Kind == store.KindService {
			return n, "a service account is always native"
		}
		if req.Invite != nil {
			return n, "an invited user is native: leave origin out"
		}
	default:
		return n, "unknown origin " + strconv.Quote(req.Origin) + ": use header or native"
	}
	var msg string
	if n.Origin == store.OriginHeader {
		n.Username, msg = headerUsername(req.Username)
	} else {
		n.Username, msg = nativeUsername(req.Username)
	}
	if msg != "" {
		return n, msg
	}
	if req.Role == "" {
		return n, "role is required: none, viewer, responder, editor or admin"
	}
	role, err := authz.ParseRole(req.Role)
	if err != nil {
		return n, err.Error()
	}
	n.Role = role
	if n.DisplayName, msg = displayName(req.DisplayName); msg != "" {
		return n, msg
	}
	if n.Email, msg = emailAddress(req.Email); msg != "" {
		return n, msg
	}
	if req.Invite != nil {
		if req.Invite.Email != "" {
			return n, "put the email in the user, not in the invite"
		}
		provider, subject, msg := s.invite(*req.Invite, n.Email)
		if msg != "" {
			return n, msg
		}
		n.Status, n.InviteProvider, n.InviteSubject, n.InviteTTL = store.StatusInvited, provider, subject, inviteTTL
	}
	return n, ""
}

// invite checks an invite for a user whose email is email, and returns its
// provider and subject, or a message saying what is wrong.
func (s *Server) invite(req inviteRequest, email string) (provider, subject, msg string) {
	provider = strings.TrimSpace(req.Provider)
	var names []string
	for _, o := range s.sc.Auth.OIDC {
		names = append(names, o.Name)
	}
	if provider == "" {
		return "", "", "invite.provider is required"
	}
	if !slices.Contains(names, provider) {
		if len(names) == 0 {
			return "", "", "no OIDC provider is configured: add one under auth.oidc in server.yaml"
		}
		return "", "", "unknown OIDC provider " + strconv.Quote(provider) + ": use " + strings.Join(names, ", ")
	}
	subject = strings.TrimSpace(req.Subject)
	if len(subject) > maxSubjectLen || hasControl(subject) {
		return "", "", "invite.subject is too long or has control characters"
	}
	if subject == "" && email == "" {
		return "", "", "an invite needs the person's subject at the IdP, or an email for the user"
	}
	return provider, subject, ""
}

// nativeUsername lower-cases name and checks the native username rule.
func nativeUsername(name string) (string, string) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return "", "username is required"
	}
	if !nativeUsernameRe.MatchString(n) {
		return "", "username " + strconv.Quote(name) + " is not allowed: use 1 to 64 of a-z, 0-9 and . _ @ -, " +
			"starting with a letter or digit"
	}
	if slices.Contains(reservedUsernames, n) {
		return "", "username " + strconv.Quote(n) + " is reserved"
	}
	return n, ""
}

// headerUsername checks the name of a header user created ahead. It must be
// exactly what central records for the proxy's identity header (actor's
// cleaning), so the user's first request finds this user.
func headerUsername(name string) (string, string) {
	if strings.TrimSpace(name) == "" {
		return "", "username is required"
	}
	r := &http.Request{Header: http.Header{identityHeader: {name}}}
	clean := actor(r)
	if clean != name {
		return "", "username " + strconv.Quote(name) + " is not allowed: no control characters, " +
			"no spaces around it, at most 256 bytes"
	}
	if slices.Contains(reservedUsernames, strings.ToLower(clean)) && !strings.EqualFold(clean, "web") {
		return "", "username " + strconv.Quote(clean) + " is reserved"
	}
	return clean, ""
}

func displayName(s string) (string, string) {
	s = strings.TrimSpace(s)
	if len(s) > maxDisplayNameLen || hasControl(s) || check.CleanText(s) != s {
		return "", "display_name is too long or has control characters"
	}
	return s, ""
}

func emailAddress(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok || local == "" || domain == "" || strings.ContainsAny(s, " \t<>,;") || hasControl(s) ||
		len(s) > maxEmailLen || strings.Contains(domain, "@") {
		return "", "email " + strconv.Quote(s) + " is not an email address"
	}
	return s, ""
}

// targetUser reads the user of the {id} path value and checks that p may
// act on them: not on themselves when self is refused, and not on a user
// whose role is above p's own. On refusal it answers and returns false.
func (s *Server) targetUser(w http.ResponseWriter, r *http.Request, p authz.Principal, refuseSelf string) (store.User, bool) {
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return store.User{}, false
	}
	if refuseSelf != "" && p.UserID != 0 && p.UserID == id {
		writeJSON(w, http.StatusConflict, refusal(refuseSelf, reasonOwnAccount))
		return store.User{}, false
	}
	u, err := s.st.UserByID(r.Context(), id)
	if err != nil {
		writeUserError(w, r, err)
		return store.User{}, false
	}
	if ceiling := roleCeiling(p); !ceiling.AtLeast(u.Role) {
		writeJSON(w, http.StatusForbidden, roleAboveOwn(ceiling))
		return store.User{}, false
	}
	return u, true
}

// setRoleRequest is PUT /api/v1/users/{id}/role.
type setRoleRequest struct {
	Role string `json:"role"`
}

// handleSetUserRole sets a user's role by hand, which pins it: group
// mapping (Team) leaves a pinned role alone. You cannot change your own
// role, demote the last active admin, or change a role set in server.yaml.
// Setting the same role on a user whose role came from a default or from
// the IdP only pins it (audited as user.pin).
func (s *Server) handleSetUserRole(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	var req setRoleRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	role, err := authz.ParseRole(req.Role)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, errorBody(err.Error()))
		return
	}
	u, ok := s.targetUser(w, r, p, "you cannot change your own role; ask another admin")
	if !ok {
		return
	}
	if ceiling := roleCeiling(p); !ceiling.AtLeast(role) {
		writeJSON(w, http.StatusForbidden, roleAboveOwn(ceiling))
		return
	}
	action := "user.role_change"
	if u.Role == role {
		action = "user.pin"
	}
	_, after, err := s.st.SetUserRole(context.WithoutCancel(r.Context()), u.ID, role, store.RoleSourceManual,
		actorName(p, r), auditOf(p, r, action, nil))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, userResponse{User: userView(after)})
}

// handleUnpinUser hands a pinned user's role back to group mapping (Team):
// the role stays as it is until the next sign-in maps it. A user that is
// not pinned is returned unchanged.
func (s *Server) handleUnpinUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "you cannot unpin your own role; ask another admin")
	if !ok {
		return
	}
	switch u.RoleSource {
	case store.RoleSourceConfig:
		writeUserError(w, r, store.ErrConfigManaged)
		return
	case store.RoleSourceManual:
	default:
		writeJSON(w, http.StatusOK, userResponse{User: userView(u)})
		return
	}
	_, after, err := s.st.SetUserRole(context.WithoutCancel(r.Context()), u.ID, u.Role, store.RoleSourceDefault,
		actorName(p, r), auditOf(p, r, "user.unpin", nil))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, userResponse{User: userView(after)})
}

// handleDisableUser disables a user: their sessions end at once and their
// tokens stop working. You cannot disable yourself or the last active
// admin. A user already disabled is returned unchanged.
func (s *Server) handleDisableUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "you cannot disable yourself; ask another admin")
	if !ok {
		return
	}
	after, err := s.st.DisableUser(context.WithoutCancel(r.Context()), u.ID, actorName(p, r),
		auditOf(p, r, "user.disable", nil))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, userResponse{User: userView(after)})
}

// handleEnableUser makes a disabled user active again, with the role they
// had. A user that is not disabled is returned unchanged.
func (s *Server) handleEnableUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "")
	if !ok {
		return
	}
	after, err := s.st.EnableUser(context.WithoutCancel(r.Context()), u.ID, actorName(p, r),
		auditOf(p, r, "user.enable", nil))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, userResponse{User: userView(after)})
}

// handleInviteUser gives an existing person an OIDC invite, valid for 7
// days. This is how a header user moves to OIDC with their username and
// history: the invite is claimed at their first sign-in with that
// provider.
func (s *Server) handleInviteUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	var req inviteRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	u, ok := s.targetUser(w, r, p, "")
	if !ok {
		return
	}
	if u.Kind == store.KindService {
		writeJSON(w, http.StatusBadRequest, errorBody("a service account cannot be invited: it never signs in"))
		return
	}
	email, msg := emailAddress(req.Email)
	if msg != "" {
		writeJSON(w, http.StatusBadRequest, errorBody(msg))
		return
	}
	if email == "" {
		email = u.Email
	}
	provider, subject, msg := s.invite(req, email)
	if msg != "" {
		writeJSON(w, http.StatusBadRequest, errorBody(msg))
		return
	}
	if u.Status == store.StatusDisabled {
		writeUserError(w, r, store.ErrUserDisabled)
		return
	}
	ctx := context.WithoutCancel(r.Context())
	by := actorName(p, r)
	if email != u.Email {
		if _, err := s.st.SetUserProfile(ctx, u.ID, store.UserProfile{DisplayName: u.DisplayName, Email: email},
			by); err != nil {
			writeUserError(w, r, err)
			return
		}
	}
	detail := map[string]any{}
	if subject != "" {
		detail["subject"] = subject
	}
	if email != u.Email {
		detail["email_changed"] = true
	}
	after, err := s.st.SetUserInvite(ctx, u.ID, provider, subject, inviteTTL, by, auditOf(p, r, "user.invite", detail))
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, userResponse{User: userView(after)})
}

// SessionView is one live session. It never carries the token or the
// sealed IdP tokens. Current marks the session of the request itself.
type SessionView struct {
	ID            int64     `json:"id"`
	Current       bool      `json:"current"`
	Method        string    `json:"method"`
	Device        bool      `json:"device"`
	Provider      string    `json:"provider"`
	CreatedAt     time.Time `json:"created_at"`
	AuthAt        time.Time `json:"auth_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	IdleExpiresAt time.Time `json:"idle_expires_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	IP            string    `json:"ip"`
	UserAgent     string    `json:"user_agent"`
}

func sessionView(x store.Session, current int64) SessionView {
	return SessionView{ID: x.ID, Current: current != 0 && x.ID == current, Method: x.Method, Device: x.Device,
		Provider: x.Provider, CreatedAt: x.CreatedAt.UTC(), AuthAt: x.AuthAt.UTC(), LastSeenAt: x.LastSeenAt.UTC(),
		IdleExpiresAt: x.LastSeenAt.Add(time.Duration(x.IdleSeconds) * time.Second).UTC(),
		ExpiresAt:     x.ExpiresAt.UTC(), IP: x.IP, UserAgent: x.UserAgent}
}

// sessionsResponse lists sessions, most recently seen first.
type sessionsResponse struct {
	Items      []SessionView `json:"items"`
	NextCursor *string       `json:"next_cursor"`
}

func sessionsOf(list []store.Session, current int64) sessionsResponse {
	resp := sessionsResponse{Items: make([]SessionView, 0, len(list))}
	for _, x := range list {
		resp.Items = append(resp.Items, sessionView(x, current))
	}
	return resp
}

// revokedResponse counts the sessions a revoke ended.
type revokedResponse struct {
	Revoked int64 `json:"revoked"`
}

func (s *Server) handleUserSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.st.UserByID(r.Context(), id); err != nil {
		writeUserError(w, r, err)
		return
	}
	list, err := s.st.SessionsOf(r.Context(), id)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	cur := int64(0)
	if p.UserID == id {
		cur = p.SessionID
	}
	writeJSON(w, http.StatusOK, sessionsOf(list, cur))
}

// handleRevokeUserSessions signs a user out everywhere. Their tokens keep
// working; disable the user, or revoke the tokens, to stop those.
func (s *Server) handleRevokeUserSessions(w http.ResponseWriter, r *http.Request) {
	p, ok := principalOf(w, r)
	if !ok {
		return
	}
	u, ok := s.targetUser(w, r, p, "")
	if !ok {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	n, err := s.st.DeleteUserSessions(ctx, u.ID, 0)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if n > 0 {
		s.recordAudit(ctx, p, r, "auth.session_revoked", "user", u.Username,
			map[string]any{"reason": "admin", "sessions": n})
	}
	writeJSON(w, http.StatusOK, revokedResponse{Revoked: n})
}
