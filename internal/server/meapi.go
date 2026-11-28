package server

import (
	"context"
	"net/http"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/store"
)

// meRoutes registers who you are (GET /api/v1/me, served by handleMe in
// authn.go) and your own sessions and tokens (self).
func (s *Server) meRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/me", s.handleMe)
	api.HandleFunc("GET /api/v1/me/sessions", s.handleMySessions)
	api.HandleFunc("DELETE /api/v1/me/sessions", s.handleRevokeMySessions)
	api.HandleFunc("DELETE /api/v1/me/sessions/{id}", s.handleRevokeMySession)
	api.HandleFunc("GET /api/v1/me/tokens", s.handleMyTokens)
	api.HandleFunc("POST /api/v1/me/tokens", s.handleCreateMyToken)
	api.HandleFunc("DELETE /api/v1/me/tokens/{id}", s.handleRevokeMyToken)
}

// me is the request's principal and its user. A credential with no user
// (the api_token alone, a server.yaml token) has no account: it gets 400.
func (s *Server) me(w http.ResponseWriter, r *http.Request) (authz.Principal, store.User, bool) {
	p, ok := principalOf(w, r)
	if !ok {
		return p, store.User{}, false
	}
	if p.UserID == 0 {
		writeJSON(w, http.StatusBadRequest, refusal("this credential has no user account", reasonNoUser))
		return p, store.User{}, false
	}
	u, err := s.st.UserByID(r.Context(), p.UserID)
	if err != nil {
		writeUserError(w, r, err)
		return p, store.User{}, false
	}
	return p, u, true
}

// handleMySessions lists your live sessions, most recently seen first; the
// one making the request has current set.
func (s *Server) handleMySessions(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.me(w, r)
	if !ok {
		return
	}
	list, err := s.st.SessionsOf(r.Context(), u.ID)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, sessionsOf(list, p.SessionID))
}

// handleRevokeMySessions signs you out everywhere, this session included.
// With ?keep_current=1 the session making the request stays.
func (s *Server) handleRevokeMySessions(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.me(w, r)
	if !ok {
		return
	}
	keep := int64(0)
	if v := r.URL.Query().Get("keep_current"); v == "1" || v == "true" {
		keep = p.SessionID
	}
	ctx := context.WithoutCancel(r.Context())
	n, err := s.st.DeleteUserSessions(ctx, u.ID, keep)
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	if n > 0 {
		s.recordAudit(ctx, p, r, "auth.session_revoked", "user", u.Username,
			map[string]any{"reason": "sign_out_everywhere", "sessions": n})
	}
	writeJSON(w, http.StatusOK, revokedResponse{Revoked: n})
}

// handleRevokeMySession ends one of your sessions.
func (s *Server) handleRevokeMySession(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.me(w, r)
	if !ok {
		return
	}
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	if _, err := s.st.DeleteSession(ctx, u.ID, id); err != nil {
		writeUserError(w, r, err)
		return
	}
	s.recordAudit(ctx, p, r, "auth.session_revoked", "user", u.Username,
		map[string]any{"reason": "self", "session_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// handleMyTokens lists your live tokens, newest first; all=1 adds revoked
// and expired ones.
func (s *Server) handleMyTokens(w http.ResponseWriter, r *http.Request) {
	_, u, ok := s.me(w, r)
	if !ok {
		return
	}
	all := r.URL.Query().Get("all")
	toks, err := s.st.ListAPITokens(r.Context(), store.APITokenFilter{OwnerID: u.ID, All: all == "1" || all == "true"})
	if err != nil {
		writeUserError(w, r, err)
		return
	}
	resp := tokensResponse{Items: make([]TokenView, 0, len(toks)), MCPEnabled: s.sc.MCP.Enabled()}
	for _, t := range toks {
		resp.Items = append(resp.Items, tokenView(t, u))
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleCreateMyToken creates a personal token: it acts as you, with at
// most your role, and stops working when you are disabled.
func (s *Server) handleCreateMyToken(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.me(w, r)
	if !ok {
		return
	}
	var req createTokenRequest
	if !decodeStrict(w, r, &req) {
		return
	}
	if req.OwnerID != 0 && req.OwnerID != u.ID {
		writeJSON(w, http.StatusBadRequest, errorBody("owner_id is not allowed here: the token is yours"))
		return
	}
	s.createToken(w, r, p, u, req)
}

// handleRevokeMyToken revokes one of your tokens.
func (s *Server) handleRevokeMyToken(w http.ResponseWriter, r *http.Request) {
	p, u, ok := s.me(w, r)
	if !ok {
		return
	}
	id, ok := pathInt64(w, r, "id")
	if !ok {
		return
	}
	if _, err := s.st.RevokeAPIToken(context.WithoutCancel(r.Context()), id, u.ID, actorName(p, r),
		auditOf(p, r, "token.revoke", nil)); err != nil {
		writeUserError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
