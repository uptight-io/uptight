package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/brandonmc21/uptight/internal/agents"
)

// upgradeSilentNote is the note of an Upgrade now answer for an agent that
// is not reporting (Judgment y).
const upgradeSilentNote = "the agent is not reporting; it installs on its next push within 15 minutes, else the request fails as no_report"

// upgradeNowResponse is the POST /api/v1/agents/{id}/upgrade answer.
type upgradeNowResponse struct {
	AgentID     string    `json:"agent_id"`
	Version     string    `json:"version"`
	RequestedAt time.Time `json:"requested_at"`
	Note        string    `json:"note,omitempty"`
}

// handleAgentUpgrades answers GET /api/v1/agent-upgrades: central's version,
// every agent_upgrades ring's status and the number of agents in no ring.
func (s *Server) handleAgentUpgrades(w http.ResponseWriter, r *http.Request) {
	list, err := s.manager.Agents(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.manager.RolloutOf(list))
}

// handleUpgradeNow asks one agent to install central's version on its next
// push (Upgrade now). A refusal is 409 with its reason. The request ignores
// the client going away, so it is never applied half way.
func (s *Server) handleUpgradeNow(w http.ResponseWriter, r *http.Request) {
	ctx, id := context.WithoutCancel(r.Context()), r.PathValue("id")
	req, silent, err := s.manager.RequestUpgrade(ctx, id)
	if ue := (*agents.UpgradeError)(nil); errors.As(err, &ue) {
		writeJSON(w, http.StatusConflict, errorBody(ue.Msg))
		return
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	s.audit(ctx, r, "agent.upgrade", "agent", id, map[string]string{"version": req.Version})
	resp := upgradeNowResponse{AgentID: id, Version: req.Version, RequestedAt: req.At.UTC()}
	if silent {
		resp.Note = upgradeSilentNote
	}
	writeJSON(w, http.StatusOK, resp)
}
