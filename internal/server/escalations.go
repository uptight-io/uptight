package server

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/alert"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/store"
)

// EscalationStepView is one step of GET /api/v1/escalations.
type EscalationStepView struct {
	AfterMS int64    `json:"after_ms"`
	Notify  []string `json:"notify"`
}

// EscalationView is one escalation of GET /api/v1/escalations.
type EscalationView struct {
	Name              string               `json:"name"`
	File              string               `json:"file"`
	Levels            []string             `json:"levels"`
	Steps             []EscalationStepView `json:"steps"`
	RepeatLastEveryMS int64                `json:"repeat_last_every_ms"`
	Rules             []string             `json:"rules"`  // alert rules naming it, config order
	Active            int                  `json:"active"` // live chains
	// NotRunning says why chains do not start or advance, when the running
	// edition lacks escalations; "" when they run.
	NotRunning string `json:"not_running,omitempty"`
}

// SendView is one sent step of a chain.
type SendView struct {
	Step     int       `json:"step"` // 1-based
	Repeat   bool      `json:"repeat"`
	At       time.Time `json:"at"`
	Channels []string  `json:"channels"`
}

// ChainView is one escalation chain of GET /api/v1/incidents/{id}/escalation.
type ChainView struct {
	Escalation  string     `json:"escalation"`
	Owner       string     `json:"owner"` // incident|group
	GroupID     int64      `json:"group_id"`
	State       string     `json:"state"` // running|paused|stopped
	PauseReason string     `json:"pause_reason"`
	StopReason  string     `json:"stop_reason"`
	StoppedBy   string     `json:"stopped_by"`
	StoppedAt   *time.Time `json:"stopped_at"`
	StartedAt   time.Time  `json:"started_at"`
	Steps       int        `json:"steps"`
	NextStep    int        `json:"next_step"`   // 1-based; 0 when stopped
	NextDueAt   *time.Time `json:"next_due_at"` // null when paused or stopped
	NextNotify  []string   `json:"next_notify"` // the next step's config entries; [] when stopped or unknown
	Sends       []SendView `json:"sends"`
}

// IncidentEscalationView is GET /api/v1/incidents/{id}/escalation.
type IncidentEscalationView struct {
	IncidentID int64       `json:"incident_id"`
	AckedBy    string      `json:"acked_by"`
	Chains     []ChainView `json:"chains"`
	// NotRunning says why the incident's chains do not start or advance,
	// when the running edition lacks escalations and the incident has
	// chains or names escalations; "" otherwise. A chain's own State is as
	// stored: a chain left running by a lapsed license stays "running".
	NotRunning string `json:"not_running,omitempty"`
}

func (s *Server) escalationRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/escalations", s.handleEscalations)
	api.HandleFunc("GET /api/v1/incidents/{id}/escalation", s.handleIncidentEscalation)
}

// handleEscalations lists the live escalations by name, with the rules that
// name them and their live chain counts.
func (s *Server) handleEscalations(w http.ResponseWriter, r *http.Request) {
	items := []EscalationView{}
	rt := s.runtime()
	if rt == nil || len(rt.Config.Escalations) == 0 {
		writeJSON(w, http.StatusOK, listResponse[EscalationView]{Items: items})
		return
	}
	active, err := s.st.ActiveEscalationCounts(r.Context())
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	off := notRunning(edition.Escalations)
	for _, e := range rt.Config.Escalations {
		v := EscalationView{Name: e.Name, File: e.File, Levels: e.EffectiveLevels(),
			Steps: make([]EscalationStepView, 0, len(e.Steps)), RepeatLastEveryMS: e.RepeatLastEvery.Milliseconds(),
			Rules: []string{}, Active: active[e.Name], NotRunning: off}
		for _, st := range e.Steps {
			v.Steps = append(v.Steps, EscalationStepView{AfterMS: st.After.Milliseconds(),
				Notify: append([]string{}, st.Notify...)})
		}
		for _, rule := range rt.Config.AlertRules {
			if rule.Escalation == e.Name {
				v.Rules = append(v.Rules, rule.Name)
			}
		}
		items = append(items, v)
	}
	slices.SortFunc(items, func(a, b EscalationView) int { return strings.Compare(a.Name, b.Name) })
	writeJSON(w, http.StatusOK, listResponse[EscalationView]{Items: items})
}

// handleIncidentEscalation is an incident's chains and its storm group's.
func (s *Server) handleIncidentEscalation(w http.ResponseWriter, r *http.Request) {
	id, ok := pathIncidentID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	sum, err := s.st.IncidentByID(ctx, id)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	chains, err := s.st.IncidentEscalations(ctx, id)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	var escs map[string]config.Escalation
	if rt := s.runtime(); rt != nil {
		escs = rt.Escalations
	}
	out := IncidentEscalationView{IncidentID: id, AckedBy: sum.AckedBy, Chains: make([]ChainView, 0, len(chains))}
	for _, c := range chains {
		var esc *config.Escalation
		if e, ok := escs[c.Escalation]; ok {
			esc = &e
		}
		out.Chains = append(out.Chains, chainView(c, esc))
	}
	if len(out.Chains) > 0 || len(sum.Escalations) > 0 {
		out.NotRunning = notRunning(edition.Escalations)
	}
	writeJSON(w, http.StatusOK, out)
}

// chainView renders c; esc is its live escalation, nil when it is no longer
// configured.
func chainView(c store.EscalationChain, esc *config.Escalation) ChainView {
	v := ChainView{Escalation: c.Escalation, Owner: "incident", GroupID: c.GroupID, StartedAt: c.StartedAt,
		NextNotify: []string{}, Sends: make([]SendView, 0, len(c.Sends))}
	if c.IncidentID == 0 {
		v.Owner = "group"
	}
	var steps []config.EscalationStep
	if esc != nil {
		steps = esc.Steps
	}
	v.Steps = len(steps)
	switch {
	case c.DoneAt != nil:
		v.State, v.StopReason, v.StoppedBy, v.StoppedAt = "stopped", c.StopReason, c.StoppedBy, c.DoneAt
	default:
		v.State = "running"
		if c.PausedAt != nil {
			v.State, v.PauseReason = "paused", c.PauseReason
		} else {
			due := c.NextDueAt
			v.NextDueAt = &due
		}
		// Past the last step the chain is repeating it.
		v.NextStep = min(c.NextStep, max(len(steps)-1, 0)) + 1
		if len(steps) > 0 {
			v.NextNotify = append([]string{}, steps[v.NextStep-1].Notify...)
		}
	}
	for _, sd := range c.Sends {
		v.Sends = append(v.Sends, SendView{Step: sd.Step, Repeat: sd.Repeat, At: sd.At,
			Channels: append([]string{}, sd.Channels...)})
	}
	return v
}

// escalationSummary is `<levels>: <after> <notify> · …[ · repeat <d>]`.
func escalationSummary(e config.Escalation) string {
	parts := make([]string, 0, len(e.Steps)+1)
	for _, st := range e.Steps {
		parts = append(parts, alert.FormatDuration(st.After.Duration)+" "+strings.Join(st.Notify, ", "))
	}
	if d := e.RepeatLastEvery.Duration; d > 0 {
		parts = append(parts, "repeat "+alert.FormatDuration(d))
	}
	return strings.Join(e.EffectiveLevels(), ",") + ": " + strings.Join(parts, " · ")
}
