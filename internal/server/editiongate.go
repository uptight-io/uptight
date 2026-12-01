package server

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
)

// NeedsFeatureBody is the 403 answer of a request the running edition does
// not include: Error is for a person, Needs names the feature.
type NeedsFeatureBody struct {
	Error string `json:"error"`
	Needs string `json:"needs"`
}

// writeNeedsFeature answers 403 for a request that needs f.
func writeNeedsFeature(w http.ResponseWriter, f edition.Feature) {
	writeJSON(w, http.StatusForbidden, NeedsFeatureBody{Error: edition.Needs(f), Needs: string(f)})
}

// notRunning is "" when the running edition has f, else why it is not
// running. Views of configured but gated objects carry it as not_running.
func notRunning(f edition.Feature) string {
	if edition.Has(f) {
		return ""
	}
	return edition.Needs(f)
}

// editionWarnings are the config warnings of objects cfg configures that the
// running edition does not run. They are warnings, never problems: a
// license lapse or a downgrade must not stop a config from loading.
func editionWarnings(cfg *config.Config) []string {
	if edition.Has(edition.Escalations) || (len(cfg.Escalations) == 0 && len(cfg.OnCall) == 0) {
		return nil
	}
	var parts []string
	if n := len(cfg.Escalations); n > 0 {
		names := make([]string, n)
		for i, e := range cfg.Escalations {
			names[i] = e.Name
		}
		parts = append(parts, fmt.Sprintf("%d escalation(s) (%s)", n, strings.Join(names, ", ")))
	}
	if n := len(cfg.OnCall); n > 0 {
		names := make([]string, n)
		for i, o := range cfg.OnCall {
			names[i] = o.Name
		}
		parts = append(parts, fmt.Sprintf("%d on-call rotation(s) (%s)", n, strings.Join(names, ", ")))
	}
	return []string{fmt.Sprintf("escalations: %s %s accepted but not running: %s. Alert rules still notify "+
		"their own channels at open, in reminders and at resolve.", strings.Join(parts, " and "),
		isAre(len(cfg.Escalations)+len(cfg.OnCall)), edition.Needs(edition.Escalations))}
}

// Values of Server.escLogged.
const (
	escOn int32 = iota + 1
	escOff
)

// escState is the escalations feature of the running edition as a
// Server.escLogged value.
func escState() int32 {
	if edition.Has(edition.Escalations) {
		return escOn
	}
	return escOff
}

// logEditionWarnings logs cfg's editionWarnings at load as config warnings
// of rev, and records the feature as logged so the sweep logs only a later
// change.
func (s *Server) logEditionWarnings(cfg *config.Config, rev string) {
	s.escLogged.Store(escState())
	for _, w := range editionWarnings(cfg) {
		slog.Warn("config warning", "revision", rev, "warning", w)
	}
}

// noteEscalationEdition logs, once, a change of the escalations feature
// since the last load or sweep (a license that lapsed or arrived at runtime,
// without a reload) when cfg configures escalation or on-call.
func (s *Server) noteEscalationEdition(cfg *config.Config, rev string) {
	now := escState()
	prev := s.escLogged.Swap(now)
	if prev == 0 || prev == now || (len(cfg.Escalations) == 0 && len(cfg.OnCall) == 0) {
		return
	}
	if now == escOn {
		slog.Info("escalations running again: the edition now includes escalation and on-call",
			"escalations", len(cfg.Escalations), "oncall", len(cfg.OnCall))
		return
	}
	for _, w := range editionWarnings(cfg) {
		slog.Warn("config warning", "revision", rev, "warning", w)
	}
}

// isAre is the verb for n things.
func isAre(n int) string {
	if n == 1 {
		return "is"
	}
	return "are"
}
