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
	return append(escalationWarnings(cfg), forecastWarnings(cfg)...)
}

// forecastWarnings is the warning of a config that sets forecast_warn_days
// in an edition without disk forecast warnings: the forecast is still
// shown, but no disk turns warning.
func forecastWarnings(cfg *config.Config) []string {
	if edition.Has(edition.DiskForecastWarnings) || !setsForecastWarn(cfg) {
		return nil
	}
	return []string{"defaults: forecast_warn_days is accepted but not running: " +
		edition.Needs(edition.DiskForecastWarnings) + ". Disk forecasts are still shown."}
}

// setsForecastWarn reports whether any defaults level or agent check of cfg
// sets forecast_warn_days above 0.
func setsForecastWarn(cfg *config.Config) bool {
	on := func(p config.SettingsPatch) bool { return p.ForecastWarnDays != nil && *p.ForecastWarnDays > 0 }
	d := cfg.Defaults
	if on(d.SettingsPatch) {
		return true
	}
	for _, p := range d.ByType {
		if on(p) {
			return true
		}
	}
	for _, o := range d.Overrides {
		if on(o.SettingsPatch) {
			return true
		}
	}
	for _, ac := range cfg.AgentChecks {
		if on(ac.SettingsPatch) {
			return true
		}
	}
	return false
}

// escalationWarnings is the warning of escalation and on-call config the
// running edition does not run.
func escalationWarnings(cfg *config.Config) []string {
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
	for _, w := range escalationWarnings(cfg) {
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
