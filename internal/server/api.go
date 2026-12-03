package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/mcpserver"
)

// CheckStatus is one entry of GET /api/v1/checks and one dashboard row.
type CheckStatus struct {
	Name     string       `json:"name"`
	Type     string       `json:"type"`
	Env      string       `json:"env"`
	Severity string       `json:"severity"`
	Status   check.Status `json:"status"`
	// StatusLabel is alert.LevelLabel(Type, Status): "critical" for a down
	// disk, cpu, memory or io check, else the status.
	StatusLabel    string     `json:"status_label"`
	Since          *time.Time `json:"since"`
	Message        string     `json:"message"`
	OpenIncidentID *int64     `json:"open_incident_id"`

	ID           int64             `json:"id"`
	Owner        string            `json:"owner"`  // git|ui|agent|internal|central|source
	Source       string            `json:"source"` // config|discovered|agent_check|heartbeat|internal|vulnerability|data_source
	AgentID      string            `json:"agent_id"`
	Host         string            `json:"host"`
	File         string            `json:"file"`
	Tags         map[string]string `json:"tags"`
	Services     []string          `json:"services"`
	IntervalMS   int64             `json:"interval_ms"`
	LastResultAt *time.Time        `json:"last_result_at"`
	Acked        bool              `json:"acked"`
	Held         bool              `json:"held"`
	Muted        bool              `json:"muted"`
	// Flapping is true while the check flaps (its notifications are paused).
	Flapping bool `json:"flapping"`
	// Intermittent is true while an INTERMITTENT warning incident is open
	// for the check: some of its last runs failed although fail_threshold
	// never confirmed it down. Status then reads warning, with the
	// incident's message and opened time.
	Intermittent bool `json:"intermittent"`
	// History24h is 24 characters, oldest hour first: o up, w warning,
	// d down, - no data. It is filled only for the dashboard rows a
	// response returns.
	History24h string `json:"history_24h,omitempty"`
	// RunFrom names a run_from check's locations; absent for other checks.
	RunFrom *RunFromHint `json:"run_from,omitempty"`
	// DiskForecast is a disk check's forecast summary ("full in about 3
	// days") while it is filling; absent otherwise.
	DiskForecast string `json:"disk_forecast,omitempty"`
}

// RunFromHint is where a run_from check runs.
type RunFromHint struct {
	// Locations are the location names in order (central last when
	// run_from.central is set); never nil.
	Locations []string `json:"locations"`
}

// healthzTimeout bounds the database ping behind GET /healthz.
const healthzTimeout = 2 * time.Second

// Handler returns the HTTP API: /healthz is open; /api/ authenticates
// every request and checks the route table (authn.go); /mcp, the read-only
// MCP server, is registered when MCP is on (mcp.enabled, or MCP tokens
// configured) and takes MCP tokens only. A node that is not serving
// forwards /api/, /agent/v1/ and /mcp to the leader (see forward).
func (s *Server) Handler() http.Handler {
	api := s.apiMux()
	a := s.newAuthn()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		ctx, cancel := context.WithTimeout(r.Context(), healthzTimeout)
		defer cancel()
		if err := s.st.Ping(ctx); err != nil {
			slog.Warn("healthz: database ping failed", "error", err)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("db unavailable"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	mux.Handle("/api/", a.middleware(api))
	if s.sc.MCP.Enabled() {
		h := mcpserver.New(mcpserver.Options{API: api, Tokens: s.sc.MCP.Tokens, Version: s.version(),
			Authenticate: a.mcpAuthenticate, Authorize: a.mcpAuthorize})
		mux.Handle(mcpserver.Path, h)
	}
	// Agent endpoints have their own auth: the enrollment token or the agent key.
	mux.HandleFunc("POST /agent/v1/enroll", s.handleEnroll)
	mux.HandleFunc("POST /agent/v1/push", s.handlePush)
	// A push data source authenticates with its own token.
	mux.HandleFunc("POST /ingest/v1/sources/{name}", s.handleSourcePush)
	return s.forward(mux)
}

// apiMux is the /api/ mux with every API route, unauthenticated: Handler
// serves it behind the authn middleware, and the MCP server runs its GET
// routes in-process after its own Authorize check.
func (s *Server) apiMux() *http.ServeMux {
	api := http.NewServeMux()
	api.HandleFunc("POST /api/v1/config/reload", s.handleReload)
	s.checkRoutes(api)
	s.dashboardRoutes(api)
	s.serverRoutes(api)
	s.diskRoutes(api)
	s.javaRoutes(api)
	s.containerRoutes(api)
	s.packageRoutes(api)
	s.adminRoutes(api)
	s.muteRoutes(api)
	s.incidentRoutes(api)
	s.configRoutes(api)
	s.configOpsRoutes(api)
	s.clusterRoutes(api)
	s.maintenanceRoutes(api)
	s.windowRoutes(api)
	s.statusPageRoutes(api)
	s.oncallRoutes(api)
	s.escalationRoutes(api)
	s.alertingRoutes(api)
	s.vulnRoutes(api)
	s.sourceRoutes(api)
	s.authRoutes(api)
	return api
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("write response", "error", err)
	}
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request) {
	// A client disconnect must not abort an apply half way.
	ctx := withTrigger(withActor(context.WithoutCancel(r.Context()), actor(r)), "api")
	res, err := s.reload(ctx, true)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}
