package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/authz"
	"uptight.io/uptight/internal/check"
	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/edition"
	"uptight.io/uptight/internal/store"
)

// ConfigObjectView is one config object of GET /api/v1/config/{kind}, owned
// by git or by the UI. Channel specs are redacted.
type ConfigObjectView struct {
	Kind     string `json:"kind"` // URL slug
	Name     string `json:"name"`
	Owner    string `json:"owner"` // git|ui
	File     string `json:"file"`
	Revision string `json:"revision"` // live git revision; "" for UI objects
	Version  int    `json:"version"`  // 0 for git objects
	Spec     string `json:"spec"`     // YAML of the one object
	// Type is the channel type (channels only).
	Type    string `json:"type,omitempty"`
	Summary string `json:"summary,omitempty"`

	// UI objects only.
	CreatedBy string     `json:"created_by,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`

	// Channels only; Target is always present, "" when unknown.
	Target string             `json:"target"`
	Health *ChannelHealthView `json:"health,omitempty"`

	// Create and update only. Warnings are the dry run's warnings about the
	// object written (what Validate would show). NotRunning says why it
	// will not run, when it is an escalation, an on-call rotation or an
	// alert rule with an escalation and the running edition lacks them.
	Warnings   []string `json:"warnings,omitempty"`
	NotRunning string   `json:"not_running,omitempty"`
}

// ChannelHealthView is a channel's delivery health.
type ChannelHealthView struct {
	LastAt     *time.Time `json:"last_at"`
	LastStatus string     `json:"last_status"`
	LastError  string     `json:"last_error"`
	Failed24h  int        `json:"failed_24h"`
	Retrying   int        `json:"retrying"`
}

// validationBody is the 422 answer of a config write, and the 200 answer of
// validate (with no problems).
type validationBody struct {
	OK       bool     `json:"ok"`
	Problems []string `json:"problems,omitempty"`
	Warnings []string `json:"warnings"`
}

// redacted replaces a literal secret in a channel view and a literal
// basic_auth password in a check view.
const redacted = config.Redacted

func (s *Server) configRoutes(api *http.ServeMux) {
	api.HandleFunc("GET /api/v1/config/{kind}", s.handleConfigList)
	api.HandleFunc("POST /api/v1/config/{kind}", s.handleConfigCreate)
	api.HandleFunc("POST /api/v1/config/{kind}/validate", s.handleConfigValidate)
	api.HandleFunc("GET /api/v1/config/{kind}/{name}", s.handleConfigGet)
	api.HandleFunc("PUT /api/v1/config/{kind}/{name}", s.handleConfigUpdate)
	api.HandleFunc("DELETE /api/v1/config/{kind}/{name}", s.handleConfigDelete)
	api.HandleFunc("GET /api/v1/config/{kind}/{name}/export", s.handleConfigExport)
}

// pathKind resolves the {kind} slug. On failure it has answered 404.
func pathKind(w http.ResponseWriter, r *http.Request) (config.Kind, bool) {
	k, ok := config.KindBySlug(r.PathValue("kind"))
	if !ok {
		writeJSON(w, http.StatusNotFound, errorBody("unknown config kind"))
	}
	return k, ok
}

// gitFile returns the file of the git item of kind k named name, if any.
func gitFile(rt *Runtime, k config.Kind, name string) (string, bool) {
	if rt == nil || rt.GitConfig == nil {
		return "", false
	}
	for _, o := range config.Objects(rt.GitConfig, k.DB) {
		if o.Name == name {
			return o.File, true
		}
	}
	return "", false
}

// gitOwned answers 409 when git owns name in the live runtime.
func (s *Server) gitOwned(w http.ResponseWriter, k config.Kind, name string) bool {
	file, ok := gitFile(s.runtime(), k, name)
	if ok {
		writeJSON(w, http.StatusConflict, errorBody(fmt.Sprintf("name %q is managed in git (%s)", name, file)))
	}
	return ok
}

func writeExists(w http.ResponseWriter, name string) {
	writeJSON(w, http.StatusConflict, errorBody(fmt.Sprintf("name %q already exists", name)))
}

func writeProblems(w http.ResponseWriter, problems, warnings []string) {
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusUnprocessableEntity, validationBody{Problems: problems, Warnings: warnings})
}

// decodeSpec strictly decodes one object of kind k. On failure it has
// answered 422.
func decodeSpec(w http.ResponseWriter, k config.Kind, spec string) (*config.Config, config.Object, bool) {
	cfg, err := config.DecodeObject(k.DB, []byte(spec))
	if err != nil {
		writeProblems(w, []string{err.Error()}, nil)
		return nil, config.Object{}, false
	}
	objs := config.Objects(cfg, k.DB)
	if len(objs) != 1 {
		writeProblems(w, []string{config.UIFile + ": exactly one object is required"}, nil)
		return nil, config.Object{}, false
	}
	return cfg, objs[0], true
}

// uiRules applies the rules that hold for UI objects only: outside check
// types, the reserved name "new" and secret references in channels. On a
// problem it has answered 422.
func uiRules(w http.ResponseWriter, k config.Kind, obj config.Object) bool {
	prefix := fmt.Sprintf("%s: %s %q", config.UIFile, k.Item, obj.Name)
	if c, ok := obj.Value.(config.Check); ok && !slices.Contains(config.KnownCheckTypes, c.Type) {
		writeProblems(w, []string{fmt.Sprintf("%s: type: only outside check types (%s) can be created in the UI",
			prefix, strings.Join(config.KnownCheckTypes, ", "))}, nil)
		return false
	}
	if obj.Name == "new" {
		writeProblems(w, []string{prefix + `: name: "new" is reserved in the UI`}, nil)
		return false
	}
	if ch, ok := obj.Value.(config.Channel); ok {
		if p := secretRefProblems(prefix, ch); len(p) > 0 {
			writeProblems(w, p, nil)
			return false
		}
	}
	return true
}

// secretRefProblems lists the redacted channel fields that hold a literal
// instead of a ${secret:name} reference.
func secretRefProblems(prefix string, ch config.Channel) []string {
	var out []string
	add := func(field, v string) {
		if v != "" && !isSecretRef(v) {
			out = append(out, fmt.Sprintf("%s: %s: must be a ${secret:name} reference", prefix, field))
		}
	}
	add("webhook_url", ch.WebhookURL)
	add("url", ch.URL)
	add("password", ch.Password)
	add("token", ch.Token)
	add("user_key", ch.UserKey)
	// The views redact an ntfy topic (on a public server it is the only
	// key to the alerts), so a literal one could not be edited back.
	add("topic", ch.Topic)
	for _, h := range slices.Sorted(maps.Keys(ch.Headers)) {
		add("headers."+h, ch.Headers[h])
	}
	return out
}

// clash answers 409 when name is owned by git or, for checks, by a live agent
// check.
func (s *Server) clash(w http.ResponseWriter, k config.Kind, name string) bool {
	if s.gitOwned(w, k, name) {
		return true
	}
	if k.DB == "check" {
		if _, live := s.manager.Registry().Get(name); live {
			writeJSON(w, http.StatusConflict, errorBody(fmt.Sprintf("name %q is used by an agent check", name)))
			return true
		}
	}
	return false
}

// dryRunOK runs dryRun and answers 422 on a problem. Without one it returns
// the warnings and true. The caller holds applyMu.
func (s *Server) dryRunOK(ctx context.Context, w http.ResponseWriter, r *http.Request, k config.Kind, upsert *config.Config, remove string) ([]string, bool) {
	problems, warnings, err := s.dryRun(ctx, k, upsert, remove)
	if err != nil {
		writeAdminError(w, r, err)
		return nil, false
	}
	if len(problems) > 0 {
		writeProblems(w, problems, warnings)
		return nil, false
	}
	return warnings, true
}

// applyOrRevert runs applyUI after a UI write. When this node stopped leading
// it answers 503 and reverts nothing. On another failure it reverts the
// write, re-runs applyUI for the restored set and answers 500. When the
// revert fails but the re-run succeeds, the write is live and it reports
// success. When both fail, uptight-config goes down so the next poll
// re-applies. The caller holds applyMu.
func (s *Server) applyOrRevert(ctx context.Context, w http.ResponseWriter, r *http.Request, k config.Kind, rv store.UIRevert) bool {
	err := s.applyUI(ctx)
	if err == nil {
		return true
	}
	// Leadership lapsed after the handler's fence check. The fenced write
	// committed while this node led, so the next leader applies it when it
	// promotes; an unfenced revert here could undo a write it already loaded.
	if errors.Is(err, errNotLeading) || (errors.Is(err, errNoRuntime) && s.elector.Load() != nil) {
		slog.Warn("ui config stored but not applied: not leader", "kind", k.DB, "action", rv.Action)
		writeAdminError(w, r, store.ErrNotLeader)
		return false
	}
	msg := err.Error()
	if rt := s.runtime(); rt != nil && rt.Scrubber != nil {
		msg = rt.Scrubber.Scrub(msg)
	}
	msg = check.CleanText(msg)
	name := rv.Cur.Name
	if rv.Action == "config.delete" {
		name = rv.Prev.Name
	}
	slog.Error("ui config apply failed", "kind", k.DB, "name", name, "action", rv.Action, "error", msg)
	rv.At, rv.Cause = time.Now(), "apply failed: "+msg
	var rerr error
	if s.revertHook != nil {
		rerr = s.revertHook()
	} else {
		rerr = s.st.RevertUIObject(ctx, rv)
	}
	if rerr != nil {
		slog.Error("revert ui object", "kind", k.DB, "name", name, "action", rv.Action, "error", rerr)
	}
	if err := s.applyUI(ctx); err != nil {
		slog.Error("re-apply ui config after revert", "kind", k.DB, "name", name, "action", rv.Action, "error", err)
		if rerr != nil {
			s.reportConfig(check.StatusDown, fmt.Sprintf("UI %s %q stored but not applied: %s", k.Item, name, msg))
			writeJSON(w, http.StatusInternalServerError, errorBody("apply failed: "+msg+"; revert failed"))
			return false
		}
	} else if rerr != nil {
		return true
	}
	writeJSON(w, http.StatusInternalServerError, errorBody("apply failed: "+msg))
	return false
}

// channelHealth returns the delivery health of every channel for kind
// channel, nil otherwise.
func (s *Server) channelHealth(ctx context.Context, k config.Kind) (map[string]store.ChannelHealth, error) {
	if k.DB != "channel" {
		return nil, nil
	}
	health, err := s.st.ChannelHealth(ctx, time.Now())
	for name, h := range health {
		h.LastError = s.scrubText(h.LastError)
		health[name] = h
	}
	return health, err
}

// scrubText redacts the live runtime's secrets and channel literals from
// stored text at read time. Rows written before a value was known to the
// Scrubber (an outbox last_error from an earlier version, before channel
// literals were scrubbed) would otherwise show it.
func (s *Server) scrubText(v string) string {
	if rt := s.runtime(); rt != nil {
		v = rt.Scrubber.Scrub(v)
	}
	return check.CleanText(v)
}

// hideLiterals reports whether r's principal may not change the config
// (no config.write): it is then shown check specs without the literal
// values that may be credentials (config.RedactCheckLiterals). No
// principal means no permissions.
func hideLiterals(r *http.Request) bool {
	p, ok := authz.From(r.Context())
	return !ok || !p.Can(authz.ConfigWrite)
}

// redactCheckFor is c as a principal sees it: config.RedactCheck, and
// config.RedactCheckLiterals when hide.
func redactCheckFor(c config.Check, hide bool) config.Check {
	if hide {
		return config.RedactCheckLiterals(c)
	}
	return config.RedactCheck(c)
}

// describe fills the spec, type, summary, target and health of v from obj.
// Channels and check basic_auth passwords are redacted, and with hide every
// literal value of a check that may be a credential.
func describe(v *ConfigObjectView, k config.Kind, obj any, health map[string]store.ChannelHealth, hide bool) error {
	spec := obj
	if c, ok := obj.(config.Check); ok {
		spec = redactCheckFor(c, hide)
	}
	if ch, ok := obj.(config.Channel); ok {
		spec = redactChannel(ch)
		v.Type = ch.Type
		v.Target = channelTarget(ch)
		hv := &ChannelHealthView{}
		if h, ok := health[ch.Name]; ok {
			at := h.LastAt
			hv = &ChannelHealthView{LastAt: &at, LastStatus: h.LastStatus, LastError: h.LastError,
				Failed24h: h.Failed24h, Retrying: h.Retrying}
		}
		v.Health = hv
	}
	b, err := config.ObjectYAML(spec)
	if err != nil {
		return err
	}
	v.Spec = string(b)
	v.Summary = objectSummary(k.DB, obj)
	return nil
}

// gitView is the view of a git item.
func gitView(rt *Runtime, k config.Kind, o config.Object, health map[string]store.ChannelHealth,
	hide bool) (ConfigObjectView, error) {
	v := ConfigObjectView{Kind: k.Slug, Name: o.Name, Owner: "git", File: o.File, Revision: rt.Revision}
	err := describe(&v, k, o.Value, health, hide)
	return v, err
}

// uiView is the view of a live UI row. A row that does not decode shows its
// stored spec only, with check passwords redacted (config.RedactSpecText),
// and with hide not at all.
func uiView(k config.Kind, row store.UIObject, health map[string]store.ChannelHealth,
	hide bool) (ConfigObjectView, error) {
	at := row.UpdatedAt
	spec := row.Spec
	if k.DB == "check" {
		spec = config.RedactSpecText(spec)
		if hide {
			spec = redacted
		}
	}
	v := ConfigObjectView{Kind: k.Slug, Name: row.Name, Owner: "ui", File: config.UIFile, Version: row.Version,
		Spec: spec, CreatedBy: row.CreatedBy, UpdatedBy: row.UpdatedBy, UpdatedAt: &at}
	cfg, err := config.DecodeObject(k.DB, []byte(row.Spec))
	if err != nil {
		return v, nil
	}
	objs := config.Objects(cfg, k.DB)
	if len(objs) != 1 {
		return v, nil
	}
	err = describe(&v, k, objs[0].Value, health, hide)
	return v, err
}

func (s *Server) handleConfigList(w http.ResponseWriter, r *http.Request) {
	k, ok := pathKind(w, r)
	if !ok {
		return
	}
	health, err := s.channelHealth(r.Context(), k)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	items := []ConfigObjectView{}
	git := map[string]bool{}
	if rt := s.runtime(); rt != nil && rt.GitConfig != nil {
		for _, o := range config.Objects(rt.GitConfig, k.DB) {
			v, err := gitView(rt, k, o, health, hideLiterals(r))
			if err != nil {
				writeAdminError(w, r, err)
				return
			}
			items = append(items, v)
			git[o.Name] = true
		}
	}
	rows, err := s.st.ListUIObjects(r.Context(), k.DB)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	for _, row := range rows {
		if git[row.Name] { // git wins; the row is retired on the next apply
			continue
		}
		v, err := uiView(k, row, health, hideLiterals(r))
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		items = append(items, v)
	}
	writeJSON(w, http.StatusOK, listResponse[ConfigObjectView]{Items: items})
}

func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	k, ok := pathKind(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	health, err := s.channelHealth(r.Context(), k)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if rt := s.runtime(); rt != nil && rt.GitConfig != nil {
		for _, o := range config.Objects(rt.GitConfig, k.DB) {
			if o.Name == name {
				v, err := gitView(rt, k, o, health, hideLiterals(r))
				if err != nil {
					writeAdminError(w, r, err)
					return
				}
				writeJSON(w, http.StatusOK, v)
				return
			}
		}
	}
	row, err := s.st.UIObject(r.Context(), k.DB, name)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	s.writeUIView(w, r, k, row, http.StatusOK)
}

// writeUIView answers code with the view of row.
func (s *Server) writeUIView(w http.ResponseWriter, r *http.Request, k config.Kind, row store.UIObject, code int) {
	s.writeWrittenView(w, r, k, row, code, nil, nil)
}

// writeWrittenView is writeUIView for a create or an update: with the dry
// run's warnings and, when upsert is about escalation or on-call that the
// running edition does not run, not_running.
func (s *Server) writeWrittenView(w http.ResponseWriter, r *http.Request, k config.Kind, row store.UIObject, code int,
	upsert *config.Config, warnings []string) {
	health, err := s.channelHealth(r.Context(), k)
	if err == nil {
		var v ConfigObjectView
		if v, err = uiView(k, row, health, hideLiterals(r)); err == nil {
			v.Warnings = warnings
			if upsert != nil && gatedByEdition(k, upsert) {
				v.NotRunning = notRunning(edition.Escalations)
			}
			writeJSON(w, code, v)
			return
		}
	}
	writeAdminError(w, r, err)
}

func (s *Server) handleConfigCreate(w http.ResponseWriter, r *http.Request) {
	k, ok := pathKind(w, r)
	if !ok {
		return
	}
	var req struct {
		Spec string `json:"spec"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	upsert, obj, ok := decodeSpec(w, k, req.Spec)
	if !ok || !uiRules(w, k, obj) || s.clash(w, k, obj.Name) {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	who := actor(r)

	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	fence, leader := s.leaderFence()
	if !leader {
		writeAdminError(w, r, store.ErrNotLeader)
		return
	}
	// A reload may have given git this name since the check above.
	if s.gitOwned(w, k, obj.Name) {
		return
	}
	// Before dryRun, which would report the duplicate as a problem.
	if _, err := s.st.UIObject(ctx, k.DB, obj.Name); err == nil {
		writeExists(w, obj.Name)
		return
	} else if !errors.Is(err, store.ErrUIObjectNotFound) {
		writeAdminError(w, r, err)
		return
	}
	added, ok := s.allowSecrets(w, r, k, obj.Name, obj.Value, nil)
	if !ok {
		return
	}
	warnings, ok := s.dryRunOK(ctx, w, r, k, upsert, "")
	if !ok {
		return
	}
	spec, err := config.ObjectYAML(obj.Value)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	row, err := s.st.CreateUIObject(ctx, store.UIObject{Kind: k.DB, Name: obj.Name, Spec: string(spec),
		CreatedBy: who, CreatedAt: time.Now(), Secrets: config.SecretNames(obj.Value)}, fence)
	if errors.Is(err, store.ErrUIObjectExists) {
		writeExists(w, obj.Name)
		return
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if !s.applyOrRevert(ctx, w, r, k, store.UIRevert{Action: "config.create", Cur: row, By: who}) {
		return
	}
	s.auditSecretsUsed(r, k, obj.Name, added)
	s.writeWrittenView(w, r, k, row, http.StatusCreated, upsert, warnings)
}

func (s *Server) handleConfigUpdate(w http.ResponseWriter, r *http.Request) {
	k, ok := pathKind(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	var req struct {
		Version int    `json:"version"`
		Spec    string `json:"spec"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	upsert, obj, ok := decodeSpec(w, k, req.Spec)
	if !ok {
		return
	}
	if obj.Name != name {
		writeJSON(w, http.StatusBadRequest, errorBody("name cannot change"))
		return
	}
	if s.gitOwned(w, k, name) || !uiRules(w, k, obj) || s.clash(w, k, name) {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	who := actor(r)

	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	fence, leader := s.leaderFence()
	if !leader {
		writeAdminError(w, r, store.ErrNotLeader)
		return
	}
	if s.gitOwned(w, k, name) {
		return
	}
	prev, err := s.st.UIObject(ctx, k.DB, name)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	added, ok := s.allowSecrets(w, r, k, name, obj.Value, savedValue(k, prev.Spec))
	if !ok {
		return
	}
	keepStored(k, upsert, &obj, prev)
	warnings, ok := s.dryRunOK(ctx, w, r, k, upsert, name)
	if !ok {
		return
	}
	spec, err := config.ObjectYAML(obj.Value)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	row, err := s.st.UpdateUIObject(ctx, store.UIObject{Kind: k.DB, Name: name, Spec: string(spec), Version: req.Version,
		UpdatedBy: who, UpdatedAt: time.Now(), Secrets: config.SecretNames(obj.Value)}, fence)
	if errors.Is(err, store.ErrVersionConflict) {
		// applyMu is held, so prev is still the live version.
		writeJSON(w, http.StatusConflict, struct {
			Error          string `json:"error"`
			CurrentVersion int    `json:"current_version"`
		}{store.ErrVersionConflict.Error(), prev.Version})
		return
	}
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if !s.applyOrRevert(ctx, w, r, k, store.UIRevert{Action: "config.update", Cur: row, Prev: prev, By: who}) {
		return
	}
	s.auditSecretsUsed(r, k, name, added)
	s.writeWrittenView(w, r, k, row, http.StatusOK, upsert, warnings)
}

func (s *Server) handleConfigDelete(w http.ResponseWriter, r *http.Request) {
	k, ok := pathKind(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if s.gitOwned(w, k, name) {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	who := actor(r)

	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	fence, leader := s.leaderFence()
	if !leader {
		writeAdminError(w, r, store.ErrNotLeader)
		return
	}
	if s.gitOwned(w, k, name) {
		return
	}
	prev, err := s.st.UIObject(ctx, k.DB, name)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if _, ok := s.dryRunOK(ctx, w, r, k, nil, name); !ok {
		return
	}
	if err := s.st.DeleteUIObject(ctx, k.DB, name, who, time.Now(), fence); err != nil {
		writeAdminError(w, r, err)
		return
	}
	if !s.applyOrRevert(ctx, w, r, k, store.UIRevert{Action: "config.delete", Cur: prev, Prev: prev, By: who}) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleConfigValidate(w http.ResponseWriter, r *http.Request) {
	k, ok := pathKind(w, r)
	if !ok {
		return
	}
	var req struct {
		Spec    string `json:"spec"`
		Replace string `json:"replace"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	upsert, obj, ok := decodeSpec(w, k, req.Spec)
	if !ok || !uiRules(w, k, obj) {
		return
	}
	ctx := r.Context()

	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if req.Replace != "" {
		if s.gitOwned(w, k, req.Replace) {
			return
		}
		prev, err := s.st.UIObject(ctx, k.DB, req.Replace)
		if err != nil {
			writeAdminError(w, r, err)
			return
		}
		keepStored(k, upsert, &obj, prev)
	}
	problems, warnings, err := s.dryRun(ctx, k, upsert, req.Replace)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	if len(problems) > 0 {
		writeProblems(w, problems, warnings)
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	writeJSON(w, http.StatusOK, validationBody{OK: true, Warnings: warnings})
}

func (s *Server) handleConfigExport(w http.ResponseWriter, r *http.Request) {
	k, ok := pathKind(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if s.gitOwned(w, k, name) {
		return
	}
	row, err := s.st.UIObject(r.Context(), k.DB, name)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	_, obj, ok := decodeSpec(w, k, row.Spec)
	if !ok {
		return
	}
	v := obj.Value
	switch o := v.(type) {
	case config.Channel:
		v = redactChannel(o)
	case config.Check:
		v = redactCheckFor(o, hideLiterals(r))
	}
	b, err := config.ExportYAML(k.DB, v)
	if err != nil {
		writeAdminError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
	_, _ = w.Write(b)
}

// keepStored replaces each basic_auth password "[redacted]" in the one
// check of upsert with the one stored in prev
// (config.KeepRedactedPasswords) and sets obj.Value to the result.
// Other kinds, and a prev spec that does not decode, change nothing.
func keepStored(k config.Kind, upsert *config.Config, obj *config.Object, prev store.UIObject) {
	next, ok := obj.Value.(config.Check)
	if !ok || k.DB != "check" {
		return
	}
	cfg, err := config.DecodeObject(k.DB, []byte(prev.Spec))
	if err != nil {
		return
	}
	objs := config.Objects(cfg, k.DB)
	if len(objs) != 1 {
		return
	}
	old, ok := objs[0].Value.(config.Check)
	if !ok {
		return
	}
	kept := config.KeepRedactedPasswords(next, old)
	obj.Value = kept
	for i := range upsert.Checks {
		if upsert.Checks[i].Name == next.Name {
			upsert.Checks[i] = kept
		}
	}
}

// redactChannel returns ch with every literal secret field replaced by
// "[redacted]": webhook_url, url, password, token, user_key, topic (on a
// public ntfy server, whoever knows the topic reads it) and each header
// value. Empty values and exact ${secret:name} references are kept.
func redactChannel(ch config.Channel) config.Channel {
	red := func(v string) string {
		if v == "" || isSecretRef(v) {
			return v
		}
		return redacted
	}
	ch.WebhookURL = red(ch.WebhookURL)
	ch.URL = red(ch.URL)
	ch.Password = red(ch.Password)
	ch.Token = red(ch.Token)
	ch.UserKey = red(ch.UserKey)
	ch.Topic = red(ch.Topic)
	if ch.Headers != nil {
		h := make(map[string]string, len(ch.Headers))
		for k, v := range ch.Headers {
			h[k] = red(v)
		}
		ch.Headers = h
	}
	return ch
}

// channelTarget is where a channel sends: the slack or webhook URL host (the
// reference itself when the URL is a ${secret:name}), the email recipients,
// "pushover", or the ntfy server's host (not the topic, which may be all
// it takes to read the alerts).
func channelTarget(ch config.Channel) string {
	host := func(v string) string {
		if isSecretRef(v) {
			return v
		}
		u, err := url.Parse(v)
		if err != nil {
			return ""
		}
		return u.Host
	}
	switch ch.Type {
	case "slack":
		return host(ch.WebhookURL)
	case "webhook":
		return host(ch.URL)
	case "email":
		return strings.Join(ch.To, ", ")
	case "pushover":
		return "pushover"
	case "ntfy":
		if ch.Server == "" {
			return host(config.DefaultNtfyServer)
		}
		return host(ch.Server)
	}
	return ""
}

// objectSummary is a one-line display summary of a config object; "" for
// checks and channels.
func objectSummary(kind string, obj any) string {
	switch kind {
	case "alert_rule":
		if r, ok := obj.(config.AlertRule); ok {
			return ruleSummary(r)
		}
	case "discovery_rule":
		if r, ok := obj.(config.DiscoveryRule); ok {
			var parts []string
			for _, p := range []string{r.Action, r.Kind, strings.Join(r.Identity, ",")} {
				if p != "" {
					parts = append(parts, p)
				}
			}
			out := strings.Join(parts, " ")
			if !r.On.IsEmpty() {
				out += " on " + selectorText(r.On)
			}
			return out
		}
	case "tag_rule":
		if r, ok := obj.(config.TagRule); ok {
			sel := selectorText(r.Match.Selector())
			if len(r.Match.Runs) > 0 {
				if sel != "" {
					sel += " · "
				}
				sel += "runs=" + strings.Join(r.Match.Runs, ",")
			}
			if sel == "" {
				sel = "*"
			}
			pairs := make([]string, 0, len(r.Tags))
			for _, k := range slices.Sorted(maps.Keys(r.Tags)) {
				pairs = append(pairs, k+"="+r.Tags[k])
			}
			return sel + " → " + strings.Join(pairs, ", ")
		}
	case "maintenance":
		if m, ok := obj.(config.Maintenance); ok {
			return maintenanceSummary(m)
		}
	case "status_page":
		if p, ok := obj.(config.StatusPage); ok {
			if len(p.Services) == 1 {
				return p.Title + " · 1 service"
			}
			return fmt.Sprintf("%s · %d services", p.Title, len(p.Services))
		}
	case "escalation":
		if e, ok := obj.(config.Escalation); ok {
			return escalationSummary(e)
		}
	case "oncall":
		if r, ok := obj.(config.OnCall); ok {
			return oncallSummary(r)
		}
	case "service":
		if sv, ok := obj.(config.Service); ok {
			sum := fmt.Sprintf("%d members", len(sv.Members.Checks)+len(sv.Members.Match))
			if sv.GroupAlerts {
				return sum + " · grouped alerts"
			}
			return sum
		}
	}
	return ""
}

// ruleSummary is `<match> → <channels|silence>[ (replace)]`, the match written
// as its non-empty keys in a fixed order, or "*".
func ruleSummary(r config.AlertRule) string {
	var parts []string
	add := func(key string, vals []string) {
		if len(vals) > 0 {
			parts = append(parts, key+"="+strings.Join(vals, ","))
		}
	}
	m := r.Match
	add("env", m.Env)
	add("severity", m.Severity)
	add("type", m.Type)
	add("level", m.Level)
	add("check", m.Check)
	add("service", m.Service)
	for _, k := range slices.Sorted(maps.Keys(m.Tags)) {
		add("tag."+k, m.Tags[k])
	}
	match := "*"
	if len(parts) > 0 {
		match = strings.Join(parts, " · ")
	}
	targets := strings.Join(r.Channels, ", ")
	if len(r.Channels) == 0 && r.Replace {
		targets = "silence"
	}
	out := match + " → " + targets
	if r.Replace {
		out += " (replace)"
	}
	return out
}

// selectorText is `host=a,b · k=v1,v2 …` with tags sorted; "" when empty.
func selectorText(sel config.Selector) string {
	var parts []string
	if len(sel.Host) > 0 {
		parts = append(parts, "host="+strings.Join(sel.Host, ","))
	}
	for _, k := range slices.Sorted(maps.Keys(sel.Tags)) {
		parts = append(parts, k+"="+strings.Join(sel.Tags[k], ","))
	}
	return strings.Join(parts, " · ")
}
