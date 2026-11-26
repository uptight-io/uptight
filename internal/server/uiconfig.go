package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"uptight.io/uptight/internal/config"
	"uptight.io/uptight/internal/secrets"
	"uptight.io/uptight/internal/store"
)

// errNoRuntime means no config has been applied yet.
var errNoRuntime = errors.New("no config is live")

// configStatus is the outcome of the last config reload. Trigger is startup,
// poll or api.
type configStatus struct {
	LastReload     ReloadResult
	At             time.Time
	Trigger        string
	FetchFailures  int
	LastFetchError string
	Warnings       []string
}

// currentStatus returns the last reload status without taking any lock.
func (s *Server) currentStatus() configStatus {
	if p := s.status.Load(); p != nil {
		return *p
	}
	return configStatus{}
}

// loadUI decodes every live UI object into one Config, in creation order.
// A row that does not decode is left out and reported as a problem.
// err is a failure to read the rows, never a config problem. The caller
// holds applyMu.
func (s *Server) loadUI(ctx context.Context) (*config.Config, []string, error) {
	if s.loadUIHook != nil {
		if err := s.loadUIHook(); err != nil {
			return nil, nil, fmt.Errorf("load ui objects: %w", err)
		}
	}
	rows, err := s.st.ListUIObjects(ctx, "")
	if err != nil {
		return nil, nil, fmt.Errorf("load ui objects: %w", err)
	}
	cfg, problems := decodeUI(rows)
	return cfg, problems, nil
}

// decodeUI decodes rows into one Config. Each row that does not decode
// becomes the problem `ui: <item kind> "<name>": <err>`.
func decodeUI(rows []store.UIObject) (*config.Config, []string) {
	cfg := &config.Config{}
	var problems []string
	for _, o := range rows {
		label := o.Kind
		if k, ok := config.KindByDB(o.Kind); ok {
			label = k.Item
		}
		d, err := config.DecodeObject(o.Kind, []byte(o.Spec))
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %s %q: %s", config.UIFile, label, o.Name,
				strings.TrimPrefix(err.Error(), config.UIFile+": ")))
			continue
		}
		appendItems(cfg, d)
	}
	return cfg, problems
}

// appendItems appends the UI-editable items of src to dst.
func appendItems(dst, src *config.Config) {
	dst.Checks = append(dst.Checks, src.Checks...)
	dst.Channels = append(dst.Channels, src.Channels...)
	dst.AlertRules = append(dst.AlertRules, src.AlertRules...)
	dst.Services = append(dst.Services, src.Services...)
	dst.Discovery.Rules = append(dst.Discovery.Rules, src.Discovery.Rules...)
	dst.TagRules = append(dst.TagRules, src.TagRules...)
	dst.Maintenance = append(dst.Maintenance, src.Maintenance...)
	dst.StatusPages = append(dst.StatusPages, src.StatusPages...)
	dst.Escalations = append(dst.Escalations, src.Escalations...)
	dst.OnCall = append(dst.OnCall, src.OnCall...)
}

// validate checks cfg with a fresh secrets resolver and strict secrets. A
// validation failure is returned as problems, not as err. The warnings
// leave out editionWarnings, which can change without a reload.
func (s *Server) validate(cfg *config.Config) (problems, warnings []string, err error) {
	res, err := secrets.NewResolver(s.sc.SecretsFile)
	if err != nil {
		return nil, nil, err
	}
	warnings, err = config.Validate(cfg, config.ValidateOptions{Secrets: res, StrictSecrets: true})
	var verr *config.ValidationError
	if errors.As(err, &verr) {
		return verr.Problems, warnings, nil
	}
	return nil, warnings, err
}

// applyUI re-applies the live git config merged with the current UI set, at
// the live revision. It records no revision. The caller holds applyMu.
func (s *Server) applyUI(ctx context.Context) error {
	if s.applyHook != nil {
		if err := s.applyHook(); err != nil {
			return err
		}
	}
	rt := s.runtime()
	if rt == nil {
		return errNoRuntime
	}
	ui, problems, err := s.loadUI(ctx)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	merged, sup := config.Merge(rt.GitConfig, ui)
	problems, warnings, err := s.validate(merged)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	for _, w := range warnings {
		slog.Warn("config warning", "revision", rt.Revision, "warning", w)
	}
	s.logEditionWarnings(merged, rt.Revision)
	if err := s.apply(ctx, merged, rt.Revision, rt.GitConfig, ui); err != nil {
		return err
	}
	s.setWarnings(warnings)
	s.retireSuperseded(ctx, sup, rt.Revision)
	return nil
}

// setWarnings makes warnings those of the live config and republishes the
// status with them. The caller holds applyMu.
func (s *Server) setWarnings(warnings []string) {
	s.warnings = warnings
	st := s.currentStatus()
	st.Warnings = warnings
	s.status.Store(&st)
}

// dryRun validates the live git config merged with the UI set in which the
// live item of kind k named remove ("" for none) is replaced by upsert's
// single item (nil for none). Rows that do not decode are problems, except
// the one being replaced or deleted. Only the warnings about the item itself
// are returned. Nothing is applied. The caller holds applyMu.
func (s *Server) dryRun(ctx context.Context, k config.Kind, upsert *config.Config, remove string) (problems, warnings []string, err error) {
	rt := s.runtime()
	if rt == nil {
		return nil, nil, errNoRuntime
	}
	rows, err := s.st.ListUIObjects(ctx, "")
	if err != nil {
		return nil, nil, fmt.Errorf("load ui objects: %w", err)
	}
	if remove != "" {
		rows = slices.DeleteFunc(rows, func(o store.UIObject) bool { return o.Kind == k.DB && o.Name == remove })
	}
	ui, problems := decodeUI(rows)
	name := remove
	if upsert != nil {
		appendItems(ui, upsert)
		if objs := config.Objects(upsert, k.DB); len(objs) > 0 {
			name = objs[0].Name
		}
	}
	merged, _ := config.Merge(rt.GitConfig, ui)
	vp, vw, err := s.validate(merged)
	if err != nil {
		return nil, nil, err
	}
	problems = append(problems, vp...)
	prefix := fmt.Sprintf("%s: %s %q", config.UIFile, k.Item, name)
	for _, w := range vw {
		if strings.HasPrefix(w, prefix) {
			warnings = append(warnings, w)
		}
	}
	if gatedByEdition(k, upsert) {
		warnings = append(warnings, editionWarnings(merged)...)
	}
	return problems, warnings, nil
}

// gatedByEdition reports whether a UI write of kind k (upsert's item) is
// about escalation or on-call, so its dry run also says when the running
// edition does not run them.
func gatedByEdition(k config.Kind, upsert *config.Config) bool {
	switch k.DB {
	case "escalation", "oncall":
		return true
	case "alert_rule":
		return upsert != nil && slices.ContainsFunc(upsert.AlertRules, func(r config.AlertRule) bool { return r.Escalation != "" })
	}
	return false
}

// retireSuperseded retires the live UI objects that git now defines, with a
// notice and an audit row each. It is idempotent; an error is only logged,
// and the next load or UI write retries it.
func (s *Server) retireSuperseded(ctx context.Context, sup []config.Superseded, rev string) {
	if len(sup) == 0 {
		return
	}
	f, ok := s.leaderFence()
	if !ok {
		slog.Warn("not leader; ui objects superseded by git not retired", "revision", rev)
		return
	}
	xs := make([]store.Supersede, len(sup))
	for i, x := range sup {
		xs[i] = store.Supersede{Kind: x.Kind, Name: x.Name, File: x.GitFile}
	}
	retired, err := s.st.RetireUIObjectsForGit(context.WithoutCancel(ctx), xs, rev, time.Now(), f)
	if err != nil {
		slog.Error("retire ui objects superseded by git", "revision", rev, "error", err)
		return
	}
	for _, o := range retired {
		slog.Info("ui object superseded by git", "kind", o.Kind, "name", o.Name, "file", o.SupersededFile, "revision", rev)
	}
}

// sensitiveHeader matches header names that carry credentials. Only these
// header values go into the Scrubber: it rewrites every stored result and
// notification, so an ordinary value such as "application/json" or
// "production" would be redacted everywhere. Channel views still redact
// every header value.
var sensitiveHeader = regexp.MustCompile(`(?i)auth|cookie|token|key|secret|signature|password|passwd|credential|session`)

// channelLiterals returns the literal (not ${secret:name}) values of the
// channel fields that hold credentials (URLs, passwords, tokens, user keys and
// credential-like headers), so the runtime Scrubber hides them.
func channelLiterals(chs []config.Channel) []string {
	var out []string
	add := func(v string) {
		if v != "" && !isSecretRef(v) {
			out = append(out, v)
		}
	}
	for _, ch := range chs {
		add(ch.WebhookURL)
		add(ch.URL)
		add(ch.Password)
		add(ch.Token)
		add(ch.UserKey)
		for _, k := range slices.Sorted(maps.Keys(ch.Headers)) {
			if sensitiveHeader.MatchString(k) {
				add(ch.Headers[k])
			}
		}
	}
	return out
}
