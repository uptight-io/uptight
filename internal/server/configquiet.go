package server

import (
	"fmt"
	"time"

	"github.com/brandonmc21/uptight/internal/config"
)

// Config-change quiet: a check that a config reload adds or changes holds
// its alerts for its effective config_quiet (5 minutes by default). It is a
// mute like any other: an incident it opens is recorded but its
// notification is held, and the release sweep sends it once the quiet ends
// if the incident is still open. A check that recovers inside the quiet
// never pages anyone.
//
// Changes are found by comparing each check's fingerprint (its raw spec and
// effective settings) with the previous runtime's. The first config a node
// applies has no previous runtime, so a restart or a standby taking over
// quiets nothing.

// configChangeSource is the MaintenanceRef source of a config-change quiet.
const configChangeSource = "config_change"

// checkFingerprint is what a config reload compares to decide whether a
// check changed: its raw spec and its effective settings, without
// ConfigQuiet itself (changing the quiet does not start one).
func checkFingerprint(spec []byte, set config.Settings) string {
	set.ConfigQuiet = 0
	return fmt.Sprintf("%s|%+v", spec, set)
}

// carryChanges returns the ChangedAt of a new runtime whose check
// fingerprints are fps: now for every check that prev lacks or whose
// fingerprint differs, prev's time for an unchanged check whose quiet may
// still be running. A nil prev (the first apply on this node) changes
// nothing. Times older than MaxConfigQuiet are dropped, so the map stays
// small.
func carryChanges(prev *Runtime, fps map[string]string, now time.Time) map[string]time.Time {
	out := map[string]time.Time{}
	if prev == nil {
		return out
	}
	for name, fp := range fps {
		old, ok := prev.Fingerprints[name]
		if !ok || old != fp {
			out[name] = now
			continue
		}
		if t, ok := prev.ChangedAt[name]; ok && now.Sub(t) < config.MaxConfigQuiet {
			out[name] = t
		}
	}
	return out
}

// configQuietUntil returns when check name's config-change quiet in rt
// ends, and whether it is in force at at.
func configQuietUntil(rt *Runtime, name string, at time.Time) (time.Time, bool) {
	if rt == nil {
		return time.Time{}, false
	}
	t, ok := rt.ChangedAt[name]
	if !ok {
		return time.Time{}, false
	}
	q := rt.Settings[name].ConfigQuiet
	if q <= 0 {
		return time.Time{}, false
	}
	until := t.Add(q)
	return until, at.Before(until)
}

// configQuietRef is the MaintenanceRef shown for an active config-change
// quiet, so the check page says why its alerts are held.
func configQuietRef(rt *Runtime, until time.Time) MaintenanceRef {
	reason := "the check was added or changed by a config reload"
	if rt != nil && rt.Revision != "" {
		rev := rt.Revision
		if len(rev) > 12 { // a commit or content hash: its short form, as the UI shows it
			rev = rev[:12]
		}
		reason += " (revision " + rev + ")"
	}
	return MaintenanceRef{Name: "config change", Source: configChangeSource, Reason: reason, EndsAt: until}
}
