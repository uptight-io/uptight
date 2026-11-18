'use strict';

// Deploy maintenance windows: ad-hoc windows kept by the hub in its
// database (POST /api/v1/maintenance/windows), as opposed to config windows.

const view = require('./view');

// DURATIONS are the choices of the Start maintenance window form; the hub
// accepts 1m to 24h.
const DURATIONS = Object.freeze(['15m', '30m', '1h', '2h', '4h', '8h', '12h', '24h']);

const MAX_TARGETS = 20;
const PARSE_ERROR = 'targets: one per line, as check: <glob>, server: <glob>, service: <name> or tags: k=v[,v2]';
const LINE = /^([a-z]+)\s*:(.*)$/;
const SIMPLE = ['check', 'server', 'service'];

// parseTagTarget reads "k=v[,v2] [k2=v …]" into {k: [v, …]}, or null.
// Spaces around "=" and "," are ignored. Keys are defined as own properties,
// so "__proto__" stays a plain key.
function parseTagTarget(text) {
  const tags = {};
  const pairs = text.replace(/\s*([,=])\s*/g, '$1').split(/\s+/).filter(Boolean);
  if (pairs.length === 0) return null;
  for (const p of pairs) {
    const eq = p.indexOf('=');
    if (eq <= 0) return null;
    const key = p.slice(0, eq);
    const values = p.slice(eq + 1).split(',');
    if (values.some(v => v === '' || v.includes('='))) return null;
    const prev = Object.prototype.hasOwnProperty.call(tags, key) ? tags[key] : [];
    Object.defineProperty(tags, key, { value: prev.concat(values), enumerable: true, writable: true, configurable: true });
  }
  return tags;
}

// parseTargets reads the form's targets textarea, one target per line:
// "check: <glob>", "server: <glob>", "service: <name>" or
// "tags: k=v[,v2] [k2=v]". Browsers submit CRLF; blank lines are skipped.
// It returns { targets } or { error }.
function parseTargets(text) {
  const targets = [];
  for (const raw of String(text ?? '').split(/\r?\n/)) {
    const line = raw.trim();
    if (line === '') continue;
    const m = LINE.exec(line);
    if (!m) return { error: PARSE_ERROR };
    const [, kind, rest] = m;
    const value = rest.trim();
    if (value === '') return { error: PARSE_ERROR };
    if (SIMPLE.includes(kind)) {
      targets.push({ [kind]: value });
    } else if (kind === 'tags') {
      const tags = parseTagTarget(value);
      if (!tags) return { error: PARSE_ERROR };
      targets.push({ tags });
    } else {
      return { error: PARSE_ERROR };
    }
  }
  if (targets.length === 0) return { error: PARSE_ERROR };
  if (targets.length > MAX_TARGETS) return { error: `targets: at most ${MAX_TARGETS}` };
  return { targets };
}

// origin is " · started by <created_by>[ · <reason>]": who opened a window
// and why, shown whatever its state.
function origin(w) {
  const s = ` · started by ${w.created_by || ''}`;
  return w.reason ? `${s} · ${w.reason}` : s;
}

// windowState is a window's state as plain text (the view escapes it).
function windowState(w, nowMs) {
  if (w.active === true) return `Active until ${view.clock(w.ends_at, nowMs)}${origin(w)}`;
  if (w.expired === true) return `Expired ${view.clock(w.ended_at, nowMs)}${origin(w)}`;
  if (w.ended_at) {
    const by = w.ended_by ? ` by ${w.ended_by}` : '';
    return `Ended ${view.clock(w.ended_at, nowMs)}${by}${origin(w)}`;
  }
  return `Ending ${view.clock(w.ends_at, nowMs)}${origin(w)}`;
}

module.exports = { DURATIONS, parseTargets, windowState };
