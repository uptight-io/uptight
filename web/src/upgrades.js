'use strict';

// Agent upgrade display helpers for Settings → Fleet. Every helper returns
// plain text (never HTML); the templates escape it with <%= %>.

const view = require('./view');

const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MANUAL = ['disabled', 'unmanaged', 'too_old'];
const MAX_OFFLINE = 5;

function str(v) {
  return typeof v === 'string' ? v : '';
}

// badge is the Version-cell badge for an agent's upgrade state, or null
// when there is nothing to show (no report from central, current, none).
function badge(u) {
  if (!u || typeof u !== 'object') return null;
  const reason = str(u.reason);
  switch (u.state) {
    case 'waiting':
      return { cls: 'warning', text: `→ ${str(u.target)}`, title: reason };
    case 'upgrading': {
      const v = (u.requested && str(u.requested.version)) || str(u.target);
      return { cls: 'designation', text: `upgrading to ${v}`, title: reason };
    }
    case 'failed':
    case 'gave_up': {
      // The agent's last outcome explains the failure only when it is for
      // the version that failed: an older one (say a rollback of the
      // previous release) may still be reported after a no_report.
      const want = (u.requested && str(u.requested.version)) || str(u.target);
      const last = u.last && typeof u.last === 'object' && want !== '' && str(u.last.version) === want ? u.last : null;
      const parts = [u.state, (last && str(last.state)) || reason];
      if (last && str(last.error)) parts.push(str(last.error));
      // A self-updating agent whose new version did not reach central put
      // its previous binary back.
      const text = last && last.state === 'rolled_back' ? 'rolled back' : 'upgrade failed';
      return { cls: 'negative', text, title: parts.filter(Boolean).join(': ') };
    }
    default:
      if (MANUAL.includes(u.state)) return { cls: 'designation', text: 'manual', title: reason };
      return null;
  }
}

const METHODS = { apt: 'upgrades via apt', self: 'upgrades by signed self-update' };

// methodText is how an agent that can upgrade does it ("upgrades via apt",
// "upgrades by signed self-update"), or '' when it cannot (the manual
// badge then gives the reason) or did not say (agents before 0.10.0).
function methodText(u) {
  if (!u || typeof u !== 'object' || u.supported !== true) return '';
  return Object.hasOwn(METHODS, u.method) ? METHODS[u.method] : '';
}

// hhmm is "HH:MM" of an ISO time in UTC, or '' when it does not parse.
function hhmm(iso) {
  const d = new Date(str(iso));
  return Number.isNaN(d.getTime()) ? '' : d.toISOString().slice(11, 16);
}

// windowText is a ring's window: "any time", "open until 16:00 UTC" or
// "opens Wed 15:00 UTC".
function windowText(w) {
  if (!w || typeof w !== 'object') return 'any time';
  if (w.open === true) {
    const until = hhmm(w.until);
    return until ? `open until ${until} UTC` : 'open';
  }
  const next = new Date(str(w.next_open));
  if (Number.isNaN(next.getTime())) return 'closed';
  return `opens ${DAYS[next.getUTCDay()]} ${hhmm(w.next_open)} UTC`;
}

// hostList is up to MAX_OFFLINE hosts, then ", +N more".
function hostList(hosts) {
  const list = hosts.map(str);
  const shown = list.slice(0, MAX_OFFLINE).join(', ');
  return list.length > MAX_OFFLINE ? `${shown}, +${list.length - MAX_OFFLINE} more` : shown;
}

// gateText is a ring's after gate: "—" without one, "after qa + 1d: ready"
// when satisfied, else the hub's reason; offline and opted-out members of
// the earlier ring (neither holds the gate) are appended.
function gateText(r) {
  const a = r && r.after;
  if (!a || typeof a !== 'object') return '—';
  let out = a.satisfied === true
    ? `after ${str(a.ring)} + ${view.duration(Number(a.soak_s) * 1000)}: ready`
    : str(a.reason) || `waiting for ring ${str(a.ring)}`;
  const offline = Array.isArray(a.not_counted) ? a.not_counted : [];
  if (offline.length) out += ` (offline: ${hostList(offline)})`;
  const opted = Array.isArray(a.opted_out) ? a.opted_out : [];
  if (opted.length) out += ` (not counted, opted out: ${hostList(opted)})`;
  return out;
}

// canaryText is a ring's canary phase: "none", "done" or the hub's reason.
function canaryText(r) {
  const c = (r && r.canary) || {};
  if (!(Number(c.count) > 0)) return 'none';
  if (c.done === true) return 'done';
  return str(c.reason) || '—';
}

const COUNT_ORDER = [
  ['current', ['current']],
  ['upgrading', ['upgrading']],
  ['waiting', ['waiting']],
  ['failed', ['failed']],
  ['gave up', ['gave_up']],
  ['manual', MANUAL],
  ['none', ['none']],
];

// countsText is a ring's agents by state, e.g. "3 current · 2 waiting".
function countsText(counts) {
  const c = counts && typeof counts === 'object' ? counts : {};
  const parts = COUNT_ORDER
    .map(([label, keys]) => [label, keys.reduce((n, k) => n + (Number.isSafeInteger(c[k]) && c[k] > 0 ? c[k] : 0), 0)])
    .filter(([, n]) => n > 0)
    .map(([label, n]) => `${n} ${label}`);
  return parts.length ? parts.join(' · ') : 'no agents';
}

// ringState is the State badge of a ring.
function ringState(r) {
  if (r.paused === true) return { cls: 'warning', text: 'paused', title: 'ring paused' };
  if (r.halted === true) return { cls: 'negative', text: 'halted', title: str(r.halt_reason) };
  if (r.active === false) return { cls: 'designation', text: 'inactive', title: str(r.reason) };
  return { cls: 'positive', text: 'active', title: '' };
}

module.exports = { badge, methodText, windowText, gateText, canaryText, countsText, ringState };
