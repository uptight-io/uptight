'use strict';

// HTML helpers for views. Every function returns a string that is safe to
// emit with <%- %>: each input is escaped. The exception is bytes, which
// returns plain text for <%= %>.

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&#34;', "'": '&#39;' };

// esc is EJS 3.1.10's escapeXML, so its output matches <%= %>.
function esc(s) {
  if (s === undefined || s === null) return '';
  return String(s).replace(/[&<>'"]/g, c => ESC[c]);
}

function checkHref(name) {
  return `/checks/${encodeURIComponent(name)}`;
}

// RESOURCE_TYPES are the check types whose down status reads critical;
// the twin of config.ResourceCheckTypes (a Go test pins them equal).
const RESOURCE_TYPES = ['disk', 'cpu', 'memory', 'io'];
// LABELS are the status labels central may send.
const LABELS = ['up', 'warning', 'down', 'unknown', 'critical'];

// levelLabel is the label of status for a check of type: 'critical' for
// 'down' on a RESOURCE_TYPES type, else status ('' when not a string).
function levelLabel(type, status) {
  if (typeof status !== 'string') return '';
  return status === 'down' && RESOURCE_TYPES.includes(type) ? 'critical' : status;
}

// statusLabel is apiLabel when it is one of LABELS, else
// levelLabel(type, status) (an older central, or anything unexpected).
function statusLabel(apiLabel, type, status) {
  return LABELS.includes(apiLabel) ? apiLabel : levelLabel(type, status);
}

const STATUS = {
  critical: ['negative', 'Critical'],
  down: ['negative', 'Down'],
  warning: ['actionable', 'Warning'],
  up: ['positive', 'Up'],
  unknown: ['designation', 'Unknown'],
  degraded: ['actionable', 'Degraded'],
};

function statusBadge(status) {
  const [cls, text] = Object.prototype.hasOwnProperty.call(STATUS, status) ? STATUS[status] : ['designation', status];
  return `<span class="badge ${cls}">${esc(text)}</span>`;
}

// stateBadges are a row's state badges: INTERMITTENT first for a check whose
// open incident is an intermittent warning (row.intermittent) or for that
// incident itself (row.kind), then muted, acked, held and flapping.
function stateBadges(row) {
  const im = row && (row.intermittent === true || row.kind === 'intermittent')
    ? ' <span class="badge actionable">INTERMITTENT</span>' : '';
  return im + ['muted', 'acked', 'held', 'flapping']
    .filter(k => row && row[k] === true)
    .map(k => ` <span class="badge ${k === 'flapping' ? 'actionable' : 'designation'}">${k}</span>`)
    .join('');
}

const PUBLIC = {
  operational: ['positive', 'Operational'],
  degraded: ['actionable', 'Degraded'],
  outage: ['negative', 'Outage'],
};

// publicBadge is a status page's or public service's status.
function publicBadge(status) {
  const [cls, text] = Object.prototype.hasOwnProperty.call(PUBLIC, status) ? PUBLIC[status] : ['designation', 'Unknown'];
  return `<span class="badge ${cls}">${text}</span>`;
}

const DAY = { up: '<i></i>', degraded: '<i class="w"></i>', down: '<i class="d"></i>' };

// dayBar is a status page service's per-day bar, oldest first; a state it
// does not know is unknown.
function dayBar(days) {
  const bars = (Array.isArray(days) ? days : [])
    .map(d => (d && Object.prototype.hasOwnProperty.call(DAY, d.state) ? DAY[d.state] : '<i class="u"></i>'))
    .join('');
  return `<span class="hist wide">${bars}</span>`;
}

// pct is an uptime percentage with two decimals, or '—' when unknown.
function pct(v) {
  if (v === null || v === undefined || !Number.isFinite(Number(v))) return '—';
  return `${Number(v).toFixed(2)}%`;
}

const HIST = { o: '<i></i>', w: '<i class="w"></i>', d: '<i class="d"></i>', '-': '<i class="u"></i>' };

function historyBar(str, wide = false) {
  const bars = Array.from(String(str || '')).map(c => HIST[c] || HIST['-']).join('');
  return `<span class="hist${wide ? ' wide' : ''}">${bars}</span>`;
}

const HOUR_MS = 3600000;
const DAY_MS = 24 * HOUR_MS;
// RANGES maps a history range to its slot count and slot length.
const RANGES = { '24h': [24, HOUR_MS], '7d': [168, HOUR_MS], '30d': [30, DAY_MS], '90d': [90, DAY_MS] };

// bucketsHistory turns /history buckets into a historyBar string: one slot
// per hour (24h, 7d) or UTC day (30d, 90d), oldest first, the last slot being
// the current hour or day. A slot is d if anything was down, else w for a
// warning, else o for up, else - (also for a slot with no bucket).
function bucketsHistory(buckets, range, nowMs) {
  const [n, step] = RANGES[range] || RANGES['24h'];
  const first = (Math.floor(nowMs / step) - (n - 1)) * step;
  const slots = Array.from({ length: n }, () => ({ up: 0, warning: 0, down: 0 }));
  for (const b of Array.isArray(buckets) ? buckets : []) {
    const t = Date.parse(b && b.t);
    if (Number.isNaN(t)) continue;
    const i = Math.floor((t - first) / step);
    if (i < 0 || i >= n) continue;
    for (const k of ['up', 'warning', 'down']) slots[i][k] += Number(b[k]) || 0;
  }
  return slots.map(s => {
    if (s.down > 0) return 'd';
    if (s.warning > 0) return 'w';
    if (s.up > 0) return 'o';
    return '-';
  }).join('');
}

function ago(iso, nowMs) {
  if (iso === null || iso === undefined || iso === '') return 'never';
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return 'never';
  const s = Math.max(0, Math.floor((nowMs - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  return `${d} ${d === 1 ? 'day' : 'days'} ago`;
}

// fmtTime is an ISO time as "YYYY-MM-DD HH:MM:SS UTC", or '' when invalid.
function fmtTime(iso) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  return `${new Date(t).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

// clock is an ISO time as "HH:MM UTC" when it falls on the same UTC date as
// nowMs, else "Mon D HH:MM UTC"; '' when invalid. Plain text for <%= %>.
function clock(iso, nowMs) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  const d = new Date(t);
  const hm = `${d.toISOString().slice(11, 16)} UTC`;
  if (Number.isFinite(nowMs) && d.toISOString().slice(0, 10) === new Date(nowMs).toISOString().slice(0, 10)) return hm;
  return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()} ${hm}`;
}

function duration(ms) {
  const s = Math.max(0, Math.floor(Number(ms) / 1000) || 0);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 ? `${h}h ${m % 60}m` : `${h}h`;
  const d = Math.floor(h / 24);
  return h % 24 ? `${d}d ${h % 24}h` : `${d}d`;
}

const IEC = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB'];

// bytes is a byte count as plain text: "<n> B" below 1024, else one
// decimal in the largest IEC unit (up to PiB) that keeps it at least 1.
// It is '' for anything but a finite number >= 0.
function bytes(n) {
  if (!Number.isFinite(n) || n < 0) return '';
  if (n < 1024) return `${n} B`;
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < IEC.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v.toFixed(1)} ${IEC[i]}`;
}

function msText(ms) {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return '';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 100000) return `${(ms / 1000).toFixed(1).replace(/\.0$/, '')} s`;
  return `${Math.round(ms / 1000)} s`;
}

// httpTimingLine formats an HTTP result's phase timings and download size as
// plain text ("DNS 5 ms · connect 8 ms · TLS 12 ms · wait 24 ms · download
// 6 ms · size 4.0 KiB"), or '' when absent or invalid.
function httpTimingLine(t) {
  if (!t || typeof t !== 'object') return '';
  const parts = [];
  for (const [k, label] of [['dns_ms', 'DNS'], ['connect_ms', 'connect'], ['tls_ms', 'TLS'], ['wait_ms', 'wait'], ['download_ms', 'download']]) {
    const text = msText(t[k]);
    if (text) parts.push(`${label} ${text}`);
  }
  const sz = bytes(t.bytes);
  if (sz) parts.push(`size ${sz}`);
  return parts.join(' · ');
}

function shortRev(rev) {
  return esc(String(rev || '').slice(0, 7));
}

// enc percent-encodes like encodeURIComponent and also encodes ' ( ) ! *,
// so the result can never close an HTML attribute.
function enc(s) {
  return encodeURIComponent(String(s)).replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

// qs builds a query string (no leading "?") from params; array values repeat
// the key and empty values are dropped.
function qs(params) {
  const parts = [];
  for (const [k, v] of Object.entries(params || {})) {
    for (const item of Array.isArray(v) ? v : [v]) {
      if (item === undefined || item === null || item === '') continue;
      parts.push(`${enc(k)}=${enc(item)}`);
    }
  }
  return parts.join('&');
}

const TRANSPORT = ['partial', 'flash', 'subject'];

// selfURL is the current page without transport params (partial, flash,
// subject) and without the keys in drop. It is the base of every page,
// "Older" and expand link, so links rendered by a poll never carry
// partial=1 or a stale flash.
function selfURL(req, drop = []) {
  const skip = new Set([...TRANSPORT, ...drop]);
  const params = {};
  for (const [k, v] of Object.entries(req.query || {})) {
    if (!skip.has(k)) params[k] = v;
  }
  const path = String(req.path).replace(/[^A-Za-z0-9\-._~/:@$&+,;=%]/gu, c => enc(c));
  const q = qs(params);
  return q ? `${path}?${q}` : path;
}

// expandKeys lists the group keys in the current page's expand params.
function expandKeys(req) {
  const v = req.query ? req.query.expand : undefined;
  return (v === undefined ? [] : [].concat(v)).filter(k => typeof k === 'string');
}

// expandURL is the current page with group key added to (on) or removed
// from its expand params.
function expandURL(req, key, on) {
  const kept = expandKeys(req).filter(k => k !== key);
  const base = selfURL(req, ['expand']);
  const extra = qs({ expand: on ? [...kept, key] : kept });
  if (!extra) return base;
  return `${base}${base.includes('?') ? '&' : '?'}${extra}`;
}

// countText is a group's counts as text: "1 of 5 critical, 1 of 5 down,
// 2 of 5 warning". critical (from a 0.7.1 central) is the part of down whose
// checks read critical; down then counts the rest.
function countText(c) {
  const total = (c && c.total) || 0;
  if (total === 0) return 'no checks';
  const n = { ...c };
  const keys = ['down', 'warning', 'unknown'];
  if (Number.isInteger(c.critical) && c.critical > 0 && c.critical <= c.down) {
    n.down = c.down - c.critical;
    keys.unshift('critical');
  }
  const parts = keys
    .filter(k => n[k] > 0)
    .map(k => `${n[k]} of ${total} ${k}`);
  return parts.length ? parts.join(', ') : `all ${total} up`;
}

// groupLabel is the label a group header badges: central's status_label
// when it is one of LABELS; else critical for a non-service group that is
// down only because of resource checks (counts.critical equals counts.down,
// from a 0.7.1 central); else the group's status.
function groupLabel(g) {
  if (LABELS.includes(g.status_label)) return g.status_label;
  const c = g.counts || {};
  if (g.kind !== 'service' && g.status === 'down' && Number.isInteger(c.critical) && c.critical > 0 && c.critical === c.down) {
    return 'critical';
  }
  return g.status;
}

// FACT_KEYS are the tag keys uptight-agent reports as host facts, in the
// order of agentproto.FactKeys.
const FACT_KEYS = ['os', 'os_version', 'os_name', 'kernel', 'arch', 'virt', 'instance_type', 'availability_zone',
  'ip', 'ips', 'ec2.local_ipv4', 'ec2.public_ipv4'];

const PLATFORM = {
  ec2: 'AWS EC2', kvm: 'KVM', vmware: 'VMware', hyperv: 'Hyper-V', azure: 'Azure', xen: 'Xen',
  gce: 'Google Compute Engine', container: 'Container', physical: 'Physical',
};

function factText(tags, key) {
  const v = tags[key];
  return typeof v === 'string' && v !== '' ? v : '';
}

function isTags(tags) {
  return tags !== null && typeof tags === 'object';
}

// osLabel is the short OS of an agent's tags: os_name, else os and
// os_version. Plain text for <%= %>; '' when the agent reported none.
function osLabel(tags) {
  if (!isTags(tags)) return '';
  const name = factText(tags, 'os_name');
  if (name) return name;
  return [factText(tags, 'os'), factText(tags, 'os_version')].filter(Boolean).join(' ');
}

// platformLabel is the platform of an agent's tags, such as
// 'AWS EC2 t3.large · us-east-1b', 'KVM' or 'Physical'. Plain text for
// <%= %>; '' when the agent reported no virt.
function platformLabel(tags) {
  if (!isTags(tags)) return '';
  const virt = factText(tags, 'virt');
  if (!virt) return '';
  let out = Object.prototype.hasOwnProperty.call(PLATFORM, virt) ? PLATFORM[virt] : virt;
  if (virt === 'ec2') {
    const type = factText(tags, 'instance_type');
    const zone = factText(tags, 'availability_zone');
    if (type) out += ` ${type}`;
    if (zone) out += ` · ${zone}`;
  }
  return out;
}

// ipLabel is the server's primary IPv4 from an agent's tags: ip, else
// ec2.local_ipv4. Plain text for <%= %>; '' when the agent reported none.
function ipLabel(tags) {
  if (!isTags(tags)) return '';
  return factText(tags, 'ip') || factText(tags, 'ec2.local_ipv4');
}

// publicIPLabel is the EC2 public IPv4 of an agent's tags. Plain text for
// <%= %>; '' when there is none.
function publicIPLabel(tags) {
  if (!isTags(tags)) return '';
  return factText(tags, 'ec2.public_ipv4');
}

// ipsList is the ips fact split into its addresses, trimmed, with empty
// parts dropped; [] when absent.
function ipsList(tags) {
  if (!isTags(tags)) return [];
  return factText(tags, 'ips').split(',').map(s => s.trim()).filter(Boolean);
}

// otherIPsLabel is the ips addresses other than ipLabel and publicIPLabel,
// joined with ', '. Plain text for <%= %>; '' when there are none.
function otherIPsLabel(tags) {
  const shown = [ipLabel(tags), publicIPLabel(tags)].filter(Boolean);
  return ipsList(tags).filter(a => !shown.includes(a)).join(', ');
}

// ipsTitle is the hover text of the Fleet IP cell: 'IPv4: a, b', with
// ' (container network)' when the agent runs in a container (its addresses
// are the container's own). Plain text for <%= %>; '' without ips.
function ipsTitle(tags) {
  const list = ipsList(tags);
  if (!list.length) return '';
  const suffix = factText(tags, 'virt') === 'container' ? ' (container network)' : '';
  return `IPv4: ${list.join(', ')}${suffix}`;
}

// groupToggle is a POST form (CSRF token, return_to) for the hide or show
// route of a group key; text is the button label.
function groupToggle(key, action, back, csrf, text) {
  return ` <form method="post" action="${esc(`/dashboard/groups/${enc(key)}/${action}`)}" class="inline-block">`
    + `<input type="hidden" name="_csrf" value="${esc(csrf || '')}">`
    + `<input type="hidden" name="return_to" value="${esc(back)}">`
    + `<button type="submit" class="button link small">${esc(text)}</button></form>`;
}

// groupHeader is the header cell of a dashboard group: status, a hidden
// badge when the viewer hid it, title, agent last seen, counts, the
// show/hide control and, for agent and service groups, a trigger that opens
// the shared mute panel for that group. csrf is the form token for the
// Hide checks and Show checks forms. canMute is false for a user who may not
// mute (mute.write): no Mute trigger.
function groupHeader(group, req, nowMs, csrf = '', canMute = true) {
  const out = [statusBadge(groupLabel(group))];
  if (group.hidden) {
    out.push(' <span class="badge designation" title="You hid this group\'s checks in this browser">hidden</span>');
  }
  out.push(` <strong>${esc(group.title)}</strong>`);
  if (group.kind === 'agent' && group.agent) {
    const facts = group.agent.facts;
    const text = [osLabel(facts), platformLabel(facts), ipLabel(facts)].filter(Boolean).join(' · ');
    if (text) out.push(` <span class="help-text uptight-host-facts">${esc(text)}</span>`);
  }
  const notes = [];
  if (group.kind === 'agent' && group.agent) notes.push(`agent seen ${ago(group.agent.last_seen_at, nowMs)}`);
  // A host a data source reports has no agent: say where its checks come from.
  if (group.kind === 'host') notes.push('from a data source');
  notes.push(countText(group.counts));
  // A check type group spans servers: say how many have a problem.
  const hosts = group.hosts_affected;
  if (group.kind === 'type' && Number.isSafeInteger(hosts) && hosts > 0) {
    notes.push(`${hosts} ${hosts === 1 ? 'host' : 'hosts'} affected`);
  }
  out.push(` <span class="help-text">${esc(notes.join(' · '))}</span>`);

  // A hidden group's Show checks forgets the hide and expands it; a group
  // the server collapsed because it is all up keeps the expand link; any
  // open group can be hidden, which also drops it from expand.
  const hideable = group.kind !== 'all';
  if (hideable && group.hidden) {
    out.push(groupToggle(group.key, 'show', expandURL(req, group.key, true), csrf, 'Show checks'));
  } else if (group.collapsed && group.rows_total > 0) {
    const n = group.rows_total;
    out.push(` <a href="${esc(expandURL(req, group.key, true))}">Show ${esc(n)} ${n === 1 ? 'check' : 'checks'}</a>`);
  } else if (hideable && !group.collapsed) {
    out.push(groupToggle(group.key, 'hide', expandURL(req, group.key, false), csrf, 'Hide checks'));
  }

  let mute = null;
  if (group.kind === 'agent') {
    mute = ['server', group.agent && group.agent.id ? group.agent.id : String(group.key).slice('agent:'.length)];
  } else if (group.kind === 'service') {
    mute = ['service', String(group.key).slice('service:'.length)];
  }
  if (mute && canMute) {
    out.push(` <button type="button" class="button small" data-open-panel="mute-panel" data-fill-kind="${esc(mute[0])}"`
      + ` data-fill-target="${esc(mute[1])}" data-fill-label="${esc(group.title)}">Mute</button>`);
  }
  return out.join('');
}

module.exports = { esc, enc, checkHref, RESOURCE_TYPES, LABELS, levelLabel, statusLabel, statusBadge, stateBadges, publicBadge, dayBar, pct, historyBar, RANGES, bucketsHistory, ago, duration, bytes, httpTimingLine, fmtTime, clock, shortRev, qs, selfURL, countText, groupHeader, FACT_KEYS, osLabel, platformLabel, ipLabel, publicIPLabel, otherIPsLabel, ipsTitle };
