'use strict';

// The History tab of a check page: the range's /history buckets slotted once
// (one slot per hour for 24h and 7d, per UTC day for 30d and 90d, the last
// slot being the current one), and plain-data models built from them for
// views/partials/history-bar.ejs and the summary line. Nothing here returns
// markup: numbers, class suffixes from fixed sets, plain text and hrefs that
// the partials print with <%= %>.

const view = require('./view');

const { RANGES } = view;

const HOUR_MS = 3600000;
const DAY_MS = 24 * HOUR_MS;

// GEOM is the disk usage chart's horizontal geometry (diskusage.js W,
// PLOT.left and PLOT.right), so the bar, the response-time chart and the
// disk chart line up slot for slot.
const GEOM = { width: 720, left: 40, right: 712 };

// LATENCY_TYPES are the check types whose latency is a response time. It is
// used only when central does not say (an older central sends no latency).
const LATENCY_TYPES = ['http', 'http-flow', 'tcp', 'ping', 'dns', 'cert', 'agent-http', 'agent-tcp'];

const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

// RFC 3339 only: Date.parse alone reads other forms in the local timezone.
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,9})?)?(Z|[+-]\d{2}:\d{2})$/;

function round1(v) {
  return Math.round(v * 10) / 10;
}

// count is v when it is a non-negative integer, else 0.
function count(v) {
  return Number.isInteger(v) && v >= 0 ? v : 0;
}

// msOf is v when it is a finite number >= 0, else null.
function msOf(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null;
}

// timeOf parses an API time string, or returns null.
function timeOf(v) {
  if (typeof v !== 'string') return null;
  const t = Date.parse(v);
  return Number.isNaN(t) ? null : t;
}

// slotBuckets slots the /history buckets of range like view.bucketsHistory.
// A slot is null when no bucket with results fell in it; otherwise it holds
// the summed counts and the total-weighted avg, min and max latency (each
// null when no bucket had a valid value).
function slotBuckets(buckets, range, nowMs) {
  const r = RANGES[range] ? range : '24h';
  const [n, step] = RANGES[r];
  const first = (Math.floor(nowMs / step) - (n - 1)) * step;
  const acc = Array(n).fill(null);
  for (const b of Array.isArray(buckets) ? buckets : []) {
    if (!b || typeof b !== 'object') continue;
    const t = timeOf(b.t);
    if (t === null) continue;
    const i = Math.floor((t - first) / step);
    if (i < 0 || i >= n) continue;
    const total = count(b.total);
    if (total === 0) continue;
    const a = acc[i] || (acc[i] = { total: 0, up: 0, warning: 0, down: 0, avgSum: 0, avgN: 0, minMs: null, maxMs: null });
    a.total += total;
    a.up += count(b.up);
    a.warning += count(b.warning);
    a.down += count(b.down);
    const avg = msOf(b.avg_ms);
    if (avg !== null) {
      a.avgSum += avg * total;
      a.avgN += total;
    }
    const min = msOf(b.min_ms);
    if (min !== null && (a.minMs === null || min < a.minMs)) a.minMs = min;
    const max = msOf(b.max_ms);
    if (max !== null && (a.maxMs === null || max > a.maxMs)) a.maxMs = max;
  }
  const slots = acc.map(a => (a === null ? null : {
    total: a.total,
    up: a.up,
    warning: a.warning,
    down: a.down,
    unknown: Math.max(0, a.total - a.up - a.warning - a.down),
    avgMs: a.avgN > 0 ? a.avgSum / a.avgN : null,
    minMs: a.minMs,
    maxMs: a.maxMs,
  }));
  return { range: r, n, step, hourly: step === HOUR_MS, first, slots };
}

// fmtMs formats a latency: "640 ms", "1.2 s", "2 s", "17.2 s", "125 s".
function fmtMs(ms) {
  if (msOf(ms) === null) return '';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 100000) return `${(ms / 1000).toFixed(1).replace(/\.0$/, '')} s`;
  return `${Math.round(ms / 1000)} s`;
}

// hhmm is the UTC "HH:MM" of t.
function hhmm(t) {
  return new Date(t).toISOString().slice(11, 16);
}

// day is the UTC "YYYY-MM-DD" of t.
function day(t) {
  return new Date(t).toISOString().slice(0, 10);
}

// slotLabel names slot i: "Tue 2026-11-10 14:00–15:00 UTC" for an hour,
// "Tue 2026-11-10 UTC" for a day.
function slotLabel(sb, i) {
  const start = sb.first + i * sb.step;
  const wd = WEEKDAYS[new Date(start).getUTCDay()];
  if (!sb.hourly) return `${wd} ${day(start)} UTC`;
  return `${wd} ${day(start)} ${hhmm(start)}–${hhmm(start + sb.step)} UTC`;
}

// stateOf is a slot's colour class suffix: d down, w degraded, o up, u
// unknown or no data, n not monitored.
function stateOf(s) {
  if (s.down > 0) return 'd';
  if (s.warning > 0) return 'w';
  if (s.up > 0) return 'o';
  return 'u';
}

// slotTitle is the hover text of slot i holding results s: "Tue 2026-11-10
// 14:00–15:00 UTC · 58 up · 2 degraded · 0 down · avg 1.2 s · max 17.2 s"
// (latency parts only for latency checks). downWord names the down count:
// 'critical' for a disk, cpu, memory or io check.
function slotTitle(sb, i, s, latency, downWord = 'down') {
  let title = `${slotLabel(sb, i)} · ${s.up} up · ${s.warning} degraded · ${s.down} ${downWord}`;
  if (s.unknown > 0) title += ` · ${s.unknown} unknown`;
  if (latency && s.avgMs !== null) {
    title += ` · avg ${fmtMs(s.avgMs)}`;
    if (s.maxMs !== null) title += ` · max ${fmtMs(s.maxMs)}`;
  }
  return title;
}

// statusBar builds the svg status bar: one cell per slot with its colour,
// hover text and (when central can filter results by time) a link to the
// slot's results. downWord names down results in the titles and the legend.
function statusBar({ sb, latency, monitoredSince, retiredAt, rawSince, checkHref, filterable, downWord = 'down' }) {
  const since = timeOf(monitoredSince);
  const retired = timeOf(retiredAt);
  const raw = timeOf(rawSince);
  const slotW = (GEOM.right - GEOM.left) / sb.n;
  const width = round1(slotW - (slotW >= 3 ? 1 : 0));
  const cells = sb.slots.map((s, i) => {
    const start = sb.first + i * sb.step;
    const end = start + sb.step;
    const label = slotLabel(sb, i);
    const x = round1(GEOM.left + i * slotW);
    const cell = { x, y: 9, width, height: 24, state: 'u', title: label, href: null };
    const expired = raw !== null && end <= raw;
    const link = () => `${checkHref}?${view.qs({ range: sb.range, from: new Date(start).toISOString(), to: new Date(end).toISOString() })}`;
    if (s === null) {
      if ((since !== null && end <= since) || (retired !== null && start >= retired)) {
        cell.state = 'n';
        cell.title = `${label} · ${since !== null && end <= since ? 'not monitored yet' : 'not monitored (retired)'}`;
        return cell;
      }
      if (filterable && !expired) {
        cell.href = link();
        cell.title = `${label} · no data · view raw results`;
      } else {
        cell.title = `${label} · no data`;
      }
      return cell;
    }
    cell.state = stateOf(s);
    let title = slotTitle(sb, i, s, latency, downWord);
    if (expired) title += ' · results expired';
    cell.title = title;
    if (filterable && !expired) cell.href = link();
    return cell;
  });

  const iso = i => new Date(sb.first + i * sb.step).toISOString();
  const tick = i => (sb.hourly ? `${iso(i).slice(5, 13).replace('T', ' ')}:00` : iso(i).slice(5, 10));
  const mid = Math.floor(sb.n / 2);
  const xTicks = [
    { x: GEOM.left, y: 50, label: tick(0), anchor: 'start' },
    { x: round1(GEOM.left + (mid + 0.5) * slotW), y: 50, label: tick(mid), anchor: 'middle' },
    { x: GEOM.right, y: 50, label: tick(sb.n - 1), anchor: 'end' },
  ];

  return { width: GEOM.width, height: 54, laneY: 0, laneH: 6, filterable: !!filterable, cells, xTicks, downWord };
}

// share is k of total as a percentage: one decimal, but 100% and 0% for all
// and none, <0.1% for a non-zero share that rounds to 0.0 and >99.9% for a
// share below all that rounds to 100.0.
function share(k, total) {
  if (k === total) return '100%';
  if (k === 0) return '0%';
  const s = ((100 * k) / total).toFixed(1);
  if (s === '0.0') return '<0.1%';
  if (s === '100.0') return '>99.9%';
  return `${s}%`;
}

function incidentsPart(n) {
  return n === 1 ? '1 incident' : `${n} incidents`;
}

// summaryLine sums the slots the bar draws into one line, without the range:
// "99.4% up · 0.5% degraded · 0.1% down · avg 640 ms · p95 820 ms · max
// 17.2 s · 2 incidents". Latency parts only for latency checks; downWord
// names the down share ('critical' for a disk, cpu, memory or io check).
function summaryLine({ sb, latency, p95Ms, incidentsOpened, downWord = 'down' }) {
  const incidents = Number.isInteger(incidentsOpened) && incidentsOpened > 0 ? incidentsOpened : 0;
  let total = 0;
  let up = 0;
  let warning = 0;
  let down = 0;
  let unknown = 0;
  let avgSum = 0;
  let avgN = 0;
  let max = null;
  for (const s of sb.slots) {
    if (s === null) continue;
    total += s.total;
    up += s.up;
    warning += s.warning;
    down += s.down;
    unknown += s.unknown;
    if (s.avgMs !== null) {
      avgSum += s.avgMs * s.total;
      avgN += s.total;
    }
    if (s.maxMs !== null && (max === null || s.maxMs > max)) max = s.maxMs;
  }
  if (total === 0) return incidents ? `No data · ${incidentsPart(incidents)}` : 'No data';
  const parts = [`${share(up, total)} up`];
  if (warning > 0) parts.push(`${share(warning, total)} degraded`);
  if (down > 0) parts.push(`${share(down, total)} ${downWord}`);
  if (unknown > 0) parts.push(`${share(unknown, total)} unknown`);
  if (latency && avgN > 0) {
    parts.push(`avg ${fmtMs(avgSum / avgN)}`);
    if (Number.isInteger(p95Ms) && p95Ms >= 0) parts.push(`p95 ${fmtMs(p95Ms)}`);
    if (max !== null) parts.push(`max ${fmtMs(max)}`);
  }
  if (incidents) parts.push(incidentsPart(incidents));
  return parts.join(' · ');
}

// resultWindow validates a ?from=&to= window (RFC 3339, from before to) and
// labels it, or returns null.
function resultWindow(fromRaw, toRaw) {
  if (typeof fromRaw !== 'string' || typeof toRaw !== 'string') return null;
  if (!RFC3339.test(fromRaw) || !RFC3339.test(toRaw)) return null;
  const fromMs = Date.parse(fromRaw);
  const toMs = Date.parse(toRaw);
  if (Number.isNaN(fromMs) || Number.isNaN(toMs) || fromMs >= toMs) return null;
  let label;
  if (toMs - fromMs === HOUR_MS && fromMs % HOUR_MS === 0) {
    label = `${day(fromMs)} ${hhmm(fromMs)}–${hhmm(toMs)} UTC`;
  } else if (toMs - fromMs === DAY_MS && fromMs % DAY_MS === 0) {
    label = `${day(fromMs)} (UTC day)`;
  } else {
    label = `${view.fmtTime(new Date(fromMs).toISOString())} – ${view.fmtTime(new Date(toMs).toISOString())}`;
  }
  return { from: new Date(fromMs).toISOString(), to: new Date(toMs).toISOString(), fromMs, toMs, label };
}

// Incident markers: at most MAX_MARKERS drawn items, each at least
// MIN_MARKER_W units wide; markers starting within MERGE_GAP units of the
// previous one's end merge into one cluster.
const MAX_MARKERS = 24;
const MIN_MARKER_W = 3;
const MERGE_GAP = 2;
// A cluster's title names at most this many incidents.
const CLUSTER_IDS = 10;


// incidentWhen is an incident's time text: "2026-11-10 14:03–14:41 UTC",
// across days "2026-11-09 23:50 – 2026-11-10 00:20 UTC", open "since
// 2026-11-10 14:03 UTC (open)".
function incidentWhen(openMs, resolvedMs) {
  if (resolvedMs === null) return `since ${day(openMs)} ${hhmm(openMs)} UTC (open)`;
  if (day(openMs) === day(resolvedMs)) return `${day(openMs)} ${hhmm(openMs)}–${hhmm(resolvedMs)} UTC`;
  return `${day(openMs)} ${hhmm(openMs)} – ${day(resolvedMs)} ${hhmm(resolvedMs)} UTC`;
}

// incidentMarkers places the incidents of the history response (newest
// opened first, each overlapping the range) on the plot's x axis: clipped to
// the range, an open one running to now, close ones merged into clusters and
// capped to the most recent MAX_MARKERS items. The drawn level is the peak
// one (an incident that was down and de-escalated stays red). more counts the
// overlapping incidents no item represents. downWord names the down level
// in titles ('critical' for a disk, cpu, memory or io check).
function incidentMarkers({ incidents, overlapping, sb, nowMs, checkName, downWord = 'down' }) {
  const levelWord = l => (l === 'down' ? downWord : 'degraded');
  const listHref = `/incidents?${view.qs({ state: 'all', check: checkName })}`;
  const valid = [];
  for (const inc of Array.isArray(incidents) ? incidents : []) {
    if (!inc || typeof inc !== 'object') continue;
    if (!Number.isSafeInteger(inc.id) || inc.id <= 0) continue;
    const openMs = timeOf(inc.opened_at);
    if (openMs === null) continue;
    const peak = inc.peak_level === 'down' || inc.peak_level === 'warning' ? inc.peak_level : inc.level;
    valid.push({
      id: inc.id,
      level: peak === 'down' ? 'down' : 'warning',
      current: inc.level === 'down' ? 'down' : 'warning',
      openMs,
      resolvedMs: timeOf(inc.resolved_at),
      ackedBy: typeof inc.acked_by === 'string' ? inc.acked_by : '',
    });
  }

  const start = sb.first;
  const end = sb.first + sb.n * sb.step;
  const span = GEOM.right - GEOM.left;
  const xOf = t => GEOM.left + ((t - start) / (end - start)) * span;
  const placed = [];
  for (const v of valid) {
    const stopMs = v.resolvedMs !== null ? v.resolvedMs : nowMs;
    if (stopMs < start || v.openMs > end) continue;
    let x0 = xOf(Math.max(v.openMs, start));
    let x1 = xOf(Math.max(Math.min(stopMs, end), Math.max(v.openMs, start)));
    x1 = Math.max(x1, x0 + MIN_MARKER_W);
    if (x1 > GEOM.right) {
      x0 -= x1 - GEOM.right;
      x1 = GEOM.right;
    }
    placed.push({ x0: round1(x0), x1: round1(x1), level: v.level, incs: [v] });
  }
  placed.sort((a, b) => a.x0 - b.x0 || a.incs[0].openMs - b.incs[0].openMs);

  const merged = [];
  for (const p of placed) {
    const prev = merged[merged.length - 1];
    if (prev && p.x0 <= prev.x1 + MERGE_GAP) {
      prev.x1 = Math.max(prev.x1, p.x1);
      if (p.level === 'down') prev.level = 'down';
      prev.incs.push(...p.incs);
    } else {
      merged.push(p);
    }
  }

  const items = merged.slice(-MAX_MARKERS).map(m => {
    const item = { x: m.x0, width: round1(m.x1 - m.x0), level: m.level, ids: m.incs.map(v => v.id) };
    if (m.incs.length === 1) {
      const v = m.incs[0];
      let title = `Incident #${v.id} · ${levelWord(v.level)}`;
      if (v.current !== v.level) title += ` (now ${levelWord(v.current)})`;
      title += ` · ${incidentWhen(v.openMs, v.resolvedMs)}`;
      if (v.ackedBy) title += ` · acked by ${v.ackedBy}`;
      item.title = title;
      item.href = `/incidents/${v.id}`;
    } else {
      const named = m.incs.slice(0, CLUSTER_IDS).map(v => `#${v.id} ${levelWord(v.level)}`);
      if (m.incs.length > CLUSTER_IDS) named.push('…');
      item.title = `${m.incs.length} incidents · ${named.join(', ')}`;
      item.href = listHref;
    }
    return item;
  });

  const represented = items.reduce((k, it) => k + it.ids.length, 0);
  const n = (Number.isSafeInteger(overlapping) ? overlapping : valid.length) - represented;
  return { items, more: n > 0 ? { n, text: `+${n} more incidents`, href: listHref } : null };
}

module.exports = {
  GEOM, LATENCY_TYPES, slotBuckets, fmtMs, slotLabel, slotTitle, statusBar, summaryLine, resultWindow, incidentMarkers,
};
