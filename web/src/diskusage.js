'use strict';

// The usage panel of a disk, cpu, memory or io check: peak main % (a
// disk's used %, a host check's busy or used %) and second % (a disk's
// inode used %, a host check's pressure %) per history slot, as plain data
// for views/partials/disk-usage.ejs. Nothing here
// returns markup: numbers, path strings made of M, L and numbers, and plain
// text that the partial prints with <%= %>.

const { RANGES } = require('./view');

const HOUR_MS = 3600000;

// Geometry of the chart, in viewBox units (viewBox "0 0 720 160").
const W = 720;
const H = 160;
const PLOT = { left: 40, right: 712, top: 8, bottom: 136 };

// USAGE_LABELS are the texts of the panel per check type: the heading, the
// footnote's series name, the slot-title words of the two series (value,
// value2) and the footnote's name of the second series.
const USAGE_LABELS = {
  disk: { heading: 'Disk usage', seriesText: 'Peak used %', value: 'used', value2: 'inodes', value2Text: 'inodes used %' },
  cpu: { heading: 'CPU busy %', seriesText: 'Peak busy %', value: 'busy', value2: 'pressure', value2Text: 'pressure % (tasks stalled)' },
  memory: { heading: 'Memory used %', seriesText: 'Peak used %', value: 'used', value2: 'pressure', value2Text: 'pressure % (tasks stalled)' },
  io: { heading: 'Disk busy %', seriesText: 'Peak busy %', value: 'busy', value2: 'pressure', value2Text: 'pressure % (tasks stalled)' },
};

// pctOf is v when it is an integer percentage (0..100), else null.
function pctOf(v) {
  return Number.isInteger(v) && v >= 0 && v <= 100 ? v : null;
}

// thresholdOf is v when it is a usable threshold (1..100), else null.
function thresholdOf(v) {
  return Number.isInteger(v) && v >= 1 && v <= 100 ? v : null;
}

function round1(v) {
  return Math.round(v * 10) / 10;
}

function maxOf(a, b) {
  if (b === null) return a;
  return a === null || b > a ? b : a;
}

// runs splits the slot indexes that have a value into runs of consecutive
// slots; a slot without a value breaks the line.
function runs(values) {
  const out = [];
  let cur = [];
  values.forEach((v, i) => {
    if (v === null) {
      if (cur.length) out.push(cur);
      cur = [];
    } else {
      cur.push(i);
    }
  });
  if (cur.length) out.push(cur);
  return out;
}

// diskUsage builds the usage panel of a check from its /history buckets,
// slotted like view.bucketsHistory. Every string it returns is plain text
// for <%= %>; it returns no markup.
// spec: the API's disk_spec or host_spec (only warn_pct and crit_pct are
// read) or null; nowPct: the live main % or null; kind: the check type,
// which picks USAGE_LABELS (an unknown kind is labelled as a disk).
function diskUsage({ buckets, range, nowMs, spec, nowPct, kind = 'disk' }) {
  const labels = Object.prototype.hasOwnProperty.call(USAGE_LABELS, kind) ? USAGE_LABELS[kind] : USAGE_LABELS.disk;
  const [n, step] = RANGES[range] || RANGES['24h'];
  const hourly = step === HOUR_MS;
  const first = (Math.floor(nowMs / step) - (n - 1)) * step;
  const used = Array(n).fill(null);
  const inodes = Array(n).fill(null);
  for (const b of Array.isArray(buckets) ? buckets : []) {
    if (!b || typeof b !== 'object') continue;
    const t = Date.parse(b.t);
    if (Number.isNaN(t)) continue;
    const i = Math.floor((t - first) / step);
    if (i < 0 || i >= n) continue;
    used[i] = maxOf(used[i], pctOf(b.max_value));
    inodes[i] = maxOf(inodes[i], pctOf(b.max_value2));
  }

  const slotW = (PLOT.right - PLOT.left) / n;
  const x = i => round1(PLOT.left + (i + 0.5) * slotW);
  const y = p => round1(PLOT.bottom - (p * (PLOT.bottom - PLOT.top)) / 100);
  const iso = i => new Date(first + i * step).toISOString();
  // lab is a slot's full label (titles, summary); tick its short axis label.
  const lab = i => (hourly ? `${iso(i).slice(0, 13).replace('T', ' ')}:00 UTC` : iso(i).slice(0, 10));
  const tick = i => (hourly ? `${iso(i).slice(5, 13).replace('T', ' ')}:00` : iso(i).slice(5, 10));

  const dots = [];
  const paths = (values, series) => {
    const out = [];
    for (const run of runs(values)) {
      if (run.length === 1) {
        dots.push({ x: x(run[0]), y: y(values[run[0]]), series });
        continue;
      }
      out.push(run.map((i, k) => `${k ? 'L' : 'M'} ${x(i)} ${y(values[i])}`).join(' '));
    }
    return out;
  };
  const usedPaths = paths(used, 'used');
  const inodePaths = paths(inodes, 'inodes');

  const lines = [];
  const s = spec && typeof spec === 'object' ? spec : {};
  const warn = thresholdOf(s.warn_pct);
  const crit = thresholdOf(s.crit_pct);
  if (warn !== null) {
    const ly = y(warn);
    lines.push({ kind: 'warn', y: ly, label: `warn ${warn}%`, labelX: PLOT.right, labelY: round1(Math.min(ly + 12, PLOT.bottom - 3)) });
  }
  if (crit !== null) {
    const ly = y(crit);
    lines.push({ kind: 'crit', y: ly, label: `crit ${crit}%`, labelX: PLOT.right, labelY: round1(Math.max(ly - 3, 11)) });
  }

  const tickY = PLOT.bottom + 16;
  const xTicks = [
    { x: PLOT.left, y: tickY, label: tick(0), anchor: 'start' },
    { x: x(Math.floor(n / 2)), y: tickY, label: tick(Math.floor(n / 2)), anchor: 'middle' },
    { x: PLOT.right, y: tickY, label: tick(n - 1), anchor: 'end' },
  ];
  const yTicks = [0, 50, 100].map(p => ({ x: PLOT.left - 4, y: y(p), label: `${p}%`, anchor: 'end' }));

  const slots = [];
  let peak = null;
  for (let i = 0; i < n; i++) {
    const u = used[i];
    const ino = inodes[i];
    if (u === null && ino === null) continue;
    const parts = [];
    if (u !== null) parts.push(`${labels.value} ${u}%`);
    if (ino !== null) parts.push(`${labels.value2} ${ino}%`);
    slots.push({ x: round1(PLOT.left + i * slotW), width: round1(slotW), title: `${lab(i)}: ${parts.join(', ')}` });
    // A tie goes to the most recent slot.
    if (u !== null && (peak === null || u >= used[peak])) peak = i;
  }

  const empty = peak === null;
  let summary = '';
  if (!empty) {
    summary = `Peak ${used[peak]}% on ${lab(peak)}`;
    const now = pctOf(nowPct);
    if (now !== null) summary += `; now ${now}%`;
  }

  return {
    empty,
    width: W,
    height: H,
    plot: PLOT,
    usedPaths,
    inodePaths,
    dots,
    lines,
    yTicks,
    xTicks,
    slots,
    // hasInodes means "has a second series" (inodes or pressure).
    hasInodes: inodes.some(v => v !== null),
    summary,
    heading: labels.heading,
    seriesText: labels.seriesText,
    value2Text: labels.value2Text,
  };
}

module.exports = { diskUsage, pctOf, USAGE_LABELS };
