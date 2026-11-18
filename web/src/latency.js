'use strict';

// The Response time chart of a check's History tab: per slot of the range,
// the average latency as a line and the min to max range as a band, with
// incident markers above the plot. Plain data for
// views/partials/latency-chart.ejs: numbers, path strings made of M, L, Z and
// numbers, class suffixes from fixed sets and plain text that the partial
// prints with <%= %>. The geometry is the disk usage chart's, so the chart,
// the status bar and the disk chart line up slot for slot.

const { GEOM, fmtMs, slotTitle } = require('./history');

const W = GEOM.width;
const H = 160;
const PLOT = { left: GEOM.left, right: GEOM.right, top: 8, bottom: 136 };
// The marker lane above the plot.
const LANE = { y: 1, h: 5 };
const STEPS = [1, 2, 2.5, 5];

function round1(v) {
  return Math.round(v * 10) / 10;
}

// niceCeil is the smallest m·10^k >= v with m in 1, 2, 2.5, 5; 1 for v <= 0.
function niceCeil(v) {
  if (!(v > 0)) return 1;
  let p = 10 ** Math.floor(Math.log10(v));
  // Guard against log10 rounding (e.g. 1000 → 2.9999…).
  if (p * 10 <= v) p *= 10;
  for (;;) {
    for (const m of STEPS) {
      const c = m * p;
      // Compare with a relative tolerance so 0.3 → 0.5, not 0.3000…04 → 0.5.
      if (c >= v * (1 - 1e-12)) return Number(c.toPrecision(12));
    }
    p *= 10;
  }
}

// runs splits the slot indexes whose avg is known into runs of consecutive
// slots; a slot without one breaks the line.
function runs(slots) {
  const out = [];
  let cur = [];
  slots.forEach((s, i) => {
    if (s === null || s.avgMs === null) {
      if (cur.length) out.push(cur);
      cur = [];
    } else {
      cur.push(i);
    }
  });
  if (cur.length) out.push(cur);
  return out;
}

// latencyChart builds the Response time chart from the slotted buckets sb
// and the incident markers of history.incidentMarkers.
function latencyChart({ sb, markers, checkName, range }) {
  const slotW = (PLOT.right - PLOT.left) / sb.n;
  const xc = i => round1(PLOT.left + (i + 0.5) * slotW);

  let maxAvg = 0;
  let maxMax = 0;
  for (const s of sb.slots) {
    if (s === null || s.avgMs === null) continue;
    maxAvg = Math.max(maxAvg, s.avgMs);
    maxMax = Math.max(maxMax, s.maxMs !== null ? s.maxMs : s.avgMs);
  }
  const empty = !sb.slots.some(s => s !== null && s.avgMs !== null);
  // One timeout in a day of quick answers must not flatten the avg line: the
  // top follows the avg (x4) more than the max, and a clipped band gets a
  // caret.
  const top = niceCeil(Math.max(Math.min(maxMax, Math.max(4 * maxAvg, 10)), maxAvg, 1));
  const clipped = maxMax > top;
  const y = v => round1(PLOT.bottom - (Math.min(v, top) / top) * (PLOT.bottom - PLOT.top));
  const hiOf = s => (s.maxMs !== null ? s.maxMs : s.avgMs);
  const loOf = s => (s.minMs !== null ? s.minMs : s.avgMs);

  const bands = [];
  const avgPaths = [];
  const dots = [];
  const whiskers = [];
  for (const run of runs(sb.slots)) {
    if (run.length === 1) {
      const i = run[0];
      const s = sb.slots[i];
      dots.push({ x: xc(i), y: y(s.avgMs) });
      whiskers.push({ x: xc(i), y1: y(loOf(s)), y2: y(hiOf(s)) });
      continue;
    }
    const upper = run.map((i, k) => `${k ? 'L' : 'M'} ${xc(i)} ${y(hiOf(sb.slots[i]))}`);
    const lower = run.slice().reverse().map(i => `L ${xc(i)} ${y(loOf(sb.slots[i]))}`);
    bands.push(`${upper.concat(lower).join(' ')} Z`);
    avgPaths.push(run.map((i, k) => `${k ? 'L' : 'M'} ${xc(i)} ${y(sb.slots[i].avgMs)}`).join(' '));
  }

  const clips = [];
  const slots = [];
  sb.slots.forEach((s, i) => {
    if (s === null) return;
    if (s.maxMs !== null && s.maxMs > top) {
      const x = xc(i);
      clips.push({ x, d: `M ${round1(x - 3)} ${PLOT.top + 4} L ${x} ${PLOT.top} L ${round1(x + 3)} ${PLOT.top + 4} Z` });
    }
    slots.push({ x: round1(PLOT.left + i * slotW), width: round1(slotW), title: slotTitle(sb, i, s, true) });
  });

  const items = markers && Array.isArray(markers.items) ? markers.items : [];
  const spans = items.map(m => ({ x: m.x, width: m.width, level: m.level }));
  const lane = items.map(m => ({ x: m.x, width: m.width, level: m.level, y: LANE.y, h: LANE.h, title: m.title, href: m.href }));

  const yTicks = [0, top / 2, top].map(v => ({ x: PLOT.left - 4, y: y(v), label: fmtMs(v), anchor: 'end' }));
  const iso = i => new Date(sb.first + i * sb.step).toISOString();
  const tick = i => (sb.hourly ? `${iso(i).slice(5, 13).replace('T', ' ')}:00` : iso(i).slice(5, 10));
  const mid = Math.floor(sb.n / 2);
  const tickY = PLOT.bottom + 16;
  const xTicks = [
    { x: PLOT.left, y: tickY, label: tick(0), anchor: 'start' },
    { x: round1(PLOT.left + (mid + 0.5) * slotW), y: tickY, label: tick(mid), anchor: 'middle' },
    { x: PLOT.right, y: tickY, label: tick(sb.n - 1), anchor: 'end' },
  ];

  let legend = `Line: average per ${sb.hourly ? 'hour' : 'day'} · band: min to max`;
  if (clipped) legend += ` · max band clipped at ${fmtMs(top)}; hover shows the true max`;

  return {
    empty,
    width: W,
    height: H,
    plot: PLOT,
    bands,
    avgPaths,
    dots,
    whiskers,
    clips,
    spans,
    lane,
    yTicks,
    xTicks,
    slots,
    clipped,
    top,
    title: `Response time of ${checkName}, last ${range}`,
    legend,
  };
}

module.exports = { latencyChart, niceCeil };
