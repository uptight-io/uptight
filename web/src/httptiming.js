'use strict';

// The HTTP phase timings (stacked DNS, connect, TLS, wait, download) and
// download size charts on a check's History tab. Plain data for
// views/partials/http-timing-chart.ejs: numbers, M/L paths, fixed class
// suffixes, and plain text that the partial prints with <%= %>. Uses the
// exact horizontal geometry of history.js and latency.js so every chart and
// the status bar line up slot for slot.

const view = require('./view');
const { GEOM, fmtMs, slotLabel } = require('./history');
const { niceCeil } = require('./latency');

const W = GEOM.width;
const H = 160;
const PLOT = { left: GEOM.left, right: GEOM.right, top: 8, bottom: 136 };
const LANE = { y: 1, h: 5 };

const PHASES = [
  { key: 'avg_dns_ms', slotKey: 'dns', label: 'DNS', cls: 'dns' },
  { key: 'avg_connect_ms', slotKey: 'connect', label: 'connect', cls: 'connect' },
  { key: 'avg_tls_ms', slotKey: 'tls', label: 'TLS', cls: 'tls' },
  { key: 'avg_wait_ms', slotKey: 'wait', label: 'wait', cls: 'wait' },
  { key: 'avg_download_ms', slotKey: 'download', label: 'download', cls: 'download' },
];

function round1(v) {
  return Math.round(v * 10) / 10;
}

function numOf(v) {
  return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : null;
}

function niceBytesCeil(v) {
  if (!(v > 0)) return 1024;
  if (v < 1024) return niceCeil(v);
  let unit = 1024;
  while (v / unit >= 1024 && unit < 1024 ** 5) unit *= 1024;
  return niceCeil(v / unit) * unit;
}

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

function xTicksFor(sb, slotW) {
  const iso = i => new Date(sb.first + i * sb.step).toISOString();
  const tick = i => (sb.hourly ? `${iso(i).slice(5, 13).replace('T', ' ')}:00` : iso(i).slice(5, 10));
  const mid = Math.floor(sb.n / 2);
  const tickY = PLOT.bottom + 16;
  return [
    { x: PLOT.left, y: tickY, label: tick(0), anchor: 'start' },
    { x: round1(PLOT.left + (mid + 0.5) * slotW), y: tickY, label: tick(mid), anchor: 'middle' },
    { x: PLOT.right, y: tickY, label: tick(sb.n - 1), anchor: 'end' },
  ];
}

function markerLayers(markers) {
  const items = markers && Array.isArray(markers.items) ? markers.items : [];
  return {
    spans: items.map(m => ({ x: m.x, width: m.width, level: m.level })),
    lane: items.map(m => ({ x: m.x, width: m.width, level: m.level, y: LANE.y, h: LANE.h, title: m.title, href: m.href })),
  };
}

// slotHTTPMetrics aggregates bucket-level HTTP timing and byte averages onto
// sb's slots, weighted by bucket total across buckets that carry each metric.
function slotHTTPMetrics(buckets, sb) {
  const acc = Array.from({ length: sb.n }, () => ({
    dnsSum: 0, dnsN: 0,
    connectSum: 0, connectN: 0,
    tlsSum: 0, tlsN: 0,
    waitSum: 0, waitN: 0,
    downloadSum: 0, downloadN: 0,
    bytesSum: 0, bytesN: 0,
  }));
  for (const b of Array.isArray(buckets) ? buckets : []) {
    if (!b || typeof b !== 'object') continue;
    const t = typeof b.t === 'string' ? Date.parse(b.t) : Number.NaN;
    if (Number.isNaN(t)) continue;
    const i = Math.floor((t - sb.first) / sb.step);
    if (i < 0 || i >= sb.n) continue;
    const w = Number.isInteger(b.total) && b.total > 0 ? b.total : 1;
    const a = acc[i];
    for (const p of PHASES) {
      const v = numOf(b[p.key]);
      if (v !== null) {
        a[`${p.slotKey}Sum`] += v * w;
        a[`${p.slotKey}N`] += w;
      }
    }
    const sz = numOf(b.avg_bytes);
    if (sz !== null) {
      a.bytesSum += sz * w;
      a.bytesN += w;
    }
  }
  return acc.map(a => {
    const hasPhase = PHASES.some(p => a[`${p.slotKey}N`] > 0);
    const hasSize = a.bytesN > 0;
    if (!hasPhase && !hasSize) return null;
    const row = {
      hasPhase,
      bytes: hasSize ? a.bytesSum / a.bytesN : null,
    };
    for (const p of PHASES) {
      const n = a[`${p.slotKey}N`];
      row[p.slotKey] = n > 0 ? a[`${p.slotKey}Sum`] / n : 0;
    }
    return row;
  });
}

function buildPhaseChart({ sb, slotted, markers, checkName, range }) {
  let maxTotal = 0;
  let any = false;
  for (const s of slotted) {
    if (!s || !s.hasPhase) continue;
    any = true;
    const sum = s.dns + s.connect + s.tls + s.wait + s.download;
    if (sum > maxTotal) maxTotal = sum;
  }
  if (!any) return null;

  const slotW = (PLOT.right - PLOT.left) / sb.n;
  const barW = round1(Math.max(1, slotW - (slotW >= 3 ? 1 : 0)));
  const top = niceCeil(Math.max(maxTotal, 1));
  const plotH = PLOT.bottom - PLOT.top;

  const bars = [];
  const slots = [];
  slotted.forEach((s, i) => {
    if (!s || !s.hasPhase) return;
    const x = round1(PLOT.left + i * slotW);
    const sum = s.dns + s.connect + s.tls + s.wait + s.download;
    let curY = PLOT.bottom;
    for (const p of PHASES) {
      const v = s[p.slotKey];
      if (!(v > 0)) continue;
      const h = (v / top) * plotH;
      const nextY = Math.max(PLOT.top, curY - h);
      const ry = round1(nextY);
      const rh = round1(Math.max(0, round1(curY) - ry));
      if (rh > 0) bars.push({ x, y: ry, width: barW, height: rh, cls: p.cls });
      curY = nextY;
    }
    const detail = PHASES.map(p => `${p.label} ${fmtMs(s[p.slotKey])}`).join(' · ');
    slots.push({
      x,
      width: round1(slotW),
      title: `${slotLabel(sb, i)} · total ${fmtMs(sum)} (${detail})`,
    });
  });

  const yTicks = [0, top / 2, top].map(v => ({
    x: PLOT.left - 4,
    y: round1(PLOT.bottom - (v / top) * plotH),
    label: fmtMs(v),
    anchor: 'end',
  }));
  const { spans, lane } = markerLayers(markers);
  return {
    width: W,
    height: H,
    plot: PLOT,
    bars,
    slots,
    spans,
    lane,
    yTicks,
    xTicks: xTicksFor(sb, slotW),
    phases: PHASES.map(p => ({ cls: p.cls, label: p.label })),
    title: `HTTP phase timings of ${checkName}, last ${range}`,
    unitNote: `Stacked average per ${sb.hourly ? 'hour' : 'day'}`,
  };
}

function buildSizeChart({ sb, slotted, markers, checkName, range }) {
  const sizes = slotted.map(s => (s && s.bytes !== null ? s.bytes : null));
  let maxBytes = 0;
  let any = false;
  for (const sz of sizes) {
    if (sz === null) continue;
    any = true;
    if (sz > maxBytes) maxBytes = sz;
  }
  if (!any) return null;

  const slotW = (PLOT.right - PLOT.left) / sb.n;
  const xc = i => round1(PLOT.left + (i + 0.5) * slotW);
  const top = niceBytesCeil(maxBytes);
  const plotH = PLOT.bottom - PLOT.top;
  const y = v => round1(PLOT.bottom - (Math.min(v, top) / top) * plotH);

  const paths = [];
  const dots = [];
  for (const run of runs(sizes)) {
    if (run.length === 1) {
      const i = run[0];
      dots.push({ x: xc(i), y: y(sizes[i]) });
      continue;
    }
    paths.push(run.map((i, k) => `${k ? 'L' : 'M'} ${xc(i)} ${y(sizes[i])}`).join(' '));
  }

  const slots = [];
  sizes.forEach((sz, i) => {
    if (sz === null) return;
    slots.push({
      x: round1(PLOT.left + i * slotW),
      width: round1(slotW),
      title: `${slotLabel(sb, i)} · avg ${view.bytes(Math.round(sz))}`,
    });
  });

  const yTicks = [0, top / 2, top].map(v => ({
    x: PLOT.left - 4,
    y: y(v),
    label: view.bytes(Math.round(v)),
    anchor: 'end',
  }));
  const { spans, lane } = markerLayers(markers);
  return {
    width: W,
    height: H,
    plot: PLOT,
    paths,
    dots,
    slots,
    spans,
    lane,
    yTicks,
    xTicks: xTicksFor(sb, slotW),
    title: `Download size of ${checkName}, last ${range}`,
    legend: `Line: average download size per ${sb.hourly ? 'hour' : 'day'}`,
  };
}

// httpTimingCharts returns { phases, size } for the History tab when buckets
// contain HTTP phase timings or download sizes, else null.
function httpTimingCharts({ sb, buckets, markers, checkName, range }) {
  const slotted = slotHTTPMetrics(buckets, sb);
  const phases = buildPhaseChart({ sb, slotted, markers, checkName, range });
  const size = buildSizeChart({ sb, slotted, markers, checkName, range });
  if (!phases && !size) return null;
  return { phases, size };
}

module.exports = { httpTimingCharts, niceBytesCeil };
