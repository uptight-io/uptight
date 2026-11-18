'use strict';

// Unit tests of src/history.js and src/latency.js: slotting, the status bar
// model, the summary line, the results window, incident markers and the
// response-time chart.

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  GEOM, LATENCY_TYPES, slotBuckets, fmtMs, slotLabel, statusBar, summaryLine, resultWindow, incidentMarkers,
} = require('../src/history');
const { latencyChart, niceCeil } = require('../src/latency');
const { diskUsage } = require('../src/diskusage');

const HOUR = 3600000;
const DAY = 24 * HOUR;
const NOW = Date.UTC(2026, 10, 10, 14, 30);
const iso = ms => new Date(ms).toISOString();

function b(t, o = {}) {
  return { t: iso(t), total: 1, up: 1, warning: 0, down: 0, avg_ms: 100, min_ms: 100, max_ms: 100, ...o };
}

function bar(buckets, o = {}) {
  const range = o.range || '24h';
  return statusBar({
    sb: slotBuckets(buckets, range, NOW),
    latency: true,
    monitoredSince: undefined,
    retiredAt: null,
    rawSince: undefined,
    checkHref: '/checks/web1%3Ahttp',
    filterable: true,
    ...o,
  });
}

test('history geometry matches the disk usage chart', () => {
  const d = diskUsage({ buckets: [], range: '24h', nowMs: NOW });
  assert.equal(GEOM.width, d.width);
  assert.equal(GEOM.left, d.plot.left);
  assert.equal(GEOM.right, d.plot.right);
  assert.deepEqual(LATENCY_TYPES, ['http', 'http-flow', 'tcp', 'ping', 'dns', 'cert', 'agent-http', 'agent-tcp']);
});

test('slotBuckets aligns with the API range', () => {
  let sb = slotBuckets([], '24h', NOW);
  assert.equal(sb.first, Date.UTC(2026, 10, 9, 15));
  assert.equal(sb.n, 24);
  assert.equal(sb.hourly, true);
  assert.equal(sb.slots.length, 24);
  sb = slotBuckets([], '7d', NOW);
  assert.equal(sb.first, Date.UTC(2026, 10, 3, 15));
  assert.equal(sb.n, 168);
  sb = slotBuckets([], '30d', NOW);
  assert.equal(sb.first, Date.UTC(2026, 9, 12));
  assert.equal(sb.n, 30);
  assert.equal(sb.hourly, false);
  sb = slotBuckets([], '90d', NOW);
  assert.equal(sb.first, Date.UTC(2026, 7, 13));
  assert.equal(sb.n, 90);

  const h = Date.UTC(2026, 10, 10, 14);
  sb = slotBuckets([
    b(h, { total: 1, up: 1, avg_ms: 100, min_ms: 90, max_ms: 110 }),
    b(h + 60000, { total: 3, up: 2, down: 1, avg_ms: 200, min_ms: 50, max_ms: 900 }),
    b(h - HOUR, { total: 0, up: 0, avg_ms: null, min_ms: null, max_ms: null }),
    b(h - 2 * HOUR, { total: 4, up: '5', warning: -1, down: 1.5 }),
    { t: 'nope', total: 9, up: 9 },
    b(h - 30 * HOUR),
    b(h + HOUR),
  ], '24h', NOW);
  assert.deepEqual(sb.slots[23], { total: 4, up: 3, warning: 0, down: 1, unknown: 0, avgMs: 175, minMs: 50, maxMs: 900 });
  assert.equal(sb.slots[22], null);
  assert.deepEqual(sb.slots[21], { total: 4, up: 0, warning: 0, down: 0, unknown: 4, avgMs: 100, minMs: 100, maxMs: 100 });
  assert.equal(sb.slots.filter(s => s !== null).length, 2);

  sb = slotBuckets([b(h, { avg_ms: -1, min_ms: 'x', max_ms: NaN })], '24h', NOW);
  assert.equal(sb.slots[23].avgMs, null);
  assert.equal(sb.slots[23].minMs, null);
  assert.equal(sb.slots[23].maxMs, null);
});

test('fmtMs formats ms and seconds', () => {
  const cases = [[0, '0 ms'], [640, '640 ms'], [999.6, '1000 ms'], [1200, '1.2 s'], [2000, '2 s'], [17240, '17.2 s'], [125000, '125 s']];
  for (const [ms, want] of cases) assert.equal(fmtMs(ms), want, String(ms));
  for (const bad of [-1, NaN, 'x', null, undefined, Infinity]) assert.equal(fmtMs(bad), '', String(bad));
});

test('slotLabel names the weekday and window', () => {
  const day = slotBuckets([], '24h', NOW);
  assert.equal(slotLabel(day, 23), 'Tue 2026-11-10 14:00–15:00 UTC');
  const i = (Date.UTC(2026, 10, 9, 23) - day.first) / HOUR;
  assert.equal(slotLabel(day, i), 'Mon 2026-11-09 23:00–00:00 UTC');
  const month = slotBuckets([], '30d', NOW);
  assert.equal(slotLabel(month, 29), 'Tue 2026-11-10 UTC');
});

test('statusBar colours, titles and states', () => {
  const h = Date.UTC(2026, 10, 10, 14);
  let m = bar([b(h, { total: 60, up: 58, warning: 2, down: 0, avg_ms: 1200, max_ms: 17200 })]);
  assert.equal(m.width, 720);
  assert.equal(m.height, 54);
  assert.equal(m.laneY, 0);
  assert.equal(m.laneH, 6);
  assert.equal(m.filterable, true);
  assert.equal(m.cells.length, 24);
  const last = m.cells[23];
  assert.equal(last.state, 'w');
  assert.equal(last.title, 'Tue 2026-11-10 14:00–15:00 UTC · 58 up · 2 degraded · 0 down · avg 1.2 s · max 17.2 s');
  assert.equal(last.y, 9);
  assert.equal(last.height, 24);
  assert.equal(m.cells[0].x, 40);
  assert.equal(m.cells[0].width, 27);
  assert.equal(last.x, 684);
  assert.equal(m.xTicks.length, 3);
  assert.deepEqual(m.xTicks.map(t => [t.anchor, t.y]), [['start', 50], ['middle', 50], ['end', 50]]);
  assert.equal(m.xTicks[0].label, '11-09 15:00');
  assert.equal(m.xTicks[2].label, '11-10 14:00');

  m = bar([b(h, { total: 3, up: 1, warning: 1, down: 1 })]);
  assert.equal(m.cells[23].state, 'd');
  m = bar([b(h, { total: 3, up: 3 })]);
  assert.equal(m.cells[23].state, 'o');

  m = bar([b(h, { total: 5, up: 3, warning: 0, down: 0 })]);
  assert.equal(m.cells[23].state, 'o');
  assert.ok(m.cells[23].title.includes(' · 3 up · 0 degraded · 0 down · 2 unknown'), m.cells[23].title);

  m = bar([b(h, { total: 4, up: 0, warning: 0, down: 0, avg_ms: 50, max_ms: 80 })]);
  assert.equal(m.cells[23].state, 'u');
  assert.equal(m.cells[23].title, 'Tue 2026-11-10 14:00–15:00 UTC · 0 up · 0 degraded · 0 down · 4 unknown · avg 50 ms · max 80 ms');
  m = bar([b(h, { total: 4, up: 0, warning: 0, down: 0, avg_ms: null, max_ms: null })]);
  assert.equal(m.cells[23].title, 'Tue 2026-11-10 14:00–15:00 UTC · 0 up · 0 degraded · 0 down · 4 unknown');

  m = bar([], { monitoredSince: iso(Date.UTC(2026, 10, 1)), filterable: false });
  assert.equal(m.cells[22].state, 'u');
  assert.equal(m.cells[22].title, 'Tue 2026-11-10 13:00–14:00 UTC · no data');

  m = bar([], { monitoredSince: iso(Date.UTC(2026, 10, 10, 3)) });
  const i3 = (Date.UTC(2026, 10, 10, 3) - Date.UTC(2026, 10, 9, 15)) / HOUR;
  assert.equal(m.cells[i3 - 1].state, 'n');
  assert.equal(m.cells[i3 - 1].title, 'Tue 2026-11-10 02:00–03:00 UTC · not monitored yet');
  assert.equal(m.cells[0].state, 'n');
  assert.equal(m.cells[i3].state, 'u');

  m = bar([], { retiredAt: iso(Date.UTC(2026, 10, 10, 12)) });
  assert.equal(m.cells[21].state, 'n');
  assert.equal(m.cells[21].title, 'Tue 2026-11-10 12:00–13:00 UTC · not monitored (retired)');
  assert.equal(m.cells[20].state, 'u');

  m = bar([b(h, { total: 60, up: 58, warning: 2, down: 0, avg_ms: 1200, max_ms: 17200 })], { latency: false });
  assert.equal(m.cells[23].title, 'Tue 2026-11-10 14:00–15:00 UTC · 58 up · 2 degraded · 0 down');
});

test('statusBar links a cell to its window', () => {
  const h = Date.UTC(2026, 10, 10, 14);
  let m = bar([b(h)], { rawSince: iso(NOW - 30 * DAY), monitoredSince: iso(Date.UTC(2026, 10, 10, 3)) });
  assert.equal(m.cells[23].href, '/checks/web1%3Ahttp?range=24h&from=2026-11-10T14%3A00%3A00.000Z&to=2026-11-10T15%3A00%3A00.000Z');
  assert.equal(m.cells[22].state, 'u');
  assert.equal(m.cells[22].href, '/checks/web1%3Ahttp?range=24h&from=2026-11-10T13%3A00%3A00.000Z&to=2026-11-10T14%3A00%3A00.000Z');
  assert.equal(m.cells[22].title, 'Tue 2026-11-10 13:00–14:00 UTC · no data · view raw results');
  assert.equal(m.cells[0].state, 'n');
  assert.equal(m.cells[0].href, null);

  const today = Date.UTC(2026, 10, 10);
  const rawSince = NOW - 30 * DAY;
  m = bar([b(today), b(today - 40 * DAY), b(today - 20 * DAY)], { range: '90d', rawSince: iso(rawSince) });
  assert.equal(m.cells.length, 90);
  const sb = slotBuckets([], '90d', NOW);
  m.cells.forEach((c, i) => {
    const end = sb.first + (i + 1) * DAY;
    if (end <= rawSince) assert.equal(c.href, null, `cell ${i}`);
    else assert.ok(c.href && c.href.startsWith('/checks/web1%3Ahttp?range=90d&from='), `cell ${i}`);
  });
  const old = m.cells[89 - 40];
  assert.equal(old.state, 'o');
  assert.equal(old.href, null);
  assert.ok(old.title.endsWith(' · results expired'), old.title);
  assert.ok(!m.cells[89 - 20].title.includes('expired'));
  assert.ok(!m.cells[0].title.includes('view raw results'), m.cells[0].title);

  m = bar([b(today), b(today - 40 * DAY)], { range: '90d' });
  assert.ok(m.cells.every(c => typeof c.href === 'string'), 'without rawSince every monitored cell links');

  m = bar([b(h)], { filterable: false });
  assert.equal(m.filterable, false);
  assert.ok(m.cells.every(c => c.href === null));
  assert.ok(m.cells.every(c => !c.title.includes('view raw results')));
});

function slotsOf(buckets, range = '24h') {
  return slotBuckets(buckets, range, NOW);
}

test('summaryLine formats shares honestly', () => {
  const h = Date.UTC(2026, 10, 10, 14);
  const s = (buckets, o = {}) => summaryLine({ sb: slotsOf(buckets), latency: true, p95Ms: null, incidentsOpened: 0, ...o });
  assert.equal(s([b(h, { total: 2, up: 2, avg_ms: 200, max_ms: 300 })]), '100% up · avg 200 ms · max 300 ms');
  assert.equal(s([b(h, { total: 10000, up: 9996, down: 4, avg_ms: 10, max_ms: 20 })]), '>99.9% up · <0.1% down · avg 10 ms · max 20 ms');
  assert.equal(
    s([
      b(h, { total: 500, up: 494, warning: 5, down: 1, avg_ms: 680, max_ms: 17200 }),
      b(h - HOUR, { total: 500, up: 500, avg_ms: 600, max_ms: 900 }),
    ], { p95Ms: 820, incidentsOpened: 2 }),
    '99.4% up · 0.5% degraded · 0.1% down · avg 640 ms · p95 820 ms · max 17.2 s · 2 incidents',
  );
  assert.equal(s([b(h, { total: 2, up: 2, avg_ms: 200, max_ms: 300 })], { incidentsOpened: 1 }), '100% up · avg 200 ms · max 300 ms · 1 incident');
  for (const p95Ms of [null, '5', -1, 1.5]) {
    assert.ok(!s([b(h)], { p95Ms }).includes('p95'), String(p95Ms));
  }
  assert.equal(s([b(h, { total: 10, up: 0, down: 10, avg_ms: null, max_ms: null })]), '0% up · 100% down');
  assert.equal(s([b(h, { total: 10, up: 7, warning: 0, down: 0, avg_ms: null, max_ms: null })]), '70.0% up · 30.0% unknown');
  assert.equal(s([]), 'No data');
  assert.equal(s([], { incidentsOpened: 1 }), 'No data · 1 incident');
  assert.equal(s([], { incidentsOpened: 3 }), 'No data · 3 incidents');
  assert.equal(s([], { incidentsOpened: '3' }), 'No data');
});

test('summaryLine omits latency for non-latency checks', () => {
  const h = Date.UTC(2026, 10, 10, 14);
  const line = summaryLine({ sb: slotsOf([b(h, { avg_ms: 0, min_ms: 0, max_ms: 0 })]), latency: false, p95Ms: 5, incidentsOpened: 0 });
  assert.equal(line, '100% up');
  assert.ok(!/avg|ms|p95/.test(line));
});

test('resultWindow validates and labels', () => {
  let w = resultWindow('2026-11-10T14:00:00Z', '2026-11-10T15:00:00Z');
  assert.deepEqual(w, {
    from: '2026-11-10T14:00:00.000Z', to: '2026-11-10T15:00:00.000Z',
    fromMs: Date.UTC(2026, 10, 10, 14), toMs: Date.UTC(2026, 10, 10, 15),
    label: '2026-11-10 14:00–15:00 UTC',
  });
  assert.equal(resultWindow('2026-11-10T23:00:00Z', '2026-11-11T00:00:00Z').label, '2026-11-10 23:00–00:00 UTC');
  assert.equal(resultWindow('2026-11-10T00:00:00Z', '2026-11-11T00:00:00Z').label, '2026-11-10 (UTC day)');
  assert.equal(resultWindow('2026-11-10T14:10:00Z', '2026-11-10T14:20:00Z').label, '2026-11-10 14:10:00 UTC – 2026-11-10 14:20:00 UTC');
  for (const [f, t] of [
    ['2026-11-10T15:00:00Z', '2026-11-10T14:00:00Z'],
    ['2026-11-10T14:00:00Z', '2026-11-10T14:00:00Z'],
    ['x', '2026-11-10T14:00:00Z'],
    [undefined, undefined],
    ['2026-11-10T14:00:00Z', undefined],
    [undefined, '2026-11-10T14:00:00Z'],
    ['2026-11-10 14:00', '2026-11-10T15:00:00Z'],
    ['2026-11-10T14:00:00Z', '2026-11-10 15:00'],
    ['2026-13-10T14:00:00Z', '2026-11-10T15:00:00Z'],
  ]) {
    assert.equal(resultWindow(f, t), null, `${f} ${t}`);
  }
  w = resultWindow('2026-11-10T14:00Z', '2026-11-10T15:00Z');
  assert.equal(w.from, '2026-11-10T14:00:00.000Z');
  w = resultWindow('2026-11-10T15:00:00+01:00', '2026-11-10T16:00:00+01:00');
  assert.equal(w.from, '2026-11-10T14:00:00.000Z');
  assert.equal(w.label, '2026-11-10 14:00–15:00 UTC');
  w = resultWindow('2026-11-10T14:00:00.123456789Z', '2026-11-10T15:00:00Z');
  assert.equal(w.from, '2026-11-10T14:00:00.123Z');
});

test('niceCeil steps 1 2 2.5 5', () => {
  const cases = [[0.3, 0.5], [7, 10], [180, 200], [240, 250], [1200, 2000], [1, 1], [10, 10], [2500, 2500], [2501, 5000], [0, 1], [-5, 1]];
  for (const [v, want] of cases) assert.equal(niceCeil(v), want, String(v));
});

const NO_MARKERS = { items: [], more: null };

function chart(buckets, o = {}) {
  return latencyChart({ sb: slotsOf(buckets, o.range || '24h'), markers: NO_MARKERS, checkName: 'web1:http', range: o.range || '24h', ...o });
}

test('latencyChart draws avg, band and gaps', () => {
  const h = hr => Date.UTC(2026, 10, 10, hr);
  const m = chart([
    b(h(10), { avg_ms: 100, min_ms: 50, max_ms: 150 }),
    b(h(11), { avg_ms: 120, min_ms: 60, max_ms: 200 }),
    b(h(12), { avg_ms: 90, min_ms: 40, max_ms: 180 }),
    b(h(14), { avg_ms: 300, min_ms: 200, max_ms: 380 }),
  ]);
  assert.equal(m.empty, false);
  assert.equal(m.width, 720);
  assert.equal(m.height, 160);
  assert.deepEqual(m.plot, { left: 40, right: 712, top: 8, bottom: 136 });
  assert.equal(m.bands.length, 1);
  assert.equal(m.avgPaths.length, 1);
  assert.equal((m.avgPaths[0].match(/M/g) || []).length, 1);
  assert.equal((m.avgPaths[0].match(/L/g) || []).length, 2);
  assert.equal((m.bands[0].match(/M/g) || []).length, 1);
  assert.equal((m.bands[0].match(/L/g) || []).length, 5);
  assert.ok(m.bands[0].endsWith('Z'), m.bands[0]);
  for (const d of [...m.bands, ...m.avgPaths]) assert.match(d, /^[MLZ0-9. -]+$/);
  assert.equal(m.dots.length, 1);
  assert.equal(m.whiskers.length, 1);
  assert.equal(m.dots[0].x, m.whiskers[0].x);
  assert.equal(m.dots[0].x, 698);
  assert.ok(m.whiskers[0].y1 > m.whiskers[0].y2, 'min below max');
  assert.equal(m.slots.length, 4);
  assert.ok(m.slots[3].title.startsWith('Tue 2026-11-10 14:00–15:00 UTC · 1 up · 0 degraded · 0 down · avg 300 ms · max 380 ms'), m.slots[3].title);
  assert.equal(m.top, 500);
  assert.equal(m.clipped, false);
  assert.equal(m.clips.length, 0);
  assert.deepEqual(m.yTicks.map(t => t.label), ['0 ms', fmtMs(m.top / 2), fmtMs(m.top)]);
  assert.equal(m.yTicks[0].y, 136);
  assert.equal(m.yTicks[2].y, 8);
  assert.ok(m.yTicks.every(t => t.x === 36 && t.anchor === 'end'));
  assert.ok(m.xTicks.every(t => t.y === 152));
  for (const t of [...m.yTicks, ...m.xTicks]) {
    assert.ok(t.x >= 0 && t.x <= 720 && t.y >= 0 && t.y <= 160, JSON.stringify(t));
  }
  assert.equal(m.title, 'Response time of web1:http, last 24h');
  assert.equal(m.legend, 'Line: average per hour · band: min to max');
  assert.equal(chart([b(Date.UTC(2026, 10, 10))], { range: '30d' }).legend, 'Line: average per day · band: min to max');
});

test('latencyChart clips an outlier', () => {
  const h = hr => Date.UTC(2026, 10, 10, hr);
  const buckets = [8, 9, 10, 11, 12, 13, 14].map(hr => b(h(hr), { avg_ms: 200, min_ms: 100, max_ms: 300 }));
  buckets[3] = b(h(11), { avg_ms: 200, min_ms: 100, max_ms: 17200 });
  const m = chart(buckets);
  assert.equal(m.top, 1000);
  assert.equal(m.clipped, true);
  assert.equal(m.clips.length, 1);
  assert.match(m.clips[0].d, /^M [0-9.]+ 12 L [0-9.]+ 8 L [0-9.]+ 12 Z$/);
  assert.ok(m.legend.endsWith('max band clipped at 1 s; hover shows the true max'), m.legend);
  const slot = m.slots.find(s => s.title.includes('11:00–12:00'));
  assert.ok(slot.title.includes('max 17.2 s'), slot.title);
  // The band never leaves the plot.
  for (const n of m.bands[0].match(/[0-9.]+/g).map(Number).filter((_, i) => i % 2 === 1)) assert.ok(n >= 8 && n <= 136, String(n));
});

test('latencyChart empty', () => {
  const h = Date.UTC(2026, 10, 10, 14);
  assert.equal(chart([]).empty, true);
  assert.equal(chart([b(h, { avg_ms: null, min_ms: null, max_ms: null })]).empty, true);
});

function mk(o = {}) {
  return { id: 12, level: 'down', peak_level: 'down', opened_at: '2026-11-10T14:03:00Z', resolved_at: '2026-11-10T14:41:00Z', acked_by: '', ...o };
}

function markers(incidents, o = {}) {
  return incidentMarkers({ incidents, overlapping: undefined, sb: slotsOf([], o.range || '24h'), nowMs: NOW, checkName: 'web1:http', ...o });
}

test('incidentMarkers clips, merges and caps', () => {
  // Opened before the range: starts at the left edge.
  let m = markers([mk({ opened_at: '2026-11-09T12:00:00Z', resolved_at: '2026-11-09T16:00:00Z' })]);
  assert.equal(m.items.length, 1);
  assert.equal(m.items[0].x, 40);
  assert.equal(m.items[0].width, 28);
  assert.equal(m.more, null);

  // Open: runs to now.
  m = markers([mk({ id: 13, opened_at: '2026-11-10T13:00:00Z', resolved_at: null })]);
  assert.equal(m.items[0].x, 656);
  assert.equal(m.items[0].x + m.items[0].width, 698);

  // Resolved before the range: not drawn.
  assert.equal(markers([mk({ opened_at: '2026-11-08T12:00:00Z', resolved_at: '2026-11-08T13:00:00Z' })]).items.length, 0);

  // Near the right edge: at least 3 wide, shifted left inside the plot.
  m = markers([mk({ opened_at: '2026-11-10T14:59:00Z', resolved_at: '2026-11-10T14:59:30Z' })]);
  assert.equal(m.items[0].x, 709);
  assert.equal(m.items[0].width, 3);

  // One minute apart: merged into a cluster linking to the list.
  m = markers([
    mk({ id: 20, level: 'warning', peak_level: 'warning', opened_at: '2026-11-10T10:01:00Z', resolved_at: '2026-11-10T10:01:30Z' }),
    mk({ id: 19, opened_at: '2026-11-10T10:00:00Z', resolved_at: '2026-11-10T10:00:30Z' }),
  ]);
  assert.equal(m.items.length, 1);
  assert.deepEqual(m.items[0].ids, [19, 20]);
  assert.equal(m.items[0].level, 'down');
  assert.equal(m.items[0].title, '2 incidents · #19 down, #20 degraded');
  assert.equal(m.items[0].href, '/incidents?state=all&check=web1%3Ahttp');
  assert.equal(m.more, null);

  // A cluster names at most 10 ids.
  const many = Array.from({ length: 12 }, (_, i) => mk({ id: 100 + i, opened_at: iso(Date.UTC(2026, 10, 10, 9) + i * 60000), resolved_at: iso(Date.UTC(2026, 10, 10, 9) + i * 60000 + 30000) }));
  m = markers(many);
  assert.equal(m.items.length, 1);
  assert.ok(m.items[0].title.startsWith('12 incidents · #100 down, #101 down,'), m.items[0].title);
  assert.ok(m.items[0].title.endsWith('#109 down, …'), m.items[0].title);

  // Fifty over 7d: at most 24 items, the most recent, and +N counts the rest.
  const sb7 = slotsOf([], '7d');
  const fifty = Array.from({ length: 50 }, (_, i) => mk({ id: i + 1, opened_at: iso(sb7.first + i * 3 * HOUR), resolved_at: iso(sb7.first + (i * 3 + 1) * HOUR) }));
  m = markers(fifty, { range: '7d', overlapping: 57 });
  assert.ok(m.items.length <= 24, String(m.items.length));
  const represented = m.items.reduce((n, it) => n + it.ids.length, 0);
  assert.equal(m.more.n, 57 - represented);
  assert.equal(m.more.text, `+${57 - represented} more incidents`);
  assert.equal(m.more.href, '/incidents?state=all&check=web1%3Ahttp');
  assert.ok(m.items.some(it => it.ids.includes(50)), 'the most recent is kept');
  assert.ok(!m.items.some(it => it.ids.includes(1)), 'the oldest is dropped');
  // Without a usable overlapping count, the valid incidents are counted.
  m = markers(fifty, { range: '7d', overlapping: '57' });
  assert.equal(m.more.n, 50 - m.items.reduce((n, it) => n + it.ids.length, 0));

  // Unsafe ids and unparsable opened_at are dropped.
  m = markers([mk({ id: '7' }), mk({ id: 1.5 }), mk({ id: -1 }), mk({ id: 0 }), mk({ id: 2 ** 60 }), mk({ opened_at: 'x' }), null, 'x']);
  assert.deepEqual(m, { items: [], more: null });
});

test('incidentMarkers titles', () => {
  let m = markers([mk({ acked_by: 'alice' })]);
  assert.equal(m.items[0].title, 'Incident #12 · down · 2026-11-10 14:03–14:41 UTC · acked by alice');
  assert.equal(m.items[0].href, '/incidents/12');
  assert.deepEqual(m.items[0].ids, [12]);
  assert.equal(m.items[0].level, 'down');

  m = markers([mk({ id: 13, level: 'warning', peak_level: 'warning', opened_at: '2026-11-10T14:20:00Z', resolved_at: null })]);
  assert.equal(m.items[0].title, 'Incident #13 · degraded · since 2026-11-10 14:20 UTC (open)');
  assert.equal(m.items[0].level, 'warning');

  m = markers([mk({ opened_at: '2026-11-09T23:50:00Z', resolved_at: '2026-11-10T00:20:00Z' })]);
  assert.equal(m.items[0].title, 'Incident #12 · down · 2026-11-09 23:50 – 2026-11-10 00:20 UTC');

  // De-escalated: drawn and named at the peak.
  m = markers([mk({ level: 'warning', peak_level: 'down' })]);
  assert.equal(m.items[0].level, 'down');
  assert.ok(m.items[0].title.startsWith('Incident #12 · down (now degraded) · '), m.items[0].title);
  // Older central (no peak_level), or an invalid one: the level decides.
  for (const peak of [undefined, 'bogus', null]) {
    m = markers([mk({ level: 'warning', peak_level: peak })]);
    assert.equal(m.items[0].level, 'warning', String(peak));
    assert.ok(m.items[0].title.startsWith('Incident #12 · degraded · '), m.items[0].title);
  }
  // An unknown level reads as degraded; acked_by that is not a string is ignored.
  m = markers([mk({ level: 'up', peak_level: undefined, acked_by: 5 })]);
  assert.equal(m.items[0].level, 'warning');
  assert.ok(!m.items[0].title.includes('acked'), m.items[0].title);
});

test('latencyChart draws incident spans and the lane', () => {
  const h = Date.UTC(2026, 10, 10, 14);
  const mks = markers([mk({ acked_by: 'alice' })]);
  const m = latencyChart({ sb: slotsOf([b(h)]), markers: mks, checkName: 'web1:http', range: '24h' });
  assert.deepEqual(m.spans, [{ x: mks.items[0].x, width: mks.items[0].width, level: 'down' }]);
  assert.equal(m.lane.length, 1);
  assert.equal(m.lane[0].y, 1);
  assert.equal(m.lane[0].h, 5);
  assert.equal(m.lane[0].title, mks.items[0].title);
  assert.equal(m.lane[0].href, '/incidents/12');
});

test('history wording follows downWord', () => {
  const { slotTitle } = require('../src/history');
  const sb = slotsOf([]);
  const s = { up: 1, warning: 0, down: 2, unknown: 0, total: 3, avgMs: null, maxMs: null };
  const crit = slotTitle(sb, 0, s, false, 'critical');
  assert.ok(crit.includes('· 2 critical'), crit);
  assert.ok(!crit.includes('down'), crit);
  assert.ok(slotTitle(sb, 0, s, false).includes('· 2 down'));

  const h = Date.UTC(2026, 10, 10, 14);
  const m = bar([b(h, { total: 3, up: 1, warning: 0, down: 2 })], { downWord: 'critical' });
  assert.equal(m.downWord, 'critical');
  assert.equal(m.cells[23].state, 'd');
  assert.ok(m.cells[23].title.includes('· 2 critical'), m.cells[23].title);
  assert.equal(bar([]).downWord, 'down');

  const line = summaryLine({ sb: slotsOf([b(h, { total: 3, up: 1, down: 2 })]), latency: false, downWord: 'critical' });
  assert.ok(line.includes('% critical'), line);
  assert.ok(!line.includes('down'), line);

  let mm = markers([mk({ id: 7, level: 'warning', peak_level: 'down' })], { downWord: 'critical' });
  assert.ok(mm.items[0].title.startsWith('Incident #7 · critical (now degraded) · '), mm.items[0].title);
  mm = markers([
    mk({ id: 7, opened_at: '2026-11-10T14:03:00Z', resolved_at: '2026-11-10T14:10:00Z' }),
    mk({ id: 8, level: 'warning', peak_level: 'warning', opened_at: '2026-11-10T14:11:00Z', resolved_at: '2026-11-10T14:20:00Z' }),
  ], { downWord: 'critical' });
  assert.equal(mm.items.length, 1);
  assert.ok(mm.items[0].title.includes('#7 critical'), mm.items[0].title);
  assert.ok(mm.items[0].title.includes('#8 degraded'), mm.items[0].title);
});
