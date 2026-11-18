'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { diskUsage, pctOf, USAGE_LABELS } = require('../src/diskusage');

const NOW = Date.UTC(2026, 10, 10, 14, 30);
const H = 3600000;
const DAY = 24 * H;

// at is the ISO time of 2026-11-10 hh:00 UTC.
function at(hh) {
  return new Date(Date.UTC(2026, 10, 10, hh)).toISOString();
}

function bucket(t, o = {}) {
  return { t, total: 1, up: 1, warning: 0, down: 0, avg_ms: 1, min_ms: 1, max_ms: 1, max_value: null, max_value2: null, ...o };
}

function usage(buckets, o = {}) {
  return diskUsage({ buckets, range: '24h', nowMs: NOW, spec: null, nowPct: null, ...o });
}

test('diskUsage maps buckets to slots and draws one path', () => {
  const buckets = [bucket(at(14), { max_value: 70 }), bucket(at(13), { max_value: 40 }), bucket(at(12), { max_value: 91 })];
  const u = usage(buckets);
  assert.equal(u.empty, false);
  assert.equal(u.width, 720);
  assert.equal(u.height, 160);
  assert.equal(u.usedPaths.length, 1);
  assert.ok(u.usedPaths[0].startsWith('M'), u.usedPaths[0]);
  assert.equal(u.usedPaths[0].split('L').length - 1, 2, u.usedPaths[0]);
  assert.equal(u.slots.length, 3);
  assert.equal(u.slots[2].title, '2026-11-10 14:00 UTC: used 70%');
  assert.equal(u.summary, 'Peak 91% on 2026-11-10 12:00 UTC');
  assert.deepEqual(u.dots, []);

  const now = usage(buckets, { nowPct: 62 });
  assert.ok(now.summary.endsWith('; now 62%'), now.summary);
  assert.equal(now.summary, 'Peak 91% on 2026-11-10 12:00 UTC; now 62%');
});

test('diskUsage ticks fit the viewBox', () => {
  const u = usage([bucket(at(14), { max_value: 70 })]);
  assert.deepEqual(u.xTicks[0], { x: 40, y: 152, label: '11-09 15:00', anchor: 'start' });
  assert.equal(u.xTicks[1].anchor, 'middle');
  assert.equal(u.xTicks[1].label, '11-10 03:00');
  assert.equal(u.xTicks[1].x, 40 + 12.5 * 28);
  assert.deepEqual(u.xTicks[2], { x: 712, y: 152, label: '11-10 14:00', anchor: 'end' });
  assert.deepEqual(u.yTicks, [
    { x: 36, y: 136, label: '0%', anchor: 'end' },
    { x: 36, y: 72, label: '50%', anchor: 'end' },
    { x: 36, y: 8, label: '100%', anchor: 'end' },
  ]);
  for (const t of [...u.xTicks, ...u.yTicks]) {
    assert.ok(t.x >= 0 && t.x <= u.width && t.y >= 0 && t.y <= u.height, JSON.stringify(t));
  }

  const month = usage([], { range: '30d' });
  assert.equal(month.xTicks[2].label, '11-10');
  assert.equal(month.xTicks[0].label, '10-12');
});

test('diskUsage splits runs at gaps and keeps zero', () => {
  const u = usage([
    bucket(at(10), { max_value: 0 }),
    bucket(at(11), { max_value: null }),
    bucket(at(12), { max_value: 5 }),
    bucket(at(13), { max_value: 6 }),
  ]);
  assert.equal(u.empty, false);
  assert.equal(u.usedPaths.length, 1);
  assert.equal(u.usedPaths[0], `M ${40 + 21.5 * 28} ${136 - 6.4} L ${40 + 22.5 * 28} ${Math.round((136 - 7.68) * 10) / 10}`);
  assert.deepEqual(u.dots, [{ x: 586, y: 136, series: 'used' }]);
  assert.equal(u.slots.length, 3);
  assert.ok(!u.slots.some(s => s.title.startsWith('2026-11-10 11:00')), 'no slot for 11:00');
  assert.deepEqual(u.slots[0], { x: 40 + 19 * 28, width: 28, title: '2026-11-10 10:00 UTC: used 0%' });
});

test('diskUsage picks the latest slot on a tie', () => {
  const u = usage([bucket(at(9), { max_value: 91 }), bucket(at(12), { max_value: 91 }), bucket(at(13), { max_value: 50 })]);
  assert.equal(u.summary, 'Peak 91% on 2026-11-10 12:00 UTC');
});

test('diskUsage draws valid thresholds only', () => {
  const b = [bucket(at(14), { max_value: 70 })];
  assert.deepEqual(usage(b, { spec: { warn_pct: 85, crit_pct: 95 } }).lines, [
    { kind: 'warn', y: 27.2, label: 'warn 85%', labelX: 712, labelY: 39.2 },
    { kind: 'crit', y: 14.4, label: 'crit 95%', labelX: 712, labelY: 11.4 },
  ]);
  const clamped = usage(b, { spec: { warn_pct: 2, crit_pct: 100 } }).lines;
  assert.equal(clamped[0].kind, 'warn');
  assert.equal(clamped[0].labelY, 133);
  assert.equal(clamped[1].kind, 'crit');
  assert.equal(clamped[1].labelY, 11);
  assert.deepEqual(usage(b, { spec: { warn_pct: 0, crit_pct: '95' } }).lines, []);
  assert.deepEqual(usage(b, { spec: { warn_pct: 101, crit_pct: 95.5 } }).lines, []);
  assert.deepEqual(usage(b, { spec: null }).lines, []);
  assert.deepEqual(usage(b, { spec: undefined }).lines, []);
});

test('diskUsage ignores bad values', () => {
  const u = usage([
    bucket(at(8), { max_value: '91' }),
    bucket(at(9), { max_value: 150 }),
    bucket(at(10), { max_value: -3 }),
    bucket(at(11), { max_value: 12.5 }),
    bucket(at(12), { max_value: null }),
    bucket(at(13), { max_value: undefined }),
    bucket('not a time', { max_value: 50 }),
    bucket(undefined, { max_value: 50 }),
    null,
    'x',
  ]);
  assert.equal(u.empty, true);
  assert.equal(u.summary, '');
  assert.deepEqual(u.usedPaths, []);
  assert.deepEqual(u.dots, []);
  assert.deepEqual(u.slots, []);
  assert.equal(usage(null).empty, true);
  assert.equal(usage(undefined).empty, true);
  assert.equal(usage({}).empty, true);
  assert.equal(usage([bucket(at(14), { max_value: 50 })], { nowPct: '62' }).summary, 'Peak 50% on 2026-11-10 14:00 UTC');
  assert.equal(usage([bucket(at(14), { max_value: 50 })], { nowPct: 0 }).summary, 'Peak 50% on 2026-11-10 14:00 UTC; now 0%');

  assert.equal(pctOf(100), 100);
  assert.equal(pctOf(0), 0);
  assert.equal(pctOf(101), null);
  assert.equal(pctOf(-1), null);
  assert.equal(pctOf(1.5), null);
  assert.equal(pctOf('50'), null);
  assert.equal(pctOf(null), null);
  assert.equal(pctOf(undefined), null);
});

test('diskUsage inode series', () => {
  const both = usage([
    bucket(at(13), { max_value: 60, max_value2: 19 }),
    bucket(at(14), { max_value: 70, max_value2: 20 }),
  ]);
  assert.equal(both.hasInodes, true);
  assert.equal(both.inodePaths.length, 1);
  assert.ok(both.inodePaths[0].startsWith('M'));
  assert.equal(both.slots[1].title, '2026-11-10 14:00 UTC: used 70%, inodes 20%');

  const none = usage([bucket(at(13), { max_value: 60 }), bucket(at(14), { max_value: 70 })]);
  assert.equal(none.hasInodes, false);
  assert.deepEqual(none.inodePaths, []);

  const only = usage([bucket(at(14), { max_value2: 20 })]);
  assert.equal(only.empty, true);
  assert.equal(only.summary, '');
  assert.equal(only.slots[0].title, '2026-11-10 14:00 UTC: inodes 20%');
  assert.deepEqual(only.dots, [{ x: 712 - 14, y: Math.round((136 - 25.6) * 10) / 10, series: 'inodes' }]);
});

test('diskUsage takes the max of buckets in one slot', () => {
  const u = usage([
    bucket(at(14), { max_value: 40, max_value2: 30 }),
    bucket(new Date(Date.UTC(2026, 10, 10, 14, 15)).toISOString(), { max_value: 70, max_value2: 10 }),
  ]);
  assert.equal(u.slots.length, 1);
  assert.equal(u.slots[0].title, '2026-11-10 14:00 UTC: used 70%, inodes 30%');
});

test('diskUsage daily ranges label days', () => {
  const dayStart = Math.floor(NOW / DAY) * DAY;
  const u = usage([bucket(new Date(dayStart - 2 * DAY).toISOString(), { max_value: 72 })], { range: '30d' });
  assert.equal(u.slots.length, 1);
  assert.equal(u.slots[0].title, '2026-11-08: used 72%');
  assert.equal(u.slots[0].width, 22.4);
  assert.equal(u.summary, 'Peak 72% on 2026-11-08');
  assert.equal(u.xTicks.length, 3);

  const quarter = usage([bucket(new Date(dayStart).toISOString(), { max_value: 1 })], { range: '90d' });
  assert.equal(quarter.slots[0].title, '2026-11-10: used 1%');
  assert.equal(quarter.slots[0].width, 7.5);

  const week = usage([bucket(at(14), { max_value: 1 })], { range: '7d' });
  assert.equal(week.slots[0].width, 4);
  assert.equal(week.xTicks[0].label, '11-03 15:00');

  const unknown = usage([bucket(at(14), { max_value: 1 })], { range: 'bogus' });
  assert.equal(unknown.slots[0].width, 28);
});

test('usageChart host labels', () => {
  const u = diskUsage({
    buckets: [bucket(at(13), { max_value: 93, max_value2: 7 })],
    range: '24h',
    nowMs: NOW,
    spec: { warn_pct: 90, crit_pct: 98 },
    nowPct: 41,
    kind: 'cpu',
  });
  assert.equal(u.heading, 'CPU busy %');
  assert.equal(u.seriesText, 'Peak busy %');
  assert.equal(u.value2Text, 'pressure % (tasks stalled)');
  assert.equal(u.slots.length, 1);
  assert.ok(u.slots[0].title.endsWith('busy 93%, pressure 7%'), u.slots[0].title);
  assert.equal(u.lines.length, 2);
  assert.ok(u.summary.endsWith('; now 41%'), u.summary);
  assert.equal(u.hasInodes, true);

  assert.equal(usage([], { kind: 'memory' }).heading, 'Memory used %');
  assert.equal(usage([], { kind: 'io' }).heading, 'Disk busy %');
  assert.equal(usage([], { kind: 'nope' }).heading, 'Disk usage');
  assert.equal(usage([], { kind: '__proto__' }).heading, 'Disk usage');
  const disk = usage([bucket(at(13), { max_value: 91, max_value2: 12 })]);
  assert.equal(disk.heading, 'Disk usage');
  assert.equal(disk.seriesText, 'Peak used %');
  assert.equal(disk.value2Text, 'inodes used %');
  assert.ok(disk.slots[0].title.endsWith('used 91%, inodes 12%'), disk.slots[0].title);
  assert.deepEqual(Object.keys(USAGE_LABELS), ['disk', 'cpu', 'memory', 'io']);
});
