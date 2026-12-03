'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { forecastOf, forecastCell, checkLines, rowSuffix, soon } = require('../src/forecast');

// trend is one series of a forecast; o overrides fields.
function trend(o = {}) {
  return {
    state: 'filling', method: 'hourly', rate_pct_per_day: 2.9, since: '2026-11-29T13:00:00Z', now_pct: 87,
    critical_pct: 95, critical_in_hours: 66, full_in_hours: 109, critical_in: 'about 3 days', full_in: 'about 5 days', ...o,
  };
}

function fc(o = {}) {
  return {
    state: 'filling', resource: 'space', critical_in_hours: 66, full_in_hours: 109, summary: 'full in about 5 days',
    space: trend(), inodes: null, computed_at: '2026-12-02T12:00:00Z', ...o,
  };
}

test('forecastOf checks the fields', () => {
  assert.equal(forecastOf(null), null);
  assert.equal(forecastOf({ state: 'nope', space: trend() }), null);
  assert.equal(forecastOf({ state: 'filling' }), null, 'no space series');
  const f = forecastOf(fc({ critical_in_hours: -1, space: trend({ full_in_hours: 'x' }) }));
  assert.equal(f.criticalInHours, null);
  assert.equal(f.space.fullInHours, null);
  assert.equal(f.inodes, null);
});

test('the Disks cell: filling soon, filling, not filling, no estimate, none', () => {
  const filling = forecastCell(fc());
  assert.match(filling, /class="uptight-forecast soon"/);
  assert.match(filling, />full in about 5 days</);
  assert.match(filling, /critical in about 3 days/);
  assert.match(filling, /Space: critical \(95%\) in about 3 days, full in about 5 days \(\+2\.9 points a day over the last week\)/);

  const later = forecastCell(fc({ critical_in_hours: 400, space: trend({ critical_in_hours: 400, critical_in: 'about 2 weeks' }) }));
  assert.match(later, /class="uptight-forecast"/);
  assert.equal(soon(forecastOf(fc({ critical_in_hours: 400 }))), false);

  const flat = forecastCell(fc({ state: 'not_filling', reason: 'flat', summary: 'not filling',
    space: trend({ state: 'not_filling', reason: 'flat', rate_pct_per_day: 0, critical_in_hours: null, full_in_hours: null }) }));
  assert.match(flat, /class="help-text nowrap"[^>]*>not filling</);
  assert.match(flat, /Space: not filling \(flat over the last week\)\./);
  const slow = forecastCell(fc({ state: 'not_filling', reason: 'slow', summary: 'not filling soon',
    space: trend({ state: 'not_filling', reason: 'slow', rate_pct_per_day: 0.2 }) }));
  assert.match(slow, /growing \+0\.2 points a day over the last week, more than 90 days from critical/);

  const unknown = forecastCell(fc({ state: 'unknown', reason: 'too_little_history', summary: '',
    space: trend({ state: 'unknown', reason: 'too_little_history' }) }));
  assert.match(unknown, />–</);
  assert.match(unknown, /a forecast needs a day of it/);

  assert.match(forecastCell(null), /No forecast yet/);
});

test('a sawtooth disk says it is read from its daily highs; inodes are named', () => {
  const lines = checkLines(fc({
    resource: 'inodes', summary: 'inodes full in about 4 days',
    space: trend({ state: 'not_filling', reason: 'flat', method: 'daily_peaks', rate_pct_per_day: 0 }),
    inodes: trend({ critical_pct: 90, critical_in: 'about 2 days', full_in: 'about 4 days' }),
  }));
  assert.equal(lines.length, 2);
  assert.match(lines[0], /^Space: not filling \(flat in its daily highs/);
  assert.match(lines[1], /^Inodes: critical \(90%\) in about 2 days, full in about 4 days/);
  assert.deepEqual(checkLines(undefined), []);
});

test('critical already, and full', () => {
  const lines = checkLines(fc({ space: trend({ critical_in_hours: 0, full_in_hours: 0 }) }));
  assert.match(lines[0], /past critical \(95%\) already, full/);
});

test('escapes what central sends', () => {
  const cell = forecastCell(fc({ summary: '<b>x</b>' }));
  assert.ok(cell.includes('&lt;b&gt;x&lt;/b&gt;'));
  assert.ok(!cell.includes('<b>x</b>'));
});

test('rowSuffix', () => {
  assert.equal(rowSuffix('full in about 3 days'), ' · full in about 3 days');
  assert.equal(rowSuffix(''), '');
  assert.equal(rowSuffix(undefined), '');
  assert.equal(rowSuffix(3), '');
});
