'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { parseTargets, windowState, DURATIONS } = require('../src/windows');
const view = require('../src/view');

const PARSE_ERROR = 'targets: one per line, as check: <glob>, server: <glob>, service: <name> or tags: k=v[,v2]';

// NOW is 2026-11-12 14:00 UTC.
const NOW = Date.parse('2026-11-12T14:00:00Z');

function win(o = {}) {
  return {
    id: 7, source: 'api', targets: [{ service: 'shop' }], targets_summary: 'service shop', reason: 'Deploy shop #482',
    starts_at: '2026-11-12T13:30:00Z', ends_at: '2026-11-12T14:30:00Z', created_by: 'jenkins', announce: ['deploys'],
    active: true, ended_at: null, ended_by: '', expired: false, ...o,
  };
}

test('DURATIONS are the form choices', () => {
  assert.deepEqual(DURATIONS, ['15m', '30m', '1h', '2h', '4h', '8h', '12h', '24h']);
});

test('parseTargets reads one target per line', () => {
  assert.deepEqual(parseTargets('service: shop\ncheck: web-*\n\nserver: app-0*\ntags: role=web,api env=prod'), {
    targets: [
      { service: 'shop' },
      { check: 'web-*' },
      { server: 'app-0*' },
      { tags: { role: ['web', 'api'], env: ['prod'] } },
    ],
  });
});

test('parseTargets accepts CRLF and trims', () => {
  assert.deepEqual(parseTargets('service: shop\r\ncheck: web-*\r\n'), { targets: [{ service: 'shop' }, { check: 'web-*' }] });
  assert.deepEqual(parseTargets('  service :  shop  \r\n\t tags:  role=web ,api  '), {
    targets: [{ service: 'shop' }, { tags: { role: ['web', 'api'] } }],
  });
});

test('parseTargets refuses bad lines and empty input', () => {
  for (const text of ['nonsense', '', '   \n\r\n', 'tags: role', 'service:', 'colour: red', 'tags: =web', 'tags: role=',
    'tags: role=web,', 'service: shop\nbogus', undefined, null]) {
    assert.deepEqual(parseTargets(text), { error: PARSE_ERROR }, JSON.stringify(text));
  }
});

test('parseTargets caps targets at 20', () => {
  const lines = Array.from({ length: 21 }, (_, i) => `service: s${i}`);
  assert.deepEqual(parseTargets(lines.join('\n')), { error: 'targets: at most 20' });
  assert.equal(parseTargets(lines.slice(0, 20).join('\n')).targets.length, 20);
});

test('parseTargets does not inherit prototype keys', () => {
  const r = parseTargets('tags: __proto__=x constructor=y');
  assert.deepEqual(Object.keys(r.targets[0].tags), ['__proto__', 'constructor']);
  assert.deepEqual(r.targets[0].tags.constructor, ['y']);
  assert.equal(JSON.stringify(r.targets[0].tags), '{"__proto__":["x"],"constructor":["y"]}');
});

test('windowState: active', () => {
  assert.equal(windowState(win(), NOW), 'Active until 14:30 UTC · started by jenkins · Deploy shop #482');
  assert.equal(windowState(win({ reason: '' }), NOW), 'Active until 14:30 UTC · started by jenkins');
});

test('windowState: expired, ended and ending', () => {
  assert.equal(windowState(win({ active: false, expired: true, ended_at: '2026-11-12T14:30:00Z' }), NOW),
    'Expired 14:30 UTC · started by jenkins · Deploy shop #482');
  assert.equal(windowState(win({ active: false, ended_at: '2026-11-12T14:12:00Z', ended_by: 'alice' }), NOW),
    'Ended 14:12 UTC by alice · started by jenkins · Deploy shop #482');
  assert.equal(windowState(win({ active: false, ended_at: '2026-11-12T14:12:00Z', ended_by: '', reason: '' }), NOW),
    'Ended 14:12 UTC · started by jenkins');
  assert.equal(windowState(win({ active: false, ended_at: null, expired: false }), NOW),
    'Ending 14:30 UTC · started by jenkins · Deploy shop #482');
});

test('view.clock', () => {
  assert.equal(view.clock('2026-11-12T14:30:00Z', NOW), '14:30 UTC');
  assert.equal(view.clock('2026-11-12T14:30:00Z', Date.parse('2026-11-11T23:00:00Z')), 'Nov 12 14:30 UTC');
  assert.equal(view.clock('2026-01-02T03:04:00Z', NOW), 'Jan 2 03:04 UTC');
  assert.equal(view.clock('x', NOW), '');
  assert.equal(view.clock(null, NOW), '');
});
