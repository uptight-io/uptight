'use strict';

// The "On call now" line on the Dashboard and the Incidents page: up to
// three rotations with who is on call, then "+N more" linking to /oncall;
// nothing without rotations, and an on-call API failure never breaks the
// page.

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');

const MIN_AGO = new Date(Date.now() - 11 * 60000).toISOString();

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

const DASHBOARD = {
  view: 'server', sort: 'problems', page: 1, per_page: 50, total_groups: 0, total_checks: 0, matched_checks: 0,
  groups: [], waiting_systemd: { count: 0, sample: [] }, type_counts: [],
};

// noShift is the current shift central sends for a rotation with no shift
// in its window: Go's zero ShiftView.
const noShift = {
  channel: '', start: '0001-01-01T00:00:00Z', end: '0001-01-01T00:00:00Z', start_local: '', end_local: '', override_id: 0,
};

function rotation(name, channel, o = {}) {
  const current = {
    channel, start: MIN_AGO, end: '2026-12-07T18:00:00Z', start_local: '2026-11-30 10:00 PST',
    end_local: '2026-12-07 10:00 PST', override_id: 0,
  };
  return {
    name, timezone: 'America/Los_Angeles', every: '1w', handoff: { day: 'monday', at: '10:00' }, file: 'oncall.yaml',
    rotation: [channel, 'pushover-bob'], current, shifts: [current], overrides: [], ...o,
  };
}

// fiveRotations is in central's order (by name); quiet has nobody on call.
function fiveRotations() {
  return [
    rotation('db', 'pushover-carol'),
    rotation('network', 'pushover-erin'),
    rotation('quiet', 'pushover-dave', { current: noShift, shifts: [] }),
    rotation('sre-primary', 'pushover-alice'),
    rotation('sre-secondary', 'pushover-bob'),
  ];
}

async function withApp(t, state = {}) {
  const s = { oncall: [], oncallStatus: 200, ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/dashboard': () => [200, DASHBOARD],
    'GET /api/v1/incidents': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/mutes': () => [200, { items: [] }],
    'GET /api/v1/oncall': () => (s.oncallStatus === 200 ? [200, { items: s.oncall }] : [s.oncallStatus, { error: 'boom' }]),
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app, state: s };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' } });
  return { status: res.status, body: await res.text() };
}

test('on call now shows three rotations and links the rest', async t => {
  const line = '<p class="help-text" data-oncall-now>On call now: pushover-carol (db) · pushover-erin (network)'
    + ' · pushover-alice (sre-primary) <a href="/oncall">+1 more</a></p>';
  const { app } = await withApp(t, { oncall: fiveRotations() });
  for (const path of ['/', '/incidents', '/incidents?state=muted', '/?tab=type']) {
    const { status, body } = await get(app, path);
    assert.equal(status, 200, path);
    assert.ok(body.includes(line), path);
    assert.equal(body.match(/data-oncall-now/g).length, 1, path);
  }
});

test('on call now with three or fewer has no more link', async t => {
  const { app } = await withApp(t, { oncall: [rotation('db', 'pushover-carol'), rotation('sre-primary', 'pushover-alice')] });
  for (const path of ['/', '/incidents']) {
    const { body } = await get(app, path);
    assert.ok(body.includes('On call now: pushover-carol (db) · pushover-alice (sre-primary)</p>'), path);
    assert.ok(!body.includes('more</a></p>'), path);
  }
});

test('the polled partials do not fetch or show on call now', async t => {
  const { api, app } = await withApp(t, { oncall: fiveRotations() });
  const dash = await get(app, '/?partial=1');
  const inc = await get(app, '/incidents?partial=1');
  assert.equal(dash.status, 200);
  assert.equal(inc.status, 200);
  assert.ok(!dash.body.includes('data-oncall-now'));
  assert.ok(!inc.body.includes('data-oncall-now'));
  assert.ok(!api.calls.some(c => c.path === '/api/v1/oncall'));
});

test('no rotations, nobody on call or an on-call failure shows no line', async t => {
  const none = await withApp(t, { oncall: [] });
  const quiet = await withApp(t, { oncall: [rotation('quiet', 'pushover-dave', { current: noShift, shifts: [] })] });
  const old = await withApp(t, { oncallStatus: 404 });
  const broken = await withApp(t, { oncallStatus: 500 });
  for (const { app } of [none, quiet, old, broken]) {
    for (const path of ['/', '/incidents']) {
      const { status, body } = await get(app, path);
      assert.equal(status, 200, path);
      assert.ok(!body.includes('data-oncall-now'), path);
      assert.ok(!body.includes('On call now'), path);
    }
  }
  // The page itself still renders when the on-call request fails.
  assert.match((await get(broken.app, '/')).body, /<b>1<\/b>\s*Up/);
  assert.match((await get(broken.app, '/incidents')).body, /<h1 class="margin-bottom">Incidents<\/h1>/);
});

test('on call now escapes names', async t => {
  const { app } = await withApp(t, { oncall: [rotation('r<b>x', '<img src=x onerror=1>')] });
  for (const path of ['/', '/incidents']) {
    const { body } = await get(app, path);
    assert.ok(body.includes('On call now: &lt;img src=x onerror=1&gt; (r&lt;b&gt;x)'), path);
    assert.ok(!body.includes('<img src=x'), path);
  }
});

test('oncallNow keeps rotations with a current channel, three at most', () => {
  const { oncallNow } = require('../src/oncallnow');
  assert.deepEqual(oncallNow(fiveRotations()), {
    shown: [
      { who: 'pushover-carol', rotation: 'db' },
      { who: 'pushover-erin', rotation: 'network' },
      { who: 'pushover-alice', rotation: 'sre-primary' },
    ],
    more: 1,
  });
  assert.deepEqual(oncallNow([]), { shown: [], more: 0 });
  assert.deepEqual(oncallNow(null), { shown: [], more: 0 });
  assert.deepEqual(oncallNow([null, 'x', { name: 'r', current: noShift }, { name: 'r', current: { channel: 5 } },
    { name: '', current: { channel: 'a' } }, { name: 'r', current: null }]), { shown: [], more: 0 });
});

test('rotations that are not running show no on call now line', async t => {
  const off = { not_running: 'escalation and on-call need an Uptight Team licence' };
  const { app } = await withApp(t, { oncall: [rotation('db', 'pushover-carol', off), rotation('sre-primary', 'pushover-alice', off)] });
  for (const path of ['/', '/incidents']) {
    const { status, body } = await get(app, path);
    assert.equal(status, 200, path);
    assert.ok(!body.includes('data-oncall-now'), path);
  }
  const { oncallNow } = require('../src/oncallnow');
  assert.equal(oncallNow([rotation('db', 'pushover-carol', off)]), null);
  assert.deepEqual(oncallNow([rotation('db', 'pushover-carol', { not_running: '' })]).shown, [{ who: 'pushover-carol', rotation: 'db' }]);
});
