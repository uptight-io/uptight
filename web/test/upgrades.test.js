'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const NOW = Date.now();
const MIN_AGO = new Date(NOW - 12 * 60000).toISOString();

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

const NOTE = 'the agent is not reporting; it installs on its next push within 15 minutes, else the request fails as no_report';

function agent(o = {}) {
  return {
    id: 'id-a', hostname: 'a', display_host: 'a', version: '0.8.0', tags: {}, last_seen_at: MIN_AGO,
    silent: false, revoked: false, check_count: 2, clock_skew_ms: 0, ...o,
  };
}

function upg(o = {}) {
  return {
    ring: 'qa', target: '0.8.1', state: 'current', reason: '', canary: false, auto: true, supported: true,
    last: null, requested: null, upgrade_now_version: '', ...o,
  };
}

function ring(o = {}) {
  return {
    name: 'qa', file: 'agents.yaml', version_setting: 'latest', target: '0.8.1', active: true, reason: '',
    paused: false, halted: false, halt_reason: '', max_parallel: 5, window: null, after: null,
    canary: { count: 1, soak_s: 900, hosts: [], done: true, reason: '' }, counts: {}, ...o,
  };
}

// withApp starts a fake API answering from state s and uptight-web against
// it. rollouts undefined means the API has no /api/v1/agent-upgrades route.
async function withApp(t, state = {}, extra = {}) {
  const s = { agents: [], rollouts: undefined, ...state };
  const routes = {
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/agents': () => [200, s.agents],
  };
  if (s.rollouts !== undefined) routes['GET /api/v1/agent-upgrades'] = () => [200, s.rollouts];
  const api = await startFakeApi({ ...routes, ...extra });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app, state: s };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' }, redirect: 'manual' });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

async function post(app, path, fields = {}) {
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ _csrf: tokenFor('alice'), ...fields }),
  });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

// tbodyRows returns the <tr> elements of the tbody of table#id.
function tbodyRows(body, id) {
  const start = body.indexOf(`<table id="${id}"`);
  assert.ok(start >= 0, `table #${id} present`);
  const tbody = /<tbody>([\s\S]*?)<\/tbody>/.exec(body.slice(start));
  assert.ok(tbody, `#${id} tbody`);
  return tbody[1].match(/<tr[\s>][\s\S]*?<\/tr>/g) || [];
}

// rowOf returns the fleet row whose host cell shows host.
function rowOf(body, host) {
  const r = tbodyRows(body, 'fleet-table').find(x => x.includes(`<strong>${host}</strong>`));
  assert.ok(r, `row for ${host}`);
  return r;
}

// badgeOf returns the upgrade badge of a fleet row (class, title, text), or
// null.
function badgeOf(row) {
  const cells = row.match(/<td[\s>][\s\S]*?<\/td>/g);
  const version = cells[5];
  const m = /<span class="badge ([a-z]+)" title="([^"]*)">([^<]*)<\/span>/.exec(version);
  return m ? { cls: m[1], title: m[2], text: m[3] } : null;
}

function subjectOf(location) {
  return new URLSearchParams(location.slice(location.indexOf('?') + 1)).get('subject');
}

test('upgrades helpers', () => {
  const u = require('../src/upgrades');
  assert.equal(u.windowText(null), 'any time');
  assert.equal(u.windowText({ open: true, until: '2026-11-10T16:00:00Z' }), 'open until 16:00 UTC');
  assert.equal(u.windowText({ open: false, next_open: '2026-11-11T15:00:00Z' }), 'opens Wed 15:00 UTC');
  assert.equal(u.countsText({}), 'no agents');
  assert.equal(u.countsText(undefined), 'no agents');
  assert.equal(u.countsText({ current: 3, disabled: 1, too_old: 1 }), '3 current · 2 manual');
  assert.equal(u.countsText({ none: 1, gave_up: 2, failed: 1, waiting: 4, upgrading: 1, current: 3 }),
    '3 current · 1 upgrading · 4 waiting · 1 failed · 2 gave up · 1 none');
  assert.equal(u.badge({ state: 'current' }), null);
  assert.equal(u.badge({ state: 'none' }), null);
  assert.equal(u.badge(null), null);
  assert.equal(u.badge(undefined), null);
  assert.deepEqual(u.badge({ state: 'waiting', target: '0.8.1', reason: 'r' }), { cls: 'warning', text: '→ 0.8.1', title: 'r' });
  assert.deepEqual(u.badge({ state: 'upgrading', target: '0.8.2', reason: '', requested: { version: '0.8.1' } }),
    { cls: 'designation', text: 'upgrading to 0.8.1', title: '' });
  assert.deepEqual(u.badge({ state: 'gave_up', reason: 'no_report', last: null }),
    { cls: 'negative', text: 'upgrade failed', title: 'gave_up: no_report' });
  assert.deepEqual(u.badge({ state: 'too_old', reason: 'install 0.8.0 once by hand' }),
    { cls: 'designation', text: 'manual', title: 'install 0.8.0 once by hand' });
  assert.deepEqual(u.badge({ state: 'failed', reason: 'r', target: '0.10.1', last: { version: '0.10.1', state: 'rolled_back', error: '0.10.1 did not reach central within 10m0s; rolled back to 0.10.0' } }),
    { cls: 'negative', text: 'rolled back', title: 'failed: rolled_back: 0.10.1 did not reach central within 10m0s; rolled back to 0.10.0' });
  // A manual upgrade outside any ring: the requested version names it.
  assert.equal(u.badge({ state: 'failed', reason: 'r', target: '', requested: { version: '0.10.1' }, last: { version: '0.10.1', state: 'rolled_back' } }).text,
    'rolled back');
  // A stale outcome (0.10.1 rolled back last week) does not explain a
  // 0.10.2 failure.
  assert.deepEqual(u.badge({
    state: 'failed', reason: 'manual upgrade to 0.10.2 failed: no_report', target: '', requested: { version: '0.10.2' },
    last: { version: '0.10.1', state: 'rolled_back', error: '0.10.1 did not reach central within 10m0s; rolled back to 0.10.0' },
  }), { cls: 'negative', text: 'upgrade failed', title: 'failed: manual upgrade to 0.10.2 failed: no_report' });
  assert.equal(u.badge({ state: 'failed', reason: 'r', last: { version: '0.10.1', state: 'rolled_back' } }).text, 'upgrade failed',
    'no version to match');
  assert.equal(u.methodText({ supported: true, method: 'apt' }), 'upgrades via apt');
  assert.equal(u.methodText({ supported: true, method: 'self' }), 'upgrades by signed self-update');
  assert.equal(u.methodText({ supported: false, method: 'self' }), '', 'the manual badge gives the reason');
  assert.equal(u.methodText({ supported: true, method: '' }), '', 'agents before 0.10.0 do not say');
  assert.equal(u.methodText({ supported: true, method: 'toString' }), '');
  assert.equal(u.methodText({ supported: true }), '');
  assert.equal(u.methodText(null), '');
  assert.equal(u.gateText(ring()), '—');
  assert.equal(u.gateText(ring({ after: { ring: 'qa', soak_s: 86400, satisfied: true, not_counted: [], reason: '' } })),
    'after qa + 1d: ready');
  assert.equal(u.canaryText(ring({ canary: { count: 0, done: false, reason: 'x' } })), 'none');
  assert.equal(u.canaryText(ring()), 'done');
  assert.equal(u.canaryText(ring({ canary: { count: 1, done: false, reason: 'waiting for canary web-01' } })), 'waiting for canary web-01');
  assert.deepEqual(u.ringState(ring()), { cls: 'positive', text: 'active', title: '' });
  assert.deepEqual(u.ringState(ring({ paused: true })), { cls: 'warning', text: 'paused', title: 'ring paused' });
  assert.deepEqual(u.ringState(ring({ halted: true, halt_reason: 'h' })), { cls: 'negative', text: 'halted', title: 'h' });
  assert.deepEqual(u.ringState(ring({ active: false, reason: 'central is a dev build' })),
    { cls: 'designation', text: 'inactive', title: 'central is a dev build' });
});

test('fleet shows upgrade badges', async t => {
  const hosts = {
    w: upg({ state: 'waiting', reason: 'window opens Tue 14:00 UTC' }),
    u: upg({ state: 'upgrading', requested: { version: '0.8.1', at: MIN_AGO, attempt: 1, manual: false, canary: false, done: false } }),
    f: upg({ state: 'failed', last: { version: '0.8.1', state: 'not_in_repo', error: 'E: nope', at: MIN_AGO } }),
    g: upg({ state: 'gave_up', reason: 'gave up after 3 attempts' }),
    d: upg({ state: 'disabled', reason: 'auto_upgrade is off' }),
    m: upg({ state: 'unmanaged', reason: 'not installed from the deb (nix/docker/binary)' }),
    o: upg({ state: 'too_old', reason: 'install 0.8.0 once by hand' }),
    c: upg({ state: 'current' }),
    n: upg({ state: 'none', reason: 'in no agent_upgrades ring' }),
    x: undefined,
  };
  const { app } = await withApp(t, {
    agents: Object.entries(hosts).map(([h, u]) => agent({ id: `id-${h}`, hostname: h, display_host: h, ...(u ? { upgrade: u } : {}) })),
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  const b = h => badgeOf(rowOf(res.body, h));
  assert.deepEqual([b('w').cls, b('w').text], ['warning', '→ 0.8.1']);
  assert.deepEqual([b('u').cls, b('u').text], ['designation', 'upgrading to 0.8.1']);
  assert.deepEqual([b('f').cls, b('f').text], ['negative', 'upgrade failed']);
  assert.deepEqual([b('g').cls, b('g').text], ['negative', 'upgrade failed']);
  for (const h of ['d', 'm', 'o']) assert.deepEqual([b(h).cls, b(h).text], ['designation', 'manual'], h);
  for (const h of ['c', 'n', 'x']) assert.equal(b(h), null, h);
  assert.ok(rowOf(res.body, 'c').includes('<td>0.8.0'), 'version still shown');
});

test('fleet shows the upgrade method and self-update rollbacks', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'id-s', display_host: 's', upgrade: upg({ method: 'self' }) }),
      agent({ id: 'id-a', display_host: 'deb', upgrade: upg({ method: 'apt' }) }),
      agent({ id: 'id-k', display_host: 'k', upgrade: upg({ state: 'unmanaged', supported: false, method: 'self', reason: 'this build has no release key' }) }),
      agent({
        id: 'id-r',
        display_host: 'r',
        upgrade: upg({
          method: 'self', state: 'failed', reason: 'manual upgrade to 0.10.1 failed: rolled_back', target: '',
          requested: { version: '0.10.1', at: MIN_AGO, attempt: 1, manual: true, canary: false, done: true },
          last: { version: '0.10.1', state: 'rolled_back', error: '0.10.1 started 3 times without reaching central; rolled back to 0.10.0', at: MIN_AGO },
        }),
      }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.ok(rowOf(res.body, 's').includes('<div class="help-text">upgrades by signed self-update</div>'));
  assert.ok(rowOf(res.body, 'deb').includes('<div class="help-text">upgrades via apt</div>'));
  assert.ok(!rowOf(res.body, 'k').includes('upgrades by'));
  assert.deepEqual(badgeOf(rowOf(res.body, 'k')), { cls: 'designation', text: 'manual', title: 'this build has no release key' });
  const r = badgeOf(rowOf(res.body, 'r'));
  assert.deepEqual([r.cls, r.text], ['negative', 'rolled back']);
  assert.equal(r.title, 'failed: rolled_back: 0.10.1 started 3 times without reaching central; rolled back to 0.10.0');
});

// The open source build plans no ring: an agent that will not upgrade by
// itself comes as disabled or unmanaged with the reason (planUnmatched).
test('community fleet shows why an agent cannot self-update', async t => {
  const community = o => upg({ ring: '', target: '', upgrade_now_version: '', ...o });
  const { app } = await withApp(t, {
    rollouts: { central_version: '0.10.1', rings: [], unmatched: 3 },
    agents: [
      agent({ id: 'id-o', display_host: 'off', version: '0.10.0', upgrade: community({ state: 'disabled', auto: false, method: 'self', reason: 'auto_upgrade: false in agent.yaml' }) }),
      agent({
        id: 'id-u',
        display_host: 'orphan',
        version: '0.10.0',
        upgrade: community({
          state: 'unmanaged', supported: false, method: 'self',
          reason: 'not run by a service manager that restarts it (systemd, launchd, daemon(8) or the Windows service)',
        }),
      }),
      agent({ id: 'id-s', display_host: 'selfok', version: '0.10.0', upgrade: community({ state: 'none', method: 'self', reason: 'in no agent_upgrades ring', upgrade_now_version: '0.10.1' }) }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.deepEqual(badgeOf(rowOf(res.body, 'off')), { cls: 'designation', text: 'manual', title: 'auto_upgrade: false in agent.yaml' });
  assert.deepEqual(badgeOf(rowOf(res.body, 'orphan')),
    { cls: 'designation', text: 'manual', title: 'not run by a service manager that restarts it (systemd, launchd, daemon(8) or the Windows service)' });
  assert.ok(!rowOf(res.body, 'orphan').includes('upgrades by'), 'the manual badge gives the reason instead');
  assert.equal(badgeOf(rowOf(res.body, 'selfok')), null);
  assert.ok(rowOf(res.body, 'selfok').includes('<div class="help-text">upgrades by signed self-update</div>'));
});

test('fleet upgrade badge titles carry reason and error', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'id-w', display_host: 'w', upgrade: upg({ state: 'waiting', reason: 'window opens Tue 14:00 UTC' }) }),
      agent({
        id: 'id-f',
        display_host: 'f',
        upgrade: upg({
          state: 'failed', reason: 'retry after 15:00 UTC',
          last: { version: '0.8.1', state: 'not_in_repo', error: "E: Version '0.8.1' for 'uptight-agent' was not found", at: MIN_AGO },
        }),
      }),
      agent({ id: 'id-m', display_host: 'm', upgrade: upg({ state: 'unmanaged', reason: 'not installed from the deb (nix/docker/binary)' }) }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(badgeOf(rowOf(res.body, 'w')).title, 'window opens Tue 14:00 UTC');
  assert.equal(badgeOf(rowOf(res.body, 'f')).title, 'failed: not_in_repo: E: Version &#39;0.8.1&#39; for &#39;uptight-agent&#39; was not found');
  assert.equal(badgeOf(rowOf(res.body, 'm')).title, 'not installed from the deb (nix/docker/binary)');
});

test('fleet escapes upgrade reasons and apt errors', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'id-w', display_host: 'w', upgrade: upg({ state: 'waiting', target: '0.8.1"><b>', reason: '"><script>alert(1)</script>' }) }),
      agent({
        id: 'id-f',
        display_host: 'f',
        upgrade: upg({ state: 'failed', last: { version: '0.8.1', state: 'failed', error: '<img src=x onerror=alert(1)>"\'', at: MIN_AGO } }),
      }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.ok(!res.body.includes('<script>alert(1)'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(!res.body.includes('"><b>'));
  assert.ok(res.body.includes('title="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"'));
  assert.ok(/title="[^"]*&lt;img src=x onerror=alert\(1\)&gt;&#34;&#39;"/.test(res.body));
  assert.ok(res.body.includes('→ 0.8.1&#34;&gt;&lt;b&gt;'));
});

test('fleet offers upgrade now only when eligible', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'id-e', display_host: 'e<x>', upgrade: upg({ state: 'waiting', upgrade_now_version: '0.8.1' }) }),
      agent({ id: 'id-n', display_host: 'n', upgrade: upg({ state: 'current', upgrade_now_version: '' }) }),
      agent({ id: 'id-r', display_host: 'r', revoked: true, upgrade: upg({ state: 'none', upgrade_now_version: '0.8.1' }) }),
      agent({ id: 'id-x', display_host: 'x' }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  const form = /<form method="post" action="\/settings\/fleet\/id-e\/upgrade"[^>]*>[\s\S]*?<\/form>/.exec(rowOf(res.body, 'e&lt;x&gt;'));
  assert.ok(form, 'upgrade now form');
  const confirm = /data-confirm="([^"]*)"/.exec(form[0]);
  assert.ok(confirm);
  assert.ok(confirm[1].includes('e&lt;x&gt;') && confirm[1].includes('0.8.1'), confirm[1]);
  assert.match(form[0], /<input type="hidden" name="_csrf" value="[^"]+">/);
  assert.match(form[0], /<button type="submit" class="button small">Upgrade now<\/button>/);
  for (const h of ['n', 'r', 'x']) assert.ok(!rowOf(res.body, h).includes('/upgrade"'), h);
});

test('fleet upgrade now posts and flashes', async t => {
  let note = '';
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/agents/abc/upgrade': () => [200, { agent_id: 'abc', version: '0.8.1', requested_at: MIN_AGO, ...(note ? { note } : {}) }],
  });
  const res = await post(app, '/settings/fleet/abc/upgrade');
  assert.equal(res.status, 303);
  assert.ok(api.calls.some(c => c.method === 'POST' && c.path === '/api/v1/agents/abc/upgrade'));
  const loc = res.headers.get('location');
  assert.ok(loc.startsWith('/settings?tab=fleet&flash=upgrade_requested&subject='), loc);
  assert.equal(subjectOf(loc), 'abc → 0.8.1');

  note = `${NOTE} <b>`;
  const res2 = await post(app, '/settings/fleet/abc/upgrade');
  const loc2 = res2.headers.get('location');
  assert.equal(subjectOf(loc2), `abc → 0.8.1 (${NOTE} <b>)`);
  const page = await get(app, loc2);
  assert.equal(page.status, 200);
  assert.ok(page.body.includes('Upgrade requested: abc → 0.8.1 (the agent is not reporting;'));
  assert.ok(page.body.includes('no_report &lt;b&gt;)'));
  assert.ok(!page.body.includes('no_report <b>'));
});

test('fleet upgrade now shows the 409 reason', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/agents/abc/upgrade': () => [409, { error: "auto_upgrade is off in the agent's agent.yaml" }],
  });
  const res = await post(app, '/settings/fleet/abc/upgrade');
  assert.equal(res.status, 303);
  const loc = res.headers.get('location');
  assert.ok(loc.startsWith('/settings?tab=fleet&flash=error&subject='), loc);
  assert.equal(subjectOf(loc), "auto_upgrade is off in the agent's agent.yaml");
  const page = await get(app, loc);
  assert.ok(page.body.includes('Action failed: auto_upgrade is off in the agent&#39;s agent.yaml'));

  const missing = await post(app, '/settings/fleet/zzz/upgrade');
  assert.ok(missing.headers.get('location').startsWith('/settings?tab=fleet&flash=error&subject='));
});

function rollouts(o = {}) {
  return { central_version: '0.8.1', rings: [], unmatched: 0, ...o };
}

test('fleet rollouts panel lists rings', async t => {
  const { app } = await withApp(t, {
    agents: [agent()],
    rollouts: rollouts({
      unmatched: 4,
      rings: [
        ring({ name: 'qa', window: { open: true, until: '2026-11-10T16:00:00Z', next_open: null }, counts: { current: 3, upgrading: 1, waiting: 2 } }),
        ring({
          name: 'staging',
          after: {
            ring: 'qa', soak_s: 86400, satisfied: false, ready: 1, counted: 2, not_counted: ['web-9'], not_ready: [], not_ready_more: 0,
            reason: 'waiting for ring qa (1 of 2 ready)',
          },
        }),
        ring({ name: 'prod', version_setting: '0.8.0', target: '0.8.0', paused: true, window: { open: false, until: null, next_open: '2026-11-11T15:00:00Z' } }),
        ring({ name: 'edge', halted: true, halt_reason: 'halted: canary web-01 failed: not_in_repo' }),
        ring({ name: 'dev', active: false, target: '', reason: 'central is a dev build' }),
      ],
    }),
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  const rows = tbodyRows(res.body, 'rollouts-table');
  assert.equal(rows.length, 5);
  assert.ok(res.body.indexOf('rollouts-table') < res.body.indexOf('data-filter="#fleet-table tbody"'), 'panel above the filter');
  assert.ok(rows[0].includes('open until 16:00 UTC'));
  assert.ok(rows[0].includes('3 current · 1 upgrading · 2 waiting'));
  assert.ok(rows[0].includes('any time') === false);
  assert.ok(rows[1].includes('waiting for ring qa (1 of 2 ready) (offline: web-9)'));
  assert.ok(rows[1].includes('any time'));
  assert.ok(rows[2].includes('opens Wed 15:00 UTC'));
  assert.match(rows[2], /<span class="badge warning"[^>]*>paused<\/span>/);
  assert.match(rows[3], /<span class="badge negative" title="halted: canary web-01 failed: not_in_repo">halted<\/span>/);
  assert.match(rows[4], /<span class="badge designation" title="central is a dev build">inactive<\/span>/);
  assert.match(rows[0], /<span class="badge positive"[^>]*>active<\/span>/);
  assert.ok(rows[1].includes('no agents'));
  assert.ok(res.body.includes('central is 0.8.1'));
  assert.ok(res.body.includes('4 agents in no ring'));
});

test('fleet rollouts panel escapes ring names and reasons', async t => {
  const { app } = await withApp(t, {
    agents: [agent()],
    rollouts: rollouts({
      central_version: '0.8.1<i>',
      rings: [
        ring({
          name: '<script>x</script>',
          file: 'a"b.yaml',
          halted: true,
          halt_reason: 'halted <img src=x>',
          after: {
            ring: 'qa', soak_s: 0, satisfied: false, ready: 0, counted: 0, not_counted: ['<script>h</script>'], not_ready: [], not_ready_more: 0,
            reason: 'waiting for ring qa <img src=x>',
          },
          canary: { count: 1, soak_s: 900, hosts: [], done: false, reason: 'waiting for canary <img src=y>' },
        }),
      ],
    }),
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  for (const raw of ['<script>x', '<script>h', '<img src=x', '<img src=y', 'a"b.yaml', '0.8.1<i>']) {
    assert.ok(!res.body.includes(raw), raw);
  }
  for (const esc of ['&lt;script&gt;x', '&lt;script&gt;h', '&lt;img src=x&gt;', '&lt;img src=y&gt;', 'a&#34;b.yaml', '0.8.1&lt;i&gt;']) {
    assert.ok(res.body.includes(esc), esc);
  }
});

test('fleet rollouts panel caps offline hosts', async t => {
  const hosts = ['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'h7'];
  const { app } = await withApp(t, {
    agents: [agent()],
    rollouts: rollouts({
      rings: [ring({
        name: 'staging',
        after: {
          ring: 'qa', soak_s: 0, satisfied: false, ready: 0, counted: 0, not_counted: hosts, not_ready: [], not_ready_more: 0,
          reason: 'waiting for ring qa: no agents online',
        },
      })],
    }),
  });
  const res = await get(app, '/settings?tab=fleet');
  const [row] = tbodyRows(res.body, 'rollouts-table');
  assert.ok(row.includes('waiting for ring qa: no agents online (offline: h1, h2, h3, h4, h5, +2 more)'), row);
  assert.ok(!row.includes('h6'));
});

test('fleet rollouts panel lists opted-out hosts of the earlier ring, escaped', async t => {
  const { app } = await withApp(t, {
    agents: [agent()],
    rollouts: rollouts({
      rings: [ring({
        name: 'staging',
        after: {
          ring: 'qa', soak_s: 86400, satisfied: true, ready: 1, counted: 1, not_counted: [],
          opted_out: ['qa-nix', '<b>qa-off</b>'], not_ready: [], not_ready_more: 0, reason: '',
        },
      })],
    }),
  });
  const res = await get(app, '/settings?tab=fleet');
  const [row] = tbodyRows(res.body, 'rollouts-table');
  assert.ok(row.includes('after qa + 1d: ready (not counted, opted out: qa-nix, &lt;b&gt;qa-off&lt;/b&gt;)'), row);
  assert.ok(!row.includes('<b>qa-off'));
});

test('fleet without agent-upgrades endpoint shows no rollouts panel', async t => {
  const { app } = await withApp(t, { agents: [agent()] });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('id="fleet-table"'));
  assert.ok(!res.body.includes('rollouts-table'));

  const { app: app2 } = await withApp(t, { agents: [agent()], rollouts: rollouts() });
  const res2 = await get(app2, '/settings?tab=fleet');
  assert.equal(res2.status, 200);
  assert.ok(res2.body.includes('id="fleet-table"'));
  assert.ok(!res2.body.includes('rollouts-table'));
});

test('fleet agent-upgrades errors other than 404 propagate', async t => {
  const { app } = await withApp(t, { agents: [agent()] }, {
    'GET /api/v1/agent-upgrades': () => [500, { error: 'boom' }],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 500);
});

test('fleet page has no inline script', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'id-w', display_host: 'w', upgrade: upg({ state: 'waiting', reason: 'r', upgrade_now_version: '0.8.1' }) }),
      agent({ id: 'id-f', display_host: 'f', upgrade: upg({ state: 'failed', last: { version: '0.8.1', state: 'failed', error: 'e', at: MIN_AGO } }) }),
    ],
    rollouts: rollouts({ rings: [ring({ halted: true, halt_reason: 'h' })] }),
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.ok(res.body.includes('rollouts-table'));
  assert.ok(res.body.includes('Upgrade now'));
  assert.doesNotMatch(res.body, /<[^>]*\son[a-z]+\s*=/i);
  assert.doesNotMatch(res.body, /<script(?![^>]*\ssrc=)[^>]*>/i);
});

test('fleet shows the actionable vulnerability count', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'id-a', hostname: 'a', display_host: 'a', vulnerabilities: { actionable: 2, total: 9 } }),
      agent({ id: 'id-b', hostname: 'b', display_host: 'b', vulnerabilities: { actionable: 0, total: 4 } }),
      agent({ id: 'id-c', hostname: 'c', display_host: 'c', vulnerabilities: null }),
      agent({ id: 'id d', hostname: 'd', display_host: 'd' }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('<th>Checks</th><th>Vulns</th><th>Actions</th>'));
  const vulnCell = h => rowOf(res.body, h).match(/<td[\s>][\s\S]*?<\/td>/g)[9];
  assert.equal(vulnCell('a'),
    '<td><a href="/security?agent=id-a" title="2 to act on now, 9 open matches"><span class="badge danger">2</span></a></td>');
  assert.equal(vulnCell('b'), '<td><a href="/security?agent=id-b" title="0 to act on now, 4 open matches">0</a></td>');
  assert.equal(vulnCell('c'), '<td>–</td>');
  assert.equal(vulnCell('d'), '<td>–</td>');
});
