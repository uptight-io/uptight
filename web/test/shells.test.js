'use strict';

// The feature shells: the Inventory tab list and the capabilities that show
// a feature's tab (src/inventorytabs.js), the check and server pages'
// partial hooks (src/viewhooks.js) and the check type modules
// (src/checkkinds.js).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startFakeApi, startApp, RELAY } = require('./helpers');
const tabs = require('../src/inventorytabs');
const { createViewHooks, listPartials } = require('../src/viewhooks');
const checkKinds = require('../src/checkkinds');
const { howCheckWorks } = require('../src/howcheck');

const VIEWS = path.join(__dirname, '..', 'views');
const SUMMARY = { up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, open_incidents: 0, config_ok: true };
const ID = '0123456789abcdef0123456789abcdef';
const AGO = new Date(Date.now() - 5 * 60000).toISOString();

function tmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-web-shells-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function write(dir, rel, text) {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), text);
}

async function get(app, p) {
  const res = await fetch(`${app.url}${p}`, { headers: { 'X-Forwarded-User': 'alice' } });
  return { status: res.status, body: await res.text() };
}

// tabRow is the Inventory tab row's links as [href, text, active] triples.
function tabRow(html) {
  const m = /<nav class="tabs margin-bottom" aria-label="Inventory" data-inventory-tabs>\n([\s\S]*?)<\/nav>/.exec(html);
  assert.ok(m, 'inventory tabs present');
  return [...m[1].matchAll(/<a href="([^"]+)"( class="active" aria-current="page")?>([^<]+)<\/a>/g)]
    .map(([, href, active, text]) => [href, text, !!active]);
}

const BASE = [['/servers', 'Servers'], ['/inventory/disks', 'Disks'], ['/inventory/java', 'Java'], ['/inventory/packages', 'Packages']];

// ---------------------------------------------------------------- tabs

test('the tab list: key, href, text and capability; Containers needs the containers capability', () => {
  assert.deepEqual(tabs.INVENTORY_TABS.map(t => [t.key, t.href, t.text, t.capability]), [
    ['servers', '/servers', 'Servers', ''],
    ['disks', '/inventory/disks', 'Disks', ''],
    ['java', '/inventory/java', 'Java', ''],
    ['packages', '/inventory/packages', 'Packages', ''],
    ['containers', '/inventory/containers', 'Containers', 'containers'],
  ]);
  const keys = (caps, cur) => tabs.visibleTabs(caps, cur).map(t => t.key);
  assert.deepEqual(keys(undefined, 'servers'), ['servers', 'disks', 'java', 'packages']);
  assert.deepEqual(keys(new Set(), 'disks'), ['servers', 'disks', 'java', 'packages']);
  assert.deepEqual(keys(new Set(['kube', 'logs']), 'disks'), ['servers', 'disks', 'java', 'packages']);
  assert.deepEqual(keys(new Set(['containers']), 'disks'), ['servers', 'disks', 'java', 'packages', 'containers']);
  // A page never hides its own tab.
  assert.deepEqual(keys(new Set(), 'containers'), ['servers', 'disks', 'java', 'packages', 'containers']);

  assert.ok(tabs.isInventoryPage('/servers'));
  assert.ok(tabs.isInventoryPage('/inventory/disks'));
  assert.ok(tabs.isInventoryPage('/inventory/containers'));
  assert.ok(!tabs.isInventoryPage(`/servers/${ID}`));
  assert.ok(!tabs.isInventoryPage('/checks'));
  assert.ok(!tabs.isInventoryPage('/inventory/disks/x'));
});

test('parseCapabilities keeps well-formed names and ignores anything else', () => {
  const p = d => [...tabs.parseCapabilities(d)];
  assert.deepEqual(p({ capabilities: ['containers', 'kube', 'logs'] }), ['containers', 'kube', 'logs']);
  assert.deepEqual(p({ capabilities: ['containers', 7, null, '', 'Containers', '<b>', 'x'.repeat(40), {}] }), ['containers']);
  assert.deepEqual(p({ node: 'n1' }), []);
  assert.deepEqual(p({ capabilities: 'containers' }), []);
  assert.deepEqual(p(null), []);
  assert.deepEqual(p({ error: 'not found' }), []);
});

test('createCapabilities caches an answer for a minute, shares a request and keeps the last good answer on failure', async () => {
  let clock = 1000;
  let answer = [200, { capabilities: ['containers'] }];
  let calls = 0;
  const logged = [];
  const api = {
    request: async (method, p, opts) => {
      calls++;
      assert.equal(method, 'GET');
      assert.equal(p, '/api/v1/cluster');
      assert.deepEqual(opts.expect, [200, 404]);
      if (answer instanceof Error) throw answer;
      return { status: answer[0], data: answer[1] };
    },
  };
  const caps = tabs.createCapabilities({ api, logger: { error: (msg, f) => logged.push([msg, f]) }, now: () => clock });

  const [a, b] = await Promise.all([caps.get('alice'), caps.get('bob')]);
  assert.deepEqual([...a], ['containers']);
  assert.equal(a, b);
  assert.equal(calls, 1, 'concurrent callers share one request');
  clock += tabs.FRESH_MS - 1;
  await caps.get('alice');
  assert.equal(calls, 1, 'fresh for a minute');

  // A failure keeps the last good answer, is logged once, and is retried
  // after RETRY_MS.
  clock += 1;
  answer = Object.assign(new Error('Uptight API unavailable'), { status: 502 });
  assert.deepEqual([...await caps.get('alice')], ['containers']);
  assert.equal(calls, 2);
  clock += tabs.RETRY_MS - 1;
  await caps.get('alice');
  assert.equal(calls, 2, 'no retry before RETRY_MS');
  clock += 1;
  assert.deepEqual([...await caps.get('alice')], ['containers']);
  assert.equal(calls, 3);
  assert.equal(logged.length, 1, 'logged once per outage');
  assert.equal(logged[0][0], 'central capabilities unavailable');
  assert.equal(logged[0][1].status, 502);

  // An older central: 404 or no field means none.
  clock += tabs.RETRY_MS;
  answer = [404, { error: 'not found' }];
  assert.deepEqual([...await caps.get('alice')], []);
  clock += tabs.FRESH_MS;
  answer = [200, { node: 'n1', role: 'leader' }];
  assert.deepEqual([...await caps.get('alice')], []);
});

async function inventoryApp(t, cluster) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/servers': () => [200, { sort: 'problems', page: 1, per_page: 50, total: 0, matched: 0, statuses: {}, servers: [] }],
    'GET /api/v1/inventory/disks': () => [200, { page: 1, per_page: 50, total: 0, matched: 0, statuses: {}, disks: [] }],
    'GET /api/v1/checks': () => [200, [], { 'X-Total-Count': '0' }],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    ...(cluster ? { 'GET /api/v1/cluster': cluster } : {}),
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app };
}

const clusterCalls = api => api.calls.filter(c => c.path === '/api/v1/cluster').length;

test('without the containers capability the Inventory tabs are Servers, Disks, Java and Packages', async t => {
  // An older central: no /api/v1/cluster capabilities (404 here).
  for (const cluster of [undefined, () => [200, { node: 'n1', role: 'leader', version: '0.9.2' }], () => [200, { capabilities: ['kube'] }]]) {
    const { app } = await inventoryApp(t, cluster);
    const servers = await get(app, '/servers');
    assert.equal(servers.status, 200);
    assert.deepEqual(tabRow(servers.body), BASE.map(([h, x]) => [h, x, h === '/servers']));
    assert.ok(!servers.body.includes('/inventory/containers'));
    const disks = await get(app, '/inventory/disks');
    assert.deepEqual(tabRow(disks.body), BASE.map(([h, x]) => [h, x, h === '/inventory/disks']));
  }
});

test('central advertising containers shows the Containers tab after Packages, asking central once a minute', async t => {
  const { api, app } = await inventoryApp(t, () => [200, { node: 'n1', capabilities: ['containers'] }]);
  const servers = await get(app, '/servers');
  assert.deepEqual(tabRow(servers.body), [...BASE, ['/inventory/containers', 'Containers']].map(([h, x]) => [h, x, h === '/servers']));
  const disks = await get(app, '/inventory/disks');
  assert.deepEqual(tabRow(disks.body).at(-1), ['/inventory/containers', 'Containers', false]);
  assert.equal(clusterCalls(api), 1, 'cached between pages');
  const call = api.calls.find(c => c.path === '/api/v1/cluster');
  assert.equal(call.headers['x-forwarded-user'], 'alice');
  assert.equal(call.headers.authorization, `Bearer ${RELAY}`);

  // Pages without the tab row do not ask.
  await get(app, '/checks');
  assert.equal(clusterCalls(api), 1);
});

test('a central error leaves the base tabs and the page works', async t => {
  const { api, app } = await inventoryApp(t, () => [500, { error: 'boom' }]);
  const res = await get(app, '/inventory/disks');
  assert.equal(res.status, 200);
  assert.deepEqual(tabRow(res.body).map(([h]) => h), BASE.map(([h]) => h));
  assert.equal(clusterCalls(api), 1);
});

// ---------------------------------------------------------------- hooks

test('listPartials and createViewHooks find only well-named partials and never build a path from a type', t => {
  const dir = tmpDir(t);
  write(dir, 'partials/check-detail-widget.ejs', 'x');
  write(dir, 'partials/server-b-section.ejs', 'x');
  write(dir, 'partials/server-a.ejs', 'x');
  write(dir, 'partials/Server-Upper.ejs', 'x');
  write(dir, 'partials/server-x.ejs.bak', 'x');
  write(dir, 'partials/check-detail-..ejs', 'x');
  assert.deepEqual([...listPartials([dir, path.join(dir, 'missing')])].sort(),
    ['check-detail-widget', 'server-a', 'server-b-section']);

  const hooks = createViewHooks([VIEWS, dir]);
  assert.equal(hooks.checkDetail('widget'), 'partials/check-detail-widget');
  for (const type of ['http', 'gadget', '../widget', 'widget/../widget', '', undefined, null, 7, 'Widget']) {
    assert.equal(hooks.checkDetail(type), '', String(type));
  }
  assert.deepEqual(hooks.serverSections, ['partials/server-a', 'partials/server-b-section', 'partials/server-containers']);

  // The shipped views: the containers feature's partials, nothing else.
  const shipped = createViewHooks(VIEWS);
  assert.deepEqual(shipped.serverSections, ['partials/server-containers']);
  assert.equal(shipped.checkDetail('container'), 'partials/check-detail-container');
  assert.equal(shipped.checkDetail('container-runtime'), 'partials/check-detail-container-runtime');
  assert.equal(shipped.checkDetail('gadget'), '');
});

function checkRoutes(type, latest) {
  const name = `web1:${type}:shop`;
  const seg = encodeURIComponent(name);
  const base = `/api/v1/checks/${seg}`;
  const check = {
    name, type, env: 'prod', severity: 'critical', status: 'up', since: AGO, message: 'running 3/3 · healthy',
    open_incident_id: null, id: 1, owner: 'agent', source: 'agent', agent_id: ID, host: 'web1', file: '', tags: {},
    services: [], interval_ms: 60000, last_result_at: AGO, acked: false, held: false, muted: false,
  };
  return {
    path: `/checks/${seg}`,
    routes: {
      'GET /api/v1/summary': () => [200, SUMMARY],
      [`GET ${base}`]: () => [200, {
        retired_at: null, definition_yaml: '', ownership: { owner: 'agent', file: '', revision: '', editable: false, version: 0 },
        settings: { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 },
        routing: { rules: [], channels: [] }, services: [], open_incident_id: null, mutes: [],
        stats_24h: { up_pct: 100, avg_ms: 3, total: 10 }, check, gadget: { replicas: [{ id: 'abc', state: 'running' }] },
      }],
      [`GET ${base}/results`]: () => [200, { items: latest ? [latest] : [], next_cursor: null }],
      [`GET ${base}/history`]: () => [200, { range: '24h', step: '1h', buckets: [] }],
      [`GET ${base}/incidents`]: () => [200, { items: [], next_cursor: null }],
    },
  };
}

const LATEST = { time: AGO, status: 'up', latency_ms: 3, message: 'running 3/3 · healthy', steps: [], certs: [] };

test('the check page renders nothing for a type without a check-detail partial', async t => {
  const { path: p, routes } = checkRoutes('gadget', LATEST);
  const api = await startFakeApi(routes);
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const res = await get(app, p);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('web1:gadget:shop'));
  assert.ok(!res.body.includes('data-check-detail'));
  // No type module either: the up line keeps "All steps passed" and there is no Run now.
  assert.match(res.body, /All steps passed/);
  assert.ok(!res.body.includes('Run now'));
});

test('the check page includes partials/check-detail-<type> with the page locals when it exists', async t => {
  const dir = tmpDir(t);
  write(dir, 'partials/check-detail-gadget.ejs',
    '<section data-check-detail="<%= c.type %>"><%= d.gadget.replicas.length %> replicas · <%= latest.message %> · <%= view.esc("<b>") %></section>\n');
  const { path: p, routes } = checkRoutes('gadget', LATEST);
  const api = await startFakeApi(routes);
  t.after(() => api.close());
  const app = await startApp(api.url, {}, { views: [VIEWS, dir] });
  t.after(() => app.close());
  const res = await get(app, p);
  assert.equal(res.status, 200);
  assert.match(res.body, /<section data-check-detail="gadget">1 replicas · running 3\/3 · healthy · &amp;lt;b&amp;gt;<\/section>/);

  // Another type does not get it.
  const other = checkRoutes('pm2', LATEST);
  const api2 = await startFakeApi(other.routes);
  t.after(() => api2.close());
  const app2 = await startApp(api2.url, {}, { views: [VIEWS, dir] });
  t.after(() => app2.close());
  const res2 = await get(app2, other.path);
  assert.equal(res2.status, 200);
  assert.ok(!res2.body.includes('data-check-detail'));
});

function serverRoutes(extra = {}) {
  return {
    'GET /api/v1/summary': () => [200, SUMMARY],
    [`GET /api/v1/servers/${ID}`]: () => [200, {
      id: ID, source: 'agent', display_host: 'web1', hostname: 'web1', last_seen_at: AGO, silent: false,
      status: 'up', status_label: 'up', facts: {}, tags: {}, agent: { id: ID, version: '0.9.2', revoked: false, enrolled_at: AGO },
      counts: { total: 0, up: 0, warning: 0, down: 0, unknown: 0, critical: 0 }, checks: [], incidents: [], ...extra,
    }],
  };
}

test('the server page renders no feature section when there is no server-<section> partial', async t => {
  const api = await startFakeApi(serverRoutes({ gadgets: { runtime: 'docker', items: [] } }));
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const res = await get(app, `/servers/${ID}`);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('id="server-checks"'));
  assert.ok(!res.body.includes('data-server-section'));
});

test('the server page includes every server-<section> partial in name order after the Checks table', async t => {
  const dir = tmpDir(t);
  write(dir, 'partials/server-gadgets.ejs',
    '<% if (s.gadgets) { %><section data-server-section="gadgets"><%= s.gadgets.runtime %></section><% } %>\n');
  write(dir, 'partials/server-alpha.ejs', '<section data-server-section="alpha"><%= s.display_host %></section>\n');
  const api = await startFakeApi(serverRoutes({ gadgets: { runtime: 'docker', items: [] } }));
  t.after(() => api.close());
  const app = await startApp(api.url, {}, { views: [VIEWS, dir] });
  t.after(() => app.close());
  const res = await get(app, `/servers/${ID}`);
  assert.equal(res.status, 200);
  const checks = res.body.indexOf('id="server-checks"');
  const alpha = res.body.indexOf('<section data-server-section="alpha">web1</section>');
  const gadgets = res.body.indexOf('<section data-server-section="gadgets">docker</section>');
  const packages = res.body.indexOf('<h2 id="packages">');
  assert.ok(checks >= 0 && alpha > checks && gadgets > alpha && packages > gadgets, [checks, alpha, gadgets, packages].join());

  // A section with nothing to show renders nothing (an older central).
  const api2 = await startFakeApi(serverRoutes());
  t.after(() => api2.close());
  const app2 = await startApp(api2.url, {}, { views: [VIEWS, dir] });
  t.after(() => app2.close());
  const res2 = await get(app2, `/servers/${ID}`);
  assert.ok(res2.body.includes('data-server-section="alpha"'));
  assert.ok(!res2.body.includes('data-server-section="gadgets"'));
});

// ---------------------------------------------------------------- kinds

test('loadKinds loads src/kinds-style modules and refuses a broken or duplicate one', t => {
  const dir = tmpDir(t);
  write(dir, 'widget.js', "module.exports = { type: 'widget', label: 'Widget', text: 'a widget', runNow: true, upShowsMessage: true };\n");
  write(dir, 'gadget-box.js', "module.exports = { type: 'gadget-box', label: 'Gadget box' };\n");
  write(dir, 'README.md', 'not a module');
  const kinds = checkKinds.loadKinds(dir);
  assert.deepEqual([...kinds.keys()], ['gadget-box', 'widget']);
  assert.ok(Object.isFrozen(kinds.get('widget')));
  assert.deepEqual(checkKinds.loadKinds(path.join(dir, 'missing')), new Map());

  const bad = [
    ["module.exports = { type: 'Widget', label: 'W' };", /type must be/],
    ["module.exports = { type: '../x', label: 'W' };", /type must be/],
    ["module.exports = { type: 'w' };", /label must be/],
    ["module.exports = { type: 'w', label: 'W', runNow: 'yes' };", /runNow must be true or false/],
    ["module.exports = { type: 'w', label: 'W', text: '' };", /text must be/],
    ["module.exports = { type: 'w', label: 'W', colour: 'red' };", /unknown field colour/],
    ['module.exports = 7;', /exports an object/],
  ];
  bad.forEach(([src, re], i) => {
    const d = path.join(dir, `bad${i}`);
    write(d, 'k.js', src);
    assert.throws(() => checkKinds.loadKinds(d), re);
  });
  const dup = path.join(dir, 'dup');
  write(dup, 'a.js', "module.exports = { type: 'w', label: 'W' };");
  write(dup, 'b.js', "module.exports = { type: 'w', label: 'W2' };");
  assert.throws(() => checkKinds.loadKinds(dup), /b\.js: a second module for type w/);
});

test('a check type module gives its label, its How-this-check-works text, Run now and the up message', async t => {
  // The shipped tree has no widget module; this test adds one to the registry
  // (this test file runs in its own process).
  assert.equal(checkKinds.typeLabel('widget'), 'widget');
  const dir = tmpDir(t);
  write(dir, 'widget.js', "module.exports = { type: 'widget', label: 'Widget', text: 'a widget', runNow: true, upShowsMessage: true };\n");
  checkKinds.loadKinds(dir, checkKinds.registry);
  t.after(() => checkKinds.registry.delete('widget'));
  assert.ok(checkKinds.types().includes('widget'));
  assert.equal(checkKinds.typeLabel('widget'), 'Widget');
  assert.equal(checkKinds.typeLabel('pm2'), 'pm2');
  assert.equal(checkKinds.typeText('widget'), 'a widget');
  assert.equal(checkKinds.typeText('pm2'), '');
  assert.equal(checkKinds.runNow('widget'), true);
  assert.equal(checkKinds.upShowsMessage('widget'), true);
  assert.equal(checkKinds.upShowsMessage('gadget'), false);

  const how = howCheckWorks({ check: { name: 'web1:widget:a', type: 'widget', agent_id: ID, host: 'web1', source: 'agent', owner: 'agent', tags: {} }, settings: {} });
  assert.ok(how && JSON.stringify(how).includes('a widget'), JSON.stringify(how));

  const { path: p, routes } = checkRoutes('widget', LATEST);
  const api = await startFakeApi(routes);
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const res = await get(app, p);
  assert.equal(res.status, 200);
  assert.ok(!res.body.includes('All steps passed'));
  assert.match(res.body, /running 3\/3 · healthy · /);
  assert.match(res.body, /Run now/);
});
