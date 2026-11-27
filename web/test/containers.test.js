'use strict';

// Inventory → Containers, the container check detail, the server page's
// Containers section and the container check type modules. Everything a
// container reports (names, labels, images, health output) is attacker
// text: the XSS cases feed it markup and check it comes out escaped. The
// fake API answers in central's shapes (internal/server/containersapi.go).

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');
const containers = require('../src/routes/containers');
const checkKinds = require('../src/checkkinds');
const { howCheckWorks } = require('../src/howcheck');

const SUMMARY = { up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, open_incidents: 0, config_ok: true };
const ID1 = '0123456789abcdef0123456789abcdef';
const ID2 = 'fedcba9876543210fedcba9876543210';
const AGO = new Date(Date.now() - 5 * 60000).toISOString();
const LONG_AGO = new Date(Date.now() - 60 * 60000).toISOString();
const JUST_NOW = new Date(Date.now() - 20000).toISOString();

function row(o = {}) {
  return {
    server_id: ID1, host: 'app-01', identity: 'shop/web', project: 'shop', service: 'web', image: 'nginx:1.25.4',
    state: 'running', health: 'healthy', running: 3, total: 3, restarts: 0, status: 'up', status_label: 'up',
    message: 'running 3/3 · healthy · nginx:1.25.4 · up 2d', verdict: 'watch', reason: 'default', note: 'restart policy always or unless-stopped',
    watched: true, check: 'app-01:container:shop-web', ...o,
  };
}

const ROWS = [
  row(),
  row({ identity: 'shop/worker', service: 'worker', image: 'shop/worker:7', health: 'none', running: 1, total: 2, restarts: 4,
    status: 'warning', status_label: 'warning', message: 'running 1/2', check: 'app-01:container:shop-worker' }),
  row({ server_id: ID2, host: 'app-02', identity: 'redis', project: '', service: '', image: 'redis:7', state: 'stopped',
    health: 'unknown', running: null, total: null, restarts: null, status: '', status_label: '', message: '', verdict: 'waiting',
    reason: 'default', note: '', watched: false, check: '' }),
  row({ server_id: ID2, host: 'app-02', identity: 'review/app', project: 'review', service: 'app', image: 'review:pr-12',
    status: '', status_label: '', message: '', health: 'unknown', verdict: 'ignore', reason: 'decision', note: '', watched: false, check: '' }),
];

function body(rows, o = {}) {
  return {
    sort: 'status', page: 1, per_page: 100, total: rows.length, matched: rows.length,
    states: { removed: 0, running: 3, stopped: 1 },
    healths: { healthy: 1, none: 1, starting: 0, unhealthy: 0, unknown: 2 },
    containers: rows, ...o,
  };
}

async function withApp(t, state = {}) {
  const s = { list: () => [200, body(ROWS)], decide: () => [201, { id: 7 }], ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/cluster': () => [200, { capabilities: ['containers'] }],
    'GET /api/v1/inventory/containers': (...a) => s.list(...a),
    'POST /api/v1/discovery/decisions': (...a) => s.decide(...a),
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

function post(app, path, fields) {
  return fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ _csrf: tokenFor('alice'), ...fields }),
  });
}

const listCalls = api => api.calls.filter(c => c.path === '/api/v1/inventory/containers');
const decideCalls = api => api.calls.filter(c => c.method === 'POST' && c.path === '/api/v1/discovery/decisions');

// tr is the table row of identity on server id.
function tr(html, id, identity) {
  const start = html.indexOf(`<tr data-server="${id}" data-identity="${identity}">`);
  assert.ok(start >= 0, `row ${identity} on ${id}`);
  return html.slice(start, html.indexOf('</tr>', start));
}

function section(html, attr) {
  const start = html.indexOf(`<div class="margin-bottom" ${attr}>`);
  assert.ok(start >= 0, attr);
  return html.slice(start, html.indexOf('</div>', start));
}

// ------------------------------------------------------------ the page

test('the Containers page lists each container item with state, health, replicas, image, restarts and watch state', async t => {
  const { app, api } = await withApp(t);
  const { status, body: html } = await get(app, '/inventory/containers');
  assert.equal(status, 200);
  assert.match(html, /<title>Containers · Inventory · Uptight<\/title>/);
  assert.match(html, /<a href="\/inventory\/containers" class="active" aria-current="page">Containers<\/a>/);
  assert.match(html, /4 containers/);
  // The API is asked with the default sort and page.
  const q = listCalls(api)[0].query;
  assert.equal(q.get('sort'), 'status');
  assert.equal(q.get('page'), '1');
  for (const k of ['host', 'q', 'project', 'image', 'state', 'health', 'verdict']) assert.equal(q.get(k), null, k);

  const web = tr(html, ID1, 'shop/web');
  assert.match(web, /<span class="badge positive">Up<\/span>/);
  assert.match(web, /<strong>shop\/web<\/strong><div class="help-text">project shop<\/div>/);
  assert.match(web, /running 3\/3 · healthy · nginx:1\.25\.4 · up 2d/);
  assert.match(web, /<a href="\/checks\/app-01%3Acontainer%3Ashop-web">app-01:container:shop-web<\/a>/);
  assert.match(web, /<span class="badge positive">Running<\/span>/);
  assert.match(web, /<td class="nowrap">3\/3<\/td>/);
  assert.match(web, /<span class="badge positive">Healthy<\/span>/);
  assert.match(web, /<code class="word-break">nginx:1\.25\.4<\/code>/);
  assert.match(web, /Yes<div class="help-text">restart policy always or unless-stopped<\/div>/);

  const worker = tr(html, ID1, 'shop/worker');
  assert.match(worker, /<span class="badge actionable">Warning<\/span>/);
  assert.match(worker, /<td class="nowrap">1\/2<\/td>/);
  assert.match(worker, /<span class="help-text">None<\/span>/);
  assert.match(worker, /<td class="nowrap">4<\/td>/);

  const redis = tr(html, ID2, 'redis');
  assert.match(redis, /<span class="badge actionable">Waiting<\/span>/);
  assert.match(redis, /<span class="badge negative">Stopped<\/span>/);
  assert.match(redis, /No: waiting for approval/);
  // standalone: the host is named under it
  assert.match(redis, /<strong>redis<\/strong><div class="help-text">app-02<\/div>/);

  const review = tr(html, ID2, 'review/app');
  assert.match(review, /<span class="badge designation">Ignored<\/span>/);
  assert.match(review, /No: ignored<\/span><div class="help-text">decision<\/div>/);
});

test('rows group by server by default and by compose project on request', async t => {
  const { app } = await withApp(t);
  const byServer = (await get(app, '/inventory/containers')).body;
  const h1 = byServer.indexOf(`<tr class="group-header" data-group="${ID1}">`);
  const h2 = byServer.indexOf(`<tr class="group-header" data-group="${ID2}">`);
  assert.ok(h1 >= 0 && h2 > h1);
  assert.match(byServer, new RegExp(`<a href="/servers/${ID1}"><strong>app-01</strong></a> <span class="help-text">2 containers</span>`));
  assert.ok(byServer.indexOf('data-identity="shop/worker"') < h2 && byServer.indexOf('data-identity="redis"') > h2);
  assert.match(byServer, /Group by <span class="button-group" data-group-by><a class="button small primary" href="\/inventory\/containers" aria-current="true">Server<\/a><a class="button small" href="\/inventory\/containers\?group=project">Project<\/a><\/span>/);

  const byProject = (await get(app, '/inventory/containers?group=project&host=app')).body;
  assert.match(byProject, /<tr class="group-header" data-group="shop"><td colspan="9"><strong>shop<\/strong> <a class="help-text" href="\/inventory\/containers\?host=app&amp;project=shop&amp;group=project">only this project<\/a> <span class="help-text">2 containers<\/span>/);
  assert.match(byProject, /<tr class="group-header" data-group=""><td colspan="9"><strong>No compose project<\/strong>/);
  assert.match(byProject, /<tr class="group-header" data-group="review">/);
  // grouped by project, each row names its server
  assert.match(tr(byProject, ID1, 'shop/web'), /<strong>shop\/web<\/strong><div class="help-text">app-01<\/div>/);
  // the filter form keeps the grouping
  assert.match(byProject, /<input type="hidden" name="group" value="project">/);
});

test('the filters reach the API, unknown values are dropped, and the chips toggle state and health', async t => {
  const { app, api } = await withApp(t);
  const { body: html } = await get(app,
    '/inventory/containers?host=app-&q=web&project=shop&image=nginx&state=running&health=none&verdict=watch&sort=restarts&page=2');
  const q = listCalls(api)[0].query;
  assert.deepEqual(Object.fromEntries(q), {
    host: 'app-', q: 'web', project: 'shop', image: 'nginx', state: 'running', health: 'none', verdict: 'watch', sort: 'restarts', page: '2',
  });
  assert.match(html, /<input id="f-host" type="search" name="host" value="app-"/);
  assert.match(html, /<option value="watch" selected>Watched<\/option>/);
  assert.match(html, /<th scope="col" class="nowrap" aria-sort="ascending"><a href="[^"]*sort=restarts[^"]*" class="active">Restarts ▾<\/a><\/th>/);

  const states = section(html, 'data-state-chips');
  // the active chip clears its filter; the others keep every other filter and go back to page 1
  assert.match(states, /<a class="button small primary" href="\/inventory\/containers\?host=app-&amp;q=web&amp;project=shop&amp;image=nginx&amp;health=none&amp;verdict=watch&amp;sort=restarts" aria-current="true">Running <span class="badge designation">3<\/span><\/a>/);
  assert.match(states, /href="\/inventory\/containers\?host=app-&amp;q=web&amp;project=shop&amp;image=nginx&amp;state=stopped&amp;health=none&amp;verdict=watch&amp;sort=restarts">Stopped <span class="badge designation">1<\/span>/);
  assert.match(states, />All <span class="badge designation">4<\/span>/);
  const healths = section(html, 'data-health-chips');
  assert.match(healths, /class="button small primary"[^>]*aria-current="true">No health check <span class="badge designation">1<\/span>/);
  assert.match(healths, /health=healthy[^"]*">Healthy <span class="badge designation">1<\/span>/);
  assert.match(healths, /health=unknown[^"]*">Unknown <span class="badge designation">2<\/span>/);
  // central sends every value; one no row has is not a chip
  assert.doesNotMatch(healths, /Starting|Unhealthy/);
  assert.doesNotMatch(states, /Removed/);

  // Unknown or malformed filters never reach the API.
  await get(app, '/inventory/containers?sort=evil&verdict=maybe&state=%3Cb%3E&health=x%20y&page=-1&group=zone&host=' + 'h'.repeat(300));
  const q2 = listCalls(api)[1].query;
  assert.deepEqual(Object.fromEntries(q2), { sort: 'status', page: '1' });
});

test('facets sent as maps work too, and malformed facet values are dropped', () => {
  assert.deepEqual(containers.facetList({ running: 2, stopped: 1, '<b>': 3, x: -1 }, 'state'),
    [{ value: 'running', count: 2 }, { value: 'stopped', count: 1 }]);
  assert.deepEqual(containers.facetList([{ health: 'Healthy', count: 1 }, { health: 'healthy', count: 9 }, { health: null, count: 2 }, 'x', null], 'health'),
    [{ value: 'healthy', count: 1 }, { value: '', count: 2 }]);
  assert.deepEqual(containers.facetList('running', 'state'), []);
  // central's map comes in key order; the strip orders the known values
  assert.deepEqual(containers.facetList({ none: 1, healthy: 2, new: 3, unknown: 4 }, 'health',
    ['healthy', 'unhealthy', 'starting', 'none', 'unknown']).map(e => e.value), ['healthy', 'none', 'unknown', 'new']);
  assert.deepEqual(containers.readFilters({ sort: ['host', 'name'], page: '0' }).sort, 'host');
  assert.equal(containers.readFilters({ page: '0' }).page, 1);
  assert.equal(containers.pageHref(containers.readFilters({})), '/inventory/containers');
});

test('Watch and Ignore buttons: Watch unless watched, Ignore unless ignored, Ignore of a watched one asks first', async t => {
  const { app } = await withApp(t);
  const { body: html } = await get(app, '/inventory/containers?host=app&sort=name');
  const form = action => new RegExp(`<form method="post" action="/inventory/containers/decide" class="inline-block margin-right"[^>]*><input type="hidden" name="_csrf" value="[^"]+"><input type="hidden" name="agent_id" value="[0-9a-f]{32}"><input type="hidden" name="identity" value="[^"]+"><input type="hidden" name="action" value="${action}"><input type="hidden" name="back" value="host=app&amp;sort=name">`);

  const web = tr(html, ID1, 'shop/web');
  assert.doesNotMatch(web, form('watch'));
  assert.match(web, form('ignore'));
  assert.match(web, /data-confirm="Stop monitoring shop\/web on app-01\? Its check is removed/);

  const redis = tr(html, ID2, 'redis');
  assert.match(redis, form('watch'));
  assert.match(redis, form('ignore'));
  assert.doesNotMatch(redis, /data-confirm/);

  const review = tr(html, ID2, 'review/app');
  assert.match(review, form('watch'));
  assert.doesNotMatch(review, form('ignore'));

  // A row whose server id is not an agent id gets no buttons.
  assert.equal(containers.actionsCell('tok', { ...row(), server_id: 'datasource-1' }, ''), '');
});

test('a decision posts kind container for the row\'s server and comes back to the same view', async t => {
  const { app, api, state } = await withApp(t);
  const res = await post(app, '/inventory/containers/decide', {
    agent_id: ID2, identity: 'redis', action: 'watch', kind: 'systemd', back: 'host=app&group=project&page=2',
  });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/inventory/containers?host=app&group=project&page=2&flash=approved&subject=redis');
  const [call] = decideCalls(api);
  assert.deepEqual(call.body, { agent_id: ID2, kind: 'container', identity: 'redis', action: 'watch' });
  assert.equal(call.headers['x-forwarded-user'], 'alice');

  const ign = await post(app, '/inventory/containers/decide', { agent_id: ID1, identity: 'shop/web', action: 'ignore', back: '' });
  assert.equal(ign.headers.get('location'), '/inventory/containers?flash=ignored&subject=shop%2Fweb');

  // A bad form never reaches central.
  for (const f of [
    { agent_id: 'x', identity: 'redis', action: 'watch' },
    { agent_id: ID1, identity: '', action: 'watch' },
    { agent_id: ID1, identity: 'redis', action: 'delete' },
    { agent_id: ID1, identity: 'r'.repeat(257), action: 'watch' },
  ]) {
    const r = await post(app, '/inventory/containers/decide', f);
    assert.equal(r.status, 303);
    assert.match(r.headers.get('location'), /^\/inventory\/containers\?flash=error&subject=invalid%20decision$/);
  }
  assert.equal(decideCalls(api).length, 2);

  // central refuses: its message is the flash subject
  state.decide = () => [400, { error: 'unknown identity' }];
  const bad = await post(app, '/inventory/containers/decide', { agent_id: ID1, identity: 'gone', action: 'watch' });
  assert.equal(bad.status, 303);
  assert.match(bad.headers.get('location'), /^\/inventory\/containers\?flash=error&subject=/);
  assert.match(decodeURIComponent(bad.headers.get('location')), /unknown identity/);
});

test('the back parameter only ever leads back to this page with known filters', async t => {
  const { app } = await withApp(t);
  for (const [back, want] of [
    ['//evil.example/x', '/inventory/containers'],
    ['https://evil.example', '/inventory/containers'],
    ['sort=<script>&group=evil&host=a%22b', '/inventory/containers?host=a%22b'],
    ['next=/settings&verdict=ignore', '/inventory/containers?verdict=ignore'],
  ]) {
    const r = await post(app, '/inventory/containers/decide', { agent_id: ID1, identity: 'redis', action: 'watch', back });
    assert.equal(r.headers.get('location'), `${want}${want.includes('?') ? '&' : '?'}flash=approved&subject=redis`, back);
  }
});

test('without CSRF the decision is refused', async t => {
  const { app, api } = await withApp(t);
  const res = await fetch(`${app.url}/inventory/containers/decide`, {
    method: 'POST', redirect: 'manual', headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ agent_id: ID1, identity: 'redis', action: 'watch' }),
  });
  assert.equal(res.status, 403);
  assert.equal(decideCalls(api).length, 0);
});

test('an older central (404) gets a note instead of the table; no containers gives an empty row', async t => {
  const { app, state } = await withApp(t, { list: () => [404, { error: 'not found' }] });
  const old = await get(app, '/inventory/containers');
  assert.equal(old.status, 200);
  assert.match(old.body, /<p class="frame frame-section" data-containers-note>This central does not provide the container inventory yet/);
  assert.ok(!old.body.includes('containers-table'));

  state.list = () => [200, body([], { states: [], healths: [] })];
  const none = await get(app, '/inventory/containers');
  assert.match(none.body, /<tr class="empty-row"><td colspan="9">No containers discovered yet<\/td><\/tr>/);
  state.list = () => [200, body([], { total: 5, matched: 0 })];
  const filtered = await get(app, '/inventory/containers?q=zzz');
  assert.match(filtered.body, /No container matches these filters/);
  assert.match(filtered.body, /0 of 5 containers/);
});

test('XSS: container names, labels, images, messages and facets are escaped on the Containers page', async t => {
  const evil = '<script>alert(1)</script>';
  const attr = '"><img src=x onerror=alert(1)>';
  const rows = [row({
    identity: `x${evil}`, host: `h${attr}`, project: `p${evil}`, service: `s${attr}`, image: `i${attr}`,
    message: `m${evil}`, reason: `r${evil}`, check: `c${attr}`, state: `st${evil}`, health: `he${attr}`,
    status: `<b>`, status_label: `<b>`,
  }), row({ server_id: ID2, identity: `y${attr}`, watched: false, verdict: 'waiting', check: '', status: '' })];
  const { app } = await withApp(t, {
    list: () => [200, body(rows, { states: [{ state: evil, count: 1 }, { state: 'running', count: 1 }], healths: { [attr]: 1 } })],
  });
  const { status, body: html } = await get(app, `/inventory/containers?group=project&q=${encodeURIComponent(evil)}`);
  assert.equal(status, 200);
  assert.ok(!html.includes('<script>alert'), 'no raw script');
  assert.ok(!html.includes('<img src=x'), 'no raw img');
  assert.ok(!html.includes('"><img'), 'no attribute break-out');
  assert.match(html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  // the facet with markup is dropped, not printed
  const stateChips = section(html, 'data-state-chips');
  assert.equal((stateChips.match(/<a class="button small/g) || []).length, 2);
  assert.ok(!stateChips.includes('&lt;script'));
  const healthChips = section(html, 'data-health-chips');
  assert.equal((healthChips.match(/<a class="button small/g) || []).length, 1);
  assert.ok(!healthChips.includes('&lt;img'));
});

// ------------------------------------------------------------ check detail

const INFO = {
  kind: 'container', runtime: 'docker', image: 'nginx:1.25.4', image_version: '1.25.4', image_revision: '0123456789abcdef0123',
  project: 'shop', service: 'web', running: 2, total: 3, health: 'unhealthy', health_output: 'curl: (7) <b>refused</b>',
  runs: 3, runs_window_s: 600, oom_killed: true, recreated: 'nginx:1.25.3 -> 1.25.4',
  replicas: [
    { name: 'shop-web-1', id: 'aaaaaaaaaaaa', image: 'nginx:1.25.4', state: 'running', health: 'healthy', restart_count: 0, started_at: AGO },
    { name: 'shop-web-2', id: 'bbbbbbbbbbbb', image: 'nginx:1.25.3', state: 'exited', exit_code: 137, oom_killed: true, restart_count: 5,
      started_at: LONG_AGO, finished_at: AGO },
  ],
};

function checkRoutes(type, { info, latest, lastResult = JUST_NOW, name = `app-01:${type}:shop-web` } = {}) {
  const seg = encodeURIComponent(name);
  const base = `/api/v1/checks/${seg}`;
  const check = {
    name, type, env: 'prod', severity: 'critical', status: 'down', since: AGO, message: 'running 2/3 · unhealthy',
    open_incident_id: null, id: 1, owner: 'agent', source: 'discovered', agent_id: ID1, host: 'app-01', file: '', tags: {},
    services: [], interval_ms: 60000, last_result_at: lastResult, acked: false, held: false, muted: false,
  };
  return {
    path: `/checks/${seg}`,
    routes: {
      'GET /api/v1/summary': () => [200, SUMMARY],
      [`GET ${base}`]: () => [200, {
        retired_at: null, definition_yaml: '', ownership: { owner: 'agent', file: '', revision: '', editable: false, version: 0 },
        settings: { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 },
        routing: { rules: [], channels: [] }, services: [], open_incident_id: null, mutes: [],
        stats_24h: { up_pct: 50, avg_ms: 3, total: 10 }, check, ...(info === undefined ? {} : { container: info }),
      }],
      [`GET ${base}/results`]: () => [200, { items: latest ? [latest] : [], next_cursor: null }],
      [`GET ${base}/history`]: () => [200, { range: '24h', step: '1h', buckets: [] }],
      [`GET ${base}/incidents`]: () => [200, { items: [], next_cursor: null }],
    },
  };
}

async function checkPage(t, type, opts) {
  const { path: p, routes } = checkRoutes(type, opts);
  const api = await startFakeApi(routes);
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const res = await get(app, p);
  assert.equal(res.status, 200);
  const start = res.body.indexOf('<section class="margin-bottom" data-check-detail=');
  return { html: res.body, detail: start < 0 ? '' : res.body.slice(start, res.body.indexOf('</section>', start)) };
}

const DOWN = { time: AGO, status: 'down', latency_ms: 3, message: 'running 2/3 · unhealthy', steps: [], certs: [] };

test('the container check detail shows image, replicas, health, restarts and the health output escaped', async t => {
  const { detail } = await checkPage(t, 'container', { info: INFO, latest: DOWN });
  assert.match(detail, /data-check-detail="container"/);
  assert.match(detail, /<tr><th>Image<\/th><td class="word-break"><code>nginx:1\.25\.4<\/code> · version 1\.25\.4 · revision <code>0123456789ab<\/code><\/td><\/tr>/);
  assert.match(detail, /<tr><th>Compose<\/th><td class="word-break">project shop · service web<\/td><\/tr>/);
  assert.match(detail, /<tr><th>Replicas<\/th><td>2 of 3 running<\/td><\/tr>/);
  assert.match(detail, /<span class="badge negative">unhealthy<\/span>/);
  assert.match(detail, /<tr><th>Restarts<\/th><td>3 runs in the last 10m/);
  assert.match(detail, /data-container-oom>The last exit was an out-of-memory kill/);
  assert.match(detail, /<tr><th>Recreated<\/th><td class="word-break">nginx:1\.25\.3 -&gt; 1\.25\.4<\/td><\/tr>/);
  assert.match(detail, /<pre class="word-break" data-container-health-output>curl: \(7\) &lt;b&gt;refused&lt;\/b&gt;<\/pre>/);
  assert.match(detail, /<tr data-replica="shop-web-1">/);
  assert.match(detail, /<tr data-replica="shop-web-2">[\s\S]*<code>nginx:1\.25\.3<\/code>[\s\S]*<code>bbbbbbbbbbbb<\/code>[\s\S]*<span class="badge negative">exited<\/span>[\s\S]*<td class="nowrap">5<\/td>[\s\S]*137 \(out of memory\)/);
  assert.doesNotMatch(detail, /data-container-stale/);
});

test('the container detail falls back to the latest result, and says when central has none yet', async t => {
  const { detail } = await checkPage(t, 'container', { latest: { ...DOWN, container: { ...INFO, image: 'from-result:1' } } });
  assert.match(detail, /<code>from-result:1<\/code>/);

  const none = await checkPage(t, 'container', { latest: DOWN });
  assert.match(none.detail, /data-container-none>No container detail yet/);

  // An info of another kind is not a container's.
  const other = await checkPage(t, 'container', { info: { kind: 'container-runtime', version: '29' }, latest: DOWN });
  assert.match(other.detail, /No container detail yet/);
});

test('a container check with no recent result points at the docker-daemon check', async t => {
  const { detail } = await checkPage(t, 'container', { info: INFO, latest: DOWN, lastResult: LONG_AGO });
  assert.match(detail, /data-container-stale>No result since <span title="[^"]+">\d+ (?:min|h) ago<\/span>\. The agent sends no container results while the Docker daemon is unreachable: see <a href="\/checks\/app-01%3Adocker-daemon">app-01:docker-daemon<\/a>\./);
});

test('XSS: the container detail escapes every field a container reports', async t => {
  const evil = '<script>alert(1)</script>';
  const attr = '"><img src=x onerror=alert(1)>';
  const info = {
    ...INFO, image: evil, image_version: attr, image_revision: evil, project: evil, service: attr, health: attr,
    health_output: `${evil}${attr}`, recreated: evil,
    replicas: [{ name: attr, id: evil, image: attr, state: attr, health: evil, restart_count: '<b>', exit_code: '1<b>', started_at: evil, finished_at: attr }],
  };
  const { html, detail } = await checkPage(t, 'container', { info, latest: DOWN });
  assert.ok(detail.length > 0);
  assert.ok(!html.includes('<script>alert'), 'no raw script');
  assert.ok(!html.includes('<img src=x'), 'no raw img');
  assert.ok(!detail.includes('"><img'), 'no attribute break-out');
  assert.match(detail, /&lt;script&gt;alert\(1\)&lt;\/script&gt;&#34;&gt;&lt;img/);
  // an unknown health or state is a plain badge, never a class from the value
  assert.match(detail, /<span class="badge designation">&#34;&gt;&lt;img/);
  // non-numbers are not printed as numbers
  assert.ok(!detail.includes('&lt;b&gt;'));
});

test('the container-runtime check detail shows the engine version, API version and socket', async t => {
  const info = { kind: 'container-runtime', runtime: 'docker', version: '29.5.2', api_version: '1.54', socket: '/var/run/docker.sock' };
  const { detail } = await checkPage(t, 'container-runtime', { info, latest: DOWN, name: 'app-01:docker-daemon' });
  assert.match(detail, /data-check-detail="container-runtime"/);
  assert.match(detail, /<tr><th>Runtime<\/th><td>Docker<\/td><\/tr>/);
  assert.match(detail, /<tr><th>Version<\/th><td>29\.5\.2<\/td><\/tr>/);
  assert.match(detail, /<tr><th>API version<\/th><td>1\.54<\/td><\/tr>/);
  assert.match(detail, /<code>\/var\/run\/docker\.sock<\/code>/);
});

test('the container check types: label, How this check works, the up line and Run now', async t => {
  assert.equal(checkKinds.typeLabel('container'), 'Container');
  assert.equal(checkKinds.typeLabel('container-runtime'), 'Container runtime');
  assert.equal(checkKinds.runNow('container'), true);
  assert.equal(checkKinds.upShowsMessage('container-runtime'), true);
  const how = howCheckWorks({ check: { name: 'app-01:container:shop-web', type: 'container', agent_id: ID1, host: 'app-01', source: 'discovered', owner: 'agent', tags: {} }, settings: { interval_ms: 60000 } });
  assert.match(how.summary, /it watches a container the agent discovered there/);

  const up = { time: AGO, status: 'up', latency_ms: 3, message: 'running 3/3 · healthy', steps: [], certs: [] };
  const { html } = await checkPage(t, 'container', { info: INFO, latest: up });
  assert.ok(!html.includes('All steps passed'));
  assert.match(html, /Run now/);
});

// ------------------------------------------------------------ server page

function serverRoutes(extra = {}, checks = []) {
  return {
    'GET /api/v1/summary': () => [200, SUMMARY],
    [`GET /api/v1/servers/${ID1}`]: () => [200, {
      id: ID1, source: 'agent', display_host: 'app-01', hostname: 'app-01', last_seen_at: AGO, silent: false,
      status: 'up', status_label: 'up', facts: {}, tags: {}, agent: { id: ID1, version: '0.10.0', revoked: false, enrolled_at: AGO },
      counts: { total: 0, up: 0, warning: 0, down: 0, unknown: 0, critical: 0 }, checks, incidents: [], ...extra,
    }],
  };
}

async function serverPage(t, extra, checks) {
  const api = await startFakeApi(serverRoutes(extra, checks));
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const res = await get(app, `/servers/${ID1}`);
  assert.equal(res.status, 200);
  return res.body;
}

test('the server page Containers section: engine, counts, the daemon check, skipped containers and a link to Inventory', async t => {
  const daemon = { name: 'app-01:docker-daemon', type: 'container-runtime', status: 'up', status_label: 'up', message: 'Docker 29.5.2', history_24h: [] };
  const html = await serverPage(t, {
    containers: {
      runtime: 'docker', version: '29.5.2', items: 7, watched: 5,
      builtin_counts: { 'container:auto-remove': 2, 'container:kubernetes': 3, 'container:new-reason': 1, 'container:ci': 0, 'pm2:x': 4 },
    },
  }, [daemon]);
  const start = html.indexOf('<section class="margin-bottom" data-server-section="containers">');
  assert.ok(start > html.indexOf('id="server-checks"'));
  const sec = html.slice(start, html.indexOf('</section>', start));
  assert.match(sec, /<h2 id="containers">Containers <span class="badge designation" data-container-count>7<\/span><\/h2>/);
  assert.match(sec, /data-container-runtime>Docker 29\.5\.2 · <span class="badge positive">Up<\/span> <a href="\/checks\/app-01%3Adocker-daemon">app-01:docker-daemon<\/a>/);
  // The link keeps this one server (host= is a prefix: web-1 would list web-10 too).
  assert.match(sec, new RegExp(`data-container-items>7 containers, 5 watched · <a href="/inventory/containers\\?server=${ID1}">See them in Inventory</a>`));
  assert.match(sec, /data-container-builtin>Not inventoried: 2 --rm containers, 3 Kubernetes-managed, 1 new-reason\.<\/p>/);
});

test('the server page has no Containers section without s.containers (no engine, or an older central)', async t => {
  const html = await serverPage(t, {});
  assert.ok(!html.includes('data-server-section="containers"'));
  const empty = await serverPage(t, { containers: { runtime: '' } });
  assert.ok(!empty.includes('data-server-section="containers"'));
});

test('XSS: the server Containers section escapes the engine fields and builtin keys', async t => {
  const evil = '<script>alert(1)</script>';
  const html = await serverPage(t, {
    containers: { runtime: evil, version: '"><img src=x onerror=1>', items: [1, 2], watched: '<b>', builtin_counts: { [`container:${evil}`]: 1 } },
  });
  const start = html.indexOf('data-server-section="containers"');
  assert.ok(start >= 0);
  assert.ok(!html.includes('<script>alert'));
  assert.ok(!html.includes('<img src=x'));
  assert.match(html, /data-container-items>2 containers · /);
});

test('a row an agent check of the config watches has no Watch or Ignore, and says what watches it', async t => {
  const cfg = row({ identity: 'billing/api', verdict: 'waiting', reason: 'default', note: 'no restart policy keeps it running',
    check: 'app-01:billing-api', check_source: 'agent_check' });
  const { app } = await withApp(t, { list: () => [200, body([cfg, row({ check_source: 'discovered' })])] });
  const { body: html } = await get(app, '/inventory/containers');
  const r = tr(html, ID1, 'billing/api');
  assert.doesNotMatch(r, /<form method="post"/);
  assert.match(r, /Set in the config/);
  assert.match(r, /Yes<div class="help-text">by an agent check in the config \(agent_checks\)<\/div>/);
  assert.doesNotMatch(r, /no restart policy keeps it running/);
  // A discovered check still gets its Ignore button.
  assert.match(tr(html, ID1, 'shop/web'), /name="action" value="ignore"/);
  assert.equal(containers.cleanRows([{ ...cfg, check_source: '<b>' }])[0].check_source, '');
});

test('?server= keeps one server exactly: it reaches the API, the form keeps it, and All servers drops it', async t => {
  const { app, api } = await withApp(t);
  const { body: html } = await get(app, `/inventory/containers?server=${ID1}&state=running`);
  assert.equal(listCalls(api)[0].query.get('server'), ID1);
  assert.match(html, new RegExp(`<input type="hidden" name="server" value="${ID1}">`));
  assert.match(html, /data-containers-server>Server <strong>app-01<\/strong> only · <a href="\/inventory\/containers\?state=running">All servers<\/a>/);
  // the chips keep it
  assert.match(section(html, 'data-state-chips'), new RegExp(`href="/inventory/containers\\?server=${ID1}&amp;`));
  // anything but an agent id is dropped
  await get(app, '/inventory/containers?server=web-1');
  assert.equal(listCalls(api)[1].query.get('server'), null);
});

test('servers whose agent is too old for containers are listed above the table, escaped', async t => {
  const evil = '<img src=x onerror=1>';
  const { app } = await withApp(t, { list: () => [200, body([], { total: 0, matched: 0, needs_agent: [
    { server_id: ID2, host: 'app-02', version: '0.9.2', needs: '0.10.0' },
    { server_id: ID1, host: evil, version: evil, needs: '0.10.0' }, { host: 'no id' }, 'x'] })] });
  const { body: html } = await get(app, '/inventory/containers');
  const start = html.indexOf('data-containers-needs-agent');
  assert.ok(start >= 0);
  const note = html.slice(start, html.indexOf('</p>', start));
  assert.match(note, new RegExp(`<a href="/servers/${ID2}">app-02</a> <span class="help-text">\\(agent 0\\.9\\.2, needs 0\\.10\\.0 or later\\)</span>`));
  assert.ok(!html.includes('<img src=x'));
  assert.doesNotMatch(note, /no id/);
  const { body: none } = await get(app, '/inventory/containers');
  assert.match(none, /data-containers-needs-agent/);
  const plain = await withApp(t);
  assert.doesNotMatch((await get(plain.app, '/inventory/containers')).body, /data-containers-needs-agent/);
});

test('the server page says when its agent is too old for containers, or containers are off', async t => {
  const old = await serverPage(t, { containers: { runtime: '', needs_agent: '0.10.0', items: 0, watched: 0, builtin_counts: {} },
    agent: { id: ID1, version: '0.9.2', revoked: false, enrolled_at: AGO } });
  assert.match(old, /data-container-needs-agent>Containers are not watched: this server's agent \(0\.9\.2\) is older than 0\.10\.0/);
  assert.doesNotMatch(old, /data-container-items/);
  const off = await serverPage(t, { containers: { runtime: 'docker', state: 'disabled', items: 0, watched: 0, builtin_counts: {} } });
  assert.match(off, /data-container-runtime>Docker · containers are not watched on this server \(<code>containers\.enabled: false<\/code> in agent\.yaml\)/);
});

test('check types print their label on the server page', async t => {
  const daemon = { name: 'app-01:docker-daemon', type: 'container-runtime', status: 'up', status_label: 'up', message: 'Docker 29.5.2', history_24h: [] };
  const html = await serverPage(t, {}, [daemon]);
  assert.match(html, /app-01:docker-daemon<\/a> <span class="badge designation">Container runtime<\/span>/);
});
