'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const net = require('node:net');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const MIN_AGO = new Date(Date.now() - 11 * 60000).toISOString();

const SUMMARY = {
  up: 45, down: 1, warning: 2, unknown: 0, muted: 0, waiting: 3,
  agents_total: 2, agents_silent: 0, open_incidents: 1,
  failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

function row(o = {}) {
  return {
    name: 'portal', type: 'http', env: 'prod', severity: 'critical', status: 'up', since: MIN_AGO,
    message: 'ok', open_incident_id: null, id: 1, owner: 'git', source: 'config', agent_id: '', host: '',
    file: 'checks.yaml', tags: {}, services: [], interval_ms: 60000, last_result_at: MIN_AGO,
    acked: false, held: false, muted: false, history_24h: 'oooooooooooooooooooooooo', ...o,
  };
}

function counts(rows) {
  const c = { total: rows.length, up: 0, warning: 0, down: 0, unknown: 0 };
  for (const r of rows) c[r.status] += 1;
  return c;
}

function group(o = {}) {
  const rows = o.rows || [];
  return { status: 'up', agent: null, counts: counts(rows), collapsed: false, rows_total: rows.length, rows, ...o };
}

function agentGroup(id, o = {}) {
  return group({
    key: `agent:${id}`, kind: 'agent', title: `${id}.example`,
    agent: { id, display_host: `${id}.example`, last_seen_at: MIN_AGO, silent: false }, ...o,
  });
}

// dashboard is the server view fixture: 2 agent groups and 1 external group.
function dashboard(o = {}) {
  const a1Rows = [
    row({ id: 11, name: 'web1:pm2:api', type: 'pm2', agent_id: 'a1', host: 'a1.example', status: 'down', message: 'stopped', history_24h: 'ow-d' }),
    row({ id: 12, name: 'web1:disk', type: 'disk', agent_id: 'a1', host: 'a1.example', muted: true }),
  ];
  return {
    view: 'server', sort: 'problems', page: 1, per_page: 50, total_groups: 1001, total_checks: 5000, matched_checks: 5000,
    groups: [
      agentGroup('a1', { status: 'down', rows: a1Rows }),
      agentGroup('a2', { counts: { total: 3, up: 3, warning: 0, down: 0, unknown: 0 }, collapsed: true, rows_total: 3, rows: [] }),
      group({ key: 'external', kind: 'external', title: 'External checks', rows: [row({ id: 1, name: 'portal' })] }),
    ],
    waiting_systemd: { count: 3, sample: ['redis.service', 'cron-sync.service', 'fluent-bit.service'] },
    ...o,
  };
}

const XSS_NAME = 'web1:pm2:q<script>alert(1)</script>';
const XSS_HOST = 'h<img src=x onerror=1>';

function xssDashboard() {
  const d = dashboard();
  d.groups[0] = agentGroup('a1', {
    title: XSS_HOST, status: 'down',
    agent: { id: 'a1', display_host: XSS_HOST, last_seen_at: MIN_AGO, silent: false },
    rows: [row({ id: 11, name: XSS_NAME, agent_id: 'a1', status: 'down', message: '<b>x' })],
  });
  return d;
}

function serviceDashboard() {
  return {
    view: 'service', sort: 'problems', page: 1, per_page: 50, total_groups: 2, total_checks: 2, matched_checks: 2,
    groups: [
      group({ key: 'service:orders', kind: 'service', title: 'Order Processing', status: 'degraded',
        rows: [row({ id: 5, name: 'orders-api', status: 'warning', services: ['orders'] })] }),
      group({ key: 'ungrouped', kind: 'ungrouped', title: 'Ungrouped', collapsed: true, rows_total: 1 }),
    ],
    waiting_systemd: { count: 0, sample: [] },
  };
}

// withApp runs the app against a fake API whose dashboard and summary
// fixtures come from state (mutable by the test); extra routes are merged in.
async function withApp(t, state = {}, extra = {}) {
  const s = { dashboard: dashboard(), summary: SUMMARY, ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, s.summary],
    'GET /api/v1/dashboard': () => [200, s.dashboard],
    ...extra,
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app, state: s };
}

async function get(app, path, cookie) {
  const headers = { 'X-Forwarded-User': 'alice', ...(cookie ? { Cookie: cookie } : {}) };
  const res = await fetch(`${app.url}${path}`, { headers });
  return { status: res.status, body: await res.text() };
}

function post(app, path, fields, cookie) {
  return fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': 'alice', ...(cookie ? { Cookie: cookie } : {}) },
    body: new URLSearchParams({ _csrf: tokenFor('alice'), ...fields }),
  });
}

// hideForm finds the Hide checks (or, with action 'show', Show checks) form
// of the group whose URL-encoded key is encKey: { action, csrf, back } with
// back the unescaped return_to, or null.
function hideForm(body, encKey, action = 'hide') {
  const re = new RegExp(`<form method="post" action="/dashboard/groups/${encKey.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/${action}" class="inline-block">`
    + '<input type="hidden" name="_csrf" value="([^"]*)"><input type="hidden" name="return_to" value="([^"]*)">'
    + `<button type="submit" class="button link small">((?:Hide|Show) checks)</button></form>`);
  const m = re.exec(body);
  if (!m) return null;
  return { csrf: m[1], back: m[2].replace(/&amp;/g, '&'), text: m[3] };
}

// cookieOf is the uptight_hidden_groups Set-Cookie header of res, or ''.
function cookieOf(res) {
  return (res.headers.getSetCookie() || []).find(c => c.startsWith('uptight_hidden_groups=')) || '';
}

// hiddenCookie is the Cookie header for keys, encoded as uptight-web writes it.
function hiddenCookie(keys) {
  const { encodeList } = require('../src/hiddengroups');
  return `uptight_hidden_groups=${encodeList(keys)}`;
}

function nextPageLink(body) {
  const m = /<a\s+href="([^"]*)"\s+data-tooltip="Next Page"/.exec(body);
  assert.ok(m, 'next page link present');
  return m[1];
}

// closeOf returns the index just after the </div> that closes the <div>
// starting at from.
function closeOf(body, from) {
  const re = /<div[\s>]|<\/div>/g;
  re.lastIndex = from;
  let depth = 0;
  for (let m = re.exec(body); m; m = re.exec(body)) {
    depth += m[0] === '</div>' ? -1 : 1;
    if (depth === 0) return re.lastIndex;
  }
  return -1;
}

// trigger returns the opening tag of the mute trigger whose target is t.
function trigger(body, t) {
  const m = new RegExp(`<button[^>]*data-fill-target="${t}"[^>]*>`).exec(body);
  assert.ok(m, `trigger for ${t}`);
  return m[0];
}

function closedPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(`http://127.0.0.1:${port}`));
    });
  });
}

test('dashboard maps query to API', async t => {
  const { api, app } = await withApp(t);
  const res = await get(app, '/?tab=service&sort=name&status=down&tag=env:prod&tag=bad&q=web&page=2');
  assert.equal(res.status, 200);
  const call = api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1);
  assert.equal(call.query.get('view'), 'service');
  assert.equal(call.query.get('sort'), 'name');
  assert.equal(call.query.get('status'), 'down');
  assert.deepEqual(call.query.getAll('tag'), ['env:prod']);
  assert.equal(call.query.get('q'), 'web');
  assert.equal(call.query.get('page'), '2');
  assert.equal(call.headers['x-forwarded-user'], 'alice');

  await get(app, '/?tab=zzz');
  assert.equal(api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1).query.get('view'), 'server');
});

test('tiles and systemd banner', async t => {
  const { app, state } = await withApp(t);
  const { body } = await get(app, '/');
  assert.match(body, /<b>45<\/b>\s*Up/);
  assert.match(body, /<b>1<\/b>\s*Down/);
  assert.match(body, /<b>2<\/b>\s*Warning/);
  assert.match(body, /<b>3<\/b>\s*Waiting for approval/);
  assert.match(body, /3 systemd units waiting for approval: redis.service, cron-sync.service, fluent-bit.service/);

  state.dashboard = dashboard({ waiting_systemd: { count: 1, sample: ['<img src=x onerror=1>.service'] } });
  const xss = (await get(app, '/')).body;
  assert.ok(xss.includes('&lt;img src=x onerror=1&gt;.service'));
  assert.ok(xss.includes('href="/discovered"'));
  assert.ok(!xss.includes('<img src=x'));

  state.dashboard = dashboard({ waiting_systemd: { count: 0, sample: [] } });
  assert.doesNotMatch((await get(app, '/')).body, /systemd units waiting/);
});

test('rows link and escape agent names', async t => {
  const { app } = await withApp(t, { dashboard: xssDashboard() });
  const { status, body } = await get(app, '/');
  assert.equal(status, 200);
  assert.ok(body.includes('href="/checks/web1%3Apm2%3Aq%3Cscript%3Ealert(1)%3C%2Fscript%3E"'));
  assert.ok(body.includes('&lt;script&gt;'));
  assert.ok(body.includes('h&lt;img src=x'));
  assert.ok(!body.includes('<script>alert'));
  assert.ok(!body.includes('<img src=x'));
  assert.ok(!body.includes('<b>x'));
});

test('group mute triggers carry their own target', async t => {
  const { app, state } = await withApp(t);
  const { body } = await get(app, '/');
  for (const id of ['a1', 'a2']) {
    const tag = trigger(body, id);
    assert.ok(tag.includes('data-open-panel="mute-panel"'), tag);
    assert.ok(tag.includes('data-fill-kind="server"'), tag);
  }
  assert.ok(trigger(body, 'a2').includes('data-fill-label="a2.example"'));
  assert.ok(!body.includes('data-fill-target="external"'));

  const panels = body.match(/id="mute-panel"/g) || [];
  assert.equal(panels.length, 1);
  const liveEnd = closeOf(body, body.indexOf('<div id="live"'));
  assert.ok(liveEnd > 0, 'live region closes');
  assert.ok(body.indexOf('id="mute-panel"') > liveEnd, 'mute panel comes after #live');

  const partial = (await get(app, '/?partial=1')).body;
  assert.ok(!partial.includes('id="mute-panel"'));

  state.dashboard = xssDashboard();
  const xss = (await get(app, '/')).body;
  assert.ok(trigger(xss, 'a1').includes('data-fill-label="h&lt;img src=x onerror=1&gt;"'), trigger(xss, 'a1'));

  state.dashboard = serviceDashboard();
  const svc = (await get(app, '/?tab=service')).body;
  const tag = trigger(svc, 'orders');
  assert.ok(tag.includes('data-open-panel="mute-panel"'), tag);
  assert.ok(tag.includes('data-fill-kind="service"'), tag);
  assert.ok(tag.includes('data-fill-label="Order Processing"'), tag);
  assert.ok(!svc.includes('data-fill-target="Order Processing"'));
  assert.ok(!svc.includes('data-fill-target="ungrouped"'));
  assert.ok(svc.includes('central'), 'the service view shows Where');
});

test('dashboard shows mute state', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/');
  assert.ok(body.includes('badge designation">muted'));
});

test('all tab paginates by rows', async t => {
  const rows = Array.from({ length: 100 }, (_, i) => row({ id: i + 1, name: `c${i}` }));
  const all = {
    view: 'all', sort: 'problems', page: 1, per_page: 100, total_groups: 1, total_checks: 3005, matched_checks: 3005,
    groups: [group({ key: 'all', kind: 'all', title: 'All checks', rows_total: 3005, rows })],
    waiting_systemd: { count: 0, sample: [] },
  };
  const { app } = await withApp(t, { dashboard: all });
  const { body } = await get(app, '/?tab=all');
  const next = nextPageLink(body);
  assert.ok(next.includes('page=2'), next);
  assert.ok(next.includes('tab=all'), next);
});

test('collapsed group shows expand link', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/?tab=server');
  const m = /<a href="([^"]*)">Show 3 checks<\/a>/.exec(body);
  assert.ok(m, 'expand link');
  assert.ok(m[1].includes('expand=agent%3Aa2'), m[1]);
  assert.ok(m[1].includes('tab=server'), m[1]);

  const expanded = (await get(app, '/?tab=server&expand=agent%3Aa1')).body;
  const hide = hideForm(expanded, 'agent%3Aa1');
  assert.ok(hide, 'hide form');
  assert.ok(!hide.back.includes('expand='), hide.back);
  assert.ok(hide.back.includes('tab=server'), hide.back);
});

test('dashboard pagination keeps filters', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/?tab=server&status=down&q=web');
  const next = nextPageLink(body);
  assert.ok(next.includes('page=2'), next);
  assert.ok(next.includes('status=down'), next);
  assert.ok(next.includes('q=web'), next);
});

test('polled page links drop partial and flash', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/?tab=server&status=down&partial=1&flash=muted&subject=a1');
  const next = nextPageLink(body);
  assert.ok(next.includes('page=2'), next);
  assert.ok(next.includes('status=down'), next);
  for (const p of ['partial=', 'flash=', 'subject=']) assert.ok(!next.includes(p), next);
});

test('delivery failure banner', async t => {
  const { app, state } = await withApp(t, { summary: { ...SUMMARY, failed_deliveries: 2 } });
  const { body } = await get(app, '/');
  assert.ok(body.includes('alert danger'));
  assert.ok(body.includes('2 notification deliveries failed in the last 24 hours'));
  assert.ok(body.includes('href="/settings?tab=channels"'));
  assert.ok(!body.includes('retrying now'));

  state.summary = { ...SUMMARY, failed_deliveries: 0 };
  const none = (await get(app, '/')).body;
  assert.ok(!none.includes('notification deliveries failed'));
  assert.ok(!none.includes('alert danger'));

  state.summary = { ...SUMMARY, failed_deliveries: 0, retrying_deliveries: 1 };
  const retrying = (await get(app, '/')).body;
  assert.ok(!retrying.includes('0 notification deliveries failed'), 'no leading zero count');
  assert.ok(retrying.includes('1 notification delivery is retrying.'));
  assert.ok(retrying.includes('alert warning'));
  assert.ok(!retrying.includes('alert danger'));
  assert.ok(retrying.includes('href="/settings?tab=channels"'));

  state.summary = { ...SUMMARY, failed_deliveries: 1, retrying_deliveries: 2, delivery_channels: ['gone<b>', 'slack'] };
  const named = (await get(app, '/')).body;
  assert.ok(named.includes('1 notification delivery failed in the last 24 hours (2 retrying now). Channels: gone&lt;b&gt;, slack.'));
  assert.ok(named.includes('alert danger'));
});

test('history bar rendered', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/');
  assert.ok(body.includes('<i class="w"></i><i class="u"></i><i class="d"></i>'));
});

test('partial=1 returns the live region only', async t => {
  const { app } = await withApp(t);
  const { status, body } = await get(app, '/?partial=1');
  assert.equal(status, 200);
  assert.ok(body.includes('id="live"'));
  assert.ok(body.includes('data-poll="5000"'));
  assert.ok(!body.includes('id="header"'));
  assert.ok(!body.includes('<html'));

  // The poll carries a fresh CSRF token for the forms outside #live.
  assert.match(body, /<div id="live" data-poll="5000" data-csrf="\d+\.[A-Za-z0-9_-]+">/);

  const full = (await get(app, '/')).body;
  assert.ok(full.includes('<div id="live" data-poll="5000"'));
  assert.ok(full.includes('id="header"'));
  // The mute panel's tag selector shows only for tag mutes.
  assert.match(full, /<div class="margin-bottom" data-only-kind="tag" hidden>\s*<label for="mute-tags">/);
});

test('mute action', async t => {
  const { api, app } = await withApp(t, {}, {
    'POST /api/v1/mutes': (req, body) => (body.duration === 'bad'
      ? [400, { error: 'invalid duration' }]
      : [201, { id: 9, kind: body.kind, target: body.target }]),
  });
  const res = await post(app, '/mutes', { kind: 'server', target: 'a1', duration: '1h', return_to: '/' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/?flash=muted&subject=a1');
  const call = api.calls.find(c => c.method === 'POST' && c.path === '/api/v1/mutes');
  assert.deepEqual(call.body, { kind: 'server', target: 'a1', duration: '1h', reason: '' });
  assert.equal(call.headers['x-forwarded-user'], 'alice');

  for (const evil of ['//evil.example', '/\\evil.example']) {
    const r = await post(app, '/mutes', { kind: 'server', target: 'a1', duration: '1h', return_to: evil });
    assert.equal(r.status, 303);
    assert.ok(r.headers.get('location').startsWith('/?flash'), r.headers.get('location'));
  }

  await post(app, '/mutes', { kind: 'server', target: 'a1', duration: '168h', reason: 'patching', return_to: '/' });
  assert.deepEqual(api.calls.at(-1).body, { kind: 'server', target: 'a1', duration: '168h', reason: 'patching' });

  const bad = await post(app, '/mutes', { kind: 'server', target: 'a1', duration: 'bad', return_to: '/checks' });
  assert.equal(bad.status, 303);
  assert.equal(bad.headers.get('location'), '/checks?flash=error&subject=invalid%20duration');

  const { body } = await get(app, '/');
  assert.ok(body.includes('value="24h"'));
  assert.ok(body.includes('value="168h"'));
  assert.ok(!body.includes('value="1d"'));
  assert.ok(!body.includes('value="7d"'));
  assert.match(body, /<option value="1h" selected>1 hour<\/option>/);
  assert.match(body, /<form[^>]*method="post"[^>]*action="\/mutes"/);
  assert.match(body, /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/);
});

test('end mute action', async t => {
  let status = 204;
  const { api, app } = await withApp(t, {}, {
    'DELETE /api/v1/mutes/7': () => (status === 204 ? [204] : [404, { error: 'mute not found' }]),
  });
  const res = await post(app, '/mutes/7/end', {});
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/incidents?state=muted&flash=unmuted&subject=7');
  const call = api.calls.find(c => c.method === 'DELETE');
  assert.equal(call.path, '/api/v1/mutes/7');
  assert.equal(call.headers['x-forwarded-user'], 'alice');

  status = 404;
  const gone = await post(app, '/mutes/7/end', {});
  assert.equal(gone.status, 303);
  const loc = gone.headers.get('location');
  assert.ok(loc.startsWith('/incidents?state=muted&flash=error'), loc);
  assert.ok(loc.includes('subject=mute%20already%20ended'), loc);

  const back = await post(app, '/mutes/7/end', { return_to: '/checks/portal' });
  assert.ok(back.headers.get('location').startsWith('/checks/portal?flash=error'));

  const bad = await post(app, '/mutes/abc/end', {});
  assert.equal(bad.status, 404);
  await bad.text();
});

test('ack action', async t => {
  let status = 409;
  const { api, app } = await withApp(t, {}, {
    'POST /api/v1/incidents/482/ack': () => (status === 409 ? [409, { error: 'incident resolved' }] : [200, { id: 482 }]),
  });
  const res = await post(app, '/incidents/482/ack', {});
  assert.equal(res.status, 303);
  assert.ok(res.headers.get('location').startsWith('/incidents?flash=error'), res.headers.get('location'));

  status = 200;
  const ok = await post(app, '/incidents/482/ack', { return_to: '/checks/portal' });
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get('location'), '/checks/portal?flash=acked&subject=482');
  assert.equal(api.calls.at(-1).headers['x-forwarded-user'], 'alice');

  const bad = await post(app, '/incidents/abc/ack', {});
  assert.equal(bad.status, 404);
  await bad.text();
});

test('api down renders 502', async t => {
  const app = await startApp(await closedPort());
  t.after(() => app.close());
  const { status, body } = await get(app, '/');
  assert.equal(status, 502);
  assert.match(body, /Uptight API unavailable/);
});

test('groupHeader escapes every input', () => {
  const view = require('../src/view');
  const req = { path: '/', query: { tab: 'service', expand: 'service:x' } };
  const html = view.groupHeader({
    key: 'service:o"><script>s</script>', kind: 'service', title: '<img src=x onerror=1>', status: '<b>',
    counts: { total: 2, up: 1, warning: 1, down: 0, unknown: 0 }, collapsed: true, rows_total: 1, rows: [],
  }, req, Date.now());
  assert.ok(!html.includes('<script>'), html);
  assert.ok(!html.includes('<img'), html);
  assert.ok(!html.includes('<b>'), html);
  assert.ok(html.includes('data-fill-target="o&#34;&gt;&lt;script&gt;s&lt;/script&gt;"'), html);
  assert.ok(html.includes('data-fill-label="&lt;img src=x onerror=1&gt;"'), html);
  assert.ok(html.includes('1 of 2 warning'), html);
  assert.ok(html.includes('>Show 1 check</a>'), html);
  assert.ok(html.includes('expand=service%3Ax&amp;expand=service%3Ao%22%3E%3Cscript%3Es%3C%2Fscript%3E'), html);

  const agent = view.groupHeader({
    key: 'agent:a1', kind: 'agent', title: 'a1', status: 'up', agent: { id: 'a1', last_seen_at: null },
    counts: { total: 3, up: 3, warning: 0, down: 0, unknown: 0 }, collapsed: false, rows_total: 3, rows: [],
  }, { path: '/', query: {} }, Date.now());
  assert.ok(agent.includes('agent seen never · all 3 up'), agent);
  assert.ok(!agent.includes('<a href'), 'no expand or hide link for a group the server opened');
});

test('dashboard shows disk checks under their server', async t => {
  const rows = [row({ id: 21, name: 'app-01:disk:var', type: 'disk', agent_id: 'a9', host: 'app-01', status: 'warning', message: '/mnt/<b>x</b> 91% used' })];
  const d = dashboard({ groups: [agentGroup('app-01', { status: 'warning', rows })] });
  const { status, body } = await withApp(t, { dashboard: d }).then(({ app }) => get(app, '/'));
  assert.equal(status, 200);
  const start = body.indexOf('app-01.example');
  assert.ok(start >= 0, 'agent group present');
  const tr = /<tr[^>]*>(?:(?!<\/tr>)[\s\S])*app-01%3Adisk%3Avar(?:(?!<\/tr>)[\s\S])*<\/tr>/.exec(body.slice(start));
  assert.ok(tr, 'disk row inside the group');
  assert.ok(tr[0].includes('href="/checks/app-01%3Adisk%3Avar"'), tr[0]);
  assert.match(tr[0], />disk</);
  assert.ok(tr[0].includes('&lt;b&gt;x&lt;/b&gt;'), tr[0]);
  assert.ok(!body.includes('<b>x</b>'));
});

test('a filling disk row says when it fills', async t => {
  const rows = [row({ id: 21, name: 'app-01:disk:var', type: 'disk', agent_id: 'a9', host: 'app-01', status: 'warning',
    message: '/var 87% used', disk_forecast: 'full in about 3 days' })];
  const d = dashboard({ groups: [agentGroup('app-01', { status: 'warning', rows })] });
  const { body } = await withApp(t, { dashboard: d }).then(({ app }) => get(app, '/'));
  assert.ok(body.includes('/var 87% used · full in about 3 days'), 'detail has the forecast');
});

test('group header shows OS and platform', async t => {
  const facts = { os_name: 'Ubuntu 24.04.1 LTS', virt: 'ec2', instance_type: 't3.large', availability_zone: 'us-east-1b' };
  const d = dashboard({
    groups: [agentGroup('app-01', { agent: { id: 'app-01', display_host: 'app-01.example', last_seen_at: MIN_AGO, silent: false, facts } })],
  });
  const one = await withApp(t, { dashboard: d }).then(({ app }) => get(app, '/'));
  assert.equal(one.status, 200);
  assert.ok(one.body.includes('<strong>app-01.example</strong> <span class="help-text uptight-host-facts">Ubuntu 24.04.1 LTS · AWS EC2 t3.large · us-east-1b</span>'), one.body);

  const none = dashboard({
    groups: [
      agentGroup('app-02', { agent: { id: 'app-02', display_host: 'app-02.example', last_seen_at: MIN_AGO, silent: false, facts: {} } }),
      agentGroup('app-03'),
    ],
  });
  const two = await withApp(t, { dashboard: none }).then(({ app }) => get(app, '/'));
  assert.equal(two.status, 200);
  assert.ok(two.body.includes('app-02.example') && two.body.includes('app-03.example'));
  assert.ok(!two.body.includes('uptight-host-facts'));

  const kvm = dashboard({
    groups: [agentGroup('app-04', { agent: { id: 'app-04', display_host: 'app-04.example', last_seen_at: MIN_AGO, silent: false, facts: { virt: 'kvm' } } })],
  });
  const three = await withApp(t, { dashboard: kvm }).then(({ app }) => get(app, '/'));
  assert.ok(three.body.includes('<span class="help-text uptight-host-facts">KVM</span>'), three.body);
});

test('groupHeader escapes facts', () => {
  const view = require('../src/view');
  const html = view.groupHeader({
    key: 'agent:a1', kind: 'agent', title: 'a1', status: 'up',
    agent: { id: 'a1', last_seen_at: null, facts: { os_name: '<script>x</script>', virt: '<b>v' } },
    counts: { total: 1, up: 1, warning: 0, down: 0, unknown: 0 }, collapsed: false, rows_total: 1, rows: [],
  }, { path: '/', query: {} }, Date.now());
  assert.ok(!html.includes('<script>x'), html);
  assert.ok(!html.includes('<b>v'), html);
  assert.ok(html.includes('&lt;script&gt;x&lt;/script&gt; · &lt;b&gt;v'), html);
});

test('osLabel and platformLabel', () => {
  const view = require('../src/view');
  const platform = {
    kvm: 'KVM', vmware: 'VMware', hyperv: 'Hyper-V', azure: 'Azure', xen: 'Xen',
    gce: 'Google Compute Engine', container: 'Container', physical: 'Physical', ec2: 'AWS EC2',
    weird: 'weird', constructor: 'constructor', toString: 'toString',
  };
  for (const [virt, want] of Object.entries(platform)) assert.equal(view.platformLabel({ virt }), want, virt);
  assert.equal(view.platformLabel({ virt: 'ec2', availability_zone: 'eu-west-1a' }), 'AWS EC2 · eu-west-1a');
  assert.equal(view.platformLabel({ virt: 'ec2', instance_type: 't3.large' }), 'AWS EC2 t3.large');
  assert.equal(view.platformLabel({ virt: 'kvm', instance_type: 't3.large', availability_zone: 'z' }), 'KVM');
  for (const tags of [{}, null, undefined, 'x', { virt: 5 }, { virt: '' }]) assert.equal(view.platformLabel(tags), '', String(tags));

  assert.equal(view.osLabel({ os_name: 'X' }), 'X');
  assert.equal(view.osLabel({ os_name: 'X', os: 'rhel', os_version: '9.4' }), 'X');
  assert.equal(view.osLabel({ os: 'rhel', os_version: '9.4' }), 'rhel 9.4');
  assert.equal(view.osLabel({ os: 'arch' }), 'arch');
  assert.equal(view.osLabel({ os_version: '12' }), '12');
  assert.equal(view.osLabel({ os_name: '' }), '');
  assert.equal(view.osLabel(undefined), '');
  assert.equal(view.osLabel(null), '');
  assert.equal(view.osLabel('x'), '');

  assert.deepEqual(view.FACT_KEYS, ['os', 'os_version', 'os_name', 'kernel', 'arch', 'virt', 'instance_type', 'availability_zone',
    'ip', 'ips', 'ec2.local_ipv4', 'ec2.public_ipv4']);
});

test('ipLabel, publicIPLabel, otherIPsLabel and ipsTitle', () => {
  const view = require('../src/view');
  assert.equal(view.ipLabel({ ip: '10.0.0.5', 'ec2.local_ipv4': '10.0.0.6' }), '10.0.0.5');
  assert.equal(view.ipLabel({ 'ec2.local_ipv4': '10.0.0.6' }), '10.0.0.6');
  for (const tags of [{ ip: '' }, { ip: 5 }, null, 'x', undefined, {}]) assert.equal(view.ipLabel(tags), '', String(tags));

  assert.equal(view.publicIPLabel({ 'ec2.public_ipv4': '54.1.2.3' }), '54.1.2.3');
  for (const tags of [{}, null, 'x', { 'ec2.public_ipv4': 7 }]) assert.equal(view.publicIPLabel(tags), '', String(tags));

  assert.equal(view.ipsTitle({ ips: '10.0.0.5,10.0.0.6' }), 'IPv4: 10.0.0.5, 10.0.0.6');
  assert.equal(view.ipsTitle({ ips: ' a ,, b ' }), 'IPv4: a, b');
  assert.equal(view.ipsTitle({ ips: '172.17.0.3', virt: 'container' }), 'IPv4: 172.17.0.3 (container network)');
  for (const tags of [{}, { virt: 'container' }, { ips: ' , ' }, null, 'x']) assert.equal(view.ipsTitle(tags), '', String(tags));

  assert.equal(view.otherIPsLabel({ ip: '10.0.0.5', ips: '10.0.0.5,10.0.0.6,192.168.50.10', 'ec2.public_ipv4': '10.0.0.6' }), '192.168.50.10');
  assert.equal(view.otherIPsLabel({ ip: '10.0.0.5', ips: '10.0.0.5,10.0.0.6,192.168.50.10' }), '10.0.0.6, 192.168.50.10');
  assert.equal(view.otherIPsLabel({ 'ec2.local_ipv4': '10.0.0.5', ips: '10.0.0.5,10.0.0.7' }), '10.0.0.7');
  for (const tags of [{ ip: '10.0.0.5', ips: '10.0.0.5' }, {}, null, 'x']) assert.equal(view.otherIPsLabel(tags), '', String(tags));
});

test('group header shows the IP after OS and platform', async t => {
  const one = dashboard({
    groups: [agentGroup('app-01', { agent: { id: 'app-01', display_host: 'app-01.example', last_seen_at: MIN_AGO, silent: false,
      facts: { os_name: 'Ubuntu 24.04.1 LTS', virt: 'kvm', ip: '10.20.30.106' } } })],
  });
  const a = await withApp(t, { dashboard: one }).then(({ app }) => get(app, '/'));
  assert.equal(a.status, 200);
  assert.ok(a.body.includes('<strong>app-01.example</strong> <span class="help-text uptight-host-facts">Ubuntu 24.04.1 LTS · KVM · 10.20.30.106</span>'), a.body);

  const two = dashboard({
    groups: [agentGroup('app-02', { agent: { id: 'app-02', display_host: 'app-02.example', last_seen_at: MIN_AGO, silent: false,
      facts: { ip: '10.20.30.107' } } })],
  });
  const b = await withApp(t, { dashboard: two }).then(({ app }) => get(app, '/'));
  assert.equal(b.status, 200);
  assert.ok(b.body.includes('<span class="help-text uptight-host-facts">10.20.30.107</span>'), b.body);
});

test('groupHeader escapes the IP', () => {
  const view = require('../src/view');
  const header = facts => view.groupHeader({
    key: 'agent:a1', kind: 'agent', title: 'a1', status: 'up',
    agent: { id: 'a1', last_seen_at: null, facts },
    counts: { total: 1, up: 1, warning: 0, down: 0, unknown: 0 }, collapsed: false, rows_total: 1, rows: [],
  }, { path: '/', query: {} }, Date.now());
  const one = header({ ip: '"><img src=x onerror=1>' });
  assert.ok(!one.includes('<img src=x'), one);
  assert.ok(one.includes('&#34;&gt;&lt;img src=x onerror=1&gt;'), one);
  const two = header({ 'ec2.local_ipv4': '<svg onload=1>' });
  assert.ok(!two.includes('<svg onload'), two);
  assert.ok(two.includes('&lt;svg onload=1&gt;'), two);
});

test('dashboard tag filter passes os_version', async t => {
  const { api, app } = await withApp(t, { dashboard: dashboard({ page: 1, total_groups: 1001 }) });
  const res = await get(app, '/?tag=os_version:24.04');
  assert.equal(res.status, 200);
  const call = api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1);
  assert.deepEqual(call.query.getAll('tag'), ['os_version:24.04']);
  assert.ok(res.body.includes('tag=os_version%3A24.04'), 'links keep the fact filter');
});

test('hide sets the cookie and redirects to return_to', async t => {
  const { app } = await withApp(t);
  const back = '/?tab=service&status=down&page=2';
  const res = await post(app, '/dashboard/groups/external/hide', { return_to: back });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), back);
  const c = cookieOf(res);
  assert.match(c, /^uptight_hidden_groups=external;/);
  for (const attr of ['Max-Age=31536000', 'Path=/', 'HttpOnly', 'SameSite=Lax']) assert.ok(c.includes(attr), c);
  assert.ok(!c.includes('Secure'), c);

  const two = await post(app, '/dashboard/groups/agent%3Aa1/hide', { return_to: '/' }, 'uptight_hidden_groups=external');
  assert.equal(two.status, 303);
  const v = /^uptight_hidden_groups=([^;]*)/.exec(cookieOf(two))[1];
  assert.deepEqual(decodeURIComponent(v).split(',').map(decodeURIComponent), ['external', 'agent:a1']);
});

test('hide cookie is Secure behind an https public URL', async t => {
  const api = await startFakeApi({});
  t.after(() => api.close());
  const app = await startApp(api.url, { UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.example' });
  t.after(() => app.close());
  const res = await post(app, '/dashboard/groups/external/hide', { return_to: '/' });
  assert.equal(res.status, 303);
  assert.ok(cookieOf(res).includes('Secure'), cookieOf(res));
});

test('show removes the key', async t => {
  const { app } = await withApp(t);
  const res = await post(app, '/dashboard/groups/agent%3Aa1/show', { return_to: '/?tab=server' },
    hiddenCookie(['external', 'agent:a1']));
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/?tab=server');
  const v = /^uptight_hidden_groups=([^;]*)/.exec(cookieOf(res))[1];
  assert.equal(decodeURIComponent(v), 'external');

  const last = await post(app, '/dashboard/groups/external/show', { return_to: '/' }, hiddenCookie(['external']));
  assert.equal(last.status, 303);
  const c = cookieOf(last);
  assert.match(c, /^uptight_hidden_groups=;/, 'the last key clears the cookie');
  assert.ok(c.includes('Expires=Thu, 01 Jan 1970'), c);
});

test('hide and show need the CSRF token', async t => {
  const { app } = await withApp(t);
  for (const action of ['hide', 'show']) {
    const res = await fetch(`${app.url}/dashboard/groups/external/${action}`, {
      method: 'POST', redirect: 'manual', headers: { 'X-Forwarded-User': 'alice' },
      body: new URLSearchParams({ return_to: '/' }),
    });
    assert.equal(res.status, 403, action);
    assert.equal(cookieOf(res), '', action);
  }
});

test('hide falls back to / for a bad return_to', async t => {
  const { app } = await withApp(t);
  for (const back of ['https://evil.example/', '//evil.example/x', '/\\evil.example', 'javascript:alert(1)', '/x\n', '']) {
    const res = await post(app, '/dashboard/groups/external/hide', { return_to: back });
    assert.equal(res.status, 303, back);
    assert.equal(res.headers.get('location'), '/', back);
  }
  const res = await post(app, '/dashboard/groups/external/hide', {});
  assert.equal(res.headers.get('location'), '/');
});

test('hide refuses keys that are not group keys', async t => {
  const { app } = await withApp(t);
  for (const key of ['all', 'bogus', 'agent%3A', 'x%0Ay', `agent%3A${'a'.repeat(200)}`]) {
    const res = await post(app, `/dashboard/groups/${key}/hide`, { return_to: '/' });
    assert.equal(res.status, 404, key);
    assert.equal(cookieOf(res), '', key);
  }
});

test('dashboard forwards hidden groups as collapse', async t => {
  const { api, app } = await withApp(t);
  const cookie = `other=1; ${hiddenCookie(['external', 'service:a,b', 'agent:a1'])}; x=y`;
  for (const path of ['/?tab=server', '/?tab=service&partial=1']) {
    const res = await get(app, path, cookie);
    assert.equal(res.status, 200, path);
    const call = api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1);
    assert.deepEqual(call.query.getAll('collapse'), ['external', 'service:a,b', 'agent:a1'], path);
  }

  await get(app, '/');
  assert.deepEqual(api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1).query.getAll('collapse'), []);
  for (const bad of ['uptight_hidden_groups=%E0%A4%A', 'uptight_hidden_groups=all%2Cbogus', 'uptight_hidden_groups=']) {
    assert.equal((await get(app, '/', bad)).status, 200, bad);
    assert.deepEqual(api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1).query.getAll('collapse'), [], bad);
  }
});

test('a hidden group renders Show checks and the hidden badge', async t => {
  const d = dashboard();
  d.groups[0] = agentGroup('a1', { status: 'down', collapsed: true, hidden: true, rows_total: 2, rows: [],
    counts: { total: 2, up: 1, warning: 0, down: 1, unknown: 0 } });
  const { app } = await withApp(t, { dashboard: d });
  for (const path of ['/?tab=server&page=2&status=down', '/?tab=server&page=2&status=down&partial=1']) {
    const { body } = await get(app, path, hiddenCookie(['agent:a1']));
    assert.ok(body.includes('<span class="badge negative">Down</span> <span class="badge designation"'), path);
    assert.match(body, />hidden<\/span> <strong>a1\.example<\/strong>/);
    assert.ok(body.includes('1 of 2 down'), path);
    const show = hideForm(body, 'agent%3Aa1', 'show');
    assert.ok(show, path);
    assert.equal(show.text, 'Show checks');
    assert.ok(show.csrf.length > 10);
    assert.ok(show.back.includes('expand=agent%3Aa1'), show.back);
    assert.ok(show.back.includes('page=2') && show.back.includes('status=down'), show.back);
    assert.ok(!show.back.includes('partial'), show.back);
    assert.ok(!hideForm(body, 'agent%3Aa1'), 'no Hide checks on a hidden group');
    assert.ok(!body.includes('>Show 2 checks</a>'));
  }
});

test('an expanded problem group renders Hide checks; healthy collapsed keeps Show N', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/?tab=server&q=web');
  const hide = hideForm(body, 'agent%3Aa1');
  assert.ok(hide, 'hide form on the open down group');
  assert.equal(hide.text, 'Hide checks');
  assert.equal(hide.back, '/?tab=server&q=web');
  assert.ok(hideForm(body, 'external'), 'hide form on external');
  assert.ok(!hideForm(body, 'agent%3Aa2'), 'auto-collapsed: no hide form');
  assert.ok(body.includes('>Show 3 checks</a>'));
  assert.ok(!body.includes('badge designation" title='), 'no hidden badge');

  const all = {
    view: 'all', sort: 'problems', page: 1, per_page: 100, total_groups: 1, total_checks: 1, matched_checks: 1,
    groups: [group({ key: 'all', kind: 'all', title: 'All checks', rows: [row()] })],
    waiting_systemd: { count: 0, sample: [] },
  };
  const { app: app2 } = await withApp(t, { dashboard: all });
  const allBody = (await get(app2, '/?tab=all')).body;
  assert.ok(!allBody.includes('/dashboard/groups/'), 'the all view has no hide toggle');
});

test('hide and show forms escape the key', () => {
  const view = require('../src/view');
  const key = 'service:o"><script>s</script>&\'';
  const req = { path: '/', query: { tab: 'service', q: '"><img>' } };
  const base = { key, kind: 'service', title: 't', status: 'down', counts: { total: 1, up: 0, warning: 0, down: 1, unknown: 0 }, rows_total: 1, rows: [] };
  for (const g of [{ ...base, collapsed: false }, { ...base, collapsed: true, hidden: true }]) {
    const html = view.groupHeader(g, req, Date.now(), 'tok"<');
    assert.ok(!html.includes('<script>'), html);
    assert.ok(!html.includes('<img>'), html);
    assert.ok(html.includes('action="/dashboard/groups/service%3Ao%22%3E%3Cscript%3Es%3C%2Fscript%3E%26%27/'), html);
    assert.ok(html.includes('value="tok&#34;&lt;"'), html);
  }
});

test('hidden groups cookie caps keys and bytes', async t => {
  const hidden = require('../src/hiddengroups');
  const many = Array.from({ length: 60 }, (_, i) => `agent:a${i}`);
  const kept = hidden.cap(many);
  assert.equal(kept.length, hidden.MAX_KEYS);
  assert.equal(kept[0], 'agent:a10', 'the oldest keys go first');
  assert.equal(kept.at(-1), 'agent:a59');

  const long = Array.from({ length: 40 }, (_, i) => `service:${String(i).padStart(3, '0')}${'é'.repeat(30)}`);
  const fit = hidden.cap(long);
  assert.ok(fit.length < 40 && fit.length > 0, String(fit.length));
  assert.ok(Buffer.byteLength(hidden.encodeList(fit)) <= hidden.MAX_BYTES);
  assert.equal(fit.at(-1), long.at(-1));
  assert.deepEqual(hidden.cap(['external', 'all', 'external', 'agent:x']), ['external', 'agent:x'], 'drops invalid keys and duplicates');

  const { app } = await withApp(t);
  const res = await post(app, '/dashboard/groups/agent%3Anew/hide', { return_to: '/' }, hiddenCookie(many.slice(0, 50)));
  const v = /^uptight_hidden_groups=([^;]*)/.exec(cookieOf(res))[1];
  assert.ok(v.length <= hidden.MAX_BYTES);
  const keys = decodeURIComponent(v).split(',').map(decodeURIComponent);
  assert.equal(keys.length, 50);
  assert.equal(keys[0], 'agent:a1');
  assert.equal(keys.at(-1), 'agent:new');
});

function runFromDashboard(...locationLists) {
  const d = dashboard();
  d.groups[2] = group({
    key: 'external', kind: 'external', title: 'External checks',
    rows: locationLists.map((locations, i) => row({ id: 100 + i, name: `internal-${i}`, run_from: { locations } })),
  });
  return d;
}

test('dashboard shows the run_from hint', async t => {
  const { app } = await withApp(t, { dashboard: runFromDashboard(['app-qa-01'], ['a', 'b', 'central'], []) });
  const { status, body } = await get(app, '/');
  assert.equal(status, 200);
  assert.ok(body.includes('<span class="help-text" data-run-from>from app-qa-01</span>'));
  assert.ok(body.includes('<span class="help-text" data-run-from>from 3 locations</span>'));
  assert.ok(body.includes('<span class="help-text" data-run-from>from no location</span>'));
  // A plain outside check has no hint.
  const plain = await withApp(t);
  assert.ok(!(await get(plain.app, '/')).body.includes('data-run-from'));
});

test('run_from hint escapes the host', async t => {
  const { app } = await withApp(t, { dashboard: runFromDashboard(['<img src=x onerror=1>']) });
  const { body } = await get(app, '/');
  assert.ok(body.includes('from &lt;img src=x onerror=1&gt;'));
  assert.ok(!body.includes('<img src=x'));
});

test('dashboard shows host checks under their server', async t => {
  const rows = [
    row({ id: 31, name: 'app-01:cpu', type: 'cpu', agent_id: 'a9', host: 'app-01', status: 'warning', message: 'cpu <b>93%</b> busy' }),
    row({ id: 32, name: 'app-01:memory', type: 'memory', agent_id: 'a9', host: 'app-01', status: 'up', message: 'memory 41% used' }),
  ];
  const d = dashboard({ groups: [agentGroup('app-01', { status: 'warning', rows })] });
  const { status, body } = await withApp(t, { dashboard: d }).then(({ app }) => get(app, '/'));
  assert.equal(status, 200);
  const start = body.indexOf('app-01.example');
  assert.ok(start >= 0, 'agent group present');
  const rest = body.slice(start);
  const tr = /<tr[^>]*>(?:(?!<\/tr>)[\s\S])*app-01%3Acpu(?:(?!<\/tr>)[\s\S])*<\/tr>/.exec(rest);
  assert.ok(tr, 'cpu row inside the group');
  assert.ok(tr[0].includes('href="/checks/app-01%3Acpu"'), tr[0]);
  assert.match(tr[0], />cpu</);
  assert.ok(tr[0].includes('cpu &lt;b&gt;93%&lt;/b&gt; busy'), tr[0]);
  assert.ok(rest.includes('href="/checks/app-01%3Amemory"'), 'memory row inside the group');
  assert.ok(!body.includes('<b>93%</b>'));
});

// trOf is the <tr> of body whose check link is the URL-encoded name enc.
function trOf(body, enc) {
  const re = new RegExp(`<tr[^>]*>(?:(?!</tr>)[\\s\\S])*/checks/${enc.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"(?:(?!</tr>)[\\s\\S])*</tr>`);
  const m = re.exec(body);
  assert.ok(m, `row for ${enc}`);
  return m[0];
}

// resourceDashboard is agent group a1 with a down disk, a down pm2 app and
// an up cpu check; labels adds the 0.7.1 status_label and counts.critical.
function resourceDashboard(labels) {
  const lab = v => (labels ? { status_label: v } : {});
  const rows = [
    row({ id: 31, name: 'web1:disk:var', type: 'disk', agent_id: 'a1', host: 'a1.example', status: 'down', message: '/var 96% used', ...lab('critical') }),
    row({ id: 32, name: 'web1:pm2:api', type: 'pm2', agent_id: 'a1', host: 'a1.example', status: 'down', message: 'stopped', ...lab('down') }),
    row({ id: 33, name: 'web1:cpu', type: 'cpu', agent_id: 'a1', host: 'a1.example', status: 'up', ...lab('up') }),
  ];
  const c = { total: 3, up: 1, warning: 0, down: 2, unknown: 0, ...(labels ? { critical: 1 } : {}) };
  return dashboard({ groups: [agentGroup('a1', { status: 'down', counts: c, rows, ...lab('down') })] });
}

test('resource checks read critical on the dashboard', async t => {
  const { app } = await withApp(t, { dashboard: resourceDashboard(true) });
  const { status, body } = await get(app, '/');
  assert.equal(status, 200);
  const disk = trOf(body, 'web1%3Adisk%3Avar');
  assert.ok(disk.includes('<span class="badge negative">Critical</span>'), disk);
  const pm2 = trOf(body, 'web1%3Apm2%3Aapi');
  assert.ok(pm2.includes('<span class="badge negative">Down</span>'), pm2);
  assert.ok(!pm2.includes('Critical'), pm2);
  assert.ok(body.includes('1 of 3 critical, 1 of 3 down'), body);
  assert.match(body, /<span class="badge negative">Down<\/span> <strong>a1\.example<\/strong>/);
});

test('older central: critical from the type', async t => {
  const { app } = await withApp(t, { dashboard: resourceDashboard(false) });
  const { body } = await get(app, '/');
  assert.ok(trOf(body, 'web1%3Adisk%3Avar').includes('<span class="badge negative">Critical</span>'));
  const pm2 = trOf(body, 'web1%3Apm2%3Aapi');
  assert.ok(pm2.includes('<span class="badge negative">Down</span>'), pm2);
  assert.ok(!pm2.includes('Critical'), pm2);
  assert.ok(body.includes('2 of 3 down'), body);
  assert.ok(!body.includes('of 3 critical'), body);
});

test('group badge reads critical only when every down row is a resource check', () => {
  const view = require('../src/view');
  const req = { path: '/', query: {} };
  const base = {
    key: 'agent:a1', kind: 'agent', title: 'a1', status: 'down', agent: { id: 'a1', last_seen_at: null },
    counts: { total: 2, up: 1, warning: 0, down: 1, critical: 1, unknown: 0 }, collapsed: false, rows_total: 2, rows: [],
  };
  const agent = view.groupHeader(base, req, Date.now());
  assert.ok(agent.startsWith('<span class="badge negative">Critical</span>'), agent);
  assert.ok(agent.includes('1 of 2 critical'), agent);
  assert.ok(!agent.includes('of 2 down'), agent);

  const service = view.groupHeader({ ...base, key: 'service:s', kind: 'service' }, req, Date.now());
  assert.ok(service.startsWith('<span class="badge negative">Down</span>'), service);

  const api = view.groupHeader({ ...base, status_label: 'down' }, req, Date.now());
  assert.ok(api.startsWith('<span class="badge negative">Down</span>'), api);

  const mixed = view.groupHeader({ ...base, counts: { total: 3, up: 1, warning: 0, down: 2, critical: 1, unknown: 0 } }, req, Date.now());
  assert.ok(mixed.startsWith('<span class="badge negative">Down</span>'), mixed);
  assert.ok(mixed.includes('1 of 3 critical, 1 of 3 down'), mixed);

  const hostile = view.groupHeader({ ...base, status_label: '<script>x</script>' }, req, Date.now());
  assert.ok(hostile.startsWith('<span class="badge negative">Critical</span>'), hostile);
  assert.ok(!hostile.includes('<script>'), hostile);
});

test('hostile status_label falls back to the type', async t => {
  const rows = [
    row({ id: 41, name: 'web1:disk:var', type: 'disk', agent_id: 'a1', status: 'down', status_label: '<script>x</script>' }),
    row({ id: 42, name: 'portal-x', type: 'http', status: 'down', status_label: 'bogus' }),
  ];
  const d = dashboard({ groups: [agentGroup('a1', { status: 'down', rows })] });
  const { app } = await withApp(t, { dashboard: d });
  const { body } = await get(app, '/');
  assert.ok(trOf(body, 'web1%3Adisk%3Avar').includes('<span class="badge negative">Critical</span>'));
  assert.ok(trOf(body, 'portal-x').includes('<span class="badge negative">Down</span>'));
  assert.ok(!body.includes('<script>x'), 'hostile label not rendered');
  assert.ok(!body.includes('bogus'), 'unknown label not rendered');
});

test('down filter keeps status=down', async t => {
  const { api, app } = await withApp(t);
  const { body } = await get(app, '/?status=down');
  const call = api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1);
  assert.equal(call.query.get('status'), 'down');
  assert.ok(body.includes('<option value="down" selected>Down / Critical</option>'), body);
  assert.match(body, /<b>1<\/b>\s*Down \/ Critical/);
});

test('levelLabel and statusLabel', () => {
  const view = require('../src/view');
  assert.deepEqual(view.RESOURCE_TYPES, ['disk', 'cpu', 'memory', 'io']);
  for (const t of view.RESOURCE_TYPES) assert.equal(view.levelLabel(t, 'down'), 'critical');
  for (const t of ['http', 'pm2', 'agent-tcp', 'agent-http', 'heartbeat', 'Disk', '']) assert.equal(view.levelLabel(t, 'down'), 'down', t);
  for (const s of ['up', 'warning', 'unknown']) assert.equal(view.levelLabel('disk', s), s);
  assert.equal(view.levelLabel('disk', undefined), '');
  assert.equal(view.statusLabel('critical', 'http', 'down'), 'critical');
  assert.equal(view.statusLabel(undefined, 'memory', 'down'), 'critical');
  assert.equal(view.statusLabel('<b>', 'pm2', 'down'), 'down');
  assert.equal(view.statusLabel('constructor', 'io', 'down'), 'critical');
  assert.equal(view.statusBadge('critical'), '<span class="badge negative">Critical</span>');
});

test('dashboard row of an intermittent check carries the INTERMITTENT badge, escaped', async t => {
  const d = dashboard();
  d.groups[2] = group({
    key: 'external', kind: 'external', title: 'External checks', status: 'warning',
    rows: [row({ id: 1, name: '<b>c', env: '<i>e', status: 'warning', status_label: 'warning', intermittent: true, message: 'INTERMITTENT: <b>c [<i>e] 3 of the last 10 runs failed (<script>x</script>)' })],
  });
  const { app } = await withApp(t, { dashboard: d });
  const { status, body } = await get(app, '/');
  assert.equal(status, 200);
  assert.equal((body.match(/INTERMITTENT<\/span>/g) || []).length, 1);
  assert.ok(body.includes('<span class="badge actionable">Warning</span>'));
  assert.ok(body.includes('&lt;b&gt;c'));
  for (const s of ['<b>c', '<i>e', '<script>x']) assert.ok(!body.includes(s), s);

  const { app: old } = await withApp(t);
  assert.ok(!(await get(old, '/')).body.includes('INTERMITTENT</span>'));
});

const XSS_TYPE = 'x<img src=x onerror=1>';

// typeCounts is the type_counts fixture in central's order (most issues,
// then most down, then title): memory has no issues.
function typeCounts() {
  const tc = (type, title, c, hosts) => ({
    type, title, counts: { total: 0, up: 0, warning: 0, down: 0, unknown: 0, critical: 0, ...c }, hosts_affected: hosts,
  });
  return [
    tc('disk', 'Disk', { total: 40, up: 36, warning: 1, down: 3, critical: 3 }, 3),
    tc('pm2', 'PM2 <b>apps', { total: 10, up: 8, down: 1, unknown: 1 }, 2),
    tc('cpu', 'CPU', { total: 20, up: 18, warning: 2 }, 2),
    tc(XSS_TYPE, XSS_TYPE, { total: 1, warning: 1 }, 1),
    tc('memory', 'Memory', { total: 20, up: 20 }, 0),
  ];
}

// typeDashboard is the By issue type view: the disk group open, memory
// collapsed.
function typeDashboard(o = {}) {
  const diskRows = [
    row({ id: 21, name: 'web1:disk:/', type: 'disk', agent_id: 'a1', host: 'web1.example', status: 'down', status_label: 'critical', message: '/ 97% used' }),
    row({ id: 22, name: 'web2:disk:/', type: 'disk', agent_id: 'a2', host: 'web2.example', status: 'down', status_label: 'critical', message: '/ 95% used' }),
  ];
  return {
    view: 'type', sort: 'problems', page: 1, per_page: 50, total_groups: 2, total_checks: 91, matched_checks: 91,
    groups: [
      group({ key: 'type:disk', kind: 'type', title: 'Disk', status: 'down', status_label: 'critical', hosts_affected: 3,
        counts: { total: 40, up: 36, warning: 1, down: 3, unknown: 0, critical: 3 }, rows_total: 40, rows: diskRows }),
      group({ key: 'type:memory', kind: 'type', title: 'Memory', hosts_affected: 0, collapsed: true, rows_total: 20,
        counts: { total: 20, up: 20, warning: 0, down: 0, unknown: 0, critical: 0 } }),
    ],
    waiting_systemd: { count: 0, sample: [] },
    type_counts: typeCounts(),
    ...o,
  };
}

// summaryTypes is the data-type of every summary row, in order (escaped).
function summaryTypes(body) {
  return [...body.matchAll(/<tr data-type="([^"]*)"/g)].map(m => m[1]);
}

// summaryOf is the type summary's HTML, or ''.
function summaryOf(body) {
  const from = body.indexOf('<div class="frame margin-bottom uptight-type-summary" data-type-summary>');
  return from < 0 ? '' : body.slice(from, closeOf(body, from));
}

test('By issue type tab maps to view=type with the new sorts', async t => {
  const { api, app } = await withApp(t, { dashboard: typeDashboard() });
  const { status, body } = await get(app, '/?tab=type&sort=hosts&type=disk&status=down');
  assert.equal(status, 200);
  const call = api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1);
  assert.equal(call.query.get('view'), 'type');
  assert.equal(call.query.get('sort'), 'hosts');
  assert.equal(call.query.get('type'), 'disk');
  assert.equal(call.query.get('status'), 'down');
  assert.ok(body.includes('<a href="/?tab=type&amp;sort=hosts&amp;type=disk&amp;status=down" class="active" aria-current="page">By issue type</a>'), body);
  // The tabs keep their order, the new one third.
  const tabs = [...body.matchAll(/<a href="\/\?tab=\w+[^"]*"[^>]*>(By [^<]+|All checks)<\/a>/g)].map(m => m[1]);
  assert.deepEqual(tabs, ['By server', 'By service', 'By issue type', 'All checks']);

  for (const sort of ['issues', 'critical', 'warning']) {
    await get(app, `/?tab=server&sort=${sort}`);
    const c = api.calls.filter(x => x.path === '/api/v1/dashboard').at(-1);
    assert.equal(c.query.get('sort'), sort, 'the new sorts work on every grouped tab');
    assert.equal(c.query.get('view'), 'server');
  }
  await get(app, '/?tab=type&sort=bogus');
  assert.equal(api.calls.filter(c => c.path === '/api/v1/dashboard').at(-1).query.get('sort'), null);
});

test('Sort select offers the group sorts', async t => {
  const { app } = await withApp(t, { dashboard: typeDashboard() });
  const { body } = await get(app, '/?tab=type&sort=critical');
  for (const [value, text] of [['issues', 'Most issues'], ['critical', 'Most critical'], ['warning', 'Most warnings'], ['hosts', 'Most hosts affected']]) {
    assert.match(body, new RegExp(`<option value="${value}"( selected)?>${text}</option>`), value);
  }
  assert.ok(body.includes('<option value="critical" selected>Most critical</option>'));
  assert.ok(body.includes('<option value="">Problems first</option>'));
});

test('issue type summary lists every type, issues first, with sort and filter links', async t => {
  const { app, state } = await withApp(t, { dashboard: typeDashboard() });
  const body = (await get(app, '/?tab=type')).body;
  const sum = summaryOf(body);
  assert.ok(sum, 'summary present');
  assert.ok(body.indexOf('data-type-summary') < body.indexOf('group-header'), 'summary above the grouped table');
  assert.deepEqual(summaryTypes(sum), ['disk', 'pm2', 'cpu', 'x&lt;img src=x onerror=1&gt;', 'memory']);

  // Headers: Type (most issues), Down / Critical, Warning, Unknown, Hosts affected, Total.
  const ths = [...sum.matchAll(/<th[^>]*>(.*?)<\/th>/g)].map(m => m[1].replace(/<[^>]+>/g, ''));
  assert.deepEqual(ths, ['Type', 'Down / Critical', 'Warning', 'Unknown', 'Hosts affected', 'Total']);
  assert.ok(sum.includes('<th aria-sort="descending"><a href="/?tab=type&amp;sort=issues" title="Most issues first (down, warning and unknown)" class="active" aria-current="true">Type</a></th>'),
    'with no group sort the summary is in most-issues order');
  for (const s of ['critical', 'warning', 'hosts']) {
    assert.match(sum, new RegExp(`<th><a href="/\\?tab=type&amp;sort=${s}" title="[^"]+">`), s);
  }
  assert.ok(sum.includes('<th>Unknown</th>'));
  assert.ok(sum.includes('<th>Total</th>'));

  // Non-zero counts link to All checks filtered to the type and status.
  const diskRow = /<tr data-type="disk">([\s\S]*?)<\/tr>/.exec(sum)[1];
  assert.ok(diskRow.includes('<td>Disk</td>'), diskRow);
  assert.ok(diskRow.includes('<a href="/?tab=all&amp;type=disk&amp;status=down">3</a>'));
  assert.ok(diskRow.includes('<a href="/?tab=all&amp;type=disk&amp;status=warning">1</a>'));
  assert.ok(diskRow.includes('<td>0</td>'), 'no unknown: no link');
  assert.ok(diskRow.includes('<a href="/?tab=server&amp;type=disk">3</a>'), 'hosts affected opens the servers with that type');
  assert.ok(diskRow.includes('<a href="/?tab=all&amp;type=disk">40</a>'));
  const pm2Row = /<tr data-type="pm2">([\s\S]*?)<\/tr>/.exec(sum)[1];
  assert.ok(pm2Row.includes('<a href="/?tab=all&amp;type=pm2&amp;status=unknown">1</a>'));
  assert.ok(pm2Row.includes('<td>PM2 &lt;b&gt;apps <span class="help-text">pm2</span></td>'), 'a title other than the type names the type too');

  // A type without issues stays listed, dim, without status links.
  const memRow = /<tr data-type="memory" class="dim">([\s\S]*?)<\/tr>/.exec(sum)[1];
  assert.ok(!memRow.includes('status='), memRow);
  assert.ok(memRow.includes('<a href="/?tab=all&amp;type=memory">20</a>'));
  assert.equal((sum.match(/class="dim"/g) || []).length, 1);

  // Header links keep the filters.
  state.dashboard = typeDashboard();
  const filtered = summaryOf((await get(app, '/?tab=type&sort=warning&tag=env:prod&q=web')).body);
  assert.ok(filtered.includes('href="/?tab=type&amp;sort=hosts&amp;tag=env%3Aprod&amp;q=web"'), filtered);
});

test('issue type summary follows the sort', async t => {
  const { app } = await withApp(t, { dashboard: typeDashboard() });
  const order = async sort => summaryTypes(summaryOf((await get(app, `/?tab=type&sort=${sort}`)).body));
  const xss = 'x&lt;img src=x onerror=1&gt;';
  assert.deepEqual(await order('issues'), ['disk', 'pm2', 'cpu', xss, 'memory']);
  assert.deepEqual(await order('critical'), ['disk', 'pm2', 'cpu', xss, 'memory']);
  assert.deepEqual(await order('warning'), ['cpu', 'disk', xss, 'pm2', 'memory'], 'ties keep central order; no issues last');
  assert.deepEqual(await order('hosts'), ['disk', 'pm2', 'cpu', xss, 'memory']);
  assert.deepEqual(await order('name'), ['disk', 'pm2', 'cpu', xss, 'memory'], 'other sorts keep most issues');

  const body = (await get(app, '/?tab=type&sort=warning')).body;
  assert.ok(body.includes('<th aria-sort="descending"><a href="/?tab=type&amp;sort=warning" title="Most warnings first" class="active" aria-current="true">Warning</a></th>'));
  assert.equal((summaryOf(body).match(/aria-sort/g) || []).length, 1, 'one active header');
});

test('issue type summary escapes type names', async t => {
  const { app } = await withApp(t, { dashboard: typeDashboard() });
  const { body } = await get(app, '/?tab=type');
  const sum = summaryOf(body);
  assert.ok(!sum.includes('<img'), sum);
  assert.ok(sum.includes('<tr data-type="x&lt;img src=x onerror=1&gt;">'));
  assert.ok(sum.includes('<td>x&lt;img src=x onerror=1&gt;</td>'), 'the title equals the type: shown once');
  assert.ok(sum.includes('<a href="/?tab=all&amp;type=x%3Cimg%20src%3Dx%20onerror%3D1%3E&amp;status=warning">1</a>'), sum);
  assert.ok(!body.includes('<img src=x'));
});

test('issue type summary only on its tab, and in the polled partial', async t => {
  const { app, state } = await withApp(t, { dashboard: typeDashboard() });
  const partial = await get(app, '/?tab=type&partial=1&sort=hosts');
  assert.equal(partial.status, 200);
  assert.ok(partial.body.startsWith('<div id="live"'), partial.body.slice(0, 40));
  assert.deepEqual(summaryTypes(summaryOf(partial.body)), ['disk', 'pm2', 'cpu', 'x&lt;img src=x onerror=1&gt;', 'memory']);
  assert.ok(partial.body.includes('class="active" aria-current="true">Hosts affected</a>'));
  assert.ok(partial.body.includes('group-header'), 'the grouped table is still there');
  assert.ok(!partial.body.includes('uptight-filters'));

  for (const tab of ['server', 'service', 'all']) {
    state.dashboard = { ...dashboard(), type_counts: typeCounts() };
    assert.ok(!(await get(app, `/?tab=${tab}`)).body.includes('data-type-summary'), tab);
  }
  // An older central without type_counts: no summary, the page still works.
  state.dashboard = typeDashboard({ type_counts: undefined });
  const old = await get(app, '/?tab=type');
  assert.equal(old.status, 200);
  assert.ok(!old.body.includes('data-type-summary'));
  // The tiles row is unchanged.
  assert.match(old.body, /<b>45<\/b>\s*Up/);
  assert.match(old.body, /<b>1<\/b>\s*Down \/ Critical/);
  assert.match(old.body, /<b>2<\/b>\s*Warning/);
});

test('type groups show hosts affected, a Where column and can be hidden', async t => {
  const { app } = await withApp(t, { dashboard: typeDashboard() });
  const { body } = await get(app, '/?tab=type');
  assert.ok(body.includes('<strong>Disk</strong>'));
  assert.match(body, /<span class="help-text">3 of 40 critical, 1 of 40 warning · 3 hosts affected<\/span>/);
  const mem = body.indexOf('<strong>Memory</strong>');
  assert.ok(mem > 0);
  assert.match(body.slice(mem, mem + 200), /<span class="help-text">all 20 up<\/span>/, 'no hosts note without problems');
  assert.ok(body.includes('>Where<'), 'type groups mix servers');
  assert.ok(body.includes('web2.example'));
  assert.ok(hideForm(body, 'type%3Adisk'), 'an open type group can be hidden');
  assert.ok(!body.includes('data-fill-target="disk"'), 'no mute button on a type group');

  const res = await post(app, '/dashboard/groups/type%3Adisk/hide', { return_to: '/?tab=type' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/?tab=type');
  const v = /^uptight_hidden_groups=([^;]*)/.exec(cookieOf(res))[1];
  assert.deepEqual(decodeURIComponent(v).split(',').map(decodeURIComponent), ['type:disk']);
});

test('typeSummary orders and links', () => {
  const { typeSummary } = require('../src/typesummary');
  const f = { tab: 'type', tag: [] };
  const s = typeSummary(typeCounts(), { ...f, sort: 'warning' });
  assert.deepEqual(s.rows.map(r => r.type), ['cpu', 'disk', XSS_TYPE, 'pm2', 'memory']);
  assert.deepEqual(s.rows.map(r => r.dim), [false, false, false, false, true]);
  assert.deepEqual(s.columns.map(c => [c.sort, c.active]),
    [['issues', false], ['critical', false], ['warning', true], ['', false], ['hosts', false], ['', false]]);
  assert.deepEqual(s.rows[1].cells.map(c => c.n), [3, 1, 0, 3, 40]);
  assert.deepEqual(typeSummary(undefined, f), { columns: typeSummary([], f).columns, rows: [] });
  // Malformed items are dropped or read as zero; an empty type gets no links.
  const odd = typeSummary([null, 'x', { type: 5 }, { type: '', title: 'No type', counts: { down: 2, total: 2 } },
    { type: 'y', counts: { down: -1, warning: '3', total: 1.5 }, hosts_affected: 'many' }], f);
  assert.deepEqual(odd.rows.map(r => [r.type, r.title, r.dim]), [['', 'No type', false], ['y', 'y', true]]);
  assert.ok(odd.rows[0].cells.every(c => c.href === ''));
  assert.deepEqual(odd.rows[1].cells.map(c => c.n), [0, 0, 0, 0, 0]);
});

test('hidden groups accept type keys', () => {
  const hidden = require('../src/hiddengroups');
  assert.ok(hidden.validKey('type:disk'));
  assert.ok(hidden.validKey('type:'));
  assert.ok(!hidden.validKey('types:disk'));
  assert.ok(!hidden.validKey('type:a\nb'));
});

// BY_TYPE is a by_type fixture in central's order, with a hostile type.
const BY_TYPE = [
  { type: 'disk', title: 'Disk', down: 2, warning: 1 },
  { type: 'cpu', title: 'CPU', down: 1, warning: 0 },
  { type: 'x"><script>1</script>', title: 'X<b>', down: 0, warning: 3 },
  { type: 'memory', title: 'Memory', down: 0, warning: 1 },
];

// chipsOf is the problems by type strip of body, '' when there is none.
function chipsOf(body) {
  const from = body.indexOf('<nav class="uptight-type-chips');
  if (from < 0) return '';
  return body.slice(from, body.indexOf('</nav>', from) + 6);
}

test('problems by type chips on every tab, above the table, filtering by type', async t => {
  const { app, state } = await withApp(t, { dashboard: { ...dashboard(), by_type: BY_TYPE } });
  for (const tab of ['server', 'service', 'type', 'all']) {
    const { body } = await get(app, `/?tab=${tab}&status=down&q=web`);
    const chips = chipsOf(body);
    assert.ok(chips, tab);
    assert.ok(body.indexOf('data-type-chips') < body.indexOf('<table'), `${tab}: chips above the table`);
    assert.ok(chips.includes(`href="/?tab=${tab}&amp;type=disk&amp;status=down&amp;q=web"`), `${tab}: keeps the filters`);
  }
  const { body } = await get(app, '/');
  const chips = chipsOf(body);
  assert.match(chips, /<a class="badge danger" href="\/\?tab=server&amp;type=disk" data-type="disk" title="Show only Disk">Disk 2 down · 1 warning<\/a>/);
  assert.match(chips, /<a class="badge danger" [^>]*>CPU 1 down<\/a>/);
  assert.match(chips, /<a class="badge warning" [^>]*>Memory 1 warning<\/a>/);
  // Everything is escaped.
  assert.ok(!chips.includes('<script>'));
  assert.ok(!chips.includes('X<b>'));
  assert.ok(chips.includes('X&lt;b&gt; 3 warnings'));
  assert.ok(chips.includes('data-type="x&#34;&gt;&lt;script&gt;1&lt;/script&gt;"'));
  assert.ok(chips.includes('type=x%22%3E%3Cscript%3E1%3C%2Fscript%3E'));
  assert.deepEqual([...chips.matchAll(/data-type="([^"]*)"/g)].map(m => m[1]).slice(0, 2), ['disk', 'cpu'], 'central order');
  assert.ok(!chips.includes('data-clear-type'), 'no filter, nothing to clear');

  // The active chip is highlighted and clears the filter, as does × all types.
  const active = chipsOf((await get(app, '/?tab=all&type=disk&sort=name')).body);
  assert.match(active, /<a class="badge danger active" href="\/\?tab=all&amp;sort=name" data-type="disk" aria-current="true" title="Show all types">/);
  assert.match(active, /<a class="badge danger" href="\/\?tab=all&amp;sort=name&amp;type=cpu" data-type="cpu"/);
  assert.match(active, /<a class="help-text" href="\/\?tab=all&amp;sort=name" data-clear-type>× all types<\/a>/);

  // The polled partial carries them.
  const partial = await get(app, '/?partial=1');
  assert.ok(partial.body.startsWith('<div id="live"'));
  assert.ok(chipsOf(partial.body));

  // No problems (or an older central without by_type): no strip.
  state.dashboard = { ...dashboard(), by_type: [] };
  assert.equal(chipsOf((await get(app, '/')).body), '');
  state.dashboard = dashboard();
  const old = await get(app, '/');
  assert.equal(old.status, 200);
  assert.equal(chipsOf(old.body), '');
});

test('typeChips text, levels and malformed items', () => {
  const { typeChips, chipText } = require('../src/typechips');
  assert.equal(chipText({ title: 'Disk', down: 2, warning: 1 }), 'Disk 2 down · 1 warning');
  assert.equal(chipText({ title: 'CPU', down: 1, warning: 0 }), 'CPU 1 down');
  assert.equal(chipText({ title: 'Memory', down: 0, warning: 2 }), 'Memory 2 warnings');
  const href = t => (t === undefined ? 'ALL' : `T:${t}`);
  assert.equal(typeChips(undefined, '', href), null);
  assert.equal(typeChips([], 'disk', href), null);
  const c = typeChips([null, 'x', { type: 5 }, { type: '', down: 3 }, { type: 'up', down: 0, warning: 0 },
    { type: 'neg', down: -1, warning: '2' }, { type: 'disk', down: 1, warning: 0 }, { type: 'pm2', title: '', warning: 1 }], 'disk', href);
  assert.deepEqual(c.chips.map(x => [x.type, x.title, x.level, x.active, x.href, x.text]), [
    ['disk', 'disk', 'danger', true, 'ALL', 'disk 1 down'],
    ['pm2', 'pm2', 'warning', false, 'T:pm2', 'pm2 1 warning'],
  ]);
  assert.equal(c.clearHref, 'ALL');
  assert.equal(typeChips([{ type: 'disk', down: 1 }], undefined, href).clearHref, '');
});
