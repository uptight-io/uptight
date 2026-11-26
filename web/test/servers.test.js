'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const servers = require('../src/routes/servers');

const SUMMARY = { up: 3, down: 1, warning: 0, unknown: 0, muted: 0, waiting: 0, open_incidents: 1, config_ok: true };
const AGO = new Date(Date.now() - 5 * 60000).toISOString();
const ID = '0123456789abcdef0123456789abcdef';

function row(o = {}) {
  return {
    id: ID, source: 'agent', display_host: 'web1', hostname: 'web1.internal', last_seen_at: AGO, silent: false,
    status: 'down', status_label: 'down',
    facts: { os_name: 'Ubuntu 24.04 LTS', kernel: '6.8.0-45-generic', arch: 'x86_64', virt: 'ec2', instance_type: 't3.large', ip: '10.0.0.5', 'ec2.public_ipv4': '3.4.5.6' },
    tags: { env: 'prod', role: 'web', os_name: 'Ubuntu 24.04 LTS', host: 'web1', agent: ID },
    agent: { id: ID, version: '0.9.2', revoked: false, enrolled_at: AGO },
    counts: { total: 4, up: 3, warning: 0, down: 1, unknown: 0, critical: 0 },
    ...o,
  };
}

// pushRow is a server another source reports: no agent, no facts.
function pushRow(o = {}) {
  return {
    id: 'push-edge1', source: 'push:node', display_host: 'edge1', hostname: '', last_seen_at: AGO, silent: false,
    status: 'up', status_label: 'up', facts: {}, tags: {}, agent: null,
    counts: { total: 1, up: 1, warning: 0, down: 0, unknown: 0, critical: 0 }, ...o,
  };
}

function listBody(rows, o = {}) {
  return {
    sort: 'problems', page: 1, per_page: 50, total: rows.length, matched: rows.length,
    statuses: { total: rows.length, up: 1, warning: 0, down: 1, unknown: 0, critical: 0 }, servers: rows, ...o,
  };
}

function detailBody(o = {}) {
  return {
    ...row(),
    checks: [
      { name: 'web1:pm2:api', type: 'pm2', status: 'down', status_label: 'down', message: 'stopped', since: AGO,
        history_24h: 'oooooooooooooooooooooood', agent_id: ID, muted: true },
      { name: 'web1:agent', type: 'agent', status: 'up', status_label: 'up', message: 'push ok', since: AGO,
        history_24h: 'oooooooooooooooooooooooo', agent_id: ID },
    ],
    incidents: [
      { id: 482, check: 'web1:pm2:api', type: 'pm2', level: 'down', level_label: 'down', opened_at: AGO,
        duration_ms: 300000, message: 'stopped', acked_by: 'brandon', held: false, muted: true, kind: 'status' },
    ],
    ...o,
  };
}

async function withApp(t, state = {}) {
  const s = { list: [200, listBody([row(), pushRow()])], detail: [200, detailBody()], ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/servers': () => s.list,
    [`GET /api/v1/servers/${ID}`]: () => s.detail,
    'GET /api/v1/servers/push-edge1': () => [200, { ...pushRow(), checks: [], incidents: [] }],
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' } });
  return { status: res.status, body: await res.text() };
}

test('the header links Inventory and marks it on the page', async t => {
  const { app } = await withApp(t);
  const { status, body } = await get(app, '/servers');
  assert.equal(status, 200);
  assert.match(body, /<a href="\/servers" class="active" aria-current="page">Inventory<\/a>/);
  assert.match(body, /<title>Servers · Inventory · Uptight<\/title>/);
  const dash = await get(app, '/servers/nope-not-here');
  assert.match(dash.body, /<a href="\/servers">Inventory<\/a>/);
});

test('servers list: rows, facts, counts and links', async t => {
  const { app, api } = await withApp(t);
  const { status, body } = await get(app, '/servers');
  assert.equal(status, 200);
  assert.match(body, new RegExp(`<a href="/servers/${ID}"><strong>web1</strong></a>`));
  assert.match(body, /web1\.internal/);
  assert.match(body, /Ubuntu 24\.04 LTS · AWS EC2 t3\.large/);
  assert.match(body, /6\.8\.0-45-generic · x86_64/);
  assert.match(body, /10\.0\.0\.5/);
  assert.match(body, /public 3\.4\.5\.6/);
  assert.match(body, /1 of 4 down/);
  assert.match(body, /5 min ago/);
  assert.match(body, /0\.9\.2/);
  assert.match(body, /<span class="badge negative">Down<\/span>/);
  assert.match(body, /2 servers/);
  // No vulnerability counts (Community): no Vulns column.
  assert.ok(!body.includes('>Vulns<'));
  // The status filter shows the server counts.
  assert.match(body, /<option value="down">Down \/ Critical \(1\)<\/option>/);

  const call = api.calls.find(c => c.path === '/api/v1/servers');
  assert.equal(call.query.get('sort'), 'problems');
  assert.equal(call.query.get('page'), '1');
  assert.equal(call.query.get('status'), null);
});

test('a server without an agent renders with its source and no agent version', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/servers');
  assert.match(body, /<a href="\/servers\/push-edge1"><strong>edge1<\/strong><\/a> <span class="badge designation" title="Reported by push:node, not by an uptight-agent">push:node<\/span>/);
  const tr = body.slice(body.indexOf('data-id="push-edge1"'));
  assert.match(tr.slice(0, tr.indexOf('</tr>')), /<span class="help-text">none<\/span>/);

  const page = await get(app, '/servers/push-edge1');
  assert.equal(page.status, 200);
  assert.match(page.body, /data-no-agent>Reported by push:node/);
  assert.match(page.body, /This source reports no host facts/);
  assert.ok(!page.body.includes('Mute server'));
  assert.ok(!page.body.includes('/retire'));
  assert.match(page.body, /No checks on this server/);
  assert.match(page.body, /No open incidents/);
});

test('filters, sort and page are passed to the API and kept in links', async t => {
  const { app, api } = await withApp(t, {
    list: [200, listBody([row()], { sort: 'name', page: 2, per_page: 50, matched: 120, total: 130 })],
  });
  const { body } = await get(app, '/servers?status=down&q=web&sort=name&page=2');
  const call = api.calls.find(c => c.path === '/api/v1/servers');
  assert.equal(call.query.get('status'), 'down');
  assert.equal(call.query.get('q'), 'web');
  assert.equal(call.query.get('sort'), 'name');
  assert.equal(call.query.get('page'), '2');
  assert.match(body, /120 of 130 servers/);
  assert.match(body, /<option value="down" selected>/);
  assert.match(body, /value="web"/);
  assert.match(body, /<input type="hidden" name="sort" value="name">/);
  // Sort links keep the filters and go back to page 1.
  assert.match(body, /href="\/servers\?status=down&amp;q=web&amp;sort=last_seen"/);
  assert.match(body, /<a href="\/servers\?status=down&amp;q=web">Status<\/a>/);
  assert.match(body, /aria-sort="ascending"><a href="\/servers\?status=down&amp;q=web&amp;sort=name" class="active">Server ▾<\/a>/);
  // 120 matches at 50 a page: the pager.
  assert.match(body, /class="pagination"/);
  assert.match(body, /of 3 /);
});

test('bad filters are dropped, not sent', async t => {
  const { app, api } = await withApp(t);
  const { status } = await get(app, '/servers?status=critical&sort=bogus&page=-1');
  assert.equal(status, 200);
  const call = api.calls.find(c => c.path === '/api/v1/servers');
  assert.equal(call.query.get('status'), null);
  assert.equal(call.query.get('sort'), 'problems');
  assert.equal(call.query.get('page'), '1');
});

test('an older central without the servers API shows a note', async t => {
  const { app } = await withApp(t, { list: [404, { error: 'not found' }] });
  const { status, body } = await get(app, '/servers');
  assert.equal(status, 200);
  assert.match(body, /data-servers-note>This central does not provide servers yet/);
});

test('empty fleet and no match read differently', async t => {
  const empty = await withApp(t, { list: [200, listBody([])] });
  assert.match((await get(empty.app, '/servers')).body, /No servers yet: enroll an agent/);
  const none = await withApp(t, { list: [200, listBody([], { total: 4, matched: 0 })] });
  assert.match((await get(none.app, '/servers?q=zzz')).body, /No server matches these filters/);
});

test('vulnerability counts add a Vulns column (Pro)', async t => {
  const { app } = await withApp(t, {
    list: [200, listBody([row({ vulnerabilities: { actionable: 3, total: 11 } }), pushRow()])],
  });
  const { body } = await get(app, '/servers');
  assert.match(body, />Vulns</);
  assert.match(body, /<span class="badge danger">3<\/span>/);
  assert.match(body, /3 to act on now, 11 open matches/);
  // Only a build with the Security page (Pro) links the count to it.
  const pro = require('../src/routes').includes('security');
  assert.equal(body.includes('/security?'), pro);
});

test('server page: facts, tags, checks, incidents and actions', async t => {
  const { app } = await withApp(t);
  const { status, body } = await get(app, `/servers/${ID}`);
  assert.equal(status, 200);
  assert.match(body, /<a href="\/servers">Servers<\/a><span>web1<\/span>/);
  assert.match(body, /<title>web1 · Uptight<\/title>/);
  assert.match(body, /<dt>OS<\/dt>\n<dd>Ubuntu 24\.04 LTS<\/dd>/);
  assert.match(body, /<dt>Kernel<\/dt>\n<dd>6\.8\.0-45-generic · x86_64<\/dd>/);
  assert.match(body, /<dt>Platform<\/dt>\n<dd>AWS EC2 t3\.large<\/dd>/);
  assert.match(body, /<dt>Public IP<\/dt>\n<dd>3\.4\.5\.6<\/dd>/);
  // Tags without the facts.
  assert.match(body, /<span class="badge designation">env=prod<\/span>/);
  assert.ok(!body.includes('os_name=Ubuntu'));
  // Checks with history and links.
  assert.match(body, /href="\/checks\/web1%3Apm2%3Aapi">web1:pm2:api<\/a>/);
  assert.match(body, /<span class="hist">(<i><\/i>){23}<i class="d"><\/i><\/span>/);
  assert.match(body, /<span class="badge designation">muted<\/span>/);
  // Incidents.
  assert.match(body, /<a href="\/incidents\/482" class="help-text">#482<\/a>/);
  assert.match(body, /brandon/);
  // Actions: mute by server, Fleet, and Retire through the Fleet route.
  assert.match(body, new RegExp(`data-fill-kind="server" data-fill-target="${ID}"`));
  assert.match(body, /id="mute-panel"/);
  assert.match(body, new RegExp(`action="/settings/fleet/${ID}/retire"`));
  assert.match(body, /data-confirm="Retire web1\?/);
  assert.match(body, /href="\/settings\?tab=fleet"/);
  assert.match(body, new RegExp(`<code>${ID}</code>`));
});

test('server page: silent, revoked and critical', async t => {
  const { app } = await withApp(t, {
    detail: [200, detailBody({ silent: true, status: 'down', status_label: 'critical', agent: { id: ID, version: '0.9.2', revoked: true } })],
  });
  const { body } = await get(app, `/servers/${ID}`);
  assert.match(body, /<span class="badge negative">Critical<\/span>/);
  assert.match(body, />silent<\/span>/);
  assert.match(body, />revoked<\/span>/);
  assert.match(body, /data-silent>This server stopped reporting/);
});

test('server page: vulnerability counts', async t => {
  const { app } = await withApp(t, { detail: [200, detailBody({ vulnerabilities: { actionable: 0, total: 1 } })] });
  const { body } = await get(app, `/servers/${ID}`);
  assert.match(body, /data-vulns>none to act on now, 1 open match/);
  const pro = require('../src/routes').includes('security');
  assert.equal(body.includes('Open in Security'), pro);
});

test('unknown server is a 404 page', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/servers/ffffffffffffffffffffffffffffffff');
  assert.equal(res.status, 404);
  assert.match(res.body, /Server not found/);
  const slash = await get(app, '/servers/a%2Fb');
  assert.equal(slash.status, 404);
});

test('helpers', () => {
  assert.equal(servers.serverHref(ID), `/servers/${ID}`);
  assert.equal(servers.serverHref("a b'c"), '/servers/a%20b%27c');
  assert.equal(servers.usableId(ID), true);
  assert.equal(servers.usableId('..'), false);
  assert.equal(servers.usableId('a/b'), false);
  assert.equal(servers.usableId('x'.repeat(257)), false);
  assert.equal(servers.vulnsCell(row(), true), '–');
  assert.match(servers.vulnsCell(row({ vulnerabilities: { actionable: 2, total: 5 } }), true),
    new RegExp(`^<a href="/security\\?agent=${ID}" title="2 to act on now, 5 open matches"><span class="badge danger">2</span></a>$`));
  assert.equal(servers.vulnsCell(pushRow({ vulnerabilities: { actionable: 0, total: 0 } }), true),
    '<span title="0 to act on now, 0 open matches">0</span>');
  assert.equal(servers.sourceBadge(row()), '');
  assert.deepEqual(servers.otherTags({ role: 'web', os: 'ubuntu', env: 'prod' }), [['env', 'prod'], ['role', 'web']]);
  assert.equal(servers.sortHref({ path: '/servers', query: { q: 'x', page: '3', sort: 'name' } }, 'problems'), '/servers?q=x');
  assert.equal(servers.sortHref({ path: '/servers', query: {} }, 'last_seen'), '/servers?sort=last_seen');
});
