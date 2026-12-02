'use strict';

// Roles and permissions in the web (src/perm.js), GET /api/v1/me per page,
// res.locals.can, the permission and account error pages, and the
// "everyone is admin" banner.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { startFakeApi, startApp, tokenFor } = require('./helpers');
const perm = require('../src/perm');

const SUMMARY = { servers: { total: 0, ok: 0, warn: 0, crit: 0 }, checks: { total: 0 }, incidents: { open: 0 }, waiting: 0 };

function me(role, { username = 'alice', perms } = {}) {
  return {
    user: { id: 7, username, display_name: '', email: '', kind: 'person', origin: 'header', role, role_source: 'default' },
    principal: { kind: 'header', auth: 'header' },
    permissions: perms || [...perm.permsOf(role)],
    mode: 'header',
  };
}

test('the role table matches central (internal/authz/roles.go)', () => {
  assert.deepEqual(perm.ROLES, ['none', 'viewer', 'responder', 'editor', 'admin']);
  assert.deepEqual([...perm.permsOf('none')].sort(), ['public', 'self']);
  assert.deepEqual([...perm.permsOf('viewer')].sort(), ['maintenance.read', 'public', 'read', 'self']);
  const responder = perm.permsOf('responder');
  for (const p of ['incident.ack', 'mute.write', 'maintenance.write', 'oncall.override', 'check.run', 'statuspage.note']) assert.ok(responder.has(p), p);
  assert.ok(!responder.has('config.write'));
  const editor = perm.permsOf('editor');
  for (const p of ['config.write', 'config.test', 'config.reload', 'discovery.decide', 'vuln.accept', 'vuln.feeds']) assert.ok(editor.has(p), p);
  assert.ok(!editor.has('config.secrets'));
  const admin = perm.permsOf('admin');
  for (const p of ['config.secrets', 'agent.manage', 'vuln.remediate', 'audit.read', 'user.manage', 'token.manage']) assert.ok(admin.has(p), p);
  assert.ok(!admin.has('auth.flow'), 'only the relay token holds auth.flow');
  assert.equal(admin.size, perm.PERMS.length - 1);
  assert.equal(perm.permsOf('root').size, 0);

  // Every permission central names (perms.go allPerms) is known here, in order.
  const goFile = path.join(__dirname, '..', '..', 'internal', 'authz', 'perms.go');
  if (fs.existsSync(goFile)) {
    const src = fs.readFileSync(goFile, 'utf8');
    const consts = Object.fromEntries([...src.matchAll(/^\s+(\w+)\s+Perm = "([a-z.]+)"/gm)].map(m => [m[1], m[2]]));
    const order = /var allPerms = \[\]Perm\{([\s\S]*?)\n\}/.exec(src)[1].match(/\w+/g).map(n => consts[n]);
    assert.deepEqual(order, perm.PERMS);
  }
});

test('roleFor and needsText name the lowest role', () => {
  assert.equal(perm.roleFor('read'), 'viewer');
  assert.equal(perm.roleFor('incident.ack'), 'responder');
  assert.equal(perm.roleFor('config.write'), 'editor');
  assert.equal(perm.roleFor('user.manage'), 'admin');
  assert.equal(perm.roleFor('auth.flow'), '');
  assert.equal(perm.needsText('config.write'), 'You need the editor role to do this. Ask an admin to change your role (Settings → Users).');
  assert.equal(perm.needsText('nope'), 'You do not have permission to do this. Ask an admin (Settings → Users).');
});

test('parseMe keeps well-formed fields only; canFor without /me allows all', () => {
  const m = perm.parseMe({ ...me('viewer'), permissions: ['read', 'READ', 7, 'self', 'x y'] });
  assert.equal(m.role, 'viewer');
  assert.equal(m.user.username, 'alice');
  assert.deepEqual([...m.perms], ['read', 'self']);
  assert.equal(m.mode, 'header');
  const can = perm.canFor(m);
  assert.equal(can('read'), true);
  assert.equal(can('config.write'), false);

  const api = perm.parseMe({ user: null, permissions: ['read'], principal: { kind: 'api_token' }, mode: 'native' });
  assert.equal(api.user, null);
  assert.equal(api.role, '');
  assert.equal(api.kind, 'api_token');
  assert.equal(api.mode, 'native');
  assert.deepEqual([...perm.parseMe('junk').perms], []);
  assert.equal(perm.canFor(null)('anything'), true);
});

// PROBE replaces the Settings view: it prints can() for a few permissions
// and the role, inside the usual page shell (top.ejs, with its banners).
const PROBE = "<%- include('partials/top') %><p id=\"can\"><%= ['read','incident.ack','config.write','user.manage'].map(p => p + '=' + can(p)).join(' ') %> role=<%= role %></p><%- include('partials/bottom') %>";

// withProbe starts a fake API answering /me with meAnswer (an answer
// [status, body], or a function returning one) and the few routes the
// Settings channels tab needs, and uptight-web with the probe view.
async function withProbe(t, meAnswer, env = {}, extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-perm-'));
  fs.writeFileSync(path.join(dir, 'settings.ejs'), PROBE);
  const routes = {
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/config/channels': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/incidents': () => [200, { items: [], next_cursor: null }],
    ...extra,
  };
  if (meAnswer) routes['GET /api/v1/me'] = typeof meAnswer === 'function' ? meAnswer : () => meAnswer;
  const api = await startFakeApi(routes);
  const app = await startApp(api.url, env, { views: [dir, path.join(__dirname, '..', 'views')] });
  t.after(async () => {
    await app.close();
    await api.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { api, app };
}

const SETTINGS = '/settings?tab=channels';

async function getPage(app, p, headers = {}) {
  const res = await fetch(`${app.url}${p}`, { headers, redirect: 'manual' });
  return { status: res.status, body: await res.text(), headers: res.headers };
}

test('a rendered page asks /me once; redirects and error pages do not', async t => {
  const { api, app } = await withProbe(t, [200, me('responder')]);
  const res = await getPage(app, SETTINGS, { 'X-Forwarded-User': 'alice' });
  assert.equal(res.status, 200, res.body);
  const mes = api.calls.filter(c => c.path === '/api/v1/me');
  assert.equal(mes.length, 1);
  assert.equal(mes[0].headers['x-forwarded-user'], 'alice');

  api.calls.length = 0;
  const missing = await getPage(app, '/no-such-page', { 'X-Forwarded-User': 'alice' });
  assert.equal(missing.status, 404);
  assert.equal(api.calls.filter(c => c.path === '/api/v1/me').length, 0);
});

test('can() in a view follows /me; without /me every control shows', async t => {
  for (const [answer, want] of [
    [[200, me('responder')], 'read=true incident.ack=true config.write=false user.manage=false role=responder'],
    [[200, me('viewer')], 'read=true incident.ack=false config.write=false user.manage=false role=viewer'],
    [[200, me('admin')], 'read=true incident.ack=true config.write=true user.manage=true role=admin'],
    [[404, { error: 'not found' }], 'read=true incident.ack=true config.write=true user.manage=true role='],
    [[500, { error: 'boom' }], 'read=true incident.ack=true config.write=true user.manage=true role='],
  ]) {
    const { app } = await withProbe(t, answer);
    const res = await getPage(app, SETTINGS, { 'X-Forwarded-User': 'alice' });
    assert.equal(res.status, 200, res.body);
    assert.ok(res.body.includes(want), `${JSON.stringify(answer)}: ${res.body}`);
    if (answer[0] === 500) {
      assert.ok(app.logLines.some(l => /"msg":"me unavailable"/.test(l)), 'a failed /me is logged');
    }
  }
});

test('a permission refusal renders the needs-role page', async t => {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/me': () => [200, me('viewer')],
    'POST /api/v1/incidents/5/ack': () => [403, { error: 'forbidden', needs_permission: 'incident.ack' }],
    'GET /api/v1/incidents': () => [403, { error: 'forbidden', needs_permission: 'read' }],
  });
  const app = await startApp(api.url);
  t.after(async () => { await app.close(); await api.close(); });

  const page = await getPage(app, '/incidents', { 'X-Forwarded-User': 'alice' });
  assert.equal(page.status, 403);
  assert.match(page.body, /Waiting for access/, 'only a user with no role lacks read');
  assert.doesNotMatch(page.body, /UPTIGHT_API_TOKEN/);

  const { ApiError } = require('../src/api');
  const err = new ApiError(403, { error: 'forbidden', needs_permission: 'incident.ack' });
  assert.equal(err.message, 'You need the responder role to do this. Ask an admin to change your role (Settings → Users).');
  assert.equal(err.needsPermission, 'incident.ack');
  assert.equal(err.needsLicense, '');
  const edition = new ApiError(403, { error: 'the audit log needs an Uptight Team license', needs: 'audit_log' });
  assert.equal(edition.needsLicense, 'audit_log');
  assert.equal(edition.needsPermission, '');
  assert.equal(new ApiError(403, { error: 'reauthenticate', reauth: true }).reauth, true);
  assert.equal(new ApiError(401, { error: 'unauthorized', reason: 'login_required' }).reason, 'login_required');
});

test('a disabled user, a header conflict and an edition refusal get their own pages', async t => {
  const cases = [
    [[401, { error: 'unauthorized', reason: 'user_disabled' }], 403, /Account disabled/, /Your Uptight account is disabled\. Ask an admin to enable it/],
    [[403, { error: 'forbidden' }], 403, /Access refused/, /Ask an admin \(Settings → Users\)/],
    [[403, { error: 'audit log needs an Uptight Team license', needs: 'audit_log' }], 403, /Not available in this edition/, /needs an Uptight Team license/],
    [[400, { error: 'bad_request', reason: 'header_not_accepted' }], 503, /Sign-in is changing/, /changed how people sign in/],
  ];
  for (const [answer, status, title, text] of cases) {
    const api = await startFakeApi({ 'GET /api/v1/summary': () => [200, SUMMARY], 'GET /api/v1/me': () => answer, 'GET /api/v1/incidents': () => answer });
    const app = await startApp(api.url);
    const page = await getPage(app, '/incidents', { 'X-Forwarded-User': 'alice' });
    await app.close();
    await api.close();
    assert.equal(page.status, status, JSON.stringify(answer));
    assert.match(page.body, title);
    assert.match(page.body, text);
  }
});

test('a 401 without a reason names UPTIGHT_WEB_TOKEN', async t => {
  const relay = 'r'.repeat(40);
  const api = await startFakeApi({ 'GET /api/v1/summary': () => [401, { error: 'unauthorized' }], 'GET /api/v1/incidents': () => [401, { error: 'unauthorized', reason: 'no_credentials' }] });
  const app = await startApp(api.url, { UPTIGHT_WEB_TOKEN: relay, UPTIGHT_API_TOKEN: '' });
  t.after(async () => { await app.close(); await api.close(); });
  const page = await getPage(app, '/incidents');
  assert.equal(page.status, 502);
  assert.match(page.body, /UPTIGHT_WEB_TOKEN in \/etc\/uptight\/web\.env is one of central&#39;s relay tokens/);
  assert.doesNotMatch(page.body, /UPTIGHT_WEB_AUTH|UPTIGHT_API_TOKEN/);
  assert.ok(!page.body.includes(relay));
});

test('a pending user (no role yet) is told they wait for access, with a link that works', async t => {
  const refused = () => [403, { error: 'forbidden', needs_permission: 'read' }];
  const api = await startFakeApi({
    'GET /api/v1/me': () => [200, me('none', { username: 'carol' })],
    'GET /api/v1/summary': refused,
    'GET /api/v1/dashboard': refused,
    'GET /api/v1/incidents': refused,
  });
  const app = await startApp(api.url);
  t.after(async () => { await app.close(); await api.close(); });
  for (const p of ['/', '/incidents']) {
    const page = await getPage(app, p, { 'X-Forwarded-User': 'carol' });
    assert.equal(page.status, 403, page.body);
    assert.match(page.body, /<h1>Waiting for access<\/h1>/);
    assert.match(page.body, /no role yet/);
    assert.match(page.body, /<a href="\/account">Your account<\/a>/);
    assert.doesNotMatch(page.body, /Back to the dashboard/);
    assert.doesNotMatch(page.body, /Not allowed/);
    // The menu offers no page that would refuse them.
    const nav = /<nav class="app-nav" aria-label="Main">([\s\S]*?)<\/nav>/.exec(page.body)[1];
    assert.doesNotMatch(nav, /href="\/settings"|href="\/checks"|href="\/incidents"/);
  }
});

test('admins see the everyone-is-admin banner on Settings when no identity header came', async t => {
  let answer = me('admin', { username: 'web' });
  const { app } = await withProbe(t, () => [200, answer]);
  const banner = /Anyone who can reach uptight-web acts as <strong>web<\/strong> \(admin\)/;

  const settings = await getPage(app, SETTINGS);
  assert.equal(settings.status, 200, settings.body);
  assert.match(settings.body, banner);
  assert.match(settings.body, /href="\/settings\?tab=users"/);

  // A proxy named the user: no banner.
  const named = await getPage(app, SETTINGS, { 'X-Forwarded-User': 'web' });
  assert.equal(named.status, 200);
  assert.doesNotMatch(named.body, banner);

  // A poll of the page: no banner.
  const poll = await getPage(app, `${SETTINGS}&partial=1`);
  assert.doesNotMatch(poll.body, banner);

  // Other pages: no banner.
  const incidents = await getPage(app, '/incidents');
  assert.equal(incidents.status, 200, incidents.body);
  assert.doesNotMatch(incidents.body, banner);

  // The default user is no admin any more: no banner.
  answer = me('viewer', { username: 'web' });
  const lowered = await getPage(app, SETTINGS);
  assert.doesNotMatch(lowered.body, /Anyone who can reach uptight-web/);
});

test('the everyone-is-admin banner names a way out that works', async t => {
  const { app } = await withProbe(t, () => [200, me('admin', { username: 'web' })]);
  const settings = await getPage(app, SETTINGS);
  assert.equal(settings.status, 200, settings.body);
  // The viewer is web itself: central refuses to let it lower its own
  // role, and it is often the last admin. The banner says to close the
  // listener first, then lower web as another admin or on central.
  assert.match(settings.body, /can name any user in X-Forwarded-User/);
  // Built-in sign-in comes first: it needs no proxy to run.
  assert.match(settings.body, /Turn on built-in sign-in: <code>auth\.mode: native<\/code> and <code>public_url<\/code> in central's server\.yaml, then create the first admin with <code>sudo uptight users setup-link --admin <em>name<\/em><\/code> on central\. Or put uptight-web behind a sign-in proxy/);
  assert.match(settings.body, /set <code>auth\.header\.proxy_addrs<\/code> in server\.yaml to its address/);
  assert.doesNotMatch(settings.body, /UPTIGHT_WEB_AUTH|UPTIGHT_WEB_PROXY_ADDRS/);
  assert.match(settings.body, /make another user admin/);
  assert.match(settings.body, /<code>sudo uptight users set-role web viewer<\/code> on central/);
  assert.doesNotMatch(settings.body, /lower that user&#39;s role|lower that user's role/);
});

test('admins see on Settings → Users that header names are trusted from any address', async t => {
  const users = { 'GET /api/v1/users': () => [200, { items: [], next_cursor: null }] };
  const note = /uptight-web accepts X-Forwarded-User from any address/;
  const { app } = await withProbe(t, () => [200, me('admin')], {}, users);
  const page = await getPage(app, '/settings?tab=users', { 'X-Forwarded-User': 'alice' });
  assert.equal(page.status, 200, page.body);
  assert.match(page.body, note);
  assert.match(page.body, /auth\.header\.proxy_addrs/);
  // Not on other tabs, not in a poll.
  assert.doesNotMatch((await getPage(app, SETTINGS, { 'X-Forwarded-User': 'alice' })).body, note);
  assert.doesNotMatch((await getPage(app, '/settings?tab=users&partial=1', { 'X-Forwarded-User': 'alice' })).body, note);

  // With auth.header.proxy_addrs only the proxy reaches uptight-web.
  const { app: closed } = await withProbe(t, () => [200, me('admin')], { UPTIGHT_WEB_PROXY_ADDRS: '127.0.0.1, ::1' }, users);
  const ok = await getPage(closed, '/settings?tab=users', { 'X-Forwarded-User': 'alice' });
  assert.equal(ok.status, 200, ok.body);
  assert.doesNotMatch(ok.body, note);
});

test('no banner in demo mode or against a central without /me', async t => {
  const { app } = await withProbe(t, null);
  const page = await getPage(app, SETTINGS);
  assert.equal(page.status, 200, page.body);
  assert.doesNotMatch(page.body, /Anyone who can reach uptight-web/);

  const { app: demo } = await withProbe(t, [200, me('admin', { username: 'web' })], { UPTIGHT_WEB_DEMO: '1' });
  const d = await getPage(demo, SETTINGS);
  assert.equal(d.status, 200, d.body);
  assert.doesNotMatch(d.body, /Anyone who can reach uptight-web/);
});

test('a POST that redirects asks no /me', async t => {
  const api = await startFakeApi({
    'GET /api/v1/me': () => [200, me('responder')],
    'POST /api/v1/incidents/5/ack': () => [200, { id: 5 }],
  });
  const app = await startApp(api.url);
  t.after(async () => { await app.close(); await api.close(); });
  const body = new URLSearchParams({ _csrf: tokenFor('alice'), return_to: '/incidents' });
  const res = await fetch(`${app.url}/incidents/5/ack`, { method: 'POST', body, headers: { 'X-Forwarded-User': 'alice' }, redirect: 'manual' });
  assert.equal(res.status, 303);
  assert.equal(api.calls.filter(c => c.path === '/api/v1/me').length, 0);
});
