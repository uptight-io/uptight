'use strict';

// Settings → Users and Tokens (admins only) and the Account page: what each
// role sees, the calls each form makes, refusals shown on the page, and a
// new token shown exactly once.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { startFakeApi, startApp, tokenFor } = require('./helpers');
const perm = require('../src/perm');
const acc = require('../src/accounts');

const NOW = Date.now();
const MIN_AGO = new Date(NOW - 5 * 60000).toISOString();
const LATER = new Date(NOW + 90 * 86400000).toISOString();
const TOKEN = `upt_api_${'A'.repeat(43)}`;
const MCP_TOKEN = `upt_mcp_${'b'.repeat(43)}`;

function me(role, { id = 7, username = 'alice', mode = 'header', origin = 'header' } = {}) {
  return {
    user: { id, username, display_name: '', email: '', kind: 'person', origin, role, role_source: 'manual', status: 'active' },
    principal: { kind: 'header', auth: 'header', name: username, role },
    permissions: [...perm.permsOf(role)],
    mode,
  };
}

function user(o = {}) {
  return {
    id: 1, username: 'u', display_name: '', email: '', email_verified: false, kind: 'person', origin: 'header',
    role: 'viewer', role_source: 'default', pinned: false, status: 'active', invite: null, locked: false,
    locked_until: null, created_at: MIN_AGO, created_by: 'web', created_via: 'header', updated_at: MIN_AGO,
    updated_by: '', last_login_at: null, last_seen_at: MIN_AGO, disabled_at: null, disabled_by: '',
    has_password: false, totp: false, identities: 0, live_tokens: 0, last_token_use: null,
    ...o,
  };
}

function token(o = {}) {
  return {
    id: 4, name: 'ci', kind: 'api', display: 'upt_api_Ab3dE6gH…', owner_id: 20, owner: 'ci-bot', owner_kind: 'service',
    owner_status: 'active', role: 'responder', effective_role: 'responder', created_at: MIN_AGO, created_by: 'alice',
    expires_at: LATER, expired: false, last_used_at: null, last_used_ip: '', revoked_at: null, revoked_by: '',
    ...o,
  };
}

function session(o = {}) {
  return {
    id: 12, current: false, method: 'password+totp', device: false, provider: '', created_at: MIN_AGO, auth_at: MIN_AGO,
    last_seen_at: MIN_AGO, idle_expires_at: LATER, expires_at: LATER, ip: '203.0.113.4', user_agent: 'Firefox/140',
    ...o,
  };
}

const USERS = [
  user({ id: 7, username: 'alice', role: 'admin', role_source: 'manual', pinned: true }),
  user({ id: 8, username: 'bob', role: 'editor' }),
  user({ id: 9, username: 'carol', role: 'none' }),
  user({ id: 10, username: 'dave', role: 'admin', role_source: 'config' }),
  user({ id: 11, username: 'erin', status: 'disabled' }),
  user({ id: 20, username: 'ci-bot', kind: 'service', origin: 'native', role: 'responder', role_source: 'manual', pinned: true }),
];

// withApp starts a fake central answering /me with role (or [status, body])
// and uptight-web against it. routes add or replace fake routes.
async function withApp(t, role, routes = {}) {
  const meAnswer = Array.isArray(role) ? role : [200, typeof role === 'string' ? me(role) : role];
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, { waiting: 0 }],
    'GET /api/v1/me': () => meAnswer,
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/alerting': () => [200, { revision: '', checks: 0, facets: {}, channels: [], rules: [], coverage: [] }],
    'GET /api/v1/config/channels': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users': req => {
      const q = new URLSearchParams(req.url.split('?')[1] || '');
      let items = USERS;
      if (q.get('kind')) items = items.filter(u => u.kind === q.get('kind'));
      if (q.get('role')) items = items.filter(u => u.role === q.get('role'));
      if (q.get('status')) items = items.filter(u => u.status === q.get('status'));
      return [200, { items, next_cursor: null, pending: 1 }];
    },
    'GET /api/v1/tokens': () => [200, {
      items: [token(), token({ id: 5, name: 'old', owner: 'bob', owner_id: 8, owner_kind: 'person', role: 'editor', effective_role: '', owner_status: 'disabled' })],
      next_cursor: null,
      config: [{ name: 'api_token', kind: 'api_token', access: 'admin' }, { name: 'claude', kind: 'mcp', access: 'read, audit.read and maintenance.read' }],
      mcp_enabled: false,
    }],
    'GET /api/v1/me/tokens': () => [200, { items: [token({ id: 6, name: 'laptop', kind: 'mcp', owner: 'alice', owner_id: 7, owner_kind: 'person', role: 'viewer', effective_role: 'viewer' })], next_cursor: null, mcp_enabled: true }],
    'GET /api/v1/me/sessions': () => [200, { items: [], next_cursor: null }],
    ...routes,
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app };
}

async function get(app, path, actor = 'alice') {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': actor }, redirect: 'manual' });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

async function post(app, path, fields = {}, actor = 'alice') {
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': actor },
    body: new URLSearchParams({ _csrf: tokenFor(actor), ...fields }),
  });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

function calls(api, method, path) {
  return api.calls.filter(c => c.method === method && c.path === path);
}

function tabLabels(body) {
  const tabs = /<div class="tabs vertical[^"]*"[^>]*>([\s\S]*?)<\/div>/.exec(body);
  assert.ok(tabs, 'vertical tabs');
  return [...tabs[1].matchAll(/<a href="[^"]*"[^>]*>([^<]*)<\/a>/g)].map(m => m[1]);
}

// row is the <tr> of users-table for username.
function row(body, username) {
  const m = new RegExp(`<tr data-user="${username}"[\\s\\S]*?</tr>`).exec(body);
  assert.ok(m, `row ${username}`);
  return m[0];
}

test('Users and Tokens tabs show for admins only; others fall back to Alerting', async t => {
  for (const role of ['none', 'viewer', 'responder', 'editor']) {
    const { api, app } = await withApp(t, role);
    const res = await get(app, '/settings?tab=users');
    assert.equal(res.status, 200, `${role}: ${res.body}`);
    const labels = tabLabels(res.body);
    assert.ok(!labels.some(l => l.startsWith('Users')), `${role}: ${labels}`);
    assert.ok(!labels.includes('Tokens'), role);
    assert.match(res.body, /<a href="\/settings\?tab=alerting" class="active"/, role);
    assert.equal(calls(api, 'GET', '/api/v1/users').length, 0, `${role} never asks for users`);
    const tok = await get(app, '/settings?tab=tokens');
    assert.equal(calls(api, 'GET', '/api/v1/tokens').length, 0, role);
    assert.ok(!tok.body.includes('id="tokens-table"'), role);
  }
  const { app } = await withApp(t, 'admin');
  const res = await get(app, '/settings');
  const labels = tabLabels(res.body);
  assert.deepEqual(labels.slice(-4), ['Config', 'Users (1 pending)', 'Tokens', 'Audit']);
});

test('the pending badge counts users waiting for access, on every tab', async t => {
  const { api, app } = await withApp(t, 'admin', {
    'GET /api/v1/users': () => [200, { items: [], next_cursor: null, pending: 3 }],
  });
  const res = await get(app, '/settings?tab=channels');
  assert.ok(tabLabels(res.body).includes('Users (3 pending)'));
  const q = calls(api, 'GET', '/api/v1/users')[0].query;
  assert.equal(q.get('status'), 'active');
  assert.equal(q.get('role'), 'none');
});

test('the pending badge is left out when central cannot count', async t => {
  const { app } = await withApp(t, 'admin', { 'GET /api/v1/users': () => [500, { error: 'boom' }] });
  const res = await get(app, '/settings?tab=channels');
  assert.equal(res.status, 200);
  assert.ok(tabLabels(res.body).includes('Users'));
});

test('users list: pending first, your row and server.yaml roles have no controls', async t => {
  const { api, app } = await withApp(t, 'admin');
  const res = await get(app, '/settings?tab=users');
  assert.equal(res.status, 200, res.body);
  // One users request: the tab's own answer carries the pending count.
  assert.equal(calls(api, 'GET', '/api/v1/users').length, 1);
  const order = [...res.body.matchAll(/<tr data-user="([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual(order, ['carol', 'alice', 'bob', 'dave', 'erin', 'ci-bot']);
  assert.match(res.body, /data-users-pending/);
  assert.match(res.body, /1 person waits for access/);

  const carol = row(res.body, 'carol');
  assert.match(carol, /data-pending/);
  assert.match(carol, /badge actionable">pending/);
  assert.match(carol, /Give role/);
  // Give role starts at viewer and does not offer none: one click grants
  // access, never pins the pending state.
  assert.match(carol, /<option value="viewer" selected>/);
  assert.ok(!carol.includes('<option value="none"'), carol);

  const alice = row(res.body, 'alice');
  assert.match(alice, />you</);
  assert.match(alice, /pinned/);
  assert.ok(!alice.includes('<form'), 'no actions on your own row');

  const dave = row(res.body, 'dave');
  assert.match(dave, /set in server\.yaml/);
  assert.ok(!dave.includes('/role"'), 'no role form for a server.yaml role');
  assert.match(dave, /\/settings\/users\/10\/disable/);

  const bob = row(res.body, 'bob');
  assert.match(bob, /action="\/settings\/users\/8\/role"/);
  assert.match(bob, /<option value="editor" selected>/);
  for (const r of perm.ROLES) assert.match(bob, new RegExp(`<option value="${r}"`));
  assert.match(bob, /data-confirm="Disable bob\?/);

  const erin = row(res.body, 'erin');
  assert.match(erin, /action="\/settings\/users\/11\/enable"/);
  assert.ok(!erin.includes('/disable'));
  assert.ok(!erin.includes('/role"'));

  assert.match(row(res.body, 'ci-bot'), /service account/);
  assert.doesNotMatch(res.body, /data-passkey-count/, 'no passkeys in the list');
  assert.match(res.body, /data-user-create/);
  assert.match(res.body, /auth\.header\.default_role/);
});

test('users list filters reach central; pending view asks for role none', async t => {
  const { api, app } = await withApp(t, 'admin');
  await get(app, '/settings?tab=users&status=disabled&role=viewer&q=er');
  let q = calls(api, 'GET', '/api/v1/users').at(-1).query;
  assert.equal(q.get('status'), 'disabled');
  assert.equal(q.get('role'), 'viewer');
  assert.equal(q.get('q'), 'er');
  await get(app, '/settings?tab=users&status=bogus&role=root');
  q = calls(api, 'GET', '/api/v1/users').at(-1).query;
  assert.equal(q.get('status'), null);
  assert.equal(q.get('role'), null);
  const res = await get(app, '/settings?tab=users&view=pending');
  q = calls(api, 'GET', '/api/v1/users').at(-1).query;
  assert.equal(q.get('role'), 'none');
  assert.equal(q.get('status'), 'active');
  assert.match(res.body, /Waiting for access/);
  assert.ok(!res.body.includes('data-users-pending'));
});

test('users list escapes what central sends', async t => {
  const { app } = await withApp(t, 'admin', {
    'GET /api/v1/users': () => [200, { items: [user({ id: 30, username: '<script>x</script>', display_name: '"><b>', email: 'a@b' })], next_cursor: null, pending: 0 }],
  });
  const res = await get(app, '/settings?tab=users');
  assert.ok(!res.body.includes('<script>x'));
  assert.ok(!res.body.includes('"><b>'));
  assert.ok(res.body.includes('&lt;script&gt;x&lt;/script&gt;'));
});

test('users tab on a central without users says so', async t => {
  const { app } = await withApp(t, 'admin', { 'GET /api/v1/users': () => [404, { error: 'not found' }] });
  const res = await get(app, '/settings?tab=users');
  assert.equal(res.status, 200);
  assert.match(res.body, /This central has no users yet/);
});

test('setting a role pins it; refusals come back as the reason', async t => {
  let answer = [200, { user: user({ id: 8, username: 'bob', role: 'viewer', role_source: 'manual', pinned: true }) }];
  const { api, app } = await withApp(t, 'admin', { 'PUT /api/v1/users/8/role': () => answer });
  let res = await post(app, '/settings/users/8/role', { role: 'viewer', return_to: '/settings?tab=users&status=active' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/settings?tab=users&status=active&flash=saved&subject=bob%20now%20has%20the%20viewer%20role');
  const put = calls(api, 'PUT', '/api/v1/users/8/role')[0];
  assert.deepEqual(put.body, { role: 'viewer' });
  assert.equal(put.headers['x-forwarded-user'], 'alice');

  answer = [409, { error: 'this is the last active admin; make another user admin first', reason: 'last_admin' }];
  res = await post(app, '/settings/users/8/role', { role: 'viewer' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), `/settings?tab=users&flash=error&subject=${encodeURIComponent('this is the last active admin; make another user admin first')}`);

  answer = [403, { error: 'you cannot grant or change a role above your own (editor)', reason: 'role_above_own' }];
  res = await post(app, '/settings/users/8/role', { role: 'admin' });
  assert.match(res.headers.get('location'), /flash=error&subject=you%20cannot%20grant/);

  // A permission refusal is not about this form: the needs-role page.
  answer = [403, { error: 'forbidden', needs_permission: 'user.manage' }];
  res = await post(app, '/settings/users/8/role', { role: 'viewer' });
  assert.equal(res.status, 403);
  assert.match(res.body, /You need the admin role/);

  // An unknown role never reaches central; a return_to off the site is not followed.
  const before = calls(api, 'PUT', '/api/v1/users/8/role').length;
  res = await post(app, '/settings/users/8/role', { role: 'root', return_to: '//evil.example' });
  assert.equal(res.headers.get('location'), '/?flash=error&subject=Choose%20a%20role');
  assert.equal(calls(api, 'PUT', '/api/v1/users/8/role').length, before);
});

test('unpin, disable, enable and sign out everywhere call central', async t => {
  const answer = name => () => [200, { user: user({ id: 8, username: name }) }];
  const { api, app } = await withApp(t, 'admin', {
    'POST /api/v1/users/8/unpin': answer('bob'),
    'POST /api/v1/users/8/disable': answer('bob'),
    'POST /api/v1/users/8/enable': answer('bob'),
    'DELETE /api/v1/users/8/sessions': () => [200, { revoked: 2 }],
  });
  for (const [path, method, apiPath, subject] of [
    ['/settings/users/8/unpin', 'POST', '/api/v1/users/8/unpin', "bob's role is no longer pinned"],
    ['/settings/users/8/disable', 'POST', '/api/v1/users/8/disable', 'bob is disabled'],
    ['/settings/users/8/enable', 'POST', '/api/v1/users/8/enable', 'bob is enabled'],
    ['/settings/users/8/sessions/revoke', 'DELETE', '/api/v1/users/8/sessions', 'signed out of 2 sessions'],
  ]) {
    const res = await post(app, path, { return_to: '/settings/users/8' });
    assert.equal(res.status, 303, path);
    assert.equal(res.headers.get('location'), `/settings/users/8?flash=saved&subject=${encodeURIComponent(subject)}`, path);
    assert.equal(calls(api, method, apiPath).length, 1, path);
  }
  const bad = await post(app, '/settings/users/x8/disable');
  assert.equal(bad.status, 404);
});

test('a forged user change without the CSRF token is refused', async t => {
  const { api, app } = await withApp(t, 'admin', { 'POST /api/v1/users/8/disable': () => [200, { user: user({ id: 8 }) }] });
  const res = await fetch(`${app.url}/settings/users/8/disable`, {
    method: 'POST', redirect: 'manual', headers: { 'X-Forwarded-User': 'alice' }, body: new URLSearchParams({}),
  });
  assert.equal(res.status, 403);
  assert.equal(calls(api, 'POST', '/api/v1/users/8/disable').length, 0);
});

test('creating a user or service account', async t => {
  const { api, app } = await withApp(t, 'admin', {
    'POST /api/v1/users': (req, body) => (body.username === 'taken'
      ? [409, { error: 'a user with this username exists', reason: 'user_exists' }]
      : [201, { user: user({ id: 21, username: body.username, kind: body.kind }) }]),
  });
  let res = await post(app, '/settings/users', { username: ' deploy ', kind: 'service', role: 'responder', display_name: 'Deploys', email: '' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), `/settings/users/21?flash=saved&subject=${encodeURIComponent('service account deploy created')}`);
  assert.deepEqual(calls(api, 'POST', '/api/v1/users')[0].body, { username: 'deploy', display_name: 'Deploys', email: '', kind: 'service', role: 'responder' });

  res = await post(app, '/settings/users', { username: 'taken', role: 'viewer' });
  assert.match(res.headers.get('location'), /^\/settings\?tab=users&flash=error&subject=a%20user%20with%20this%20username%20exists$/);

  res = await post(app, '/settings/users', { username: '', role: 'viewer' });
  assert.match(res.headers.get('location'), /subject=Give%20the%20user%20a%20username/);
  assert.equal(calls(api, 'POST', '/api/v1/users').length, 2);
});

test('a user page shows the role source, sessions and tokens', async t => {
  const { app } = await withApp(t, 'admin', {
    'GET /api/v1/users/8': () => [200, {
      user: user({ id: 8, username: 'bob', origin: 'native', role: 'editor', role_source: 'manual', pinned: true }),
      identities: [{ id: 1, provider: 'okta', issuer: 'https://okta', subject: '00u1', email: 'bob@example.com', created_at: MIN_AGO, last_login_at: null }],
      tokens: [token({ id: 9, name: 'bob-laptop', owner: 'bob', owner_id: 8, owner_kind: 'person' })],
    }],
    'GET /api/v1/users/8/sessions': () => [200, { items: [session({ user_agent: '<b>Chrome</b>' })], next_cursor: null }],
    'GET /api/v1/users/9': () => [200, { user: user({ id: 9, username: 'carol', role: 'none' }), identities: [], tokens: [] }],
    'GET /api/v1/users/9/sessions': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users/7': () => [200, { user: user({ id: 7, username: 'alice', role: 'admin' }), identities: [], tokens: [] }],
    'GET /api/v1/users/7/sessions': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users/20': () => [200, { user: USERS[5], identities: [], tokens: [] }],
    'GET /api/v1/users/20/sessions': () => [200, { items: [], next_cursor: null }],
  });
  let res = await get(app, '/settings/users/8');
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /data-user-detail="bob"/);
  assert.match(res.body, /It is pinned/);
  assert.match(res.body, /action="\/settings\/users\/8\/unpin"/);
  assert.match(res.body, /action="\/settings\/users\/8\/sessions\/revoke"/);
  assert.match(res.body, /okta/);
  assert.match(res.body, /bob-laptop/);
  assert.match(res.body, /action="\/settings\/tokens\/9\/revoke"/);
  assert.ok(res.body.includes('&lt;b&gt;Chrome&lt;/b&gt;'));
  assert.match(res.body, /<a href="\/settings\?tab=users" class="active"/);

  res = await get(app, '/settings/users/9');
  assert.match(res.body, /waiting for access/);
  assert.match(res.body, /data-no-sessions/);
  assert.ok(!res.body.includes('/unpin"'));

  res = await get(app, '/settings/users/7');
  assert.match(res.body, /You cannot change your own role/);
  assert.ok(!res.body.includes('data-user-actions'));

  res = await get(app, '/settings/users/20');
  assert.match(res.body, /Create a token for ci-bot/);
  assert.match(res.body, /href="\/settings\?tab=tokens&amp;owner=20#token-create"/);

  const missing = await get(app, '/settings/users/99');
  assert.equal(missing.status, 404);
});

test('tokens tab lists every token, the server.yaml credentials and the owners', async t => {
  const { api, app } = await withApp(t, 'admin');
  const res = await get(app, '/settings?tab=tokens&owner=20');
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /id="tokens-table"/);
  assert.match(res.body, /<tr data-token="ci">/);
  assert.match(res.body, /<code>upt_api_Ab3dE6gH…<\/code>/, 'central\'s display as given');
  assert.match(res.body, /does not work: the owner is not active/);
  assert.match(res.body, /id="config-tokens-table"/);
  assert.match(res.body, /read, audit\.read and maintenance\.read/);
  assert.match(res.body, /MCP is off on this central/);
  assert.match(res.body, /<option value="20" selected>ci-bot \(service account, responder\)<\/option>/);
  assert.match(res.body, /<option value="7">alice \(you\)<\/option>/);
  const services = calls(api, 'GET', '/api/v1/users').find(c => c.query.get('kind') === 'service');
  assert.ok(services, 'asks for the service accounts');
  assert.equal(calls(api, 'GET', '/api/v1/tokens')[0].query.get('all'), null);
  await get(app, '/settings?tab=tokens&all=1');
  assert.equal(calls(api, 'GET', '/api/v1/tokens').at(-1).query.get('all'), '1');
});

test('a new token is shown once, never in a URL, and not cached', async t => {
  const { api, app } = await withApp(t, 'admin', {
    'POST /api/v1/tokens': () => [201, { token: TOKEN, item: token({ id: 40, name: 'deploy' }) }, { 'Cache-Control': 'no-store' }],
  });
  const res = await post(app, '/settings/tokens', { owner_id: '20', name: ' deploy ', kind: 'api', role: 'responder', expires_in_days: '30' });
  assert.equal(res.status, 200, res.body);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.headers.get('location'), null);
  assert.match(res.body, /data-token-created/);
  assert.ok(res.body.includes(`value="${TOKEN}"`));
  assert.equal(res.body.split(TOKEN).length - 1, 1, 'the token appears once on the page');
  assert.match(res.body, /Uptight shows it only once/);
  assert.match(res.body, /data-copy-from="new-token"/);
  assert.match(res.body, /<a href="\/settings\?tab=tokens" class="active"/);
  assert.deepEqual(calls(api, 'POST', '/api/v1/tokens')[0].body, { owner_id: 20, name: 'deploy', kind: 'api', role: 'responder', expires_in_days: 30 });
  // Revoke and Dismiss on this page go back to the Tokens tab, not to the
  // address of the POST (there is no GET /settings/tokens).
  const backs = [...res.body.matchAll(/name="return_to" value="([^"]*)"/g)].map(m => m[1]);
  assert.ok(backs.length > 0);
  for (const back of backs) assert.equal(back, '/settings?tab=tokens');

  const again = await get(app, '/settings?tab=tokens');
  assert.ok(!again.body.includes(TOKEN), 'gone on the next visit');
  assert.ok(!again.body.includes('data-token-created'));
});

test('token form errors and refusals come back as the reason', async t => {
  const { api, app } = await withApp(t, 'admin', {
    'POST /api/v1/tokens': () => [403, { error: 'a token can be created only for a service account or for yourself', reason: 'personal_token_of_another_user' }],
    'POST /api/v1/me/tokens': () => [403, { error: 'reauthenticate', reauth: true }],
  });
  let res = await post(app, '/settings/tokens', { owner_id: '8', name: 'x', kind: 'api' });
  assert.equal(res.status, 303);
  assert.match(res.headers.get('location'), /^\/settings\?tab=tokens&flash=error&subject=a%20token%20can%20be%20created%20only/);
  for (const [fields, why] of [
    [{ name: '' }, 'Give the token a name'],
    [{ name: 'x', role: 'none' }, 'Choose a role of viewer or above'],
    [{ name: 'x', expires_in_days: '0' }, 'The expiry is a whole number of days, 1 or more'],
    [{ name: 'x', expires_in_days: '1.5' }, 'The expiry is a whole number of days, 1 or more'],
  ]) {
    res = await post(app, '/settings/tokens', fields);
    assert.equal(res.headers.get('location'), `/settings?tab=tokens&flash=error&subject=${encodeURIComponent(why)}`, why);
  }
  assert.equal(calls(api, 'POST', '/api/v1/tokens').length, 1);
  // Step-up: the browser goes to confirm who it is.
  res = await post(app, '/account/tokens', { name: 'x' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/auth/reauth?return_to=%2F');
});

test('an answer without a well-formed token is an error, not a blank token', async t => {
  const { app } = await withApp(t, 'admin', {
    'POST /api/v1/tokens': () => [201, { token: 'nope', item: token() }],
  });
  const res = await post(app, '/settings/tokens', { name: 'x', owner_id: '20' });
  assert.equal(res.status, 502);
  assert.ok(!res.body.includes('data-token-created'));
});

test('revoking a token from Settings', async t => {
  const { api, app } = await withApp(t, 'admin', {
    'DELETE /api/v1/tokens/4': () => [204],
    'DELETE /api/v1/tokens/5': () => [404, { error: 'token not found or already revoked' }],
  });
  let res = await post(app, '/settings/tokens/4/revoke', { name: 'ci' });
  assert.equal(res.headers.get('location'), '/settings?tab=tokens&flash=saved&subject=token%20ci%20revoked');
  assert.equal(calls(api, 'DELETE', '/api/v1/tokens/4').length, 1);
  res = await post(app, '/settings/tokens/5/revoke', { name: 'old', return_to: '/settings/users/8' });
  assert.equal(res.headers.get('location'), '/settings/users/8?flash=error&subject=token%20not%20found%20or%20already%20revoked');
});

test('account page per role: profile and tokens for everyone, the form from viewer up', async t => {
  for (const role of perm.ROLES) {
    const { app } = await withApp(t, role);
    const res = await get(app, '/account');
    assert.equal(res.status, 200, `${role}: ${res.body}`);
    assert.match(res.body, /<h1[^>]*>Your account<\/h1>/);
    assert.match(res.body, /<span class="app-user"><a class="help-text" href="\/account"/, `${role}: the header links to the account page`);
    assert.match(res.body, new RegExp(`data-account-role>${role}<`));
    assert.match(res.body, /data-account-tokens/);
    assert.match(res.body, /<tr data-token="laptop">/);
    assert.match(res.body, /action="\/account\/tokens\/6\/revoke"/);
    assert.equal(/data-token-create/.test(res.body), role !== 'none', role);
    assert.match(res.body, /data-no-sessions/, `${role}: header mode keeps no sessions`);
    if (role === 'none') assert.match(res.body, /once an admin gives you a role/);
    if (role !== 'none') {
      assert.match(res.body, /<input id="token-expires" type="number" name="expires_in_days" min="1" max="365"/);
      assert.match(res.body, /365 days at most/);
    }
    if (role === 'viewer') {
      const options = [...res.body.matchAll(/<select id="token-role" name="role">([\s\S]*?)<\/select>/g)][0][1];
      assert.deepEqual([...options.matchAll(/value="([^"]*)"/g)].map(m => m[1]), ['', 'viewer']);
    }
  }
});

test('the account page is in the menu, so phones reach it too', async t => {
  const { app } = await withApp(t, 'viewer');
  const home = await get(app, '/settings?tab=alerting');
  const nav = /<nav class="app-nav" aria-label="Main">([\s\S]*?)<\/nav>/.exec(home.body)[1];
  assert.match(nav, /<a href="\/account" class="app-nav-account">Your account<\/a>/);
  const account = await get(app, '/account');
  const accountNav = /<nav class="app-nav" aria-label="Main">([\s\S]*?)<\/nav>/.exec(account.body)[1];
  assert.match(accountNav, /<a href="\/account" class="app-nav-account active" aria-current="page">Your account<\/a>/);
  assert.match(account.body, /<a class="help-text" href="\/account" title="Your account" aria-current="page">/);
  // The menu entry shows only where the header's user name is hidden.
  const css = fs.readFileSync(path.join(__dirname, '..', 'assets', 'css', 'base.css'), 'utf8');
  assert.match(css, /\.app-nav \.app-nav-account \{ display: none; \}/);
  const mobile = /@media \(max-width: 900px\) \{\n  \.app-header[\s\S]*?\n\}/.exec(css)[0];
  assert.match(mobile, /\.app-user \{ display: none; \}/);
  assert.match(mobile, /\.app-nav \.app-nav-account \{ display: block; \}/);
});

test('account page lists sessions and signs out of the others', async t => {
  const { api, app } = await withApp(t, me('editor', { mode: 'native', origin: 'native' }), {
    'GET /api/v1/me/sessions': () => [200, { items: [session({ id: 1, current: true }), session({ id: 2, user_agent: 'Safari' })], next_cursor: null }],
    'DELETE /api/v1/me/sessions/2': () => [204],
    'DELETE /api/v1/me/sessions': () => [200, { revoked: 1 }],
  });
  const res = await get(app, '/account');
  assert.match(res.body, /id="my-sessions-table"/);
  assert.match(res.body, /this session/);
  assert.match(res.body, /action="\/account\/sessions\/2\/revoke"/);
  assert.ok(!res.body.includes('/account/sessions/1/revoke'), 'the current session is ended by signing out');
  assert.match(res.body, /action="\/account\/sessions\/revoke-others"/);

  let r = await post(app, '/account/sessions/2/revoke');
  assert.equal(r.headers.get('location'), '/account?flash=saved&subject=session%20signed%20out');
  assert.equal(calls(api, 'DELETE', '/api/v1/me/sessions/2').length, 1);
  r = await post(app, '/account/sessions/revoke-others');
  assert.equal(r.headers.get('location'), '/account?flash=saved&subject=signed%20out%20of%201%20other%20session');
  assert.equal(calls(api, 'DELETE', '/api/v1/me/sessions')[0].query.get('keep_current'), '1');
});

test('a personal token is shown once on the account page', async t => {
  const { api, app } = await withApp(t, 'viewer', {
    'POST /api/v1/me/tokens': () => [201, { token: MCP_TOKEN, item: token({ id: 41, name: 'claude', kind: 'mcp', owner: 'alice', owner_id: 7, owner_kind: 'person', role: 'viewer' }) }],
  });
  const res = await post(app, '/account/tokens', { name: 'claude', kind: 'mcp', owner_id: '20' });
  assert.equal(res.status, 200, res.body);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.ok(res.body.includes(`value="${MCP_TOKEN}"`));
  assert.match(res.body, /bearer token for central's <code>\/mcp<\/code>/);
  // The account form never names an owner: the token is yours.
  assert.deepEqual(calls(api, 'POST', '/api/v1/me/tokens')[0].body, { name: 'claude', kind: 'mcp' });
  const again = await get(app, '/account');
  assert.ok(!again.body.includes(MCP_TOKEN));
});

test('account page on an older central, and for a credential with no user', async t => {
  let { app } = await withApp(t, [404, { error: 'not found' }]);
  let res = await get(app, '/account');
  assert.equal(res.status, 200);
  assert.match(res.body, /no user accounts yet/);

  ({ app } = await withApp(t, { user: null, principal: { kind: 'api_token' }, permissions: [...perm.permsOf('admin')], mode: 'header' }));
  res = await get(app, '/account');
  assert.equal(res.status, 200);
  assert.match(res.body, /has no user account/);
});

test('accounts helpers: roles up to a ceiling, refusals, token bodies', () => {
  assert.deepEqual(acc.rolesUpTo('editor'), ['none', 'viewer', 'responder', 'editor']);
  assert.deepEqual(acc.rolesUpTo('responder', acc.TOKEN_ROLES), ['viewer', 'responder']);
  assert.deepEqual(acc.rolesUpTo('root'), []);
  const { ApiError } = require('../src/api');
  assert.equal(acc.refusal(new ApiError(409, { error: 'x', reason: 'last_admin' })), 'x');
  assert.equal(acc.refusal(new ApiError(400, { error: 'bad_request', reason: 'relay_header_without_relay' })), '');
  assert.equal(acc.refusal(new ApiError(403, { error: 'forbidden', needs_permission: 'user.manage' })), '');
  assert.equal(acc.refusal(new ApiError(403, { error: 'forbidden', reason: 'csrf_failed' })), '');
  assert.equal(acc.refusal(new Error('x')), '');
  assert.deepEqual(acc.tokenRequest({ name: 'a', kind: 'weird' }), { body: { name: 'a', kind: 'api' } });
  assert.equal(acc.tokenRequest({ name: 'a', owner_id: '1e3' }).error, 'Choose an owner');
  // Central never lets a token live more than 365 days.
  assert.equal(acc.tokenRequest({ name: 'a', expires_in_days: '365' }).body.expires_in_days, 365);
  assert.equal(acc.tokenRequest({ name: 'a', expires_in_days: '400' }).error, 'A token expires after 365 days at most');
  assert.equal(acc.cleanUser({ id: 'x', username: 'a' }), null);
  // The list's passkey count (an older central sends none).
  assert.equal(acc.cleanUser({ id: 1, username: 'a' }).passkeys, 0);
  assert.equal(acc.cleanUser({ id: 1, username: 'a', passkeys: 2 }).passkeys, 2);
  assert.equal(acc.cleanUser({ id: 1, username: 'a', passkeys: '2' }).passkeys, 0);
  assert.equal(acc.cleanToken({ id: 1 }), null);
});
