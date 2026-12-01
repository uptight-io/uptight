'use strict';

// Passkeys on Your account and in Settings → Users (native sign-in) against
// a fake central: the Passkeys frame per central's credentials, the JSON
// routes main.js runs to add one (step-up, sign in again, refusals, the
// webauthn cookie), rename and remove with their flashes, and an admin
// removing a user's passkey.

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const { sessionCsrf } = require('../src/csrf');
const perm = require('../src/perm');
const acc = require('../src/accounts');
const { cleanCredentials, passkeyRefusal } = require('../src/routes/account');
const { ApiError } = require('../src/api');

const RELAY = 'r'.repeat(40);
const SESSION = 'S'.repeat(43);
const PENDING = 'W'.repeat(43);
const HTTPS_ORIGIN = 'https://uptight.example.com';
const COOKIE = '__Host-uptight_webauthn';
const NOW = Date.now();
const DAY_AGO = new Date(NOW - 86400000).toISOString();
const HOUR_AGO = new Date(NOW - 3600000).toISOString();

function me(role, { username = 'alice', id = 7 } = {}) {
  return {
    user: { id, username, display_name: '', email: '', kind: 'person', origin: 'native', role, role_source: 'manual', status: 'active' },
    principal: { kind: 'session', auth: 'session', name: username, role },
    permissions: [...perm.permsOf(role)],
    mode: 'native',
  };
}

function passkey(o = {}) {
  return {
    id: 3, name: 'MacBook', created_at: DAY_AGO, last_used_at: HOUR_AGO, synced: true, backup_eligible: true,
    transports: ['internal', 'hybrid'], rp_id: 'uptight.example.com', usable: true, clone_warning: false, ...o,
  };
}

function credentials(o = {}) {
  return {
    password: true, password_changed_at: DAY_AGO, totp: false, totp_required: false, recovery_codes_left: 0, local: true,
    passkeys_available: true, passkeys: [], ...o,
  };
}

// OPTIONS is central's registration options, as go-webauthn writes them.
const OPTIONS = {
  publicKey: {
    rp: { name: 'Uptight', id: 'uptight.example.com' },
    user: { name: 'alice', displayName: 'alice', id: 'dXNlci1oYW5kbGUtMzItYnl0ZXMtLS0tLS0tLS0tLS0' },
    challenge: 'Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2UtMzI',
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
    timeout: 300000,
    excludeCredentials: [{ type: 'public-key', id: 'Y3JlZC0x' }],
    authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
    attestation: 'none',
  },
};

// CREDENTIAL stands in for what main.js encodes from navigator.credentials.create.
const CREDENTIAL = {
  id: 'bmV3LWNyZWQ', rawId: 'bmV3LWNyZWQ', type: 'public-key',
  response: { clientDataJSON: 'e30', attestationObject: 'o2NmbXRkbm9uZQ', transports: ['internal'] },
  clientExtensionResults: {},
};

async function withNative(t, routes = {}, { mode = 'native' } = {}) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, {}],
    'GET /api/v1/auth/config': () => [200, { mode: 'native', public_url: HTTPS_ORIGIN, local: { enabled: true, passkeys: true }, device_sessions: true, providers: [], admins: true }],
    'GET /api/v1/me': () => [200, me('admin')],
    'GET /api/v1/me/tokens': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/me/sessions': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    ...routes,
  });
  const env = mode === 'native'
    ? { UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: '', UPTIGHT_WEB_PUBLIC_URL: HTTPS_ORIGIN }
    : {};
  const app = await startApp(api.url, env);
  t.after(async () => { await app.close(); await api.close(); });
  const b = browser(app, HTTPS_ORIGIN);
  b.jar.set('__Host-uptight_session', SESSION);
  return { api, app, browser: b };
}

// browser is a client with a cookie jar that sends Origin on POSTs, as a
// browser on the public origin does; json posts as main.js does.
function browser(app, origin) {
  const jar = new Map();
  const take = res => {
    for (const sc of res.headers.getSetCookie()) {
      const pair = sc.split(';')[0];
      const i = pair.indexOf('=');
      const name = pair.slice(0, i);
      if (/Max-Age=0(;|$)/.test(sc)) jar.delete(name);
      else jar.set(name, pair.slice(i + 1));
    }
  };
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join('; ');
  const answer = async res => {
    const out = { status: res.status, headers: res.headers, location: res.headers.get('location'), cookies: res.headers.getSetCookie(), body: await res.text() };
    take(res);
    if (/json/.test(res.headers.get('content-type') || '')) out.json = JSON.parse(out.body);
    return out;
  };
  return {
    jar,
    async get(p) {
      return answer(await fetch(app.url + p, { headers: { Cookie: cookie() }, redirect: 'manual' }));
    },
    async post(p, form) {
      return answer(await fetch(app.url + p, {
        method: 'POST', headers: { Cookie: cookie(), Origin: origin }, body: new URLSearchParams(form), redirect: 'manual',
      }));
    },
    async json(p, body) {
      return answer(await fetch(app.url + p, {
        method: 'POST',
        headers: { Cookie: cookie(), Origin: origin, 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(body),
        redirect: 'manual',
      }));
    },
  };
}

function calls(api, method, p) {
  return api.calls.filter(c => c.method === method && c.path === p);
}

function cookieLine(res, name) {
  return res.cookies.find(c => c.startsWith(`${name}=`));
}

// frame is the Passkeys frame of the Account page, or ''.
function frame(body) {
  const m = /data-account-passkeys>[\s\S]*?<\/section>/.exec(body);
  return m ? m[0] : '';
}

const CSRF = sessionCsrf(SESSION);

test('account: the Passkeys frame follows central\'s credentials', async t => {
  const answers = { creds: credentials({ passkeys_available: false }) };
  const { browser: b } = await withNative(t, { 'GET /api/v1/me/credentials': () => [200, answers.creds] });

  // Unavailable and none: nothing to show.
  let res = await b.get('/account');
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /data-account-credentials/);
  assert.doesNotMatch(res.body, /data-account-passkeys/);

  // Available, none yet: the add form, hidden until main.js finds WebAuthn.
  answers.creds = credentials();
  res = await b.get('/account');
  let f = frame(res.body);
  assert.match(f, /<h3 class="no-margin-top">Passkeys<\/h3>/);
  assert.match(f, /<form method="post" action="\/account\/passkeys" class="margin-top" data-passkey-register hidden>/);
  assert.ok(f.includes(`name="_csrf" value="${CSRF}"`));
  assert.match(f, /name="name" value="Passkey 1" maxlength="64" required/);
  assert.match(f, /data-passkey-error role="alert" hidden/);
  assert.doesNotMatch(f, /passkeys-table/);

  // A list: synced, a passkey of another address, a flagged copy.
  answers.creds = credentials({
    passkeys: [
      passkey(),
      passkey({ id: 4, name: 'Passkey 2', synced: false, usable: false, rp_id: 'old.example.com', last_used_at: null }),
      passkey({ id: 5, name: 'YubiKey <5>', synced: false, clone_warning: true }),
    ],
  });
  res = await b.get('/account');
  f = frame(res.body);
  assert.match(f, /<tr data-passkey="3">[\s\S]*?MacBook[\s\S]*?badge designation"[^>]*>synced</);
  assert.match(f, /<tr data-passkey="4">[\s\S]*?Registered for old\.example\.com; remove it and add it again\./);
  assert.match(f, /<tr data-passkey="4">[\s\S]*?<td>never<\/td>/);
  assert.match(f, /<tr data-passkey="5">[\s\S]*?data-passkey-clone/);
  assert.ok(f.includes('YubiKey &lt;5&gt;'), 'names are escaped');
  assert.match(f, /action="\/account\/passkeys\/3\/rename"/);
  assert.match(f, /action="\/account\/passkeys\/3\/remove" class="inline-block" data-confirm="Remove passkey MacBook\? Sessions that signed in with it end\."/);
  // "Passkey 2" is taken: the next free name.
  assert.match(f, /name="name" value="Passkey 4"/);

  // Unavailable now (public_url changed), passkeys left: listed, no add form.
  answers.creds = credentials({ passkeys_available: false, passkeys: [passkey({ usable: false })] });
  res = await b.get('/account');
  f = frame(res.body);
  assert.match(f, /data-passkeys-unavailable>Passkeys need https \(or localhost\) and a host name in public_url\./);
  assert.match(f, /action="\/account\/passkeys\/3\/remove"/);
  assert.doesNotMatch(f, /data-passkey-register/);

  // No password: passkeys are added to an account that has one.
  answers.creds = credentials({ password: false });
  res = await b.get('/account');
  assert.match(frame(res.body), /data-passkeys-need-password/);
  assert.doesNotMatch(res.body, /data-passkey-register/);

  // The most an account can have.
  answers.creds = credentials({ passkeys: Array.from({ length: 20 }, (_, i) => passkey({ id: i + 1, name: `k${i}` })) });
  res = await b.get('/account');
  assert.match(frame(res.body), /data-passkeys-full>You have 20 passkeys/);
  assert.doesNotMatch(res.body, /data-passkey-register/);
});

test('account: options start a registration and set the webauthn cookie', async t => {
  const answers = { begin: [200, { pending: PENDING, max_age: 300, options: OPTIONS }] };
  const { api, browser: b } = await withNative(t, { 'POST /api/v1/me/passkeys/begin': () => answers.begin });

  let res = await b.json('/account/passkeys/options', { _csrf: CSRF });
  assert.equal(res.status, 200, res.body);
  assert.deepEqual(res.json, { publicKey: OPTIONS.publicKey });
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(cookieLine(res, COOKIE), `${COOKIE}=${PENDING}; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Secure`);
  const [call] = calls(api, 'POST', '/api/v1/me/passkeys/begin');
  assert.deepEqual(call.body, {});
  assert.equal(call.headers['x-uptight-session'], SESSION);
  assert.equal(call.headers['x-uptight-csrf'], CSRF);

  // Step-up: confirm it is you, then back to Your account.
  answers.begin = [403, { error: 'reauthenticate', reauth: true }];
  res = await b.json('/account/passkeys/options', { _csrf: CSRF });
  assert.equal(res.status, 403);
  assert.deepEqual(res.json, { reauth: '/auth/reauth?return_to=%2Faccount' });

  // The session ended: sign in again.
  answers.begin = [401, { error: 'unauthorized', reason: 'session_expired' }];
  res = await b.json('/account/passkeys/options', { _csrf: CSRF });
  assert.equal(res.status, 401);
  assert.deepEqual(res.json, { redirect: '/auth/login?return_to=%2Faccount' });

  // Refusals of this change are sentences with central's status.
  for (const [status, reason, text] of [
    [409, 'no_password', /^Set a password first/],
    [409, 'not_local', /^Only an account that signs in to Uptight itself/],
    [409, 'too_many_passkeys', /^You have 20 passkeys/],
    [400, 'passkeys_unavailable', /^Passkeys need https/],
    [400, 'local_disabled', /^Password sign-in is turned off/],
  ]) {
    answers.begin = [status, { error: 'refused', reason }];
    res = await b.json('/account/passkeys/options', { _csrf: CSRF });
    assert.equal(res.status, status, reason);
    assert.match(res.json.error, text, reason);
    assert.equal(cookieLine(res, COOKIE), undefined, reason);
  }

  answers.begin = [429, { error: 'too many requests', retry_after: 90 }];
  res = await b.json('/account/passkeys/options', { _csrf: CSRF });
  assert.equal(res.status, 429);
  assert.equal(res.json.error, 'Too many attempts, try again in 2 minutes.');

  // Options central should never send, or no pending token: no cookie.
  for (const bad of [
    { pending: PENDING, max_age: 300, options: { publicKey: { ...OPTIONS.publicKey, challenge: 'not base64url!' } } },
    { pending: PENDING, max_age: 300 },
    { pending: 'short', max_age: 300, options: OPTIONS },
  ]) {
    answers.begin = [200, bad];
    res = await b.json('/account/passkeys/options', { _csrf: CSRF });
    assert.equal(res.status, 502, JSON.stringify(bad));
    assert.deepEqual(res.json, { error: 'Something went wrong. Try again.' });
    assert.equal(cookieLine(res, COOKIE), undefined);
  }

  // Without the session's token: refused before central.
  const before = calls(api, 'POST', '/api/v1/me/passkeys/begin').length;
  res = await b.json('/account/passkeys/options', { _csrf: 'forged' });
  assert.equal(res.status, 403);
  assert.equal(res.json, undefined, 'not JSON: main.js says the page expired');
  assert.equal(calls(api, 'POST', '/api/v1/me/passkeys/begin').length, before);
});

test('account: finish adds the passkey and goes back with a flash', async t => {
  const answers = { finish: [200, { passkey: passkey({ id: 9, name: 'Laptop' }) }] };
  const { api, browser: b } = await withNative(t, { 'POST /api/v1/me/passkeys/finish': () => answers.finish });
  const body = { _csrf: CSRF, name: '  Laptop ', credential: CREDENTIAL };

  // No ceremony started (or its cookie expired).
  let res = await b.json('/account/passkeys', body);
  assert.equal(res.status, 401);
  assert.deepEqual(res.json, { error: 'This took too long. Try again.' });

  b.jar.set(COOKIE, PENDING);
  for (const [bad, text] of [
    [{ name: '   ' }, 'Give the passkey a name.'],
    [{ name: 'x'.repeat(65) }, 'A passkey name is 64 characters at most.'],
    [{ name: 'a\u0007b' }, 'A passkey name cannot hold control characters.'],
    [{ credential: 'not an object' }, 'Your browser sent no passkey. Try again.'],
    [{ credential: { blob: 'x'.repeat(70 * 1024) } }, 'Your browser sent no passkey. Try again.'],
  ]) {
    res = await b.json('/account/passkeys', { ...body, ...bad });
    assert.equal(res.status, 400, text);
    assert.deepEqual(res.json, { error: text });
  }
  assert.equal(calls(api, 'POST', '/api/v1/me/passkeys/finish').length, 0, 'refused before central');

  res = await b.json('/account/passkeys', body);
  assert.equal(res.status, 200, res.body);
  assert.deepEqual(res.json, { redirect: '/account?flash=saved&subject=passkey%20Laptop%20added' });
  assert.match(cookieLine(res, COOKIE), /^__Host-uptight_webauthn=; Path=\/; Max-Age=0;/);
  const [call] = calls(api, 'POST', '/api/v1/me/passkeys/finish');
  assert.deepEqual(call.body, { pending: PENDING, name: 'Laptop', credential: CREDENTIAL });
  assert.equal(call.headers['x-uptight-session'], SESSION);

  // Central refused the name before taking the pending: the cookie stays.
  b.jar.set(COOKIE, PENDING);
  answers.finish = [400, { error: 'name is not valid', reason: 'invalid_name' }];
  res = await b.json('/account/passkeys', body);
  assert.equal(res.status, 400);
  assert.equal(res.json.error, 'Give the passkey a name of 1 to 64 characters.');
  assert.equal(cookieLine(res, COOKIE), undefined);

  // Every other answer used the pending up: the cookie goes.
  for (const [status, data, text] of [
    [401, { error: 'expired' }, 'This took too long. Try again.'],
    [400, { error: 'passkey not accepted', reason: 'invalid_passkey' }, 'Uptight could not accept that passkey. Try again, or use another one.'],
    [409, { error: 'exists', reason: 'passkey_exists' }, 'That passkey is already registered.'],
    [409, { error: 'taken', reason: 'name_taken' }, 'You already have a passkey with that name. Choose another.'],
    [502, { error: 'bad gateway' }, 'Something went wrong. Try again.'],
  ]) {
    b.jar.set(COOKIE, PENDING);
    answers.finish = [status, data];
    res = await b.json('/account/passkeys', body);
    assert.equal(res.status, status, text);
    assert.deepEqual(res.json, { error: text });
    assert.match(cookieLine(res, COOKIE) || '', /Max-Age=0/, text);
  }

  // The session ended meanwhile: sign in again.
  b.jar.set(COOKIE, PENDING);
  answers.finish = [401, { error: 'unauthorized', reason: 'login_required' }];
  res = await b.json('/account/passkeys', body);
  assert.deepEqual(res.json, { redirect: '/auth/login?return_to=%2Faccount' });
});

test('account: rename and remove a passkey', async t => {
  const answers = { rename: [200, { passkey: passkey({ name: 'Work laptop' }) }], remove: [200, { sessions_revoked: 2 }] };
  const { api, browser: b } = await withNative(t, {
    'PATCH /api/v1/me/passkeys/3': () => answers.rename,
    'DELETE /api/v1/me/passkeys/3': () => answers.remove,
  });
  const form = { _csrf: CSRF, return_to: '/account' };

  let res = await b.post('/account/passkeys/3/rename', { ...form, name: ' Work laptop ' });
  assert.equal(res.location, '/account?flash=saved&subject=passkey%20renamed%20to%20Work%20laptop');
  assert.deepEqual(calls(api, 'PATCH', '/api/v1/me/passkeys/3')[0].body, { name: 'Work laptop' });

  res = await b.post('/account/passkeys/3/rename', { ...form, name: '' });
  assert.equal(res.location, '/account?flash=error&subject=Give%20the%20passkey%20a%20name');
  assert.equal(calls(api, 'PATCH', '/api/v1/me/passkeys/3').length, 1);

  answers.rename = [409, { error: 'taken', reason: 'name_taken' }];
  res = await b.post('/account/passkeys/3/rename', { ...form, name: 'MacBook' });
  assert.equal(res.location, '/account?flash=error&subject=You%20already%20have%20a%20passkey%20with%20that%20name.%20Choose%20another');

  answers.rename = [404, { error: 'passkey not found', reason: 'no_passkey' }];
  res = await b.post('/account/passkeys/3/rename', { ...form, name: 'MacBook' });
  assert.equal(res.location, '/account?flash=error&subject=That%20passkey%20is%20no%20longer%20there');

  res = await b.post('/account/passkeys/3/remove', form);
  assert.equal(res.location, '/account?flash=saved&subject=passkey%20removed%3B%202%20sessions%20that%20signed%20in%20with%20it%20ended');
  assert.equal(calls(api, 'DELETE', '/api/v1/me/passkeys/3')[0].headers['x-uptight-session'], SESSION);

  answers.remove = [200, { sessions_revoked: 0 }];
  res = await b.post('/account/passkeys/3/remove', form);
  assert.equal(res.location, '/account?flash=saved&subject=passkey%20removed');

  // Removing needs step-up: confirm it is you, then back to Your account.
  answers.remove = [403, { error: 'reauthenticate', reauth: true }];
  res = await b.post('/account/passkeys/3/remove', form);
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/reauth?return_to=%2Faccount');

  answers.remove = [404, { error: 'passkey not found', reason: 'no_passkey' }];
  res = await b.post('/account/passkeys/3/remove', form);
  assert.equal(res.location, '/account?flash=error&subject=That%20passkey%20is%20no%20longer%20there');

  // Not an id: no such page, and nothing reaches central.
  res = await b.post('/account/passkeys/x1/remove', form);
  assert.equal(res.status, 404);
  assert.equal(calls(api, 'DELETE', '/api/v1/me/passkeys/x1').length, 0);
});

test('account passkey routes do not exist in header mode', async t => {
  const { api, app } = await withNative(t, {}, { mode: 'header' });
  const { tokenFor } = require('./helpers');
  for (const p of ['/account/passkeys/options', '/account/passkeys', '/account/passkeys/3/rename', '/account/passkeys/3/remove']) {
    const res = await fetch(`${app.url}${p}`, {
      method: 'POST', headers: { 'X-Forwarded-User': 'alice' }, body: new URLSearchParams({ _csrf: tokenFor('alice'), name: 'x' }), redirect: 'manual',
    });
    assert.equal(res.status, 404, p);
    await res.text();
  }
  assert.equal(api.calls.filter(c => c.path.includes('passkeys')).length, 0);
});

// Settings → Users.

function adminUser(o = {}) {
  return {
    id: 8, username: 'bob', display_name: '', email: '', kind: 'person', origin: 'native', role: 'editor', role_source: 'manual',
    pinned: true, status: 'active', locked: false, created_at: DAY_AGO, created_by: 'alice', last_login_at: null, last_seen_at: null,
    has_password: true, totp: false, identities: 0, live_tokens: 0, ...o,
  };
}

async function withUsers(t, answers, routes = {}) {
  return withNative(t, {
    'GET /api/v1/users': () => [200, { items: answers.list, next_cursor: null, pending: 0 }],
    'GET /api/v1/users/8': () => {
      const { has_password: hasPassword, totp, ...u } = answers.user;
      return [200, { user: u, has_password: hasPassword, totp, identities: [], tokens: [], ...(answers.passkeys ? { passkeys: answers.passkeys } : {}) }];
    },
    'GET /api/v1/users/8/sessions': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users/7': () => [200, { user: adminUser({ id: 7, username: 'alice', role: 'admin' }), has_password: true, totp: true, identities: [], tokens: [], passkeys: [passkey()] }],
    'GET /api/v1/users/7/sessions': () => [200, { items: [], next_cursor: null }],
    ...routes,
  });
}

test('users: the list counts passkeys; the user\'s page lists them with Remove', async t => {
  const answers = {
    list: [adminUser({ passkeys: 2 }), adminUser({ id: 9, username: 'carol', passkeys: 1 }), adminUser({ id: 10, username: 'dan', passkeys: 0 })],
    user: adminUser(),
    passkeys: [passkey(), passkey({ id: 4, name: 'Old <key>', usable: false, rp_id: 'old.example.com', synced: false })],
  };
  const { browser: b } = await withUsers(t, answers);
  let res = await b.get('/settings?tab=users');
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /<tr data-user="bob"[\s\S]*?password <span class="badge designation" data-passkey-count="2">2 passkeys<\/span>/);
  assert.match(res.body, /<tr data-user="carol"[\s\S]*?data-passkey-count="1">1 passkey</);
  assert.doesNotMatch(/<tr data-user="dan"[\s\S]*?<\/tr>/.exec(res.body)[0], /data-passkey-count/);

  res = await b.get('/settings/users/8');
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /data-user-credentials>has a password · two-factor off · 2 passkeys/);
  assert.match(res.body, /data-user-passkeys/);
  assert.match(res.body, /<tr data-passkey="3">[\s\S]*?MacBook[\s\S]*?synced/);
  assert.ok(res.body.includes('Old &lt;key&gt;'));
  assert.match(res.body, /Registered for old\.example\.com; it does not work at this address\./);
  assert.match(res.body, /action="\/settings\/users\/8\/passkeys\/4\/remove" class="inline-block" data-confirm="Remove bob&#39;s passkey Old &lt;key&gt;\? Sessions that signed in with it end\."/);
  assert.match(res.body, /data-passkeys-compromise>After a suspected compromise, remove the passkeys too: a reset link does not\./);

  // None: no section. An older central sends no list: none either.
  answers.passkeys = [];
  res = await b.get('/settings/users/8');
  assert.doesNotMatch(res.body, /data-user-passkeys/);
  delete answers.passkeys;
  res = await b.get('/settings/users/8');
  assert.doesNotMatch(res.body, /data-user-passkeys/);

  // Your own page: listed, removed on Your account.
  res = await b.get('/settings/users/7');
  assert.match(res.body, /data-user-passkeys/);
  assert.doesNotMatch(res.body, /\/passkeys\/3\/remove/);
});

test('users: an admin removes a passkey; step-up and refusals', async t => {
  const answers = { list: [], user: adminUser(), passkeys: [passkey()], remove: [200, { sessions_revoked: 1 }] };
  const { api, browser: b } = await withUsers(t, answers, { 'DELETE /api/v1/users/8/passkeys/3': () => answers.remove });
  const form = { _csrf: CSRF, return_to: '/settings/users/8' };

  let res = await b.post('/settings/users/8/passkeys/3/remove', form);
  assert.equal(res.location, '/settings/users/8?flash=saved&subject=passkey%20removed%3B%201%20session%20that%20signed%20in%20with%20it%20ended');
  const [call] = calls(api, 'DELETE', '/api/v1/users/8/passkeys/3');
  assert.equal(call.headers['x-uptight-session'], SESSION);

  answers.remove = [404, { error: 'passkey not found', reason: 'no_passkey' }];
  res = await b.post('/settings/users/8/passkeys/3/remove', form);
  assert.equal(res.location, '/settings/users/8?flash=error&subject=That%20passkey%20is%20no%20longer%20there');

  answers.remove = [403, { error: 'your role is below theirs', reason: 'role_above_own' }];
  res = await b.post('/settings/users/8/passkeys/3/remove', form);
  assert.equal(res.location, '/settings/users/8?flash=error&subject=your%20role%20is%20below%20theirs');

  answers.remove = [403, { error: 'reauthenticate', reauth: true }];
  res = await b.post('/settings/users/8/passkeys/3/remove', form);
  assert.equal(res.location, '/auth/reauth?return_to=%2Fsettings%2Fusers%2F8');

  const before = calls(api, 'DELETE', '/api/v1/users/8/passkeys/3').length;
  res = await b.post('/settings/users/8/passkeys/zz/remove', form);
  assert.equal(res.location, '/settings/users/8?flash=error&subject=That%20passkey%20is%20no%20longer%20there');
  assert.equal(calls(api, 'DELETE', '/api/v1/users/8/passkeys/3').length, before);
});

test('passkey helpers: cleaning, names and refusals', () => {
  assert.deepEqual(acc.cleanPasskey(passkey({ transports: ['internal', 'bogus'] })), {
    id: 3, name: 'MacBook', createdAt: DAY_AGO, lastUsedAt: HOUR_AGO, synced: true, backupEligible: true,
    transports: ['internal'], rpId: 'uptight.example.com', usable: true, cloneWarning: false,
  });
  assert.equal(acc.cleanPasskey({ id: 'x', name: 'a' }), null);
  assert.equal(acc.cleanPasskey({ id: 0, name: 'a' }), null);
  assert.equal(acc.cleanPasskey({ id: 1 }), null);
  assert.equal(acc.cleanPasskey(passkey({ usable: false })).usable, false);
  assert.equal(acc.cleanUser({ id: 1, username: 'a', passkeys: 3 }).passkeys, 3);
  assert.equal(acc.cleanUser({ id: 1, username: 'a', passkeys: -1 }).passkeys, 0);

  assert.deepEqual(acc.passkeyName('  Phone '), { name: 'Phone' });
  assert.deepEqual(acc.passkeyName('é'.repeat(64)), { name: 'é'.repeat(64) });
  assert.ok(acc.passkeyName('é'.repeat(65)).error);
  assert.ok(acc.passkeyName('a\nb').error);
  assert.ok(acc.passkeyName(undefined).error);
  assert.equal(acc.nextPasskeyName([]), 'Passkey 1');
  assert.equal(acc.nextPasskeyName([{ name: 'passkey 2' }]), 'Passkey 3');

  assert.equal(acc.passkeyRemoved({ data: { sessions_revoked: 3 } }), 'passkey removed; 3 sessions that signed in with it ended');
  assert.equal(acc.passkeyRemoved({ data: null }), 'passkey removed');

  const c = cleanCredentials(credentials({ passkeys: [passkey(), { id: 'bad' }] }));
  assert.equal(c.passkeysAvailable, true);
  assert.deepEqual(c.passkeys.map(p => p.id), [3]);
  assert.deepEqual(cleanCredentials({ local: true }).passkeys, []);
  assert.equal(cleanCredentials({ local: true }).passkeysAvailable, false);

  assert.equal(passkeyRefusal(new ApiError(409, { error: 'x', reason: 'name_taken' })), 'You already have a passkey with that name. Choose another.');
  assert.equal(passkeyRefusal(new ApiError(401, { error: 'expired' })), 'This took too long. Try again.');
  assert.equal(passkeyRefusal(new ApiError(401, { error: 'unauthorized', reason: 'session_expired' })), '');
  assert.equal(passkeyRefusal(new Error('x')), '');
});
