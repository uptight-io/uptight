'use strict';

// Native sign-in (UPTIGHT_WEB_AUTH=native) against a fake central: login,
// two-factor, enrolment, setup and break-glass links, reauth, sign-out,
// pre-login CSRF, the cookies' attributes, the pending page, and the
// Account and Settings → Users controls for passwords and two-factor.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { startFakeApi, startApp } = require('./helpers');
const { sessionCsrf } = require('../src/csrf');
const perm = require('../src/perm');

const RELAY = 'r'.repeat(40);
const SESSION = 'S'.repeat(43);
const NEW_SESSION = 'N'.repeat(43);
const PENDING = 'P'.repeat(43);
const LINK_CODE = 'L1nkC0de_-abcdefghijklmnop';
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const QR = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==';
const HTTPS_ORIGIN = 'https://uptight.example.com';
const HTTP_ORIGIN = 'http://localhost:8091';

function authConfig(o = {}) {
  return {
    mode: 'native', public_url: HTTPS_ORIGIN,
    local: { enabled: true, password_min_length: 12, require_totp: 'admin' },
    device_sessions: true, providers: [], admins: true, ...o,
  };
}

function sessionAnswer(o = {}, token = NEW_SESSION) {
  return {
    result: 'session',
    session: { token, max_age: 86400, device: false, method: 'password' },
    user: { username: 'alice', display_name: 'Alice', role: 'admin' },
    ...o,
  };
}

function me(role, { username = 'alice', id = 7 } = {}) {
  return {
    user: { id, username, display_name: '', email: '', kind: 'person', origin: 'native', role, role_source: 'manual', status: 'active' },
    principal: { kind: 'session', auth: 'session', name: username, role },
    permissions: [...perm.permsOf(role)],
    mode: 'native',
  };
}

// withNative starts a fake central and uptight-web in native mode. https
// uses an https public URL (the __Host- cookies); the app itself listens on
// plain http, which is all a test needs: cookies are headers.
async function withNative(t, routes = {}, { https = true, env = {}, mode = 'native' } = {}) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, {}],
    'GET /api/v1/auth/config': () => [200, authConfig()],
    'GET /api/v1/me': () => [200, me('admin')],
    ...routes,
  });
  const origin = https ? HTTPS_ORIGIN : HTTP_ORIGIN;
  const nativeEnv = mode === 'native'
    ? { UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: '', UPTIGHT_WEB_PUBLIC_URL: origin }
    : {};
  const app = await startApp(api.url, { ...nativeEnv, ...env });
  t.after(async () => { await app.close(); await api.close(); });
  return { api, app, origin, browser: browser(app, origin) };
}

// browser is a client with a cookie jar that sends Origin on POSTs, as a
// browser on the public origin does.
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
    return out;
  };
  return {
    jar,
    async get(p, headers = {}) {
      return answer(await fetch(app.url + p, { headers: { Cookie: cookie(), ...headers }, redirect: 'manual' }));
    },
    async post(p, form, headers = {}) {
      return answer(await fetch(app.url + p, {
        method: 'POST',
        // An empty value leaves the header out (a browser that sends none).
        headers: Object.fromEntries(Object.entries({ Cookie: cookie(), Origin: origin, ...headers }).filter(([, v]) => v !== '')),
        body: new URLSearchParams(form),
        redirect: 'manual',
      }));
    },
  };
}

function csrfOf(html) {
  const m = /name="_csrf" value="([^"]*)"/.exec(html);
  assert.ok(m, 'the page has a _csrf field');
  return m[1];
}

function calls(api, method, p) {
  return api.calls.filter(c => c.method === method && c.path === p);
}

function cookieLine(res, name) {
  return res.cookies.find(c => c.startsWith(`${name}=`));
}

// signIn logs in through the login page and returns the browser's answer.
async function login(b, form = {}, page = '/auth/login') {
  const pageRes = await b.get(page);
  return b.post('/auth/login', { _csrf: csrfOf(pageRes.body), username: 'alice', password: 'correct horse battery', ...form });
}

test('header mode has no sign-in pages', async t => {
  const { api, app } = await withNative(t, {}, { mode: 'header', env: { UPTIGHT_WEB_PUBLIC_URL: HTTPS_ORIGIN } });
  for (const [method, p] of [['GET', '/auth/login'], ['POST', '/auth/login'], ['GET', '/auth/setup'], ['POST', '/auth/logout'], ['GET', '/AUTH/LOGIN']]) {
    const res = await fetch(app.url + p, { method, redirect: 'manual' });
    assert.equal(res.status, 404, `${method} ${p}`);
    await res.text();
  }
  assert.deepEqual(api.calls, [], 'no API call, not even the summary');
});

test('the login page: a card with no /me or summary call, no-store, never framed', async t => {
  const { api, browser: b } = await withNative(t, {}, { https: false });
  const res = await b.get('/auth/login?return_to=%2Fincidents%3Fstate%3Dopen');
  assert.equal(res.status, 200);
  assert.match(res.body, /<form method="post" action="\/auth\/login"/);
  assert.match(res.body, /name="return_to" value="\/incidents\?state=open"/);
  assert.match(res.body, /autocomplete="current-password"/);
  assert.match(res.body, /data-device-option/);
  assert.match(res.body, /Keep me signed in on this device/);
  assert.match(res.body, /Only when you sign in with two-factor or a passkey\./);
  assert.doesNotMatch(res.body, /data-no-admins/);
  assert.doesNotMatch(res.body, /data-passkey-login/, 'central did not offer passkeys');
  assert.doesNotMatch(res.body, /class="app-nav"/, 'no navigation');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.match(res.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  // Plain http: the plain cookie name, no Secure.
  const pre = cookieLine(res, 'uptight_pre');
  assert.match(pre, /^uptight_pre=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax$/);
  assert.deepEqual(calls(api, 'GET', '/api/v1/me'), []);
  assert.deepEqual(calls(api, 'GET', '/api/v1/summary'), []);
  const cfg = calls(api, 'GET', '/api/v1/auth/config');
  assert.equal(cfg.length, 1);
  assert.equal(cfg[0].headers.authorization, `Bearer ${RELAY}`);
  assert.equal(cfg[0].headers['x-uptight-session'], undefined);
  // Rendered again within the minute: the cached config.
  await b.get('/auth/login');
  assert.equal(calls(api, 'GET', '/api/v1/auth/config').length, 1);
  // Unsafe return_to values come back as '/'.
  for (const bad of ['%2F%2Fevil.example', 'https%3A%2F%2Fevil.example', '%2Fauth%2Freauth']) {
    const r = await b.get(`/auth/login?return_to=${bad}`);
    assert.match(r.body, /name="return_to" value="\/"/, bad);
  }
});

test('the login page says how to create the first admin, and hides what central turned off', async t => {
  const { browser: b } = await withNative(t, {
    'GET /api/v1/auth/config': () => [200, authConfig({ admins: false, device_sessions: false })],
  });
  const res = await b.get('/auth/login');
  assert.match(res.body, /data-no-admins/);
  assert.match(res.body, /sudo uptight users setup-link --admin &lt;name&gt;/);
  assert.doesNotMatch(res.body, /data-first-admin-link/);
  assert.doesNotMatch(res.body, /data-device-option/);
});

test('the login page points at central\'s log when central logs a first-admin setup link', async t => {
  const { browser: b } = await withNative(t, {
    'GET /api/v1/auth/config': () => [200, authConfig({ admins: false, first_admin_link: true })],
  });
  const res = await b.get('/auth/login');
  assert.match(res.body, /data-first-admin-link/);
  assert.match(res.body, /Open the one-time setup link in the Uptight server&#39;s log \(grep setup_url\) or run sudo uptight users setup-link --admin &lt;name&gt; on the central host\./);
});

test('login: a session sets the __Host- cookie and goes to return_to; a session cookie sent along is ignored', async t => {
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/password': () => [200, sessionAnswer()],
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const res = await login(b, { return_to: '/checks?q=a', device: '1' }, '/auth/login?return_to=%2Fchecks');
  assert.equal(res.status, 303, res.body);
  assert.equal(res.location, '/checks?q=a');
  assert.equal(cookieLine(res, '__Host-uptight_session'), `__Host-uptight_session=${NEW_SESSION}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure`);
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);
  const [call] = calls(api, 'POST', '/api/v1/auth/password');
  assert.deepEqual(call.body, { username: 'alice', password: 'correct horse battery', device: true });
  assert.equal(call.headers.authorization, `Bearer ${RELAY}`);
  assert.equal(call.headers['x-uptight-session'], undefined, 'the old session is not forwarded');
  assert.equal(call.headers['x-uptight-csrf'], undefined);
  assert.equal(call.headers['x-forwarded-user'], undefined);
  assert.ok(call.headers['x-uptight-client-ip'], 'central rate-limits by the browser\'s address');

  // An unsafe return_to lands on the dashboard.
  for (const bad of ['//evil.example', '/auth/totp', 'https://evil.example/']) {
    const r = await login(b, { return_to: bad });
    assert.equal(r.location, '/', bad);
  }
});

test('login refusals: one generic answer, rate limits in minutes, the password never echoed', async t => {
  const answers = { password: [401, { error: 'invalid_credentials' }] };
  const { browser: b } = await withNative(t, { 'POST /api/v1/auth/password': () => answers.password });
  let res = await login(b, { password: 'hunter2-secret' });
  assert.equal(res.status, 401);
  assert.match(res.body, /Invalid username or password\./);
  assert.match(res.body, /name="username" value="alice"/);
  assert.doesNotMatch(res.body, /hunter2-secret/);
  assert.equal(res.cookies.filter(c => c.includes('uptight_session')).length, 0);

  answers.password = [429, { error: 'rate_limited', retry_after: 90 }];
  res = await login(b);
  assert.equal(res.status, 429);
  assert.match(res.body, /Too many attempts, try again in 2 minutes\./);

  answers.password = [400, { error: 'bad_request', reason: 'local_disabled' }];
  res = await login(b);
  assert.match(res.body, /Password sign-in is turned off/);

  res = await login(b, { password: '' });
  assert.equal(res.status, 400);
  assert.match(res.body, /Enter your username and password/);

  // Central refusing uptight-web's own token is not "wrong password".
  answers.password = [401, { error: 'unauthorized', reason: 'no_credentials' }];
  res = await login(b);
  assert.equal(res.status, 502);
  assert.match(res.body, /Uptight API refused uptight-web/);
});

test('pre-login CSRF: a sign-in form needs its cookie, its token and the public origin', async t => {
  const { api, browser: b } = await withNative(t, { 'POST /api/v1/auth/password': () => [200, sessionAnswer()] });
  const page = await b.get('/auth/login');
  const token = csrfOf(page.body);
  const form = { _csrf: token, username: 'alice', password: 'x'.repeat(12) };

  // Another site's form: wrong Origin.
  let res = await b.post('/auth/login', form, { Origin: 'https://evil.example' });
  assert.equal(res.status, 403);
  // No Origin and no Referer.
  res = await b.post('/auth/login', form, { Origin: '' });
  assert.equal(res.status, 403);
  // Right origin, wrong token.
  res = await b.post('/auth/login', { ...form, _csrf: 'forged' });
  assert.equal(res.status, 403);
  assert.match(res.body, /This form expired/);
  // Right token without its cookie (another browser's token).
  const saved = b.jar.get('__Host-uptight_pre');
  b.jar.delete('__Host-uptight_pre');
  res = await b.post('/auth/login', form);
  assert.equal(res.status, 403);
  // The other sign-in forms: never acted on. Without a pending step the
  // two-factor forms go back to login; the link forms show a page.
  for (const [p, status] of [['/auth/totp', 303], ['/auth/enroll', 303], ['/auth/link', 403]]) {
    res = await b.post(p, { _csrf: token, code: LINK_CODE });
    assert.equal(res.status, status, p);
  }
  // A non-ASCII token of the right length is refused, not a 500.
  res = await b.post('/auth/login', { ...form, _csrf: 'é'.repeat(43) });
  assert.equal(res.status, 403);
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/password'), [], 'nothing reached central');
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/totp'), []);
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/link'), []);
  b.jar.set('__Host-uptight_pre', saved);
  res = await b.post('/auth/login', form, { Origin: '', Referer: `${HTTPS_ORIGIN}/auth/login` });
  assert.equal(res.status, 303, 'a Referer from the public origin stands in for Origin');
});

test('two-factor: the mfa cookie, wrong codes with attempts left, a recovery code, and few codes left', async t => {
  const answers = { totp: [401, { error: 'invalid_code', attempts_left: 2 }] };
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/password': () => [200, { result: 'totp', pending: PENDING, max_age: 300 }],
    'POST /api/v1/auth/totp': () => answers.totp,
  });
  let res = await login(b, { return_to: '/incidents' });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/totp?return_to=%2Fincidents');
  assert.equal(cookieLine(res, '__Host-uptight_mfa'), `__Host-uptight_mfa=${PENDING}; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Secure`);
  assert.equal(res.cookies.filter(c => c.startsWith('__Host-uptight_session=')).length, 0, 'no session before the second factor');

  res = await b.get(res.location);
  assert.equal(res.status, 200);
  assert.match(res.body, /inputmode="numeric"/);
  assert.match(res.body, /autocomplete="one-time-code"/);
  assert.match(res.body, /href="\/auth\/totp\?recovery=1&amp;return_to=%2Fincidents"[^>]*>Use a recovery code/);
  assert.match(res.body, /href="\/auth\/login\?return_to=%2Fincidents">Start again/, 'Start again keeps return_to');
  const token = csrfOf(res.body);

  res = await b.post('/auth/totp', { _csrf: token, code: '123 456', return_to: '/incidents' });
  assert.equal(res.status, 401);
  assert.match(res.body, /That code is not right/);
  assert.match(res.body, /2 attempts left/);
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/totp')[0].body, { pending: PENDING, code: '123456' });

  res = await b.get('/auth/totp?recovery=1&return_to=%2Fincidents');
  assert.match(res.body, /<label for="totp-code">Recovery code<\/label>/);

  answers.totp = [200, sessionAnswer({ recovery_codes_left: 2 })];
  res = await b.post('/auth/totp', { _csrf: token, code: 'abcd-efgh-ijkl', return_to: '/incidents', recovery: '1' });
  assert.equal(res.status, 200, 'a notice before going on');
  assert.match(res.body, /You have 2 recovery codes left/);
  assert.match(res.body, /New recovery codes/, 'points to where new codes are made');
  assert.match(res.body, /href="\/incidents"/);
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);
  assert.match(cookieLine(res, '__Host-uptight_mfa'), /Max-Age=0;/, 'the mfa cookie is cleared');
  assert.equal(calls(api, 'POST', '/api/v1/auth/totp').at(-1).body.code, 'abcd-efgh-ijkl');

  // Plenty of codes left: straight on.
  answers.totp = [200, sessionAnswer({ recovery_codes_left: 8 })];
  b.jar.set('__Host-uptight_mfa', PENDING);
  res = await b.post('/auth/totp', { _csrf: token, code: '654321', return_to: '/incidents' });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/incidents');
});

test('two-factor: an expired step goes back to login with a notice; no mfa cookie means start again', async t => {
  const { browser: b } = await withNative(t, {
    'POST /api/v1/auth/password': () => [200, { result: 'totp', pending: PENDING, max_age: 300 }],
    'POST /api/v1/auth/totp': () => [401, { error: 'expired' }],
  });
  await login(b);
  const page = await b.get('/auth/totp');
  const res = await b.post('/auth/totp', { _csrf: csrfOf(page.body), code: '123456' });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/login?m=expired');
  assert.match(cookieLine(res, '__Host-uptight_mfa'), /Max-Age=0;/);
  const back = await b.get(res.location);
  assert.match(back.body, /Your sign-in took too long/);
  const again = await b.get('/auth/totp?return_to=%2Fchecks');
  assert.equal(again.status, 303);
  assert.equal(again.location, '/auth/login?m=expired&return_to=%2Fchecks');
  // ?m= takes only known codes; the text never comes from the URL.
  const odd = await b.get('/auth/login?m=%3Cb%3Ehi');
  assert.doesNotMatch(odd.body, /<b>hi|&lt;b&gt;hi/);
});

test('enrolment: the QR code and grouped key, a wrong code keeps the same QR, recovery codes shown once', async t => {
  const answers = { confirm: [401, { error: 'invalid_code', attempts_left: 4 }] };
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/password': () => [200, { result: 'enroll', pending: PENDING, max_age: 600 }],
    'POST /api/v1/auth/totp': (req, body) => (body.code === undefined
      ? [200, { result: 'enroll', secret: SECRET, uri: 'otpauth://totp/Uptight:alice?secret=X&issuer=Uptight', qr: QR }]
      : answers.confirm),
  });
  let res = await login(b, { return_to: '/settings' });
  assert.equal(res.location, '/auth/enroll?return_to=%2Fsettings');
  assert.match(cookieLine(res, '__Host-uptight_mfa'), /Max-Age=600;/);
  res = await b.get(res.location);
  assert.equal(res.status, 200, res.body);
  assert.ok(res.body.includes(`<img class="auth-qr" src="${QR}"`));
  assert.match(res.body, /JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP/);
  assert.match(res.body, /href="otpauth:\/\/totp\/Uptight:alice\?secret=X&amp;issuer=Uptight"/);
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/totp')[0].body, { pending: PENDING });
  const form = { _csrf: csrfOf(res.body), return_to: '/settings', secret: SECRET, qr: QR, uri: 'otpauth://totp/Uptight:alice?secret=X&issuer=Uptight' };

  res = await b.post('/auth/enroll', { ...form, code: '000000' });
  assert.equal(res.status, 401);
  assert.match(res.body, /That code is not right/);
  assert.ok(res.body.includes(`src="${QR}"`), 'the same QR code');
  assert.equal(calls(api, 'POST', '/api/v1/auth/totp').filter(c => c.body.code === undefined).length, 1, 'enrolment was not restarted');

  // A forged QR code in the form is not shown: start over.
  res = await b.post('/auth/enroll', { ...form, qr: 'data:text/html,<script>', code: '000000' });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/enroll?return_to=%2Fsettings');

  answers.confirm = [200, sessionAnswer({ recovery_codes: ['aaaa-bbbb-cccc', 'dddd-eeee-ffff'] })];
  res = await b.post('/auth/enroll', { ...form, code: '123456' });
  assert.equal(res.status, 200);
  assert.match(res.body, /<li>aaaa-bbbb-cccc<\/li>/);
  assert.match(res.body, /<li>dddd-eeee-ffff<\/li>/);
  assert.match(res.body, /<a class="button primary" href="\/settings" data-codes-saved>I saved these codes<\/a>/);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.location, null, 'the codes are in the answer, not a URL');
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);
  assert.equal(b.jar.has('__Host-uptight_mfa'), false);
});

test('setup link: the fragment page, peek, mismatched and weak passwords, then a session', async t => {
  const answers = { setup: [400, { error: 'weak_password', reason: 'too_short', message: 'Use at least 14 characters.' }] };
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/setup': (req, body) => (body.peek
      ? [200, { username: 'carol', purpose: 'setup', expires_at: '2026-12-01T10:00:00Z', password_min_length: 14 }]
      : answers.setup),
  });
  let res = await b.get('/auth/setup');
  assert.equal(res.status, 200);
  assert.match(res.body, /<form method="post" action="\/auth\/setup\/open" data-fragment-form>/);
  assert.match(res.body, /<input type="hidden" name="code" value="">/);
  assert.match(res.body, /<noscript>.*needs JavaScript/s);
  assert.match(res.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  const token = csrfOf(res.body);

  res = await b.post('/auth/setup/open', { _csrf: token, code: LINK_CODE });
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /Choose a password for <strong>carol<\/strong>/);
  assert.match(res.body, /minlength="14"/);
  assert.ok(res.body.includes(`name="code" value="${LINK_CODE}"`));
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/setup')[0].body, { code: LINK_CODE, peek: true });

  const before = calls(api, 'POST', '/api/v1/auth/setup').filter(c => !c.body.peek).length;
  res = await b.post('/auth/setup', { _csrf: token, code: LINK_CODE, password: 'a'.repeat(14), confirm: 'b'.repeat(14) });
  assert.equal(res.status, 400);
  assert.match(res.body, /The two passwords do not match/);
  assert.equal(calls(api, 'POST', '/api/v1/auth/setup').filter(c => !c.body.peek).length, before, 'checked in the web');

  res = await b.post('/auth/setup', { _csrf: token, code: LINK_CODE, password: 'short', confirm: 'short' });
  assert.equal(res.status, 400);
  assert.match(res.body, /Use at least 14 characters\./);

  answers.setup = [200, sessionAnswer()];
  res = await b.post('/auth/setup', { _csrf: token, code: LINK_CODE, password: 'a long passphrase', confirm: 'a long passphrase' });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/');
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/setup').at(-1).body, { code: LINK_CODE, password: 'a long passphrase', device: false });

  // A reset link that needs two-factor next.
  answers.setup = [200, { result: 'totp', pending: PENDING, max_age: 300 }];
  res = await b.post('/auth/setup', { _csrf: token, code: LINK_CODE, password: 'a long passphrase', confirm: 'a long passphrase' });
  assert.equal(res.location, '/auth/totp');
});

test('setup and break-glass links that do not work say so', async t => {
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/setup': () => [404, { error: 'link_invalid' }],
    'POST /api/v1/auth/link': (req, body) => (body.code === LINK_CODE ? [200, sessionAnswer({ session: { token: NEW_SESSION, max_age: 3600, method: 'link:break_glass' } })] : [404, { error: 'link_invalid' }]),
  });
  let res = await b.get('/auth/link');
  assert.match(res.body, /action="\/auth\/link" data-fragment-form/);
  const token = csrfOf(res.body);
  res = await b.post('/auth/setup/open', { _csrf: token, code: LINK_CODE });
  assert.equal(res.status, 404);
  assert.match(res.body, /This link does not work/);
  res = await b.post('/auth/setup/open', { _csrf: token, code: 'bad code!' });
  assert.equal(res.status, 404);
  assert.equal(calls(api, 'POST', '/api/v1/auth/setup').length, 1, 'a malformed code is not sent');

  res = await b.post('/auth/link', { _csrf: token, code: 'x'.repeat(20) });
  assert.equal(res.status, 404);
  res = await b.post('/auth/link', { _csrf: token, code: LINK_CODE });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/');
  assert.equal(cookieLine(res, '__Host-uptight_session'), `__Host-uptight_session=${NEW_SESSION}; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax; Secure`);
});

test('sign out ends the session at central and clears the cookie, even when central forgot it', async t => {
  const answers = { logout: [200, {}] };
  const { api, browser: b } = await withNative(t, { 'POST /api/v1/auth/logout': () => answers.logout });
  b.jar.set('__Host-uptight_session', SESSION);
  const page = await b.get('/nowhere');
  assert.match(page.body, /<form method="post" action="\/auth\/logout"[^>]*data-sign-out>/);
  assert.equal(csrfOf(page.body), sessionCsrf(SESSION));

  // Without the session's token: refused.
  let res = await b.post('/auth/logout', { _csrf: 'forged' });
  assert.equal(res.status, 403);
  assert.equal(calls(api, 'POST', '/api/v1/auth/logout').length, 0);

  res = await b.post('/auth/logout', { _csrf: sessionCsrf(SESSION) });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/logged-out');
  assert.equal(cookieLine(res, '__Host-uptight_session'), '__Host-uptight_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure');
  const [call] = calls(api, 'POST', '/api/v1/auth/logout');
  assert.equal(call.headers['x-uptight-session'], SESSION);
  assert.equal(call.headers['x-uptight-csrf'], sessionCsrf(SESSION));

  answers.logout = [401, { error: 'unauthorized', reason: 'session_expired' }];
  b.jar.set('__Host-uptight_session', SESSION);
  res = await b.post('/auth/logout', { _csrf: sessionCsrf(SESSION) });
  assert.equal(res.status, 303);
  assert.equal(b.jar.has('__Host-uptight_session'), false);

  res = await b.get('/auth/logged-out');
  assert.match(res.body, /You are signed out/);
  assert.match(res.body, /href="\/auth\/login"[^>]*>Sign in/);
});

test('reauth: password and code, a new session cookie, back to the safe return_to', async t => {
  const answers = { reauth: [401, { error: 'invalid_credentials' }] };
  const { api, browser: b } = await withNative(t, {
    'GET /api/v1/me/credentials': () => [200, { password: true, totp: true, totp_required: true, recovery_codes_left: 10, local: true }],
    'POST /api/v1/auth/reauth': () => answers.reauth,
  });
  let res = await b.get('/auth/reauth?return_to=%2Fsettings%3Ftab%3Dusers');
  assert.equal(res.status, 303, 'no session: sign in first');
  assert.equal(res.location, '/auth/login?return_to=%2Fsettings%3Ftab%3Dusers');

  b.jar.set('__Host-uptight_session', SESSION);
  res = await b.get('/auth/reauth?return_to=%2Fsettings%3Ftab%3Dusers');
  assert.equal(res.status, 200);
  assert.match(res.body, /name="password"/);
  assert.match(res.body, /name="code"/);
  assert.equal(csrfOf(res.body), sessionCsrf(SESSION));
  assert.equal(calls(api, 'GET', '/api/v1/me/credentials')[0].headers['x-uptight-session'], SESSION);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');

  const form = { _csrf: sessionCsrf(SESSION), return_to: '/settings?tab=users', totp: '1', password: 'pw', code: '123456' };
  res = await b.post('/auth/reauth', form);
  assert.equal(res.status, 401);
  assert.match(res.body, /Invalid password or code\./);
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/reauth')[0].body, { password: 'pw', code: '123456' });

  answers.reauth = [200, sessionAnswer()];
  res = await b.post('/auth/reauth', form);
  assert.equal(res.status, 303);
  assert.equal(res.location, '/settings?tab=users');
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);

  b.jar.set('__Host-uptight_session', SESSION);
  res = await b.post('/auth/reauth', { ...form, return_to: '/auth/reauth' });
  assert.equal(res.location, '/', 'never back to a sign-in page');
});

test('a step-up refusal on a form goes to reauth and back to the form\'s page', async t => {
  const { browser: b } = await withNative(t, {
    'POST /api/v1/me/totp': () => [403, { error: 'reauthenticate', reauth: true }],
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const res = await b.post('/account/totp', { _csrf: sessionCsrf(SESSION), return_to: '/account' });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/reauth?return_to=%2Faccount');
});

test('a pending user (no role yet) gets the pending page with Sign out', async t => {
  const refused = () => [403, { error: 'forbidden', needs_permission: 'read' }];
  const { browser: b } = await withNative(t, {
    'GET /api/v1/me': () => [200, me('none', { username: 'carol' })],
    'GET /api/v1/summary': refused,
    'GET /api/v1/dashboard': refused,
    'GET /api/v1/incidents': refused,
  });
  b.jar.set('__Host-uptight_session', SESSION);
  for (const p of ['/', '/incidents']) {
    const res = await b.get(p);
    assert.equal(res.status, 403, res.body);
    assert.match(res.body, /data-pending/);
    assert.match(res.body, /<h1>Waiting for access<\/h1>/);
    assert.match(res.body, /You are signed in as <strong>carol<\/strong>/);
    assert.match(res.body, /An admin must give you a role/);
    assert.match(res.body, /<a href="\/account">Your account<\/a>/);
    const pending = /data-pending>([\s\S]*?)<\/div>\n<\/div>/.exec(res.body)[1];
    assert.match(pending, /action="\/auth\/logout"/);
    assert.ok(pending.includes(`value="${sessionCsrf(SESSION)}"`));
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const nav = /<nav class="app-nav" aria-label="Main">([\s\S]*?)<\/nav>/.exec(res.body)[1];
    assert.doesNotMatch(nav, /href="\/settings"|href="\/incidents"/);
  }
});

test('the header shows Sign out only with a native session', async t => {
  const { browser: b } = await withNative(t);
  let res = await b.get('/nowhere');
  assert.doesNotMatch(res.body, /data-sign-out/, 'no session, nothing to sign out of');
  b.jar.set('__Host-uptight_session', SESSION);
  res = await b.get('/nowhere');
  assert.equal((res.body.match(/data-sign-out/g) || []).length, 2, 'the header and the narrow-screen menu');
});

test('main.js reloads on a poll\'s 401 and moves a link\'s fragment into its form', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'assets', 'js', 'main.js'), 'utf8');
  assert.match(src, /res\.status !== 401/);
  assert.match(src, /window\.location\.reload\(\)/);
  assert.match(src, /form\[data-fragment-form\]/);
  assert.match(src, /history\.replaceState\(null, '', window\.location\.pathname \+ window\.location\.search\)/);
});

test('main.js runs passkeys only where the browser can, and never evaluates code', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'assets', 'js', 'main.js'), 'utf8');
  assert.match(src, /from '\.\/passkey\.mjs'/);
  assert.match(src, /if \(passkeysSupported\(window\)\)/);
  for (const sel of ['[data-passkey-login]', '[data-passkey-reauth]', 'form[data-passkey-register]', '[data-passkey-start]', '[data-passkey-error]']) {
    assert.ok(src.includes(sel), sel);
  }
  for (const route of ['/auth/passkey/options', '/auth/passkey', '/auth/reauth/passkey/options', '/auth/reauth/passkey', '/account/passkeys/options', '/account/passkeys']) {
    assert.ok(src.includes(`'${route}'`), route);
  }
  assert.match(src, /navigator\.credentials\.get\(/);
  assert.match(src, /navigator\.credentials\.create\(/);
  const helpers = fs.readFileSync(path.join(__dirname, '..', 'assets', 'js', 'passkey.mjs'), 'utf8');
  for (const s of [src, helpers]) assert.doesNotMatch(s, /\beval\(|new Function\(/);
  // Error texts are set as text, never markup.
  assert.doesNotMatch(helpers, /innerHTML/);
  assert.match(src, /el\.textContent = text;/);
});

// Account: password and two-factor.

function credentials(o = {}) {
  return { password: true, password_changed_at: new Date(Date.now() - 86400000).toISOString(), totp: false, totp_required: false, recovery_codes_left: 0, local: true, ...o };
}

const ACCOUNT_ROUTES = {
  'GET /api/v1/me/tokens': () => [200, { items: [], next_cursor: null }],
  'GET /api/v1/me/sessions': () => [200, { items: [], next_cursor: null }],
};

test('account: the password and two-factor section follows central\'s credentials', async t => {
  const answers = { creds: credentials() };
  const { browser: b } = await withNative(t, { ...ACCOUNT_ROUTES, 'GET /api/v1/me/credentials': () => [200, answers.creds] });
  b.jar.set('__Host-uptight_session', SESSION);
  let res = await b.get('/account');
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /data-account-credentials/);
  assert.match(res.body, /action="\/account\/password"/);
  assert.match(res.body, /name="current_password" autocomplete="current-password"/);
  assert.match(res.body, /action="\/account\/totp"/);
  assert.doesNotMatch(res.body, /action="\/account\/totp\/remove"/);

  answers.creds = credentials({ totp: true, recovery_codes_left: 3 });
  res = await b.get('/account');
  assert.match(res.body, /action="\/account\/totp\/remove"/);
  assert.match(res.body, /3 recovery codes left/);
  assert.match(res.body, /action="\/account\/totp\/recovery-codes"/);

  answers.creds = credentials({ totp: true, totp_required: true });
  res = await b.get('/account');
  assert.match(res.body, /action="\/account\/totp\/recovery-codes"/, 'required two-factor can still renew its codes');
  assert.doesNotMatch(res.body, /action="\/account\/totp\/remove"/, 'required: no remove button');
  assert.match(res.body, /cannot be removed/);

  answers.creds = credentials();
  res = await b.get('/account');
  assert.doesNotMatch(res.body, /recovery-codes"/, 'no two-factor, no codes to renew');

  answers.creds = credentials({ local: false });
  res = await b.get('/account');
  assert.doesNotMatch(res.body, /data-account-credentials/);
});

test('account: change password replaces the session cookie; refusals come back as messages', async t => {
  const answers = { password: [401, { error: 'invalid_credentials' }] };
  const { api, browser: b } = await withNative(t, {
    ...ACCOUNT_ROUTES,
    'GET /api/v1/me/credentials': () => [200, credentials()],
    'POST /api/v1/me/password': () => answers.password,
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const form = { _csrf: sessionCsrf(SESSION), return_to: '/account', current_password: 'old', new_password: 'new passphrase', confirm_password: 'new passphrase' };

  let res = await b.post('/account/password', { ...form, confirm_password: 'other' });
  assert.equal(res.location, '/account?flash=error&subject=The%20two%20new%20passwords%20do%20not%20match');
  assert.equal(calls(api, 'POST', '/api/v1/me/password').length, 0);

  res = await b.post('/account/password', form);
  assert.equal(res.location, '/account?flash=error&subject=Your%20current%20password%20is%20not%20right');
  const [call] = calls(api, 'POST', '/api/v1/me/password');
  assert.deepEqual(call.body, { current_password: 'old', new_password: 'new passphrase' });
  assert.equal(call.headers['x-uptight-session'], SESSION);
  assert.equal(call.headers['x-uptight-csrf'], sessionCsrf(SESSION));

  answers.password = [400, { error: 'weak_password', reason: 'common', message: 'That password is too common.' }];
  res = await b.post('/account/password', form);
  assert.equal(res.location, '/account?flash=error&subject=That%20password%20is%20too%20common.');

  answers.password = [200, sessionAnswer()];
  res = await b.post('/account/password', form);
  assert.equal(res.status, 303);
  assert.match(res.location, /^\/account\?flash=saved&subject=password%20changed/);
  assert.equal(cookieLine(res, '__Host-uptight_session'), `__Host-uptight_session=${NEW_SESSION}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure`);
});

test('account: set up two-factor, a wrong code keeps the QR code, recovery codes once; remove it', async t => {
  const answers = { confirm: [400, { error: 'invalid_code' }], remove: [409, { error: 'two-factor is required for your account', reason: 'totp_required' }] };
  const { api, browser: b } = await withNative(t, {
    ...ACCOUNT_ROUTES,
    'POST /api/v1/me/totp': () => [200, { secret: SECRET, uri: 'otpauth://totp/Uptight:alice', qr: QR }],
    'POST /api/v1/me/totp/confirm': () => answers.confirm,
    'DELETE /api/v1/me/totp': () => answers.remove,
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const csrf = sessionCsrf(SESSION);
  let res = await b.post('/account/totp', { _csrf: csrf, return_to: '/account' });
  assert.equal(res.status, 200, res.body);
  assert.ok(res.body.includes(`src="${QR}"`));
  assert.match(res.body, /JBSW Y3DP/);
  assert.match(res.body, /action="\/account\/totp\/confirm"/);
  const form = { _csrf: csrf, return_to: '/account', secret: SECRET, qr: QR, uri: 'otpauth://totp/Uptight:alice' };

  res = await b.post('/account/totp/confirm', { ...form, code: '111111' });
  assert.equal(res.status, 400);
  assert.match(res.body, /That code is not right/);
  assert.ok(res.body.includes(`src="${QR}"`));
  assert.equal(calls(api, 'POST', '/api/v1/me/totp').length, 1, 'not restarted');

  answers.confirm = [200, sessionAnswer({ recovery_codes: ['aaaa-bbbb', 'cccc-dddd'] })];
  res = await b.post('/account/totp/confirm', { ...form, code: '222 222' });
  assert.equal(res.status, 200);
  assert.deepEqual(calls(api, 'POST', '/api/v1/me/totp/confirm').at(-1).body, { code: '222222' });
  assert.match(res.body, /<li>aaaa-bbbb<\/li>/);
  assert.match(res.body, /href="\/account" data-codes-saved>I saved these codes/);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);

  b.jar.set('__Host-uptight_session', SESSION);
  res = await b.post('/account/totp/remove', { _csrf: csrf, return_to: '/account' });
  assert.equal(res.location, '/account?flash=error&subject=Your%20account%20must%20use%20two-factor%2C%20so%20it%20cannot%20be%20removed');
  answers.remove = [204];
  res = await b.post('/account/totp/remove', { _csrf: csrf, return_to: '/account' });
  assert.equal(res.location, '/account?flash=saved&subject=two-factor%20removed');
});

test('account: new recovery codes are shown once; refusals and step-up', async t => {
  const answers = { codes: [403, { error: 'reauthenticate', reauth: true }] };
  const { api, browser: b } = await withNative(t, {
    ...ACCOUNT_ROUTES,
    'POST /api/v1/me/totp/recovery-codes': () => answers.codes,
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const form = { _csrf: sessionCsrf(SESSION), return_to: '/account' };
  let res = await b.post('/account/totp/recovery-codes', form);
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/reauth?return_to=%2Faccount');

  answers.codes = [409, { error: 'two-factor is not set up', reason: 'no_totp' }];
  res = await b.post('/account/totp/recovery-codes', form);
  assert.equal(res.location, '/account?flash=error&subject=Two-factor%20is%20not%20on%2C%20so%20there%20are%20no%20recovery%20codes%20to%20replace');

  answers.codes = [200, { recovery_codes: ['1111-2222', '3333-4444'] }];
  res = await b.post('/account/totp/recovery-codes', form);
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /<h1 class="margin-bottom">New recovery codes<\/h1>/);
  assert.match(res.body, /<li>1111-2222<\/li>/);
  assert.match(res.body, /<li>3333-4444<\/li>/);
  assert.match(res.body, /href="\/account" data-codes-saved>I saved these codes/);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(res.location, null);
  const call = calls(api, 'POST', '/api/v1/me/totp/recovery-codes').at(-1);
  assert.equal(call.headers['x-uptight-session'], SESSION);
  assert.equal(call.headers['x-uptight-csrf'], sessionCsrf(SESSION));

  // Without the session's token: refused before central.
  const before = calls(api, 'POST', '/api/v1/me/totp/recovery-codes').length;
  res = await b.post('/account/totp/recovery-codes', { ...form, _csrf: 'forged' });
  assert.equal(res.status, 403);
  assert.equal(calls(api, 'POST', '/api/v1/me/totp/recovery-codes').length, before);
});

test('account credential routes do not exist in header mode', async t => {
  const { api, app } = await withNative(t, {}, { mode: 'header' });
  const { tokenFor } = require('./helpers');
  const res = await fetch(`${app.url}/account/password`, {
    method: 'POST', headers: { 'X-Forwarded-User': 'alice' }, body: new URLSearchParams({ _csrf: tokenFor('alice') }), redirect: 'manual',
  });
  assert.equal(res.status, 404);
  await res.text();
  assert.equal(calls(api, 'POST', '/api/v1/me/password').length, 0);
});

// Settings → Users: setup and reset links, two-factor removal, unlock.

function adminUser(o = {}) {
  const at = new Date(Date.now() - 3600000).toISOString();
  return {
    id: 8, username: 'bob', display_name: '', email: '', kind: 'person', origin: 'native', role: 'editor', role_source: 'manual',
    pinned: true, status: 'active', locked: false, created_at: at, created_by: 'alice', last_login_at: null, last_seen_at: null,
    has_password: true, totp: false, identities: 0, live_tokens: 0, ...o,
  };
}

async function withUsers(t, user, routes = {}) {
  const env = await withNative(t, {
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users': () => [200, { items: [], next_cursor: null, pending: 0 }],
    // As central answers: has_password and totp next to the user.
    'GET /api/v1/users/8': () => {
      const { has_password: hasPassword, totp, ...u } = user();
      return [200, { user: u, has_password: hasPassword, totp, identities: [], tokens: [] }];
    },
    'GET /api/v1/users/8/sessions': () => [200, { items: [], next_cursor: null }],
    ...routes,
  });
  env.browser.jar.set('__Host-uptight_session', SESSION);
  return env;
}

test('users: sign-in actions for a native person, per what they have', async t => {
  let current = adminUser({ has_password: false });
  const { browser: b } = await withUsers(t, () => current);
  let res = await b.get('/settings/users/8');
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /data-user-signin-actions/);
  assert.match(res.body, /action="\/settings\/users\/8\/setup-link"[\s\S]*?>Create setup link</);
  assert.doesNotMatch(res.body, /totp\/remove|\/unlock"/);

  current = adminUser({ totp: true, locked: true });
  res = await b.get('/settings/users/8');
  assert.match(res.body, />Create password reset link</);
  assert.match(res.body, /action="\/settings\/users\/8\/totp\/remove"/);
  assert.match(res.body, /action="\/settings\/users\/8\/unlock"/);

  // Proxy users and service accounts sign in elsewhere (or never).
  for (const o of [{ origin: 'header' }, { kind: 'service' }]) {
    current = adminUser({ ...o, totp: true, locked: true });
    res = await b.get('/settings/users/8');
    assert.doesNotMatch(res.body, /data-user-signin-actions/, JSON.stringify(o));
  }
});

test('users: a setup link is shown once with the public URL; two-factor removal and unlock call central', async t => {
  const { api, browser: b } = await withUsers(t, () => adminUser({ totp: true, locked: true }), {
    'POST /api/v1/users/8/setup-link': () => [200, { path: '/auth/setup', code: LINK_CODE, purpose: 'reset', expires_at: '2026-12-01T10:00:00Z' }],
    'DELETE /api/v1/users/8/totp': () => [404, { error: 'two-factor is not set up', reason: 'no_totp' }],
    'POST /api/v1/users/8/unlock': () => [200, { user: adminUser() }],
  });
  const csrf = sessionCsrf(SESSION);
  let res = await b.post('/settings/users/8/setup-link', { _csrf: csrf, return_to: '/settings/users/8' });
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /data-setup-link/);
  assert.match(res.body, /Password reset link for bob/);
  assert.ok(res.body.includes(`value="${HTTPS_ORIGIN}/auth/setup#${LINK_CODE}"`));
  assert.match(res.body, /data-copy-from="setup-link"/);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.equal(calls(api, 'POST', '/api/v1/users/8/setup-link')[0].headers['x-uptight-session'], SESSION);
  // The page's own forms go back to the user's page, which has a GET.
  assert.match(res.body, /name="return_to" value="\/settings\/users\/8"/);

  res = await b.post('/settings/users/8/totp/remove', { _csrf: csrf, return_to: '/settings/users/8' });
  assert.equal(res.location, '/settings/users/8?flash=error&subject=This%20user%20has%20no%20two-factor%20to%20remove');
  assert.equal(calls(api, 'DELETE', '/api/v1/users/8/totp').length, 1);

  res = await b.post('/settings/users/8/unlock', { _csrf: csrf, return_to: '/settings/users/8' });
  assert.equal(res.location, '/settings/users/8?flash=saved&subject=bob%20is%20unlocked');
});

test('users: a step-up refusal on an admin action goes to reauth and back to the user', async t => {
  const { browser: b } = await withUsers(t, () => adminUser(), {
    'POST /api/v1/users/8/setup-link': () => [403, { error: 'reauthenticate', reauth: true }],
  });
  const res = await b.post('/settings/users/8/setup-link', { _csrf: sessionCsrf(SESSION), return_to: '/settings/users/8' });
  assert.equal(res.status, 303);
  assert.equal(res.location, '/auth/reauth?return_to=%2Fsettings%2Fusers%2F8');
});

// Break-glass sign-ins: user managers see each recent one on Settings and
// the dashboard (not on polls); nobody else does, and nothing shows
// without them.

test('break-glass sign-ins warn user managers on Settings, linked to the user', async t => {
  const at = new Date(Date.now() - 12 * 60000).toISOString();
  const answers = { me: { ...me('admin'), break_glass: [{ username: 'root<x>', at }, { username: 'bad', at: 'not a time' }] } };
  const { browser: b } = await withUsers(t, () => adminUser(), { 'GET /api/v1/me': () => [200, answers.me] });
  let res = await b.get('/settings?tab=users');
  assert.equal(res.status, 200, res.body);
  const banners = res.body.match(/<div class="uptight-plan-banner warning" role="status" data-break-glass>[\s\S]*?<\/div>/g) || [];
  assert.equal(banners.length, 1, 'an entry without a valid time is dropped');
  assert.match(banners[0], /<a href="\/settings\?tab=users&amp;q=root%3Cx%3E"><strong>root&lt;x&gt;<\/strong><\/a> signed in with a break-glass link <span title="[^"]+">12 min ago<\/span>\./);
  assert.match(banners[0], /If that wasn't planned, check the audit log \(<a href="\/settings\?tab=audit">Settings → Audit<\/a>\) and their sessions\./);

  // A poll of the page does not carry it.
  res = await b.get('/settings?tab=users&partial=1');
  assert.doesNotMatch(res.body, /data-break-glass/);
  // Other pages (not the dashboard or Settings) do not either.
  res = await b.get('/settings/users/8');
  assert.match(res.body, /data-break-glass/, 'Settings pages do');
  res = await b.get('/nowhere');
  assert.doesNotMatch(res.body, /data-break-glass/);

  // Without user.manage (central would not send it, but the web checks too).
  answers.me = { ...me('editor'), break_glass: [{ username: 'root', at }] };
  res = await b.get('/settings?tab=alerting');
  assert.doesNotMatch(res.body, /data-break-glass/);

  // Absent: nothing.
  answers.me = me('admin');
  res = await b.get('/settings?tab=users');
  assert.doesNotMatch(res.body, /data-break-glass/);
});

test('parseMe keeps break_glass, and header mode never shows it', async t => {
  const at = new Date(Date.now() - 3 * 86400000).toISOString();
  const parsed = perm.parseMe({ ...me('admin'), break_glass: [{ username: 'root', at }, { username: 5, at }, null] });
  assert.deepEqual(parsed.breakGlass, [{ username: 'root', at }]);
  assert.deepEqual(perm.parseMe(me('admin')).breakGlass, []);
  assert.deepEqual(perm.parseMe({ ...me('admin'), break_glass: 'x' }).breakGlass, []);

  const { app } = await withNative(t, {
    'GET /api/v1/me': () => [200, { ...me('admin'), break_glass: [{ username: 'root', at }] }],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users': () => [200, { items: [], next_cursor: null, pending: 0 }],
  }, { mode: 'header' });
  const res = await fetch(`${app.url}/settings?tab=users`, { headers: { 'X-Forwarded-User': 'alice' } });
  const body = await res.text();
  assert.equal(res.status, 200, body);
  assert.doesNotMatch(body, /data-break-glass/);
});

// Plain http (auth.allow_http, on a network address): user managers
// see a warning on the dashboard and Settings, like the break-glass strip.

const PLAIN_HTTP = /<div class="uptight-plan-banner warning" role="status" data-plain-http>\s*<span>Sign-in runs over plain http \(<code>auth\.allow_http<\/code>\): passwords and session cookies cross the network unencrypted\. Set central's <code>public_url<\/code> to an https address \(uptight-web serves https itself, such as <code>https:\/\/<em>host<\/em>:8091<\/code>\) and remove <code>allow_http<\/code> from server\.yaml\.<\/span>\s*<\/div>/;

const EMPTY_DASHBOARD = {
  view: 'server', sort: 'problems', page: 1, per_page: 50, total_groups: 0, total_checks: 0, matched_checks: 0,
  groups: [], waiting_systemd: { count: 0, sample: [] },
};

// plainHTTPApp runs uptight-web against a central whose public_url is
// publicURL (transport plain_http on a network address),
// signed in as answers.me (native) or named by the proxy (header).
async function plainHTTPApp(t, publicURL, { mode = 'native', answers = { me: me('admin') } } = {}) {
  const env = await withNative(t, {
    'GET /api/v1/me': () => [200, answers.me],
    'GET /api/v1/dashboard': () => [200, EMPTY_DASHBOARD],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users': () => [200, { items: [], next_cursor: null, pending: 0 }],
    'GET /api/v1/users/8': () => {
      const { has_password: hasPassword, totp, ...u } = adminUser();
      return [200, { user: u, has_password: hasPassword, totp, identities: [], tokens: [] }];
    },
    'GET /api/v1/users/8/sessions': () => [200, { items: [], next_cursor: null }],
  }, { mode, env: { UPTIGHT_WEB_PUBLIC_URL: publicURL } });
  const cookie = publicURL.startsWith('https:') ? '__Host-uptight_session' : 'uptight_session';
  if (mode === 'native') env.browser.jar.set(cookie, SESSION);
  return env;
}

test('plain http on a network address warns user managers on the dashboard and Settings', async t => {
  const answers = { me: me('admin') };
  const { browser: b } = await plainHTTPApp(t, 'http://192.168.1.10:8091', { answers });
  for (const p of ['/', '/settings?tab=users', '/settings/users/8']) {
    const res = await b.get(p);
    assert.equal(res.status, 200, `${p}: ${res.body}`);
    assert.match(res.body, PLAIN_HTTP, p);
    assert.equal(res.body.match(/data-plain-http/g).length, 1, p);
  }

  // Not on polls, nor on other pages.
  for (const p of ['/?partial=1', '/settings?tab=users&partial=1', '/nowhere']) {
    assert.doesNotMatch((await b.get(p)).body, /data-plain-http/, p);
  }

  // Not for someone who cannot change who signs in, or how.
  answers.me = me('editor');
  assert.doesNotMatch((await b.get('/')).body, /data-plain-http/);
});

test('no plain-http warning on loopback http, on https, or in header mode', async t => {
  for (const url of ['http://localhost:8091', 'http://127.0.0.1:8091', 'http://[::1]:8091', 'https://uptight.example.com']) {
    const { browser: b } = await plainHTTPApp(t, url);
    const res = await b.get('/settings?tab=users');
    assert.equal(res.status, 200, `${url}: ${res.body}`);
    assert.doesNotMatch(res.body, /data-plain-http/, url);
  }

  // Header mode: the proxy signs people in, so the warning is not uptight-web's to give.
  const { app } = await plainHTTPApp(t, 'http://192.168.1.10:8091', { mode: 'header' });
  const res = await fetch(`${app.url}/settings?tab=users`, { headers: { 'X-Forwarded-User': 'alice' } });
  const body = await res.text();
  assert.equal(res.status, 200, body);
  assert.doesNotMatch(body, /data-plain-http/);
});

// Review fixes.

test('enrolment: Start again keeps return_to; an expired code form shows again', async t => {
  const { browser: b } = await withNative(t, {
    'POST /api/v1/auth/password': () => [200, { result: 'enroll', pending: PENDING, max_age: 600 }],
    'POST /api/v1/auth/totp': () => [200, { result: 'enroll', secret: SECRET, uri: '', qr: QR }],
  });
  let res = await login(b, { return_to: '/checks' });
  res = await b.get(res.location);
  assert.match(res.body, /href="\/auth\/login\?return_to=%2Fchecks">Start again/);
  // The pre-login cookie ran out while the user found their phone.
  b.jar.delete('__Host-uptight_pre');
  res = await b.post('/auth/enroll', { _csrf: csrfOf(res.body), return_to: '/checks', secret: SECRET, qr: QR, code: '123456' });
  assert.equal(res.status, 403);
  assert.match(res.body, /This form expired\. Enter the code again\./);
  assert.ok(res.body.includes(`src="${QR}"`));
  assert.ok(b.jar.has('__Host-uptight_pre'), 'a fresh pre-login cookie');
});

test('setup: a password form left open past the pre-login cookie can be sent again', async t => {
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/setup': (req, body) => (body.peek
      ? [200, { username: 'carol', purpose: 'setup', expires_at: '2026-12-01T10:00:00Z', password_min_length: 12 }]
      : [200, sessionAnswer()]),
  });
  let res = await b.get('/auth/setup');
  res = await b.post('/auth/setup/open', { _csrf: csrfOf(res.body), code: LINK_CODE });
  const stale = csrfOf(res.body);
  b.jar.delete('__Host-uptight_pre');
  const form = { code: LINK_CODE, password: 'a long passphrase', confirm: 'a long passphrase' };
  res = await b.post('/auth/setup', { ...form, _csrf: stale });
  assert.equal(res.status, 403);
  assert.match(res.body, /This form expired\. Enter your new password again\./);
  assert.match(res.body, /Choose a password for <strong>carol<\/strong>/);
  assert.doesNotMatch(res.body, /a long passphrase/, 'the password is not echoed');
  assert.equal(calls(api, 'POST', '/api/v1/auth/setup').filter(c => !c.body.peek).length, 0, 'the link was not used');
  res = await b.post('/auth/setup', { ...form, _csrf: csrfOf(res.body) });
  assert.equal(res.status, 303);
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);
});

test('setup and account: local_disabled is explained', async t => {
  const { browser: b } = await withNative(t, {
    ...ACCOUNT_ROUTES,
    'POST /api/v1/auth/setup': () => [400, { error: 'bad_request', reason: 'local_disabled' }],
    'POST /api/v1/me/password': () => [400, { error: 'bad_request', reason: 'local_disabled' }],
  });
  let res = await b.get('/auth/setup');
  res = await b.post('/auth/setup/open', { _csrf: csrfOf(res.body), code: LINK_CODE });
  assert.equal(res.status, 400);
  assert.match(res.body, /Password sign-in is turned off on this Uptight, so this link cannot set a password/);
  b.jar.set('__Host-uptight_session', SESSION);
  res = await b.post('/account/password', { _csrf: sessionCsrf(SESSION), return_to: '/account', current_password: 'a', new_password: 'b', confirm_password: 'b' });
  assert.equal(res.location, '/account?flash=error&subject=Password%20sign-in%20is%20turned%20off%20on%20this%20Uptight%2C%20so%20there%20is%20no%20password%20to%20change');
});

test('account: confirming two-factor renders the codes on the new session, never the ended one', async t => {
  let revoked = false;
  const { api, browser: b } = await withNative(t, {
    ...ACCOUNT_ROUTES,
    // Central ends the old session when it rotates the token.
    'GET /api/v1/me': req => (revoked && req.headers['x-uptight-session'] === SESSION
      ? [401, { error: 'unauthorized', reason: 'session_expired' }]
      : [200, me('admin')]),
    'POST /api/v1/me/totp/confirm': () => {
      revoked = true;
      return [200, sessionAnswer({ recovery_codes: ['aaaa-bbbb', 'cccc-dddd'] })];
    },
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const res = await b.post('/account/totp/confirm', { _csrf: sessionCsrf(SESSION), return_to: '/account', secret: SECRET, qr: QR, code: '123456' });
  assert.equal(res.status, 200, `${res.location || ''} ${res.body.slice(0, 200)}`);
  assert.match(res.body, /<li>aaaa-bbbb<\/li>/);
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);
  assert.equal(/<meta name="csrf-token" content="([^"]*)">/.exec(res.body)[1], sessionCsrf(NEW_SESSION), 'forms on the page carry the new session\'s token');
  assert.match(res.body, new RegExp(`data-sign-out>\\s*<input type="hidden" name="_csrf" value="${sessionCsrf(NEW_SESSION)}"`));
  const meCalls = calls(api, 'GET', '/api/v1/me');
  assert.equal(meCalls.at(-1).headers['x-uptight-session'], NEW_SESSION);
});

test('users in header mode: no setup links, two-factor or unlock controls', async t => {
  const { tokenFor } = require('./helpers');
  const headerMe = { ...me('admin'), principal: { kind: 'header', auth: 'header', name: 'alice', role: 'admin' }, mode: 'header' };
  const { api, app } = await withNative(t, {
    'GET /api/v1/me': () => [200, headerMe],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/users': () => [200, { items: [], next_cursor: null, pending: 0 }],
    'GET /api/v1/users/8': () => [200, { user: adminUser({ locked: true }), has_password: true, totp: true, identities: [], tokens: [] }],
    'GET /api/v1/users/8/sessions': () => [200, { items: [], next_cursor: null }],
    'POST /api/v1/users/8/setup-link': () => [200, { path: '/auth/setup', code: LINK_CODE, purpose: 'reset', expires_at: '2026-12-01T10:00:00Z' }],
  }, { mode: 'header' });
  const headers = { 'X-Forwarded-User': 'alice' };
  let res = await fetch(`${app.url}/settings/users/8`, { headers });
  const body = await res.text();
  assert.equal(res.status, 200, body);
  assert.match(body, /data-user-detail="bob"/);
  assert.doesNotMatch(body, /data-user-signin-actions|setup-link|totp\/remove|\/unlock"/);
  res = await fetch(`${app.url}/settings/users/8/setup-link`, {
    method: 'POST', headers, body: new URLSearchParams({ _csrf: tokenFor('alice') }), redirect: 'manual',
  });
  assert.equal(res.status, 303);
  assert.match(res.headers.get('location'), /flash=error&subject=Setup%20links%20need%20native%20sign-in/);
  assert.equal(calls(api, 'POST', '/api/v1/users/8/setup-link').length, 0);
});

// A signed-out visit in native mode (the default for new installs) asks
// central nothing it can only refuse, and an expired session is no ERROR:
// both just go to the sign-in page.
function errorLines(app) {
  return app.logLines.map(l => JSON.parse(l)).filter(l => l.level === 'ERROR');
}

test('signed out in native mode: GET / skips the summary, logs no ERROR and goes to sign-in', async t => {
  const loginRequired = () => [401, { error: 'unauthorized', reason: 'login_required' }];
  const { api, app, browser: b } = await withNative(t, {
    'GET /api/v1/summary': loginRequired,
    'GET /api/v1/me': loginRequired,
    'GET /api/v1/dashboard': loginRequired,
  });
  const res = await b.get('/');
  assert.equal(res.status, 303, res.body);
  assert.equal(res.location, '/auth/login?return_to=%2F');
  assert.deepEqual(calls(api, 'GET', '/api/v1/summary'), [], 'no summary call without a session');
  assert.deepEqual(errorLines(app), []);
});

test('an expired session: the summary\'s 401 is no ERROR, and the page goes to sign-in', async t => {
  for (const reason of ['session_expired', 'login_required']) {
    const expired = () => [401, { error: 'unauthorized', reason }];
    const { api, app, browser: b } = await withNative(t, {
      'GET /api/v1/summary': expired,
      'GET /api/v1/me': expired,
      'GET /api/v1/dashboard': expired,
    });
    b.jar.set('__Host-uptight_session', SESSION);
    const res = await b.get('/');
    assert.equal(res.status, 303, reason);
    assert.equal(res.location, '/auth/login?return_to=%2F', reason);
    assert.equal(calls(api, 'GET', '/api/v1/summary').length, 1, `${reason}: the session goes to central`);
    assert.deepEqual(errorLines(app), [], reason);
  }
});

test('any other summary failure is still an ERROR, in native mode too', async t => {
  const { app, browser: b } = await withNative(t, {
    'GET /api/v1/summary': () => [500, { error: 'boom' }],
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const res = await b.get('/nowhere');
  assert.equal(res.status, 404);
  const errors = errorLines(app);
  assert.equal(errors.length, 1, JSON.stringify(errors));
  assert.equal(errors[0].msg, 'summary unavailable');
  assert.equal(errors[0].status, 500);
});
