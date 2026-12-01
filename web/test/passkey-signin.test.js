'use strict';

// Passkey sign-in and reauth (UPTIGHT_WEB_AUTH=native) against a fake
// central: the hidden controls on the login and reauth pages, the JSON
// routes main.js posts to, the webauthn cookie, the CSRF checks, and what
// each refusal of central becomes.

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const { sessionCsrf } = require('../src/csrf');
const perm = require('../src/perm');

const RELAY = 'r'.repeat(40);
const SESSION = 'S'.repeat(43);
const NEW_SESSION = 'N'.repeat(43);
const PENDING = 'W'.repeat(43);
const HTTPS_ORIGIN = 'https://uptight.example.com';
const HTTP_ORIGIN = 'http://localhost:8091';
const COOKIE = '__Host-uptight_webauthn';

const REQUEST_OPTIONS = { challenge: 'Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2UtMzI', timeout: 300000, rpId: 'uptight.example.com', userVerification: 'required' };
const CREDENTIAL = {
  id: 'AQIDBA', rawId: 'AQIDBA', type: 'public-key', authenticatorAttachment: 'platform',
  response: { clientDataJSON: 'eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0', authenticatorData: 'BQYH', signature: 'CAk', userHandle: 'CgsM' },
  clientExtensionResults: {},
};

function authConfig(o = {}, local = {}) {
  return {
    mode: 'native', public_url: HTTPS_ORIGIN,
    local: { enabled: true, password_min_length: 12, require_totp: 'admin', passkeys: true, ...local },
    device_sessions: true, providers: [], admins: true, ...o,
  };
}

function begin(o = {}) {
  return { result: 'passkey', pending: PENDING, max_age: 300, options: { publicKey: REQUEST_OPTIONS }, ...o };
}

function sessionAnswer(token = NEW_SESSION) {
  return {
    result: 'session',
    session: { token, max_age: 86400, device: false, method: 'passkey' },
    user: { username: 'alice', display_name: 'Alice', role: 'admin' },
  };
}

function me(role) {
  return {
    user: { id: 7, username: 'alice', display_name: '', email: '', kind: 'person', origin: 'native', role, role_source: 'manual', status: 'active' },
    principal: { kind: 'session', auth: 'session', name: 'alice', role },
    permissions: [...perm.permsOf(role)],
    mode: 'native',
  };
}

function passkeyView(o = {}) {
  return {
    id: 3, name: 'MacBook', created_at: '2026-11-01T10:00:00Z', last_used_at: null, synced: true, backup_eligible: true,
    transports: ['internal', 'hybrid'], rp_id: 'uptight.example.com', usable: true, clone_warning: false, ...o,
  };
}

async function withNative(t, routes = {}, { https = true, env = {} } = {}) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, {}],
    'GET /api/v1/auth/config': () => [200, authConfig()],
    'GET /api/v1/me': () => [200, me('admin')],
    ...routes,
  });
  const origin = https ? HTTPS_ORIGIN : HTTP_ORIGIN;
  const app = await startApp(api.url, {
    UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: '', UPTIGHT_WEB_PUBLIC_URL: origin, ...env,
  });
  t.after(async () => { await app.close(); await api.close(); });
  return { api, app, origin, browser: browser(app, origin) };
}

// browser is a client with a cookie jar that sends Origin on POSTs, as a
// browser on the public origin does; postJSON is main.js's fetch.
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
    out.json = /json/.test(res.headers.get('content-type') || '') ? JSON.parse(out.body) : null;
    take(res);
    return out;
  };
  const headersOf = extra => Object.fromEntries(Object.entries({ Cookie: cookie(), Origin: origin, ...extra }).filter(([, v]) => v !== ''));
  return {
    jar,
    async get(p) {
      return answer(await fetch(app.url + p, { headers: { Cookie: cookie() }, redirect: 'manual' }));
    },
    async post(p, form, headers = {}) {
      return answer(await fetch(app.url + p, { method: 'POST', headers: headersOf(headers), body: new URLSearchParams(form), redirect: 'manual' }));
    },
    async postJSON(p, body, headers = {}) {
      return answer(await fetch(app.url + p, {
        method: 'POST',
        headers: headersOf({ 'Content-Type': 'application/json', Accept: 'application/json', ...headers }),
        body: JSON.stringify(body),
        redirect: 'manual',
      }));
    },
  };
}

function preCsrfOf(html) {
  const m = /data-passkey-login hidden>\s*<input type="hidden" name="_csrf" value="([^"]+)">/.exec(html);
  assert.ok(m, 'the passkey block carries the pre-login token');
  return m[1];
}

function calls(api, method, p) {
  return api.calls.filter(c => c.method === method && c.path === p);
}

function cookieLine(res, name) {
  return res.cookies.find(c => c.startsWith(`${name}=`));
}

// loginPage opens the login page and returns its pre-login token.
async function loginPage(b, p = '/auth/login') {
  const res = await b.get(p);
  assert.equal(res.status, 200);
  return preCsrfOf(res.body);
}

test('the login page: a hidden passkey button only when central offers passkeys and local sign-in', async t => {
  const answers = { config: authConfig() };
  const { browser: b } = await withNative(t, { 'GET /api/v1/auth/config': () => [200, answers.config] });
  const res = await b.get('/auth/login?return_to=%2Fincidents');
  assert.match(res.body, /<div class="margin-top" data-passkey-login hidden>/);
  assert.match(res.body, /data-passkey-login hidden>[\s\S]*?name="return_to" value="\/incidents"/);
  assert.match(res.body, /<button type="button" class="button" data-passkey-start>Sign in with a passkey<\/button>/);
  assert.match(res.body, /role="alert" data-passkey-error hidden><\/div>/);
  assert.match(res.body, /Only when you sign in with two-factor or a passkey\./);
  // The same pre-login token as the password form (one cookie per page).
  const forms = [...res.body.matchAll(/name="_csrf" value="([^"]+)"/g)].map(m => m[1]);
  assert.equal(forms.length, 2);
  assert.equal(forms[0], forms[1]);
  // No inline script: the CSP is unchanged.
  assert.doesNotMatch(res.body, /<script(?![^>]*\bsrc=)/);
  assert.match(res.headers.get('content-security-policy'), /script-src 'self';/);
  assert.doesNotMatch(/script-src[^;]*/.exec(res.headers.get('content-security-policy'))[0], /unsafe|https?:|\*/);
  assert.equal(res.headers.get('permissions-policy'), null);
});

test('the login page leaves the passkey button out when central does not offer it', async t => {
  for (const config of [authConfig({}, { passkeys: false }), authConfig({}, { passkeys: undefined }), authConfig({}, { enabled: false })]) {
    const { browser: b } = await withNative(t, { 'GET /api/v1/auth/config': () => [200, config] });
    const res = await b.get('/auth/login');
    assert.doesNotMatch(res.body, /data-passkey-login/, JSON.stringify(config.local));
  }
});

test('passkey options: the pre-login token, the public origin, then central\'s options and the cookie', async t => {
  const { api, browser: b } = await withNative(t, { 'POST /api/v1/auth/passkey/begin': () => [200, begin()] });
  const csrf = await loginPage(b);

  // Without the pre-login token: a JSON refusal main.js can show.
  let res = await b.postJSON('/auth/passkey/options', { _csrf: 'forged' });
  assert.equal(res.status, 403);
  assert.deepEqual(res.json, { error: 'This page expired. Reload and try again.' });
  // From another site, or with no Origin or Referer: refused before the route.
  res = await b.postJSON('/auth/passkey/options', { _csrf: csrf }, { Origin: 'https://evil.example' });
  assert.equal(res.status, 403);
  assert.match(res.body, /Cross-origin request refused/);
  res = await b.postJSON('/auth/passkey/options', { _csrf: csrf }, { Origin: '' });
  assert.equal(res.status, 403);
  assert.equal(calls(api, 'POST', '/api/v1/auth/passkey/begin').length, 0);

  res = await b.postJSON('/auth/passkey/options', { _csrf: csrf });
  assert.equal(res.status, 200);
  assert.deepEqual(res.json, { publicKey: REQUEST_OPTIONS });
  assert.equal(cookieLine(res, COOKIE), `${COOKIE}=${PENDING}; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Secure`);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.doesNotMatch(res.body, new RegExp(PENDING), 'the pending token never reaches a script');
  const [call] = calls(api, 'POST', '/api/v1/auth/passkey/begin');
  assert.deepEqual(call.body, { device: false });
  assert.equal(call.headers.authorization, `Bearer ${RELAY}`);
  assert.equal(call.headers['x-uptight-session'], undefined, 'no session before sign-in');
  assert.equal(call.headers['x-forwarded-user'], undefined);

  // "Keep me signed in": a JSON true, and only when central allows it.
  await b.postJSON('/auth/passkey/options', { _csrf: csrf, device: true });
  await b.postJSON('/auth/passkey/options', { _csrf: csrf, device: '1' });
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/passkey/begin').slice(1).map(c => c.body), [{ device: true }, { device: false }]);
});

test('passkey options: device sessions off at central are never asked for', async t => {
  const { api, browser: b } = await withNative(t, {
    'GET /api/v1/auth/config': () => [200, authConfig({ device_sessions: false })],
    'POST /api/v1/auth/passkey/begin': () => [200, begin()],
  });
  const csrf = await loginPage(b);
  await b.postJSON('/auth/passkey/options', { _csrf: csrf, device: true });
  assert.deepEqual(calls(api, 'POST', '/api/v1/auth/passkey/begin')[0].body, { device: false });
});

test('passkey options: plain http uses the plain cookie name', async t => {
  const { browser: b } = await withNative(t, { 'POST /api/v1/auth/passkey/begin': () => [200, begin({ max_age: 120 })] }, { https: false });
  const csrf = await loginPage(b);
  const res = await b.postJSON('/auth/passkey/options', { _csrf: csrf });
  assert.equal(cookieLine(res, 'uptight_webauthn'), `uptight_webauthn=${PENDING}; Path=/; Max-Age=120; HttpOnly; SameSite=Lax`);
});

test('passkey options: central\'s refusals and odd answers', async t => {
  const answers = { begin: [400, { error: 'bad_request', reason: 'local_disabled' }] };
  const { app, browser: b } = await withNative(t, { 'POST /api/v1/auth/passkey/begin': () => answers.begin });
  const csrf = await loginPage(b);
  const cases = [
    [[400, { error: 'bad_request', reason: 'local_disabled' }], 400, 'Sign-in with a passkey is turned off on this Uptight.'],
    [[400, { error: 'bad_request', reason: 'passkeys_unavailable' }], 400, 'Passkeys are not available at this address of Uptight.'],
    [[429, { error: 'too_many', retry_after: 90 }], 429, 'Too many attempts, try again in 2 minutes.'],
    [[500, { error: 'boom' }], 502, 'Something went wrong. Try again.'],
    [[200, begin({ options: { publicKey: { challenge: 'not base64url!' } } })], 502, 'Something went wrong. Try again.'],
    [[200, begin({ pending: 'short' })], 502, 'Something went wrong. Try again.'],
    [[200, { result: 'passkey' }], 502, 'Something went wrong. Try again.'],
  ];
  for (const [answer, status, error] of cases) {
    answers.begin = answer;
    const res = await b.postJSON('/auth/passkey/options', { _csrf: csrf });
    assert.equal(res.status, status, JSON.stringify(answer));
    assert.deepEqual(res.json, { error }, JSON.stringify(answer));
    assert.equal(cookieLine(res, COOKIE), undefined, 'no cookie without a usable ceremony');
  }
  assert.ok(app.logLines.some(l => /unexpected passkey options/.test(l)));
});

test('passkey sign-in: the cookie\'s ceremony, a session, and back to the safe return_to', async t => {
  const answers = { finish: [200, sessionAnswer()] };
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/passkey/begin': () => [200, begin()],
    'POST /api/v1/auth/passkey/finish': () => answers.finish,
  });
  const csrf = await loginPage(b, '/auth/login?return_to=%2Fincidents');
  b.jar.set('__Host-uptight_mfa', 'M'.repeat(43));

  // No ceremony started (or its cookie expired): start again.
  let res = await b.postJSON('/auth/passkey', { _csrf: csrf, credential: CREDENTIAL });
  assert.equal(res.status, 401);
  assert.deepEqual(res.json, { error: 'This took too long. Try again.' });
  assert.equal(calls(api, 'POST', '/api/v1/auth/passkey/finish').length, 0);

  await b.postJSON('/auth/passkey/options', { _csrf: csrf });
  assert.equal(b.jar.get(COOKIE), PENDING);
  // Without the pre-login token: refused, and the ceremony is kept.
  res = await b.postJSON('/auth/passkey', { _csrf: 'forged', credential: CREDENTIAL });
  assert.equal(res.status, 403);
  assert.deepEqual(res.json, { error: 'This page expired. Reload and try again.' });
  assert.equal(b.jar.get(COOKIE), PENDING);

  res = await b.postJSON('/auth/passkey', { _csrf: csrf, credential: CREDENTIAL, return_to: '/incidents?state=open' });
  assert.equal(res.status, 200);
  assert.deepEqual(res.json, { redirect: '/incidents?state=open' });
  assert.equal(cookieLine(res, '__Host-uptight_session'), `__Host-uptight_session=${NEW_SESSION}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure`);
  assert.match(cookieLine(res, COOKIE), /Max-Age=0;/, 'the ceremony cookie is cleared');
  assert.match(cookieLine(res, '__Host-uptight_mfa'), /Max-Age=0;/, 'a half-done password sign-in is dropped');
  const [call] = calls(api, 'POST', '/api/v1/auth/passkey/finish');
  assert.deepEqual(call.body, { pending: PENDING, credential: CREDENTIAL });
  assert.equal(call.headers.authorization, `Bearer ${RELAY}`);
  assert.equal(call.headers['x-uptight-session'], undefined);

  // Never another site, never a sign-in page.
  for (const [given, want] of [['//evil.example', '/'], ['https://evil.example/', '/'], ['/auth/reauth', '/'], ['', '/']]) {
    b.jar.set(COOKIE, PENDING);
    res = await b.postJSON('/auth/passkey', { _csrf: csrf, credential: CREDENTIAL, return_to: given });
    assert.deepEqual(res.json, { redirect: want }, given);
  }
});

test('passkey sign-in refusals: one answer for a passkey that did not work; the cookie always goes', async t => {
  const answers = { finish: [401, { error: 'invalid_credentials' }] };
  const { api, app, browser: b } = await withNative(t, { 'POST /api/v1/auth/passkey/finish': () => answers.finish });
  const csrf = await loginPage(b);
  const cases = [
    [[401, { error: 'invalid_credentials' }], 401, { error: 'That passkey did not work. Try again, or sign in with your password.' }],
    [[401, { error: 'expired' }], 401, { error: 'This took too long. Try again.' }],
    [[429, { error: 'too_many', retry_after: 30 }], 429, { error: 'Too many attempts, try again in 1 minute.' }],
    [[400, { error: 'bad_request', reason: 'passkeys_unavailable' }], 400, { error: 'Passkeys are not available at this address of Uptight.' }],
    [[400, { error: 'bad_request', reason: 'local_disabled' }], 400, { error: 'Sign-in with a passkey is turned off on this Uptight.' }],
    [[500, { error: 'boom' }], 502, { error: 'Something went wrong. Try again.' }],
    // A pending second step, or a session without a token: never signed in.
    [[200, { result: 'totp', pending: 'T'.repeat(43), max_age: 300 }], 502, { error: 'Something went wrong. Try again.' }],
    [[200, { result: 'session', session: { token: 'bad', max_age: 60 } }], 502, { error: 'Something went wrong. Try again.' }],
  ];
  for (const [answer, status, body] of cases) {
    answers.finish = answer;
    b.jar.set(COOKIE, PENDING);
    const res = await b.postJSON('/auth/passkey', { _csrf: csrf, credential: CREDENTIAL });
    assert.equal(res.status, status, JSON.stringify(answer));
    assert.deepEqual(res.json, body, JSON.stringify(answer));
    assert.equal(b.jar.has(COOKIE), false, 'the cookie is cleared');
    assert.equal(cookieLine(res, '__Host-uptight_session'), undefined, 'no session');
  }
  assert.ok(app.logLines.some(l => /unexpected passkey sign-in answer/.test(l)));

  // A credential that is not an object, or too big, never reaches central.
  const before = calls(api, 'POST', '/api/v1/auth/passkey/finish').length;
  for (const credential of ['AQID', null, [], { big: 'x'.repeat(70 * 1024) }]) {
    b.jar.set(COOKIE, PENDING);
    const res = await b.postJSON('/auth/passkey', { _csrf: csrf, credential });
    assert.equal(res.status, 400);
    assert.deepEqual(res.json, { error: 'That passkey did not work. Try again, or sign in with your password.' });
    assert.equal(b.jar.has(COOKIE), false);
  }
  assert.equal(calls(api, 'POST', '/api/v1/auth/passkey/finish').length, before);
});

test('sign out also clears the passkey ceremony cookie', async t => {
  const { browser: b } = await withNative(t, { 'POST /api/v1/auth/logout': () => [200, {}] });
  b.jar.set('__Host-uptight_session', SESSION);
  b.jar.set(COOKIE, PENDING);
  const res = await b.post('/auth/logout', { _csrf: sessionCsrf(SESSION) });
  assert.equal(res.status, 303);
  assert.equal(cookieLine(res, COOKIE), `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure`);
  assert.equal(b.jar.has(COOKIE), false);
});

// Reauth (step-up) with a passkey.

function credentials(o = {}) {
  return { password: true, totp: false, local: true, passkeys_available: true, passkeys: [passkeyView()], ...o };
}

test('the reauth page offers a passkey only when one works here', async t => {
  const answers = { creds: credentials() };
  const { browser: b } = await withNative(t, { 'GET /api/v1/me/credentials': () => [200, answers.creds] });
  b.jar.set('__Host-uptight_session', SESSION);
  let res = await b.get('/auth/reauth?return_to=%2Faccount');
  assert.equal(res.status, 200);
  assert.match(res.body, /<div data-passkey-reauth hidden>/);
  assert.match(res.body, /data-passkey-reauth hidden>[\s\S]*?name="_csrf" value="([^"]+)"/);
  assert.equal(/data-passkey-reauth hidden>[\s\S]*?name="_csrf" value="([^"]+)"/.exec(res.body)[1], sessionCsrf(SESSION));
  assert.match(res.body, /data-passkey-reauth hidden>[\s\S]*?name="return_to" value="\/account"/);
  assert.match(res.body, /data-passkey-start>Use a passkey<\/button>/);
  assert.match(res.body, /role="alert" data-passkey-error hidden>/);
  // The password form stays, and remembers the passkey choice.
  assert.match(res.body, /<form method="post" action="\/auth\/reauth" data-reauth-form>/);
  assert.match(res.body, /name="passkey" value="1"/);

  for (const creds of [
    credentials({ passkeys_available: false }),
    credentials({ passkeys: [] }),
    credentials({ passkeys: [passkeyView({ usable: false, rp_id: 'old.example.com' })] }),
    credentials({ passkeys: [passkeyView({ clone_warning: true })] }),
    credentials({ passkeys: undefined }),
    { password: true, totp: true },
  ]) {
    answers.creds = creds;
    res = await b.get('/auth/reauth');
    assert.doesNotMatch(res.body, /data-passkey-reauth/, JSON.stringify(creds));
    assert.doesNotMatch(res.body, /name="passkey"/);
  }
});

test('reauth: a wrong password shows the passkey choice again without asking central', async t => {
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/reauth': () => [401, { error: 'invalid_credentials' }],
  });
  b.jar.set('__Host-uptight_session', SESSION);
  let res = await b.post('/auth/reauth', { _csrf: sessionCsrf(SESSION), password: 'pw', passkey: '1', return_to: '/account' });
  assert.equal(res.status, 401);
  assert.match(res.body, /data-passkey-reauth hidden>/);
  res = await b.post('/auth/reauth', { _csrf: sessionCsrf(SESSION), password: 'pw' });
  assert.doesNotMatch(res.body, /data-passkey-reauth/);
  assert.equal(calls(api, 'GET', '/api/v1/me/credentials').length, 0);
});

test('reauth with a passkey: the session\'s token, central\'s ceremony, a new session', async t => {
  const answers = { begin: [200, begin()], finish: [200, sessionAnswer()] };
  const { api, browser: b } = await withNative(t, {
    'POST /api/v1/auth/reauth/passkey/begin': () => answers.begin,
    'POST /api/v1/auth/reauth/passkey/finish': () => answers.finish,
  });
  // No session: refused before the route (main.js says the page expired).
  let res = await b.postJSON('/auth/reauth/passkey/options', { _csrf: sessionCsrf(SESSION) });
  assert.equal(res.status, 403);
  assert.equal(res.json, null, 'the HTML refusal');

  b.jar.set('__Host-uptight_session', SESSION);
  // The pre-login token does not do: these posts need the session's.
  res = await b.postJSON('/auth/reauth/passkey/options', { _csrf: 'forged' });
  assert.equal(res.status, 403);
  res = await b.postJSON('/auth/reauth/passkey', { _csrf: 'forged', credential: CREDENTIAL });
  assert.equal(res.status, 403);
  assert.equal(calls(api, 'POST', '/api/v1/auth/reauth/passkey/begin').length, 0);

  res = await b.postJSON('/auth/reauth/passkey/options', { _csrf: sessionCsrf(SESSION), return_to: '/account' });
  assert.equal(res.status, 200);
  assert.deepEqual(res.json, { publicKey: REQUEST_OPTIONS });
  assert.equal(b.jar.get(COOKIE), PENDING);
  let [call] = calls(api, 'POST', '/api/v1/auth/reauth/passkey/begin');
  assert.deepEqual(call.body, {});
  assert.equal(call.headers['x-uptight-session'], SESSION);
  assert.equal(call.headers['x-uptight-csrf'], sessionCsrf(SESSION));

  res = await b.postJSON('/auth/reauth/passkey', { _csrf: sessionCsrf(SESSION), credential: CREDENTIAL, return_to: '/account' });
  assert.equal(res.status, 200);
  assert.deepEqual(res.json, { redirect: '/account' });
  assert.equal(b.jar.get('__Host-uptight_session'), NEW_SESSION);
  assert.equal(b.jar.has(COOKIE), false);
  [call] = calls(api, 'POST', '/api/v1/auth/reauth/passkey/finish');
  assert.deepEqual(call.body, { pending: PENDING, credential: CREDENTIAL });
  assert.equal(call.headers['x-uptight-session'], SESSION);

  // Never back to another site.
  b.jar.set('__Host-uptight_session', SESSION);
  b.jar.set(COOKIE, PENDING);
  res = await b.postJSON('/auth/reauth/passkey', { _csrf: sessionCsrf(SESSION), credential: CREDENTIAL, return_to: '//evil.example' });
  assert.deepEqual(res.json, { redirect: '/' });
});

test('reauth with a passkey: refusals', async t => {
  const answers = { begin: [409, { error: 'you have no passkey that works here', reason: 'no_passkey' }], finish: [401, { error: 'invalid_credentials' }] };
  const { browser: b } = await withNative(t, {
    'POST /api/v1/auth/reauth/passkey/begin': () => answers.begin,
    'POST /api/v1/auth/reauth/passkey/finish': () => answers.finish,
  });
  b.jar.set('__Host-uptight_session', SESSION);
  const csrf = sessionCsrf(SESSION);
  const begins = [
    [[409, { error: 'you have no passkey that works here', reason: 'no_passkey' }], 409, { error: 'You have no passkey that works here. Enter your password.' }],
    [[400, { error: 'bad_request', reason: 'passkeys_unavailable' }], 400, { error: 'Passkeys are not available at this address of Uptight.' }],
    [[429, { error: 'too_many', retry_after: 600 }], 429, { error: 'Too many attempts, try again in 10 minutes.' }],
    [[401, { error: 'unauthorized', reason: 'session_expired' }], 401, { redirect: '/auth/login?return_to=%2Faccount' }],
  ];
  for (const [answer, status, body] of begins) {
    answers.begin = answer;
    const res = await b.postJSON('/auth/reauth/passkey/options', { _csrf: csrf, return_to: '/account' });
    assert.equal(res.status, status, JSON.stringify(answer));
    assert.deepEqual(res.json, body, JSON.stringify(answer));
  }

  let res = await b.postJSON('/auth/reauth/passkey', { _csrf: csrf, credential: CREDENTIAL });
  assert.equal(res.status, 401);
  assert.deepEqual(res.json, { error: 'This took too long. Try again.' }, 'no ceremony cookie');

  const finishes = [
    [[401, { error: 'invalid_credentials' }], 401, { error: 'That passkey did not work. Try again, or enter your password.' }],
    [[401, { error: 'expired' }], 401, { error: 'This took too long. Try again.' }],
    [[401, { error: 'unauthorized', reason: 'session_expired' }], 401, { redirect: '/auth/login?return_to=%2Fsettings%3Ftab%3Dusers' }],
    [[200, { result: 'session' }], 502, { error: 'Something went wrong. Try again.' }],
  ];
  for (const [answer, status, body] of finishes) {
    answers.finish = answer;
    b.jar.set(COOKIE, PENDING);
    res = await b.postJSON('/auth/reauth/passkey', { _csrf: csrf, credential: CREDENTIAL, return_to: '/settings?tab=users' });
    assert.equal(res.status, status, JSON.stringify(answer));
    assert.deepEqual(res.json, body, JSON.stringify(answer));
    assert.equal(b.jar.has(COOKIE), false);
    assert.equal(b.jar.get('__Host-uptight_session'), SESSION, 'the session stays');
  }
});

test('passkey routes do not exist in header mode', async t => {
  const api = await startFakeApi({});
  const app = await startApp(api.url, {});
  t.after(async () => { await app.close(); await api.close(); });
  for (const p of ['/auth/passkey/options', '/auth/passkey', '/auth/reauth/passkey/options', '/auth/reauth/passkey']) {
    const res = await fetch(app.url + p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(res.status, 404, p);
    await res.text();
  }
  assert.deepEqual(api.calls, []);
});
