'use strict';

// session.js: the cookies of native sign-in and the pre-login CSRF token;
// and the auth config cache of routes/auth.js.

const test = require('node:test');
const assert = require('node:assert/strict');

const sess = require('../src/session');
const { csrfKey } = require('../src/csrf');
const { configFor } = require('./helpers');
const { createAuthConfig, parseAuthConfig, enrolmentOf, groupSecret, recoveryCodes, minutes } = require('../src/routes/auth');

const RELAY = 'r'.repeat(40);
const TOKEN = 'T'.repeat(43);
// The cookie names follow central's transport: https, or localhost.
const HTTPS = configFor('http://127.0.0.1:9', { UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.example.com' });
const HTTP = configFor('http://127.0.0.1:9', { UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PUBLIC_URL: 'http://localhost:8091' });

// fakeRes records Set-Cookie values.
function fakeRes() {
  const cookies = [];
  return { cookies, append: (name, value) => { assert.equal(name, 'Set-Cookie'); cookies.push(value); } };
}

function fakeReq(cookie = '', body = {}) {
  return { get: name => (name === 'Cookie' ? cookie : undefined), body };
}

test('cookie names: __Host- and Secure over https, plain names over http', () => {
  assert.deepEqual(sess.cookieNames(HTTPS), { secure: true, session: '__Host-uptight_session', mfa: '__Host-uptight_mfa', pre: '__Host-uptight_pre' });
  assert.deepEqual(sess.cookieNames(HTTP), { secure: false, session: 'uptight_session', mfa: 'uptight_mfa', pre: 'uptight_pre' });
});

test('setSession writes the session cookie with every attribute, and refuses a bad answer', () => {
  let res = fakeRes();
  assert.equal(sess.setSession(res, HTTPS, { result: 'session', session: { token: TOKEN, max_age: 86400 } }), true);
  assert.deepEqual(res.cookies, [`__Host-uptight_session=${TOKEN}; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax; Secure`]);
  res = fakeRes();
  sess.setSession(res, HTTP, { session: { token: TOKEN, max_age: 60 } });
  assert.deepEqual(res.cookies, [`uptight_session=${TOKEN}; Path=/; Max-Age=60; HttpOnly; SameSite=Lax`]);
  // Capped at the longest session central allows.
  res = fakeRes();
  sess.setSession(res, HTTPS, { session: { token: TOKEN, max_age: 10 ** 9 } });
  assert.match(res.cookies[0], /Max-Age=2592000;/);
  for (const bad of [null, {}, { session: { token: 'short', max_age: 60 } }, { session: { token: `${TOKEN};x=1`, max_age: 60 } },
    { session: { token: TOKEN, max_age: 0 } }, { session: { token: TOKEN, max_age: '60' } }, { session: { token: TOKEN } }]) {
    res = fakeRes();
    assert.equal(sess.setSession(res, HTTPS, bad), false, JSON.stringify(bad));
    assert.deepEqual(res.cookies, []);
  }
  res = fakeRes();
  sess.clearSession(res, HTTPS);
  assert.deepEqual(res.cookies, ['__Host-uptight_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure']);
});

test('the pending second step lives in the mfa cookie', () => {
  const res = fakeRes();
  assert.equal(sess.setPending(res, HTTPS, { result: 'totp', pending: TOKEN, max_age: 300 }), true);
  assert.deepEqual(res.cookies, [`__Host-uptight_mfa=${TOKEN}; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Secure`]);
  assert.equal(sess.setPending(fakeRes(), HTTPS, { pending: 'bad token' }), false);
  assert.equal(sess.pendingToken(fakeReq(`a=b; __Host-uptight_mfa=${TOKEN}`), HTTPS), TOKEN);
  assert.equal(sess.pendingToken(fakeReq(`uptight_mfa=${TOKEN}`), HTTPS), '', 'the plain name is not read over https');
  assert.equal(sess.pendingToken(fakeReq('__Host-uptight_mfa=x'), HTTPS), '');
});

test('the passkey sign-in posts bring their own pre-login token; reauth and logout do not', () => {
  for (const p of ['/auth/passkey/options', '/auth/passkey', '/auth/login']) assert.ok(sess.PRE_LOGIN_POSTS.has(p), p);
  for (const p of ['/auth/reauth', '/auth/reauth/passkey/options', '/auth/reauth/passkey', '/auth/logout', '/account/passkeys']) {
    assert.equal(sess.PRE_LOGIN_POSTS.has(p), false, p);
  }
});

test('pre-login CSRF: the form token matches only its own cookie', () => {
  const key = csrfKey(RELAY);
  const res = fakeRes();
  const token = sess.preToken(fakeReq(), res, HTTPS, key);
  assert.equal(res.cookies.length, 1);
  const m = /^__Host-uptight_pre=([A-Za-z0-9_-]{43}); Path=\/; Max-Age=600; HttpOnly; SameSite=Lax; Secure$/.exec(res.cookies[0]);
  assert.ok(m, res.cookies[0]);
  const cookie = `__Host-uptight_pre=${m[1]}`;
  assert.equal(token, sess.preCsrf(key, m[1]));
  assert.equal(sess.preOk(fakeReq(cookie, { _csrf: token }), HTTPS, key), true);
  // A render with the cookie keeps it (and renews its 10 minutes).
  const again = fakeRes();
  assert.equal(sess.preToken(fakeReq(cookie), again, HTTPS, key), token);
  assert.match(again.cookies[0], new RegExp(`^__Host-uptight_pre=${m[1]};`));

  assert.equal(sess.preOk(fakeReq('', { _csrf: token }), HTTPS, key), false, 'no cookie');
  assert.equal(sess.preOk(fakeReq(cookie, {}), HTTPS, key), false, 'no field');
  assert.equal(sess.preOk(fakeReq(cookie, { _csrf: token.slice(1) }), HTTPS, key), false);
  assert.equal(sess.preOk(fakeReq(`__Host-uptight_pre=${'x'.repeat(43)}`, { _csrf: token }), HTTPS, key), false, 'another browser\'s token');
  assert.equal(sess.preOk(fakeReq(cookie, { _csrf: token }), HTTPS, csrfKey('s'.repeat(40))), false, 'another relay token');
  assert.equal(sess.preOk(fakeReq(cookie, { _csrf: [token] }), HTTPS, key), false);
  assert.equal(sess.preOk(fakeReq(cookie, { _csrf: 'é'.repeat(token.length) }), HTTPS, key), false, 'same characters, more bytes: refused, not thrown');
});

test('the auth config is cached for a minute; failures keep the last answer', async () => {
  let clock = 0;
  let calls = 0;
  let answer = () => ({ data: { mode: 'native', local: { enabled: true, password_min_length: 14 }, device_sessions: true, admins: false, first_admin_link: true } });
  const api = { request: async () => { calls += 1; return answer(); } };
  const errors = [];
  const get = createAuthConfig(api, { error: (msg, f) => errors.push([msg, f]) }, { now: () => clock });
  const [a, b] = await Promise.all([get(), get()]);
  assert.equal(calls, 1, 'concurrent renders share one request');
  assert.deepEqual(a, { mode: 'native', localEnabled: true, passwordMinLength: 14, deviceSessions: true, admins: false, firstAdminLink: true, passkeys: false });
  assert.equal(b, a);
  clock = 59999;
  await get();
  assert.equal(calls, 1);
  clock = 60000;
  answer = () => { throw Object.assign(new Error('down'), { status: 502 }); };
  assert.deepEqual(await get(), a, 'a failure keeps the last answer');
  assert.equal(calls, 2);
  assert.equal(errors.length, 1);
  assert.match(errors[0][0], /auth config unavailable/);
});

test('auth config defaults, enrolment and recovery code parsing', () => {
  assert.deepEqual(parseAuthConfig(null), { mode: '', localEnabled: true, passwordMinLength: 12, deviceSessions: false, admins: true, firstAdminLink: false, passkeys: false });
  assert.equal(parseAuthConfig({ first_admin_link: true }).firstAdminLink, true);
  assert.equal(parseAuthConfig({ first_admin_link: 'yes' }).firstAdminLink, false);
  // Passkeys only when central says so, in so many words.
  assert.equal(parseAuthConfig({ local: { passkeys: true } }).passkeys, true);
  for (const v of [false, 'true', 1, null]) assert.equal(parseAuthConfig({ local: { passkeys: v } }).passkeys, false, String(v));
  assert.equal(parseAuthConfig({ passkeys: true }).passkeys, false, 'it is a field of local');
  assert.equal(parseAuthConfig({ local: { enabled: false, password_min_length: 4 } }).passwordMinLength, 12);
  assert.equal(parseAuthConfig({ local: { enabled: false } }).localEnabled, false);

  const qr = 'data:image/png;base64,iVBORw0KGgo=';
  assert.deepEqual(enrolmentOf({ secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', uri: 'otpauth://totp/Uptight:alice?secret=X', qr }),
    { secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', uri: 'otpauth://totp/Uptight:alice?secret=X', qr });
  assert.equal(enrolmentOf({ secret: 'JBSWY3DPEHPK3PXP', uri: 'javascript:alert(1)', qr }).uri, '', 'only an otpauth link');
  assert.equal(enrolmentOf({ secret: 'JBSWY3DPEHPK3PXP', qr: 'data:text/html;base64,PHNjcmlwdD4=' }), null);
  assert.equal(enrolmentOf({ secret: 'jbswy3dp"><script>', qr }), null);
  assert.equal(groupSecret('JBSWY3DPEHPK3PXPJB=='), 'JBSW Y3DP EHPK 3PXP JB');
  assert.deepEqual(recoveryCodes({ recovery_codes: ['abcd-efgh', 5, 'x'.repeat(65)] }), ['abcd-efgh']);
  assert.equal(minutes(30), '1 minute');
  assert.equal(minutes(61), '2 minutes');
  assert.equal(minutes(undefined), '1 minute');
});
