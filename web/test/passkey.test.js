'use strict';

// Passkeys: the browser helpers (assets/js/passkey.mjs) with fake
// ArrayBuffers and credentials, and uptight-web's shared helpers
// (src/passkeys.js): central's options, the webauthn cookie and the JSON
// refusals.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const pk = require('../src/passkeys');
const { ApiError } = require('../src/api');
const { configFor } = require('./helpers');

const load = () => import('../assets/js/passkey.mjs');

const RELAY = 'r'.repeat(40);
const TOKEN = 'P'.repeat(43);
// Central's transport decides the cookie names (centralconfig.js).
const HTTPS = configFor('http://127.0.0.1:9', { UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.example.com' });
const HTTP = configFor('http://127.0.0.1:9', { UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PUBLIC_URL: 'http://localhost:8091' });

function ab(bytes) {
  const u = Uint8Array.from(bytes);
  return u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength);
}

test('base64url: round trips every length, matches Node, refuses what is not base64url', async () => {
  const { bytesToB64url, b64urlToBytes } = await load();
  for (let n = 0; n < 70; n++) {
    const bytes = crypto.randomBytes(n);
    const enc = bytesToB64url(ab(bytes));
    assert.equal(enc, bytes.toString('base64url'), `length ${n}`);
    assert.deepEqual(Buffer.from(b64urlToBytes(enc)), bytes);
  }
  // Views, including one into the middle of a larger buffer.
  const big = Uint8Array.from([9, 0xfb, 0xff, 0xfe, 9]);
  assert.equal(bytesToB64url(big.subarray(1, 4)), '-__-');
  assert.equal(bytesToB64url(new DataView(big.buffer, 1, 3)), '-__-');
  // Padding is allowed and ignored.
  assert.deepEqual([...b64urlToBytes('AQ==')], [1]);
  for (const bad of ['A', 'ab+c', 'ab/c', 'a b', '!!!!', 7, null, undefined]) {
    assert.throws(() => b64urlToBytes(bad), TypeError, String(bad));
  }
  assert.throws(() => bytesToB64url('text'), TypeError);
});

test('options: the challenge and ids become bytes, everything else passes through', async () => {
  const { decodeRequestOptions, decodeCreationOptions } = await load();
  const get = decodeRequestOptions({
    challenge: 'AAEC', rpId: 'uptight.example.com', userVerification: 'required', timeout: 300000,
    allowCredentials: [{ type: 'public-key', id: '_-8', transports: ['usb'] }],
  });
  assert.ok(get.challenge instanceof Uint8Array);
  assert.deepEqual([...get.challenge], [0, 1, 2]);
  assert.deepEqual([...get.allowCredentials[0].id], [0xff, 0xef]);
  assert.deepEqual(get.allowCredentials[0].transports, ['usb']);
  assert.equal(get.rpId, 'uptight.example.com');
  assert.equal(get.userVerification, 'required');
  // Usernameless sign-in: no allowCredentials at all stays that way.
  assert.equal('allowCredentials' in decodeRequestOptions({ challenge: 'AAEC' }), false);
  assert.equal('allowCredentials' in decodeRequestOptions({ challenge: 'AAEC', allowCredentials: null }), false);

  const create = decodeCreationOptions({
    challenge: 'AAEC', rp: { id: 'uptight.example.com', name: 'Uptight' },
    user: { id: 'AQID', name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    excludeCredentials: [{ type: 'public-key', id: 'BAU' }],
    authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
  });
  assert.deepEqual([...create.user.id], [1, 2, 3]);
  assert.equal(create.user.name, 'alice');
  assert.deepEqual([...create.excludeCredentials[0].id], [4, 5]);
  assert.equal(create.authenticatorSelection.residentKey, 'required');

  assert.throws(() => decodeRequestOptions(null), TypeError);
  assert.throws(() => decodeRequestOptions({ challenge: 'a+b' }), TypeError);
  assert.throws(() => decodeCreationOptions({ challenge: 'AAEC' }), TypeError, 'a user is required');
});

// fakeAssertion and fakeAttestation look like what navigator.credentials
// returns: ArrayBuffers and methods, no toJSON unless asked.
function fakeAssertion(o = {}) {
  return {
    type: 'public-key',
    id: 'ignored',
    rawId: ab([1, 2, 3, 4]),
    authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: ab(Buffer.from('{"type":"webauthn.get"}')),
      authenticatorData: ab([5, 6, 7]),
      signature: ab([8, 9]),
      userHandle: ab([10, 11, 12]),
    },
    getClientExtensionResults: () => ({ credProps: { rk: true }, blob: ab([0xff]) }),
    ...o,
  };
}

function fakeAttestation() {
  return {
    type: 'public-key',
    rawId: ab([1, 2, 3]),
    authenticatorAttachment: null,
    response: {
      clientDataJSON: ab(Buffer.from('{"type":"webauthn.create"}')),
      attestationObject: ab([0xa3, 1]),
      getTransports: () => ['internal', 'hybrid'],
      getAuthenticatorData: () => ab([7, 7]),
      getPublicKey: () => null,
      getPublicKeyAlgorithm: () => -7,
    },
    getClientExtensionResults: () => ({}),
  };
}

test('credentials: encoded by hand as central parses them, else the browser\'s toJSON', async () => {
  const { encodeCredential } = await load();
  const a = encodeCredential(fakeAssertion());
  assert.deepEqual(a, {
    id: 'AQIDBA', rawId: 'AQIDBA', type: 'public-key', authenticatorAttachment: 'platform',
    response: {
      clientDataJSON: Buffer.from('{"type":"webauthn.get"}').toString('base64url'),
      authenticatorData: 'BQYH', signature: 'CAk', userHandle: 'CgsM',
    },
    clientExtensionResults: { credProps: { rk: true }, blob: '_w' },
  });
  // JSON all the way down.
  assert.deepEqual(JSON.parse(JSON.stringify(a)), a);
  // A null userHandle (not a discoverable credential) is left out.
  const noHandle = fakeAssertion();
  noHandle.response.userHandle = null;
  assert.equal('userHandle' in encodeCredential(noHandle).response, false);

  const c = encodeCredential(fakeAttestation());
  assert.deepEqual(c, {
    id: 'AQID', rawId: 'AQID', type: 'public-key',
    response: {
      clientDataJSON: Buffer.from('{"type":"webauthn.create"}').toString('base64url'),
      attestationObject: 'owE', transports: ['internal', 'hybrid'], authenticatorData: 'Bwc', publicKeyAlgorithm: -7,
    },
    clientExtensionResults: {},
  });

  // An unknown shape: the browser's own JSON.
  const odd = { rawId: 'not a buffer', response: {}, toJSON: () => ({ id: 'x', fromBrowser: true }) };
  assert.deepEqual(encodeCredential(odd), { id: 'x', fromBrowser: true });
  assert.throws(() => encodeCredential({ rawId: ab([1]), response: {} }), TypeError);
});

test('replies: only safe paths are followed; HTML answers become a sentence', async () => {
  const { readReply, safePath, MESSAGES } = await load();
  const json = 'application/json; charset=utf-8';
  assert.deepEqual(readReply(200, json, '{"publicKey":{"challenge":"AA"}}'), { publicKey: { challenge: 'AA' } });
  assert.deepEqual(readReply(200, json, '{"redirect":"/incidents?x=1"}'), { redirect: '/incidents?x=1' });
  assert.deepEqual(readReply(403, json, '{"reauth":"/auth/reauth?return_to=%2Faccount"}'), { reauth: '/auth/reauth?return_to=%2Faccount' });
  assert.deepEqual(readReply(401, json, '{"error":"This took too long. Try again."}'), { error: 'This took too long. Try again.' });
  assert.equal(readReply(401, json, JSON.stringify({ error: 'x'.repeat(1000) })).error.length, 300);
  for (const bad of ['//evil.example', '/\\evil.example', 'https://evil.example', 'javascript:alert(1)', '']) {
    assert.deepEqual(readReply(200, json, JSON.stringify({ redirect: bad })), { error: MESSAGES.failed }, bad);
    assert.deepEqual(readReply(403, json, JSON.stringify({ reauth: bad })), { error: MESSAGES.failed }, bad);
    assert.equal(safePath(bad), false, bad);
  }
  // A publicKey on an error status is not followed.
  assert.deepEqual(readReply(500, json, '{"publicKey":{}}'), { error: MESSAGES.failed });
  // The HTML pages of a CSRF refusal (403) and anything else.
  assert.deepEqual(readReply(403, 'text/html', '<html>'), { error: 'This page expired. Reload and try again.' });
  assert.deepEqual(readReply(500, 'text/html', '<html>'), { error: 'Something went wrong. Reload and try again.' });
  assert.deepEqual(readReply(200, json, 'not json'), { error: MESSAGES.failed });
  assert.deepEqual(readReply(200, json, '[1]'), { error: MESSAGES.failed });
  assert.deepEqual(readReply(403, 'text/plain', 'This is a read-only demo'), { error: MESSAGES.expired });
});

test('ceremony errors and browser support', async () => {
  const { ceremonyError, supported, MESSAGES } = await load();
  assert.equal(ceremonyError({ name: 'NotAllowedError' }), MESSAGES.cancelled);
  assert.equal(ceremonyError({ name: 'AbortError' }), MESSAGES.cancelled);
  assert.equal(ceremonyError({ name: 'InvalidStateError' }, true), MESSAGES.exists);
  assert.equal(ceremonyError({ name: 'InvalidStateError' }), MESSAGES.failed);
  assert.equal(ceremonyError({ name: 'SecurityError' }), MESSAGES.security);
  assert.match(MESSAGES.security, /certificate/, 'a security error may come from an untrusted certificate');
  // Chromium on a page whose certificate warning was clicked through
  const certErr = { name: 'NotAllowedError', message: 'WebAuthn is not supported on sites with TLS certificate errors.' };
  assert.equal(ceremonyError(certErr), MESSAGES.certificate);
  assert.equal(ceremonyError(certErr, true), MESSAGES.certificate);
  assert.equal(ceremonyError({ name: 'NotAllowedError', message: 'The operation either timed out or was not allowed.' }), MESSAGES.cancelled);
  assert.equal(ceremonyError(new TypeError('x')), MESSAGES.failed);
  assert.equal(ceremonyError(undefined), MESSAGES.failed);

  const win = { PublicKeyCredential: function PublicKeyCredential() {}, isSecureContext: true, navigator: { credentials: { get() {} } } };
  assert.equal(supported(win), true);
  assert.equal(supported({ ...win, isSecureContext: false }), false, 'plain http on a LAN address');
  assert.equal(supported({ ...win, PublicKeyCredential: undefined }), false);
  assert.equal(supported({ ...win, navigator: {} }), false);
  assert.equal(supported(undefined), false);
});

// Server side: src/passkeys.js.

function fakeRes() {
  const cookies = [];
  const out = { cookies, statusCode: 200, body: undefined };
  out.append = (name, value) => { assert.equal(name, 'Set-Cookie'); cookies.push(value); };
  out.status = code => { out.statusCode = code; return out; };
  out.json = body => { out.body = body; return out; };
  return out;
}

function fakeReq(cookie = '') {
  return { get: name => (name === 'Cookie' ? cookie : undefined) };
}

test('the webauthn cookie: __Host- over https, plain over http, max_age bounded', () => {
  assert.equal(pk.webAuthnCookie(HTTPS), '__Host-uptight_webauthn');
  assert.equal(pk.webAuthnCookie(HTTP), 'uptight_webauthn');
  assert.equal(pk.WEBAUTHN_COOKIE, '__Host-uptight_webauthn');
  assert.equal(pk.PLAIN_WEBAUTHN_COOKIE, 'uptight_webauthn');

  let res = fakeRes();
  assert.equal(pk.setWebAuthnPending(res, HTTPS, { pending: TOKEN, max_age: 300 }), true);
  assert.deepEqual(res.cookies, [`__Host-uptight_webauthn=${TOKEN}; Path=/; Max-Age=300; HttpOnly; SameSite=Lax; Secure`]);
  res = fakeRes();
  pk.setWebAuthnPending(res, HTTP, { pending: TOKEN });
  assert.deepEqual(res.cookies, [`uptight_webauthn=${TOKEN}; Path=/; Max-Age=300; HttpOnly; SameSite=Lax`]);
  res = fakeRes();
  pk.setWebAuthnPending(res, HTTPS, { pending: TOKEN, max_age: 86400 });
  assert.match(res.cookies[0], /Max-Age=600;/, 'a ceremony never gets a long cookie');
  for (const bad of [null, {}, { pending: 'short' }, { pending: `${TOKEN};x=1` }, { pending: 5 }]) {
    res = fakeRes();
    assert.equal(pk.setWebAuthnPending(res, HTTPS, bad), false, JSON.stringify(bad));
    assert.deepEqual(res.cookies, []);
  }
  res = fakeRes();
  pk.clearWebAuthnPending(res, HTTPS);
  assert.deepEqual(res.cookies, ['__Host-uptight_webauthn=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure']);

  assert.equal(pk.webAuthnPending(fakeReq(`a=b; __Host-uptight_webauthn=${TOKEN}`), HTTPS), TOKEN);
  assert.equal(pk.webAuthnPending(fakeReq(`uptight_webauthn=${TOKEN}`), HTTPS), '', 'https reads only the __Host- name');
  assert.equal(pk.webAuthnPending(fakeReq(`uptight_webauthn=${TOKEN}`), HTTP), TOKEN);
  assert.equal(pk.webAuthnPending(fakeReq('__Host-uptight_webauthn=bad'), HTTPS), '');
  assert.equal(pk.webAuthnPending(fakeReq(''), HTTPS), '');
});

test('passkeyOptionsOf: central\'s options are checked and bounded', () => {
  const pub = { challenge: 'AAEC', rpId: 'uptight.example.com', userVerification: 'required', allowCredentials: [] };
  assert.deepEqual(pk.passkeyOptionsOf({ result: 'passkey', pending: TOKEN, max_age: 300, options: { publicKey: pub } }), { publicKey: pub });
  assert.deepEqual(pk.passkeyOptionsOf({ publicKey: pub }), { publicKey: pub }, 'the options alone');
  const created = { challenge: 'AAEC', user: { id: 'AQID', name: 'alice' }, excludeCredentials: [{ type: 'public-key', id: 'BAU' }] };
  assert.deepEqual(pk.passkeyOptionsOf({ options: { publicKey: created } }), { publicKey: created });
  // A copy: nothing central sent is shared with the reply.
  assert.notEqual(pk.passkeyOptionsOf({ publicKey: pub }).publicKey, pub);

  const long = 'A'.repeat(1401);
  for (const [why, data] of [
    ['null', null],
    ['no options', { pending: TOKEN }],
    ['options not an object', { options: 'x' }],
    ['publicKey an array', { publicKey: [] }],
    ['no challenge', { publicKey: { rpId: 'x' } }],
    ['challenge not base64url', { publicKey: { challenge: 'a+b/' } }],
    ['challenge too long', { publicKey: { challenge: long } }],
    ['challenge padded', { publicKey: { challenge: 'AQ==' } }],
    ['user without id', { publicKey: { challenge: 'AA', user: { name: 'alice' } } }],
    ['user id too long', { publicKey: { challenge: 'AA', user: { id: long } } }],
    ['allow id bad', { publicKey: { challenge: 'AA', allowCredentials: [{ id: '<script>' }] } }],
    ['allow not a list', { publicKey: { challenge: 'AA', allowCredentials: 'x' } }],
    ['exclude id too long', { publicKey: { challenge: 'AA', excludeCredentials: [{ id: long }] } }],
    ['too big', { publicKey: { challenge: 'AA', extensions: { x: 'y'.repeat(64 * 1024) } } }],
  ]) {
    assert.equal(pk.passkeyOptionsOf(data), null, why);
  }
  assert.ok(pk.passkeyOptionsOf({ publicKey: { challenge: 'A'.repeat(1400) } }), '1400 characters is allowed');
});

test('credentialOf: an object of bounded size', () => {
  const cred = { id: 'AQID', response: { clientDataJSON: 'AA' } };
  assert.equal(pk.credentialOf({ credential: cred }), cred);
  for (const bad of [undefined, {}, { credential: 'string' }, { credential: [] }, { credential: null },
    { credential: { big: 'x'.repeat(61 * 1024) } }]) {
    assert.equal(pk.credentialOf(bad), null);
  }
});

test('jsonRefusal: sign in again, confirm it is you, too many, or a generic error', () => {
  let res = fakeRes();
  pk.jsonRefusal(res, new ApiError(401, { error: 'unauthorized', reason: 'session_expired' }), '/account?tab=x');
  assert.equal(res.statusCode, 401);
  assert.deepEqual(res.body, { redirect: '/auth/login?return_to=%2Faccount%3Ftab%3Dx' });

  res = fakeRes();
  pk.jsonRefusal(res, new ApiError(401, { error: 'unauthorized', reason: 'login_required' }), '//evil.example');
  assert.deepEqual(res.body, { redirect: '/auth/login?return_to=%2F' }, 'never another site');

  res = fakeRes();
  pk.jsonRefusal(res, new ApiError(403, { error: 'reauthenticate', reauth: true }), '/account');
  assert.equal(res.statusCode, 403);
  assert.deepEqual(res.body, { reauth: '/auth/reauth?return_to=%2Faccount' });

  res = fakeRes();
  pk.jsonRefusal(res, new ApiError(429, { error: 'too_many', retry_after: 125 }), '/');
  assert.equal(res.statusCode, 429);
  assert.deepEqual(res.body, { error: 'Too many attempts, try again in 3 minutes.' });

  for (const err of [new ApiError(500, {}), new ApiError(403, { error: 'forbidden', needs_permission: 'user.manage' }),
    new ApiError(401, { error: 'invalid_credentials' }), new ApiError(400, { error: 'bad_request' }), new ApiError(502, { error: 'down' })]) {
    res = fakeRes();
    pk.jsonRefusal(res, err, '/');
    assert.equal(res.statusCode, 502, err.message);
    assert.deepEqual(res.body, { error: 'Something went wrong. Try again.' });
  }

  res = fakeRes();
  pk.jsonRefusal(res, new ApiError(401, { error: 'unauthorized', reason: 'user_disabled' }), '/');
  assert.equal(res.statusCode, 403);
  assert.match(res.body.error, /disabled/);

  assert.throws(() => pk.jsonRefusal(fakeRes(), new Error('bug'), '/'), /bug/, 'not an API error: the error handler');
});
