'use strict';

// server.js startWeb through a real listener (src/listener.js): the holding
// page until central answers, then the app central's settings describe,
// swapped in place when they change; and built-in https with the redirect.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const http = require('node:http');
const https = require('node:https');

const { startWeb } = require('../server');
const { loadLocal } = require('../src/config');
const { createLogger } = require('../src/logger');
const { HOLDING_TEXT } = require('../src/holding');
const { startFakeApi } = require('./helpers');

const RELAY = 'relay-0123456789abcdefghijklmnopqrstuv';

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

// get sends one request (http or https, any certificate) and resolves to
// { status, headers, body }.
function get(url, headers = {}) {
  const u = new URL(url);
  const mod = u.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(u, { headers, rejectUnauthorized: false, agent: false }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

// fakeTimers holds the supervisor's timers until fire runs the next one.
function fakeTimers() {
  const pending = new Map();
  let id = 0;
  return {
    pending,
    setTimeout(fn, ms) {
      id += 1;
      pending.set(id, { fn, ms });
      return id;
    },
    clearTimeout(h) {
      pending.delete(h);
    },
    async fire(sup) {
      const [h, t] = [...pending.entries()][0];
      pending.delete(h);
      t.fn();
      await sup.runOnce();
    },
  };
}

// start runs startWeb on a free port against a fake central whose
// /api/v1/auth/config answers answers.config.
async function start(t, { env = {}, answers, routes = {} } = {}) {
  const api = await startFakeApi({
    'GET /api/v1/auth/config': () => answers.config,
    'GET /api/v1/summary': () => [200, {}],
    'GET /api/v1/me': () => [200, { user: { username: 'alice' }, role: 'admin', permissions: [] }],
    ...routes,
  });
  t.after(() => api.close());
  const port = await freePort();
  const local = loadLocal({ UPTIGHT_API_URL: api.url, UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_LISTEN: `127.0.0.1:${port}`, ...env });
  const lines = [];
  const logger = createLogger({ stdout: { write: s => { lines.push(...s.split('\n').filter(Boolean).map(l => JSON.parse(l))); return true; } } });
  const timers = fakeTimers();
  const web = await startWeb({ local, logger, supervisorOptions: { timers } });
  t.after(() => new Promise(resolve => web.close(() => resolve())));
  return { api, web, port, lines, timers, base: `http://127.0.0.1:${port}`, secure: `https://127.0.0.1:${port}` };
}

const HEADER = { mode: 'header', public_url: '', public_origin: '', transport: '', header: { identity_header: 'X-Forwarded-User', default_user: 'web', proxy_addrs: [] }, admins: true };

test('the holding page and a 503 /healthz until central answers; then the app, swapped when central changes mode', async t => {
  const answers = { config: [503, { error: 'starting' }] };
  const s = await start(t, { answers });
  // The first attempt ran (and failed) before startWeb resolved its poll.
  await s.web.supervisor.runOnce();

  const page = await get(`${s.base}/settings?tab=users`);
  assert.equal(page.status, 503);
  assert.equal(page.headers['retry-after'], '5');
  assert.equal(page.headers['cache-control'], 'no-store');
  assert.match(page.headers['content-type'], /^text\/html/);
  assert.match(page.body, /<meta http-equiv="refresh" content="5">/);
  assert.ok(page.body.includes(HOLDING_TEXT));
  assert.ok(!page.body.includes(s.api.url) && !page.body.includes('127.0.0.1'), 'the holding page names no URL');
  const health = await get(`${s.base}/healthz`);
  assert.equal(health.status, 503);
  assert.equal(health.body, 'starting');
  assert.ok(s.lines.some(l => l.level === 'INFO' && l.msg === 'uptight-web listening'));
  assert.ok(s.lines.some(l => l.level === 'WARN' && l.msg === 'Uptight API unavailable; retrying'));

  // Central answers in header mode: the app replaces the holding page.
  answers.config = [200, HEADER];
  await s.timers.fire(s.web.supervisor);
  assert.equal((await get(`${s.base}/healthz`)).body, 'ok');
  const login = await get(`${s.base}/auth/login`);
  assert.equal(login.status, 404, 'header mode has no sign-in pages');
  assert.ok(s.lines.some(l => l.msg === 'uptight-web ready' && l.mode === 'header' && l.tls === 'off'));

  // Central switches to native: the next poll swaps the app in place, on
  // the same listener.
  answers.config = [200, { mode: 'native', public_url: `http://127.0.0.1:${s.port}`, public_origin: `http://127.0.0.1:${s.port}`, transport: 'localhost', header: null, admins: true, local: { enabled: true } }];
  await s.timers.fire(s.web.supervisor);
  const native = await get(`${s.base}/auth/login`);
  assert.equal(native.status, 200, native.body);
  assert.match(native.body, /data-login-form/);
  assert.match(native.headers['set-cookie'].join('\n'), /uptight_pre=/);
  assert.ok(s.lines.some(l => /sign-in settings changed/.test(l.msg) && l.old_mode === 'header' && l.new_mode === 'native'));

  // A failed poll keeps the app.
  answers.config = [502, { error: 'no leader' }];
  await s.timers.fire(s.web.supervisor);
  assert.equal((await get(`${s.base}/auth/login`)).status, 200);
});

// request sends one request with a body (http only) and resolves to
// { status, headers, body }.
function request(url, { method = 'POST', headers = {}, body = '' } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(new URL(url), { method, headers: { 'Content-Length': Buffer.byteLength(body), ...headers }, agent: false }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

test('passkeys behind the holding page and the app central describes', async t => {
  const pending = 'P'.repeat(43);
  const publicKey = { challenge: 'Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2UtMzI', rpId: 'localhost', userVerification: 'required' };
  const answers = { config: [503, { error: 'starting' }] };
  const s = await start(t, {
    answers,
    routes: { 'POST /api/v1/auth/passkey/begin': () => [200, { result: 'passkey', pending, max_age: 300, options: { publicKey } }] },
  });
  await s.web.supervisor.runOnce();
  const origin = `http://localhost:${s.port}`;

  // Holding: the passkey routes wait for central like every other page.
  const held = await request(`${s.base}/auth/passkey/options`, {
    headers: { Origin: origin, 'Content-Type': 'application/json', Accept: 'application/json' }, body: '{}',
  });
  assert.equal(held.status, 503);
  assert.equal(s.api.calls.filter(c => c.path === '/api/v1/auth/passkey/begin').length, 0);

  // Central answers: native on localhost (a secure context), with
  // passkeys. The passkey origin is central's public_origin.
  answers.config = [200, {
    mode: 'native', public_url: origin, public_origin: origin, transport: 'localhost', header: null, admins: false,
    first_admin_link: true, device_sessions: true, providers: [],
    local: { enabled: true, password_min_length: 12, require_totp: 'admin', passkeys: true },
  }];
  await s.timers.fire(s.web.supervisor);
  const login = await get(`${s.base}/auth/login`);
  assert.equal(login.status, 200, login.body);
  assert.match(login.body, /data-passkey-login hidden>/);
  assert.match(login.body, /grep setup_url/, 'the first admin\'s link and passkeys share the page');
  const csrf = /data-passkey-login hidden>\s*<input type="hidden" name="_csrf" value="([^"]+)">/.exec(login.body)[1];
  const cookie = login.headers['set-cookie'].map(c => c.split(';')[0]).join('; ');
  const opts = await request(`${s.base}/auth/passkey/options`, {
    headers: { Origin: origin, Cookie: cookie, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ _csrf: csrf }),
  });
  assert.equal(opts.status, 200, opts.body);
  assert.deepEqual(JSON.parse(opts.body), { publicKey });
  assert.match(opts.headers['set-cookie'].join('\n'), /^uptight_webauthn=P+; Path=\/; Max-Age=300; HttpOnly; SameSite=Lax$/m,
    'transport localhost: the plain cookie name, no Secure');

  // Another origin than central's public_origin is refused.
  const cross = await request(`${s.base}/auth/passkey/options`, {
    headers: { Origin: `http://127.0.0.1:${s.port}`, Cookie: cookie, 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ _csrf: csrf }),
  });
  assert.equal(cross.status, 403);
  assert.equal(s.api.calls.filter(c => c.path === '/api/v1/auth/passkey/begin').length, 1);
});

test('built-in https: self-signed on the same port, http redirected, and the certificate reused for the holding page', async t => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-web-startup-'));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));
  const answers = { config: [503, { error: 'starting' }] };
  const env = { UPTIGHT_WEB_TLS: 'on', UPTIGHT_WEB_STATE_DIR: stateDir };
  const s = await start(t, { env, answers });
  await s.web.supervisor.runOnce();
  // No certificate yet: the holding page is plain http only.
  assert.equal((await get(`${s.base}/healthz`)).status, 503);

  const origin = `https://127.0.0.1:${s.port}`;
  answers.config = [200, { mode: 'native', public_url: origin, public_origin: origin, transport: 'https', header: null, admins: true, local: { enabled: true } }];
  await s.timers.fire(s.web.supervisor);
  assert.ok(s.lines.some(l => l.msg === 'uptight-web ready' && l.tls === 'self-signed' && l.transport === 'https'));
  assert.ok(s.lines.some(l => l.msg === 'tls certificate' && /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(l.sha256)));

  const secure = await get(`${s.secure}/auth/login?return_to=%2Fchecks`);
  assert.equal(secure.status, 200, secure.body);
  assert.match(secure.headers['set-cookie'].join('\n'), /__Host-uptight_pre=.*; Secure/);

  // Plain http on the TLS port: a 308 to the public origin, path and query
  // kept; the Host header is never used.
  const plain = await get(`${s.base}/checks?q=a%20b`, { Host: 'evil.example' });
  assert.equal(plain.status, 308);
  assert.equal(plain.headers.location, `${origin}/checks?q=a%20b`);
  assert.equal((await get(`${s.base}/healthz`)).status, 200, '/healthz is served over http');
  // A proxy that ends TLS itself and says so is served; one that does not
  // gets the page that names the fix, not a redirect loop.
  assert.equal((await get(`${s.base}/healthz`, { 'X-Forwarded-Proto': 'https' })).status, 200);
  const viaProxy = await get(`${s.base}/auth/login`, { 'X-Forwarded-Proto': 'https' });
  assert.equal(viaProxy.status, 200);
  const loop = await get(`${s.base}/`, { 'X-Forwarded-For': '10.0.0.1' });
  assert.equal(loop.status, 400);
  assert.match(loop.body, /^uptight-web serves https on this port, but your reverse proxy speaks plain http to it: proxy to https:\/\/127\.0\.0\.1:\d+, send X-Forwarded-Proto: https, or set UPTIGHT_WEB_TLS=off/);
  // An http X-Forwarded-Proto on the TLS socket does not loop either.
  assert.equal((await get(`${s.secure}/auth/login`, { 'X-Forwarded-Proto': 'http' })).status, 200);

  await new Promise(resolve => s.web.close(() => resolve()));

  // A restart serves the saved certificate on the holding page at once.
  const again = await start(t, { env, answers: { config: [503, { error: 'starting' }] } });
  await again.web.supervisor.runOnce();
  const holding = await get(`${again.secure}/`);
  assert.equal(holding.status, 503);
  assert.ok(holding.body.includes(HOLDING_TEXT));
});

test('UPTIGHT_WEB_TLS=off serves plain http while holding, even with a self-signed pair saved earlier', async t => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-web-startup-'));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));
  // An earlier start with TLS on saves a self-signed pair.
  const origin = 'https://127.0.0.1:1';
  const on = await start(t, { env: { UPTIGHT_WEB_TLS: 'on', UPTIGHT_WEB_STATE_DIR: stateDir },
    answers: { config: [200, { mode: 'native', public_url: origin, public_origin: origin, transport: 'https', header: null, admins: true, local: { enabled: true } }] } });
  await on.web.supervisor.runOnce();
  await on.timers.fire(on.web.supervisor);
  assert.ok(fs.readdirSync(path.join(stateDir, 'tls')).length > 0, 'a pair was saved');
  await new Promise(resolve => on.web.close(() => resolve()));

  // Now off, central not answering yet: the holding page is plain http,
  // and a TLS ClientHello gets no certificate.
  const off = await start(t, { env: { UPTIGHT_WEB_TLS: 'off', UPTIGHT_WEB_STATE_DIR: stateDir }, answers: { config: [503, { error: 'starting' }] } });
  await off.web.supervisor.runOnce();
  assert.equal((await get(`${off.base}/healthz`)).status, 503);
  await assert.rejects(get(`${off.secure}/healthz`));
});

test('transport localhost with TLS on: TLS is served, nothing is redirected and cookies stay plain', async t => {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-web-startup-'));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));
  const answers = { config: [503, {}] };
  const s = await start(t, { env: { UPTIGHT_WEB_TLS: 'on', UPTIGHT_WEB_STATE_DIR: stateDir }, answers });
  await s.web.supervisor.runOnce();
  answers.config = [200, { mode: 'native', public_url: `http://localhost:${s.port}`, public_origin: `http://localhost:${s.port}`, transport: 'localhost', header: null, admins: true, local: { enabled: true } }];
  await s.timers.fire(s.web.supervisor);
  const plain = await get(`${s.base}/auth/login`);
  assert.equal(plain.status, 200, 'no redirect');
  assert.match(plain.headers['set-cookie'].join('\n'), /^uptight_pre=/m);
  const secure = await get(`${s.secure}/auth/login`);
  assert.equal(secure.status, 200);
  assert.doesNotMatch(secure.headers['set-cookie'].join('\n'), /__Host-/, 'cookies follow transport, not the socket');
});

test('unreadable TLS files at start reject with exit code 78', async () => {
  const port = await freePort();
  const local = loadLocal({
    UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_LISTEN: `127.0.0.1:${port}`,
    UPTIGHT_WEB_TLS_CERT: '/nonexistent/cert.pem', UPTIGHT_WEB_TLS_KEY: '/nonexistent/key.pem',
  });
  const logger = createLogger({ stdout: { write: () => true } });
  await assert.rejects(startWeb({ local, logger }), err => {
    assert.equal(err.exitCode, 78);
    assert.match(err.message, /UPTIGHT_WEB_TLS_CERT/);
    return true;
  });
});
