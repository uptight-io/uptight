'use strict';

// uptight-web's own settings (src/config.js loadLocal): web.env holds only
// UPTIGHT_API_URL and UPTIGHT_WEB_TOKEN plus what describes this host;
// everything about sign-in comes from central (centralconfig.test.js).

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { loadLocal, allowedPeer, stateDirOf } = require('../src/config');
const { startFakeApi, startApp } = require('./helpers');

const RELAY = 'relay-0123456789abcdefghijklmnopqrstuv';
const BASE = { UPTIGHT_API_URL: 'http://127.0.0.1:8090', UPTIGHT_WEB_TOKEN: RELAY };
const SERVER = path.join(__dirname, '..', 'server.js');

function run(env) {
  return spawnSync(process.execPath, [SERVER], {
    env: { PATH: process.env.PATH, ...env },
    encoding: 'utf8',
    timeout: 10000,
  });
}

test('web.env needs UPTIGHT_API_URL and UPTIGHT_WEB_TOKEN, and nothing else', () => {
  const c = loadLocal({ ...BASE, UPTIGHT_API_URL: ' http://127.0.0.1:8090/ ' });
  assert.equal(c.apiURL, 'http://127.0.0.1:8090');
  assert.equal(c.token, RELAY);
  assert.equal(c.relay, true);
  assert.equal(c.pinNative, false);
  assert.equal(c.host, '127.0.0.1');
  assert.equal(c.port, 8091);
  assert.deepEqual(c.trustProxy, ['loopback']);
  assert.equal(c.demo, false);
  assert.deepEqual(c.tls, { mode: 'auto', certFile: '', keyFile: '' });
  assert.deepEqual(c.warnings, []);
  for (const gone of ['auth', 'publicOrigin', 'proxyAddrs', 'identityHeader', 'allowHTTP', 'apiToken']) {
    assert.equal(c[gone], undefined, gone);
  }

  // The flake's installCheck greps for this exact text.
  assert.throws(() => loadLocal({ UPTIGHT_WEB_TOKEN: RELAY }), /^Error: UPTIGHT_API_URL is required$/);
  assert.throws(() => loadLocal({ UPTIGHT_API_URL: 'http://x' }), /^Error: UPTIGHT_WEB_TOKEN is required: set it to one of central's relay tokens/);
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_TOKEN: 'short' }), /UPTIGHT_WEB_TOKEN must be at least 32 printable characters/);
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_TOKEN: `${RELAY} x` }), /UPTIGHT_WEB_TOKEN must be at least 32/);
});

test('settings that moved to central are ignored with a WARN naming their new place', () => {
  const moved = {
    UPTIGHT_WEB_PUBLIC_URL: 'public_url',
    UPTIGHT_WEB_ALLOW_HTTP: 'auth.allow_http',
    UPTIGHT_WEB_IDENTITY_HEADER: 'auth.header.identity_header',
    UPTIGHT_WEB_DEFAULT_USER: 'auth.header.default_user',
    UPTIGHT_WEB_GROUPS_HEADER: 'auth.header.groups_header',
  };
  for (const [name, key] of Object.entries(moved)) {
    const c = loadLocal({ ...BASE, [name]: 'x' });
    assert.equal(c.warnings.length, 1, name);
    assert.equal(c.warnings[0], `${name} is no longer read: uptight-web follows ${key} in central's server.yaml. Remove it from web.env`);
    assert.deepEqual(loadLocal({ ...BASE, [name]: '  ' }).warnings, [], `${name}: blank is unset`);
  }
  const header = loadLocal({ ...BASE, UPTIGHT_WEB_AUTH: 'Header' });
  assert.equal(header.pinNative, false);
  assert.match(header.warnings[0], /^UPTIGHT_WEB_AUTH=header is ignored: central's auth\.mode in server\.yaml decides/);

  const both = loadLocal({ ...BASE, UPTIGHT_API_TOKEN: 'tok' });
  assert.equal(both.token, RELAY);
  assert.match(both.warnings[0], /^UPTIGHT_API_TOKEN is no longer used; uptight-web uses UPTIGHT_WEB_TOKEN/);
});

test('UPTIGHT_WEB_AUTH=native pins native; any other value but header is an error', () => {
  assert.equal(loadLocal({ ...BASE, UPTIGHT_WEB_AUTH: ' native ' }).pinNative, true);
  assert.deepEqual(loadLocal({ ...BASE, UPTIGHT_WEB_AUTH: 'native' }).warnings, []);
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_AUTH: 'saml' }), /UPTIGHT_WEB_AUTH must be native or header/);
});

test('web.env errors that would open or break the listener', () => {
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_PROXY_ADDRS: '10.0.0.5' }), /^Error: UPTIGHT_WEB_PROXY_ADDRS moved to auth\.header\.proxy_addrs in central's server\.yaml/);
  assert.throws(() => loadLocal({ UPTIGHT_API_URL: 'http://x', UPTIGHT_API_TOKEN: 'tok' }), /^Error: UPTIGHT_API_TOKEN is no longer used: set UPTIGHT_WEB_TOKEN/);
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_TLS_CERT: '/etc/cert.pem' }), /UPTIGHT_WEB_TLS_KEY/);
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_TLS_KEY: '/etc/key.pem' }), /UPTIGHT_WEB_TLS_CERT/);
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_TLS: 'off', UPTIGHT_WEB_TLS_CERT: '/c', UPTIGHT_WEB_TLS_KEY: '/k' }), /UPTIGHT_WEB_TLS/);
  assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_TLS: 'maybe' }), /UPTIGHT_WEB_TLS must be/);
  const tls = loadLocal({ ...BASE, UPTIGHT_WEB_TLS: 'ON', UPTIGHT_WEB_TLS_CERT: '/c', UPTIGHT_WEB_TLS_KEY: '/k' }).tls;
  assert.deepEqual(tls, { mode: 'on', certFile: '/c', keyFile: '/k' });
});

test('the state directory: UPTIGHT_WEB_STATE_DIR, else the first of STATE_DIRECTORY, else /var/lib/uptight-web', () => {
  assert.equal(stateDirOf({}), '/var/lib/uptight-web');
  assert.equal(stateDirOf({ STATE_DIRECTORY: '/var/lib/uptight-web' }), '/var/lib/uptight-web');
  assert.equal(stateDirOf({ STATE_DIRECTORY: '/var/lib/a:/var/lib/b' }), '/var/lib/a');
  assert.equal(stateDirOf({ STATE_DIRECTORY: ':/var/lib/b' }), '/var/lib/uptight-web', 'an empty first entry');
  assert.equal(stateDirOf({ STATE_DIRECTORY: '/var/lib/a', UPTIGHT_WEB_STATE_DIR: ' /srv/web ' }), '/srv/web');
  assert.equal(loadLocal({ ...BASE, STATE_DIRECTORY: '/x:/y' }).stateDir, '/x');
});

test('a public demo is a web.env switch; central must be in header mode (centralconfig.test.js)', () => {
  assert.equal(loadLocal({ ...BASE, UPTIGHT_WEB_DEMO: '1' }).demo, true);
  assert.equal(loadLocal({ ...BASE, UPTIGHT_WEB_DEMO: 'no' }).demo, false);
});

test('trust proxy is validated; allowedPeer checks the socket address', () => {
  assert.equal(loadLocal({ ...BASE, UPTIGHT_WEB_TRUST_PROXY: '2' }).trustProxy, 2);
  assert.deepEqual(loadLocal({ ...BASE, UPTIGHT_WEB_TRUST_PROXY: 'loopback, 10.0.0.0/8, ::1' }).trustProxy, ['loopback', '10.0.0.0/8', '::1']);
  for (const bad of ['true', 'everyone', '10.0.0.0/33', '10.0.0.0/8/1', ',']) {
    assert.throws(() => loadLocal({ ...BASE, UPTIGHT_WEB_TRUST_PROXY: bad }), /UPTIGHT_WEB_TRUST_PROXY must be/, bad);
  }

  const net = require('node:net');
  const list = new net.BlockList();
  list.addSubnet('10.0.0.0', 8, 'ipv4');
  list.addAddress('192.168.1.5', 'ipv4');
  list.addSubnet('fd00::', 8, 'ipv6');
  assert.equal(allowedPeer(list, '10.1.2.3'), true);
  assert.equal(allowedPeer(list, '::ffff:10.1.2.3'), true, 'an IPv4-mapped peer is checked as IPv4');
  assert.equal(allowedPeer(list, '192.168.1.5'), true);
  assert.equal(allowedPeer(list, '192.168.1.6'), false);
  assert.equal(allowedPeer(list, 'fd12::1'), true);
  assert.equal(allowedPeer(list, '127.0.0.1'), false);
  assert.equal(allowedPeer(list, ''), false);
  assert.equal(allowedPeer(list, undefined), false);
  assert.equal(allowedPeer(null, '203.0.113.9'), true, 'no list: any address');
});

test('central\'s auth.header.proxy_addrs refuses every other address on the main listener', async t => {
  const api = await startFakeApi({ 'GET /api/v1/summary': () => [200, {}] });
  t.after(() => api.close());
  const refused = await startApp(api.url, { UPTIGHT_WEB_PROXY_ADDRS: '10.9.9.9' });
  t.after(() => refused.close());
  for (const p of ['/', '/static/main.js', '/nowhere']) {
    const res = await fetch(`${refused.url}${p}`, { headers: { 'X-Forwarded-User': 'alice', 'X-Forwarded-For': '10.9.9.9' } });
    assert.equal(res.status, 403, p);
    assert.match(await res.text(), /only from its sign-in proxy \(auth\.header\.proxy_addrs in central's server\.yaml\)/);
    assert.ok(res.headers.get('content-security-policy'), 'security headers still set');
  }
  const health = await fetch(`${refused.url}/healthz`);
  assert.equal(health.status, 200);
  await health.text();
  assert.equal(api.calls.length, 0);

  const allowed = await startApp(api.url, { UPTIGHT_WEB_PROXY_ADDRS: '127.0.0.0/8, ::1' });
  t.after(() => allowed.close());
  const ok = await fetch(`${allowed.url}/nowhere`, { headers: { 'X-Forwarded-User': 'alice' } });
  assert.equal(ok.status, 404);
  await ok.text();
});

test('server.js exits 78 on a web.env error, in one line', () => {
  const missing = run({});
  assert.equal(missing.status, 78, missing.stderr);
  assert.equal(missing.stderr, 'uptight-web: config error: UPTIGHT_API_URL is required; set it in /etc/uptight/web.env (or the environment), then restart uptight-web\n');

  for (const [env, re] of [
    [{ UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PROXY_ADDRS: '10.0.0.5' }, /UPTIGHT_WEB_PROXY_ADDRS moved to auth\.header\.proxy_addrs/],
    [{ UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_API_TOKEN: 'tok' }, /UPTIGHT_API_TOKEN is no longer used/],
    [{ UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_TLS_CERT: '/c' }, /UPTIGHT_WEB_TLS_KEY/],
    [{ UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_TLS: 'off', UPTIGHT_WEB_TLS_CERT: '/c', UPTIGHT_WEB_TLS_KEY: '/k' }, /UPTIGHT_WEB_TLS/],
  ]) {
    const r = run(env);
    assert.equal(r.status, 78, r.stderr);
    assert.match(r.stderr, /^uptight-web: config error: /);
    assert.match(r.stderr, re);
    assert.equal(r.stderr.trim().split('\n').length, 1);
  }
});

test('the logger writes WARN lines', () => {
  const { createLogger } = require('../src/logger');
  const out = [];
  const logger = createLogger({ stdout: { write: s => { out.push(s); return true; } } });
  logger.warn('careful', { a: 1 });
  const line = JSON.parse(out[0]);
  assert.equal(line.level, 'WARN');
  assert.equal(line.msg, 'careful');
  assert.equal(line.a, 1);
});
