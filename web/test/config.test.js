'use strict';

// uptight-web's settings for sign-in and roles (src/config.js), the startup
// checks (server.js) and UPTIGHT_WEB_PROXY_ADDRS.

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { loadConfig, allowedPeer, isLocalHost } = require('../src/config');
const { startFakeApi, startApp } = require('./helpers');

const RELAY = 'relay-0123456789abcdefghijklmnopqrstuv';
const BASE = { UPTIGHT_API_URL: 'http://127.0.0.1:8090' };
// HEADER names header mode: native is the default.
const HEADER = { ...BASE, UPTIGHT_WEB_AUTH: 'header' };
const NATIVE = { ...BASE, UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.example.com' };

function capture() {
  const lines = [];
  let closed = 0;
  return {
    lines,
    logger: {
      info: (msg, f = {}) => lines.push({ level: 'INFO', msg, ...f }),
      warn: (msg, f = {}) => lines.push({ level: 'WARN', msg, ...f }),
      error: (msg, f = {}) => lines.push({ level: 'ERROR', msg, ...f }),
      close: () => { closed += 1; },
    },
    closed: () => closed,
  };
}

test('header mode keeps the API token; the relay token replaces it', () => {
  const legacy = loadConfig({ ...HEADER, UPTIGHT_API_TOKEN: 'tok' });
  assert.equal(legacy.auth, 'header');
  assert.equal(legacy.token, 'tok');
  assert.equal(legacy.relay, false);
  assert.equal(legacy.tokenName, 'UPTIGHT_API_TOKEN');
  assert.deepEqual(legacy.trustProxy, ['loopback']);
  assert.equal(legacy.proxyAddrs, null);
  assert.equal(legacy.groupsHeader, '');
  assert.equal(legacy.sessionCookie, 'uptight_session');

  const relay = loadConfig({ ...HEADER, UPTIGHT_WEB_TOKEN: ` ${RELAY} ` });
  assert.equal(relay.token, RELAY);
  assert.equal(relay.relay, true);
  assert.equal(relay.tokenName, 'UPTIGHT_WEB_TOKEN');
  assert.equal(relay.apiToken, '');

  const both = loadConfig({ ...HEADER, UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: 'tok' });
  assert.equal(both.token, RELAY, 'the relay token wins');
  assert.equal(both.apiToken, '', 'the API token is dropped');
  assert.ok(both.warnings.some(w => /both set; uptight-web uses UPTIGHT_WEB_TOKEN/.test(w)), both.warnings.join('\n'));

  assert.throws(() => loadConfig(HEADER), /^Error: UPTIGHT_WEB_TOKEN \(or the older UPTIGHT_API_TOKEN\) is required when UPTIGHT_WEB_AUTH is header$/);
  assert.throws(() => loadConfig({ ...HEADER, UPTIGHT_WEB_TOKEN: 'short' }), /UPTIGHT_WEB_TOKEN must be at least 32 printable characters/);
  assert.throws(() => loadConfig({ ...HEADER, UPTIGHT_WEB_TOKEN: `${RELAY} x` }), /UPTIGHT_WEB_TOKEN must be at least 32/);
  assert.throws(() => loadConfig({ ...HEADER, UPTIGHT_API_TOKEN: 'tok', UPTIGHT_WEB_AUTH: 'saml' }), /UPTIGHT_WEB_AUTH must be native or header/);
});

test('header mode without a public URL or proxy list warns that everyone is the default user', () => {
  const open = loadConfig({ ...HEADER, UPTIGHT_API_TOKEN: 'tok' });
  assert.ok(open.warnings.some(w => /^anyone who can reach uptight-web acts as the default user/.test(w)), open.warnings.join('\n'));
  for (const extra of [{ UPTIGHT_WEB_PUBLIC_URL: 'https://u.example.com' }, { UPTIGHT_WEB_PROXY_ADDRS: '127.0.0.1' }]) {
    const c = loadConfig({ ...HEADER, UPTIGHT_API_TOKEN: 'tok', ...extra });
    assert.ok(!c.warnings.some(w => /anyone who can reach/.test(w)), JSON.stringify(extra));
  }
});

test('native mode needs the relay token and an https public URL', () => {
  const c = loadConfig(NATIVE);
  assert.equal(c.auth, 'native');
  assert.equal(c.token, RELAY);
  assert.equal(c.publicOrigin, 'https://uptight.example.com');
  assert.equal(c.sessionCookie, '__Host-uptight_session');
  assert.deepEqual(c.warnings, []);

  assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_TOKEN: '', UPTIGHT_API_TOKEN: 'tok' }), /UPTIGHT_WEB_TOKEN is required when UPTIGHT_WEB_AUTH is native/);
  assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: '' }), /UPTIGHT_WEB_PUBLIC_URL is required when UPTIGHT_WEB_AUTH is native/);
  assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: 'http://uptight.example.com' }), /must be https.*UPTIGHT_WEB_ALLOW_HTTP=1/);
  assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_DEMO: '1' }), /UPTIGHT_WEB_DEMO cannot be used/);

  for (const local of ['http://localhost:8091', 'http://127.0.0.1:8091', 'http://[::1]:8091']) {
    const l = loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: local });
    assert.equal(l.sessionCookie, 'uptight_session', local);
    assert.deepEqual(l.warnings, [], local);
  }
  const plain = loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: 'http://uptight.lan', UPTIGHT_WEB_ALLOW_HTTP: '1' });
  assert.equal(plain.sessionCookie, 'uptight_session');
  assert.equal(plain.allowHTTP, true);
  assert.ok(plain.warnings.some(w => /UPTIGHT_WEB_ALLOW_HTTP=1/.test(w)));

  const withAPI = loadConfig({ ...NATIVE, UPTIGHT_API_TOKEN: 'tok' });
  assert.equal(withAPI.apiToken, '');
  assert.equal(withAPI.token, RELAY);
  assert.ok(withAPI.warnings.some(w => /UPTIGHT_API_TOKEN is set but never used/.test(w)));

  const ident = loadConfig({ ...NATIVE, UPTIGHT_WEB_DEFAULT_USER: 'kiosk' });
  assert.ok(ident.warnings.some(w => /ignored when UPTIGHT_WEB_AUTH is native without UPTIGHT_WEB_PROXY_ADDRS/.test(w)));
  const combined = loadConfig({ ...NATIVE, UPTIGHT_WEB_DEFAULT_USER: 'kiosk', UPTIGHT_WEB_PROXY_ADDRS: '10.0.0.5' });
  assert.deepEqual(combined.warnings, []);
});

test('native is the default; its errors name UPTIGHT_WEB_AUTH=header for proxy setups', () => {
  const env = { ...BASE, UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.example.com' };
  const c = loadConfig(env);
  assert.equal(c.auth, 'native');
  assert.equal(c.relay, true);
  assert.equal(c.sessionCookie, '__Host-uptight_session');
  assert.deepEqual(c.warnings, []);
  assert.equal(loadConfig({ ...env, UPTIGHT_WEB_AUTH: '  ' }).auth, 'native', 'blank is unset');
  assert.equal(loadConfig({ ...env, UPTIGHT_WEB_AUTH: 'Header' }).auth, 'header');

  const hint = /\(UPTIGHT_WEB_AUTH is not set, and native is the default; set UPTIGHT_WEB_AUTH=header if a sign-in proxy signs people in\)$/;
  // An older proxy web.env: the API token alone and no mode.
  assert.throws(() => loadConfig({ ...BASE, UPTIGHT_API_TOKEN: 'tok' }), err => {
    assert.match(err.message, /^UPTIGHT_WEB_TOKEN is required when UPTIGHT_WEB_AUTH is native: set it to one of central's relay tokens \(auth\.web_tokens in server\.yaml\)/);
    assert.match(err.message, hint);
    return true;
  });
  assert.throws(() => loadConfig({ ...BASE, UPTIGHT_WEB_TOKEN: RELAY }), err => {
    assert.match(err.message, /^UPTIGHT_WEB_PUBLIC_URL is required when UPTIGHT_WEB_AUTH is native: set it to the address people use in the browser/);
    assert.match(err.message, hint);
    return true;
  });
  assert.throws(() => loadConfig({ ...env, UPTIGHT_WEB_PUBLIC_URL: 'http://uptight.lan' }), hint);

  // Said explicitly, the mode needs no hint about itself.
  assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: '' }), err => {
    assert.doesNotMatch(err.message, /UPTIGHT_WEB_AUTH=header/);
    return true;
  });
});

test('a public demo without UPTIGHT_WEB_AUTH runs in header mode; native still refuses it', () => {
  const demo = loadConfig({ ...BASE, UPTIGHT_API_TOKEN: 'tok', UPTIGHT_WEB_DEMO: '1' });
  assert.equal(demo.auth, 'header');
  assert.equal(demo.demo, true);
  assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_DEMO: '1' }), /UPTIGHT_WEB_DEMO cannot be used when UPTIGHT_WEB_AUTH is native/);
});

test('plain http: loopback names need no UPTIGHT_WEB_ALLOW_HTTP, as at central; only a network address sets plainHTTP', () => {
  for (const local of ['http://localhost:8091', 'http://LOCALHOST:8091', 'http://uptight.localhost:8091', 'http://127.0.0.1:8091', 'http://127.1.2.3', 'http://[::1]:8091', 'http://[0:0:0:0:0:0:0:1]']) {
    const c = loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: local });
    assert.equal(c.plainHTTP, false, local);
    assert.deepEqual(c.warnings, [], local);
    assert.equal(loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: local, UPTIGHT_WEB_ALLOW_HTTP: '1' }).plainHTTP, false, local);
  }
  for (const lan of ['http://192.168.1.10:8091', 'http://uptight.lan', 'http://localhost.example.com', 'http://128.0.0.1', 'http://[::2]']) {
    assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: lan }), /must be https/, lan);
    assert.equal(loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: lan, UPTIGHT_WEB_ALLOW_HTTP: '1' }).plainHTTP, true, lan);
  }
  assert.equal(loadConfig({ ...NATIVE, UPTIGHT_WEB_ALLOW_HTTP: '1' }).plainHTTP, false, 'https');
  assert.equal(loadConfig({ ...HEADER, UPTIGHT_API_TOKEN: 'tok', UPTIGHT_WEB_PUBLIC_URL: 'http://uptight.lan', UPTIGHT_WEB_ALLOW_HTTP: '1' }).plainHTTP, false, 'header mode');
});

// The loopback table central's TestLoopbackHostSharedTable
// (internal/config/publicurl_test.go) reads too, so the two sides accept the
// same plain http public URLs.
const LOOPBACK = require('./fixtures/loopback.json');

test('plain http: loopback hosts match central (shared table test/fixtures/loopback.json)', () => {
  assert.ok(LOOPBACK.cases.length > 0);
  for (const { host, loopback } of LOOPBACK.cases) {
    const url = `http://${host}:8091/`;
    if (loopback) {
      const c = loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: url });
      assert.equal(c.plainHTTP, false, url);
      assert.deepEqual(c.warnings, [], url);
    } else {
      assert.throws(() => loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: url }), /must be https/, url);
      assert.equal(loadConfig({ ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: url, UPTIGHT_WEB_ALLOW_HTTP: '1' }).plainHTTP, true, url);
    }
  }
  // isLocalHost alone, on the host as written (brackets kept, as URL.hostname)
  for (const { host, loopback } of LOOPBACK.cases) assert.equal(isLocalHost(host), loopback, host);
  assert.equal(isLocalHost('::1%lo0'), false, 'a zone is not an address to Go');
});

test('UPTIGHT_WEB_ALLOW_HTTP reads 1|true|yes|on in any case, trimmed, as central does', () => {
  const lan = { ...NATIVE, UPTIGHT_WEB_PUBLIC_URL: 'http://uptight.lan:8091' };
  for (const v of ['1', 'true', 'TRUE', 'True', 'yes', 'YES', 'on', 'On', ' 1 ', '\ttrue\n']) {
    assert.equal(loadConfig({ ...lan, UPTIGHT_WEB_ALLOW_HTTP: v }).plainHTTP, true, JSON.stringify(v));
  }
  for (const v of ['', '0', 'false', 'no', 'off', 'y', 't', 'enable', '11', 'yes please']) {
    assert.throws(() => loadConfig({ ...lan, UPTIGHT_WEB_ALLOW_HTTP: v }), /must be https/, JSON.stringify(v));
  }
});

test('native mode warns about an identity setting only when it changes something', () => {
  // Packages and compose name the default header whatever the mode.
  assert.deepEqual(loadConfig({ ...NATIVE, UPTIGHT_WEB_IDENTITY_HEADER: 'X-Forwarded-User' }).warnings, []);
  assert.deepEqual(loadConfig({ ...NATIVE, UPTIGHT_WEB_IDENTITY_HEADER: 'x-forwarded-user' }).warnings, []);
  const other = loadConfig({ ...NATIVE, UPTIGHT_WEB_IDENTITY_HEADER: 'X-Auth-Request-User' });
  assert.ok(other.warnings.some(w => /ignored when UPTIGHT_WEB_AUTH is native without UPTIGHT_WEB_PROXY_ADDRS/.test(w)), other.warnings.join('\n'));
});

test('header mode with nobody in front names built-in sign-in first', () => {
  const open = loadConfig({ ...HEADER, UPTIGHT_API_TOKEN: 'tok' });
  const w = open.warnings.find(x => /^anyone who can reach uptight-web/.test(x));
  assert.match(w, /use built-in sign-in \(UPTIGHT_WEB_AUTH=native, auth\.mode: native at central\), or put uptight-web behind a sign-in proxy/);
});

test('trust proxy, proxy addresses and the groups header are validated', () => {
  const tok = { ...HEADER, UPTIGHT_API_TOKEN: 'tok' };
  assert.equal(loadConfig({ ...tok, UPTIGHT_WEB_TRUST_PROXY: '2' }).trustProxy, 2);
  assert.deepEqual(loadConfig({ ...tok, UPTIGHT_WEB_TRUST_PROXY: 'loopback, 10.0.0.0/8, ::1' }).trustProxy, ['loopback', '10.0.0.0/8', '::1']);
  for (const bad of ['true', 'everyone', '10.0.0.0/33', '10.0.0.0/8/1', ',']) {
    assert.throws(() => loadConfig({ ...tok, UPTIGHT_WEB_TRUST_PROXY: bad }), /UPTIGHT_WEB_TRUST_PROXY must be/, bad);
  }

  const list = loadConfig({ ...tok, UPTIGHT_WEB_PROXY_ADDRS: '10.0.0.0/8, 192.168.1.5, fd00::/8' }).proxyAddrs;
  assert.equal(allowedPeer(list, '10.1.2.3'), true);
  assert.equal(allowedPeer(list, '::ffff:10.1.2.3'), true, 'an IPv4-mapped peer is checked as IPv4');
  assert.equal(allowedPeer(list, '192.168.1.5'), true);
  assert.equal(allowedPeer(list, '192.168.1.6'), false);
  assert.equal(allowedPeer(list, 'fd12::1'), true);
  assert.equal(allowedPeer(list, '127.0.0.1'), false);
  assert.equal(allowedPeer(list, ''), false);
  assert.equal(allowedPeer(list, undefined), false);
  assert.equal(allowedPeer(null, '203.0.113.9'), true, 'no list: any address');
  assert.throws(() => loadConfig({ ...tok, UPTIGHT_WEB_PROXY_ADDRS: '10.0.0.0/8, proxy.lan' }), /UPTIGHT_WEB_PROXY_ADDRS: "proxy\.lan" is not an address or CIDR/);
  assert.throws(() => loadConfig({ ...tok, UPTIGHT_WEB_PROXY_ADDRS: ' , ' }), /UPTIGHT_WEB_PROXY_ADDRS is empty/);

  assert.equal(loadConfig({ ...HEADER, UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_GROUPS_HEADER: 'X-Forwarded-Groups' }).groupsHeader, 'X-Forwarded-Groups');
  const noRelay = loadConfig({ ...tok, UPTIGHT_WEB_GROUPS_HEADER: 'X-Forwarded-Groups' });
  assert.equal(noRelay.groupsHeader, '', 'groups go only with the relay token');
  assert.ok(noRelay.warnings.some(w => /UPTIGHT_WEB_GROUPS_HEADER is ignored without UPTIGHT_WEB_TOKEN/.test(w)));
  assert.throws(() => loadConfig({ ...tok, UPTIGHT_WEB_GROUPS_HEADER: 'X Groups' }), /UPTIGHT_WEB_GROUPS_HEADER must be a header name/);
});

test('UPTIGHT_WEB_PROXY_ADDRS refuses every other address on the main listener', async t => {
  const api = await startFakeApi({ 'GET /api/v1/summary': () => [200, {}] });
  t.after(() => api.close());
  const refused = await startApp(api.url, { UPTIGHT_WEB_PROXY_ADDRS: '10.9.9.9' });
  t.after(() => refused.close());
  for (const p of ['/', '/static/main.js', '/nowhere']) {
    const res = await fetch(`${refused.url}${p}`, { headers: { 'X-Forwarded-User': 'alice', 'X-Forwarded-For': '10.9.9.9' } });
    assert.equal(res.status, 403, p);
    assert.match(await res.text(), /only from its sign-in proxy \(UPTIGHT_WEB_PROXY_ADDRS\)/);
    assert.ok(res.headers.get('content-security-policy'), 'security headers still set');
  }
  const health = await fetch(`${refused.url}/healthz`);
  assert.equal(health.status, 200);
  assert.equal(api.calls.length, 0);

  const allowed = await startApp(api.url, { UPTIGHT_WEB_PROXY_ADDRS: '127.0.0.0/8, ::1' });
  t.after(() => allowed.close());
  const ok = await fetch(`${allowed.url}/nowhere`, { headers: { 'X-Forwarded-User': 'alice' } });
  assert.equal(ok.status, 404);
  await ok.text();
});

test('the startup check uses the relay token on /me and names no user', async t => {
  const answers = { me: [401, { error: 'unauthorized', reason: 'login_required' }] };
  const api = await startFakeApi({
    'GET /api/v1/me': () => answers.me,
    'GET /api/v1/summary': () => [200, {}],
  });
  t.after(() => api.close());
  const { checkApi } = require('../server');

  const relay = loadConfig({ UPTIGHT_API_URL: api.url, UPTIGHT_WEB_AUTH: 'header', UPTIGHT_WEB_TOKEN: RELAY });
  let log = capture();
  assert.equal(await checkApi(relay, log.logger), 'ok');
  const call = api.calls.at(-1);
  assert.equal(call.path, '/api/v1/me');
  assert.equal(call.headers.authorization, `Bearer ${RELAY}`);
  assert.equal(call.headers['x-forwarded-user'], undefined, 'no user is created at central');
  assert.equal(log.lines.length, 0);

  for (const ok of [[200, {}], [403, { error: 'forbidden', needs_permission: 'self' }]]) {
    answers.me = ok;
    assert.equal(await checkApi(relay, capture().logger), 'ok', JSON.stringify(ok));
  }

  answers.me = [401, { error: 'unauthorized', reason: 'no_credentials' }];
  log = capture();
  assert.equal(await checkApi(relay, log.logger), 'refused');
  assert.equal(log.lines[0].level, 'ERROR');
  assert.match(log.lines[0].msg, /refused UPTIGHT_WEB_TOKEN/);
  assert.ok(!JSON.stringify(log.lines).includes(RELAY), 'the token is never logged');

  const legacy = loadConfig({ UPTIGHT_API_URL: api.url, UPTIGHT_WEB_AUTH: 'header', UPTIGHT_API_TOKEN: 'tok' });
  assert.equal(await checkApi(legacy, capture().logger), 'ok');
  assert.equal(api.calls.at(-1).path, '/api/v1/summary');
  assert.equal(api.calls.at(-1).headers['x-forwarded-user'], undefined);
});

test('native startup: no sign-in at central, or central in header mode, exits 78; a refused token or mismatch is an ERROR', async t => {
  const answers = { config: [404, { error: 'not found' }] };
  const api = await startFakeApi({ 'GET /api/v1/auth/config': () => answers.config });
  t.after(() => api.close());
  const { checkAuthConfig, EXIT_CONFIG } = require('../server');
  const config = loadConfig({ ...NATIVE, UPTIGHT_API_URL: api.url });

  let exited = null;
  let log = capture();
  assert.equal(await checkAuthConfig(config, log.logger, { exit: code => { exited = code; } }), 'exit');
  assert.equal(exited, EXIT_CONFIG);
  assert.equal(EXIT_CONFIG, 78);
  assert.match(log.lines[0].msg, /central does not offer sign-in .*upgrade central first, or set UPTIGHT_WEB_AUTH=header/);
  assert.equal(log.closed(), 1);
  assert.equal(api.calls.at(-1).headers.authorization, `Bearer ${RELAY}`);
  assert.equal(api.calls.at(-1).headers['x-forwarded-user'], undefined);

  answers.config = [401, { error: 'unauthorized', reason: 'no_credentials' }];
  log = capture();
  assert.equal(await checkAuthConfig(config, log.logger, { exit: () => assert.fail('no exit') }), 'refused');
  assert.match(log.lines[0].msg, /refused UPTIGHT_WEB_TOKEN.*auth\.mode is native/);

  answers.config = [200, { mode: 'native', public_url: 'https://other.example.com/' }];
  log = capture();
  assert.equal(await checkAuthConfig(config, log.logger), 'ok');
  assert.match(log.lines[0].msg, /public_url differs from UPTIGHT_WEB_PUBLIC_URL/);
  assert.equal(log.lines[0].central, 'https://other.example.com');

  answers.config = [200, { mode: 'header', public_url: 'https://uptight.example.com' }];
  log = capture();
  exited = null;
  assert.equal(await checkAuthConfig(config, log.logger, { exit: code => { exited = code; } }), 'exit');
  assert.equal(exited, EXIT_CONFIG, 'central in header mode refuses every sign-in');
  assert.equal(log.lines.length, 1);
  assert.match(log.lines[0].msg, /auth\.mode is not native/);

  answers.config = [200, { mode: 'native', public_url: 'https://uptight.example.com' }];
  log = capture();
  assert.equal(await checkAuthConfig(config, log.logger), 'ok');
  assert.deepEqual(log.lines, []);

  answers.config = [503, { error: 'starting' }];
  log = capture();
  assert.equal(await checkAuthConfig(config, log.logger, { attempt: 12 }), 'failed');
  assert.match(log.lines[0].msg, /Uptight API check failed/);
});

test('server.js exits 78 when the default native mode lacks its public URL, naming header mode', () => {
  const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { PATH: process.env.PATH, UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_WEB_TOKEN: RELAY },
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.equal(r.status, 78, r.stderr);
  assert.match(r.stderr, /^uptight-web: config error: UPTIGHT_WEB_PUBLIC_URL is required when UPTIGHT_WEB_AUTH is native: .*set UPTIGHT_WEB_AUTH=header if a sign-in proxy signs people in\); set it in \/etc\/uptight\/web\.env/);
  assert.equal(r.stderr.trim().split('\n').length, 1);
});

test('server.js exits 78 on a native-mode config error', () => {
  const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'server.js')], {
    env: { PATH: process.env.PATH, UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_PUBLIC_URL: 'http://uptight.lan' },
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.equal(r.status, 78, r.stderr);
  assert.match(r.stderr, /^uptight-web: config error: UPTIGHT_WEB_PUBLIC_URL must be https when UPTIGHT_WEB_AUTH is native/);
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
