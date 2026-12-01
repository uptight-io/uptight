'use strict';

// Central decides how people sign in (src/centralconfig.js): validate and
// resolve GET /api/v1/auth/config, the shape key that decides a rebuild,
// and the supervisor that waits for central, swaps the app and polls.

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  validate, shapeKey, resolveConfig, createSupervisor, createFetchConfig, BACKOFF_MS, MODE_MISMATCH_REASONS,
} = require('../src/centralconfig');
const { loadLocal } = require('../src/config');
const { ApiError } = require('../src/api');
const { startFakeApi } = require('./helpers');

const RELAY = 'relay-0123456789abcdefghijklmnopqrstuv';
const LOCAL = loadLocal({ UPTIGHT_API_URL: 'http://127.0.0.1:8090', UPTIGHT_WEB_TOKEN: RELAY });
const PUBLIC_URLS = require('./fixtures/public_urls.json');

const NATIVE = {
  mode: 'native', public_url: 'https://uptight.example.com', public_origin: 'https://uptight.example.com', transport: 'https', header: null,
  local: { enabled: true, password_min_length: 12, require_totp: 'admin' }, device_sessions: true, providers: [], admins: true, first_admin_link: true,
};
const HEADER = {
  mode: 'header', public_url: '', public_origin: '', transport: '',
  header: { identity_header: 'X-Forwarded-User', groups_header: '', default_user: 'web', proxy_addrs: [] },
  local: { enabled: true }, admins: true,
};

function capture() {
  const lines = [];
  const at = level => (msg, f = {}) => lines.push({ level, msg, ...f });
  return { lines, logger: { info: at('INFO'), warn: at('WARN'), error: at('ERROR'), close() {} } };
}

test('validate: a native central', () => {
  const c = validate(NATIVE, LOCAL);
  assert.equal(c.mode, 'native');
  assert.equal(c.publicURL, 'https://uptight.example.com');
  assert.equal(c.publicOrigin, 'https://uptight.example.com');
  assert.equal(c.transport, 'https');
  assert.equal(c.header, null);

  const config = resolveConfig(LOCAL, c);
  assert.equal(config.auth, 'native');
  assert.equal(config.relay, true);
  assert.equal(config.token, RELAY);
  assert.equal(config.sessionCookie, '__Host-uptight_session');
  assert.equal(config.plainHTTP, false);
  assert.equal(config.proxyAddrs, null);
  assert.equal(config.identityHeader, 'X-Forwarded-User');
  assert.equal(config.defaultUser, 'web');
  assert.equal(config.tlsActive, 'off');
  assert.equal(typeof config.onModeMismatch, 'function');

  const local = resolveConfig(LOCAL, validate({ ...NATIVE, public_url: 'http://localhost:8091', public_origin: 'http://localhost:8091', transport: 'localhost' }, LOCAL));
  assert.equal(local.sessionCookie, 'uptight_session');
  assert.equal(local.plainHTTP, false);
  const plain = resolveConfig(LOCAL, validate({ ...NATIVE, public_url: 'http://uptight.lan:8091', public_origin: 'http://uptight.lan:8091', transport: 'plain_http' }, LOCAL));
  assert.equal(plain.sessionCookie, 'uptight_session');
  assert.equal(plain.plainHTTP, true, 'auth.allow_http: admins see the banner');
});

test('validate: a header central, and combined mode', () => {
  const c = resolveConfig(LOCAL, validate({
    ...HEADER, header: { identity_header: 'X-Auth-Request-User', groups_header: 'X-Auth-Request-Groups', default_user: ' kiosk ', proxy_addrs: ['10.0.0.0/8', '::1'] },
  }, LOCAL));
  assert.equal(c.auth, 'header');
  assert.equal(c.publicOrigin, '');
  assert.equal(c.identityHeader, 'X-Auth-Request-User');
  assert.equal(c.groupsHeader, 'X-Auth-Request-Groups');
  assert.equal(c.defaultUser, 'kiosk');
  assert.equal(c.proxyAddrs.check('10.1.2.3', 'ipv4'), true);
  assert.equal(c.proxyAddrs.check('192.168.0.1', 'ipv4'), false);
  assert.equal(c.plainHTTP, false);

  // Header mode with an https public_url: the Origin check turns on.
  const withURL = resolveConfig(LOCAL, validate({ ...HEADER, public_url: 'http://uptight.lan', public_origin: 'http://uptight.lan', transport: 'plain_http' }, LOCAL));
  assert.equal(withURL.publicOrigin, 'http://uptight.lan');
  assert.equal(withURL.plainHTTP, false, 'header mode has no sessions');

  // An older header central without the header object: the defaults.
  const bare = resolveConfig(LOCAL, validate({ mode: 'header' }, LOCAL));
  assert.equal(bare.identityHeader, 'X-Forwarded-User');
  assert.equal(bare.defaultUser, 'web');
  assert.equal(bare.proxyAddrs, null);

  const combined = resolveConfig(LOCAL, validate({ ...NATIVE, header: { ...HEADER.header, proxy_addrs: ['10.0.0.5'] } }, LOCAL));
  assert.equal(combined.auth, 'native');
  assert.equal(combined.proxyAddrs.check('10.0.0.5', 'ipv4'), true);
});

test('validate refuses what uptight-web cannot serve', () => {
  const pin = loadLocal({ UPTIGHT_API_URL: 'http://x', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_AUTH: 'native' });
  const demo = loadLocal({ UPTIGHT_API_URL: 'http://x', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_DEMO: '1' });
  const cases = [
    [null, LOCAL, /not a JSON object/],
    [[], LOCAL, /not a JSON object/],
    [{}, LOCAL, /auth\.mode is null/],
    [{ mode: 'oidc' }, LOCAL, /auth\.mode is "oidc"/],
    [{ ...NATIVE, public_url: '', public_origin: '' }, LOCAL, /no public_url or public_origin; upgrade central/],
    [{ mode: 'native', public_url: 'https://u.example' }, LOCAL, /no public_url or public_origin/],
    [{ ...NATIVE, transport: '' }, LOCAL, /transport ""; upgrade central/],
    [{ ...NATIVE, transport: 'quic' }, LOCAL, /transport "quic"/],
    [{ ...HEADER, transport: 'quic' }, LOCAL, /transport "quic"/],
    [{ ...NATIVE, public_origin: 'https://other.example.com' }, LOCAL, /^Error: central's public_url reads differently in uptight-web/],
    [{ ...NATIVE, public_url: 'not a url' }, LOCAL, /reads differently in uptight-web/],
    [{ ...HEADER, public_origin: 'https://u.example' }, LOCAL, /public_origin but no public_url/],
    [{ ...HEADER, header: 'x' }, LOCAL, /unreadable header object/],
    [{ ...HEADER, header: { identity_header: 'X User' } }, LOCAL, /identity_header is not a header name/],
    [{ ...HEADER, header: { groups_header: 'X:G' } }, LOCAL, /groups_header is not a header name/],
    [{ ...HEADER, header: { proxy_addrs: '10.0.0.5' } }, LOCAL, /proxy_addrs is not a list/],
    [{ ...HEADER, header: { proxy_addrs: ['proxy.lan'] } }, LOCAL, /proxy_addrs: "proxy\.lan" is not an address or CIDR/],
    [{ ...NATIVE, header: { ...HEADER.header, proxy_addrs: [] } }, LOCAL, /native mode without auth\.header\.proxy_addrs/],
    [NATIVE, demo, /UPTIGHT_WEB_DEMO needs central in header mode/],
    [HEADER, pin, /^Error: web\.env pins native but central's auth\.mode is header/],
  ];
  for (const [d, local, re] of cases) assert.throws(() => validate(d, local), re, JSON.stringify(d));
  assert.equal(validate(NATIVE, pin).mode, 'native', 'the pin passes a native central');
  assert.equal(validate(HEADER, demo).mode, 'header');
});

test('validate: every public_url central accepts has the same WHATWG origin (test/fixtures/public_urls.json)', () => {
  const ok = PUBLIC_URLS.cases.filter(c => c.ok);
  assert.ok(ok.length > 20);
  for (const c of ok) {
    assert.equal(new URL(c.input).origin, c.origin, c.input);
    // Native needs the transport; plain_http there means auth.allow_http.
    const native = validate({ mode: 'native', public_url: c.input, public_origin: c.origin, transport: c.transport }, LOCAL);
    assert.equal(native.publicOrigin, c.origin, c.input);
    const config = resolveConfig(LOCAL, native);
    assert.equal(config.sessionCookie, c.transport === 'https' ? '__Host-uptight_session' : 'uptight_session', c.input);
    assert.equal(config.plainHTTP, c.transport === 'plain_http', c.input);
    assert.equal(validate({ ...HEADER, public_url: c.input, public_origin: c.origin, transport: c.transport }, LOCAL).publicOrigin, c.origin, c.input);
  }
});

test('the shape key covers what the app is built from, and nothing else', () => {
  const key = shapeKey(NATIVE);
  assert.equal(shapeKey({ ...NATIVE, admins: false, first_admin_link: false, providers: [{ name: 'x' }], device_sessions: false }), key);
  assert.equal(shapeKey({ ...NATIVE, local: { enabled: false } }), key);
  for (const change of [
    { mode: 'header' },
    { public_url: 'https://other.example.com' },
    { public_origin: 'https://other.example.com' },
    { transport: 'localhost' },
    { header: { identity_header: 'X-Forwarded-User', proxy_addrs: ['10.0.0.5'] } },
  ]) {
    assert.notEqual(shapeKey({ ...NATIVE, ...change }), key, JSON.stringify(change));
  }
  assert.equal(shapeKey({ mode: 'header' }), shapeKey({ mode: 'header', public_url: undefined }));
  assert.equal(shapeKey(null), shapeKey({}));
});

test('the mode-mismatch reasons are central\'s 400 reasons (internal/server/authn.go)', () => {
  assert.deepEqual([...MODE_MISMATCH_REASONS].sort(), ['api_token_cannot_name_user', 'header_not_accepted', 'relay_header_without_relay']);
});

// fakeTimers records what the supervisor schedules; fire runs the next one
// and waits for its attempt.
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
    next() {
      assert.equal(pending.size, 1, 'one timer at a time');
      return [...pending.values()][0];
    },
    async fire(sup) {
      const [h, t] = [...pending.entries()][0];
      pending.delete(h);
      t.fn();
      await sup.runOnce();
      return t.ms;
    },
  };
}

// harness runs a supervisor whose central answers with answers.next (a
// value, or an Error to throw); clock is advanced by hand.
function harness({ local = LOCAL, build } = {}) {
  const log = capture();
  const timers = fakeTimers();
  const clock = { t: 1000000 };
  const answers = { next: new ApiError(502, { error: 'Uptight API unavailable' }) };
  answers.next.transport = true;
  const built = [];
  let fetches = 0;
  const sup = createSupervisor({
    local,
    logger: log.logger,
    fetchConfig: async () => {
      fetches += 1;
      if (answers.next instanceof Error) throw answers.next;
      return answers.next;
    },
    build: build || (async config => { built.push(config); return { tls: 'off' }; }),
    now: () => clock.t,
    timers,
    random: () => 0.5,
  });
  return { sup, log, timers, clock, answers, built, fetches: () => fetches };
}

test('supervisor: central down at start backs off 1, 2, 4, 8, 16, then 30s, warning once', async () => {
  const h = harness();
  await h.sup.start();
  const delays = [];
  for (let i = 0; i < 8; i += 1) {
    delays.push(h.timers.next().ms);
    h.clock.t += h.timers.next().ms;
    await h.timers.fire(h.sup);
  }
  assert.deepEqual(delays, [1000, 2000, 4000, 8000, 16000, 30000, 30000, 30000]);
  assert.deepEqual(BACKOFF_MS, [1000, 2000, 4000, 8000, 16000, 30000]);
  assert.equal(h.fetches(), 9);
  assert.equal(h.built.length, 0);
  assert.equal(h.sup.current(), null);
  const warns = h.log.lines.filter(l => l.level === 'WARN');
  assert.equal(warns.length, 1, 'WARN on the first attempt, then at most every 5 minutes');
  assert.match(warns[0].msg, /^Uptight API unavailable; retrying$/);
  assert.equal(warns[0].status, 0);

  // Five minutes later it warns again.
  for (let i = 0; i < 10; i += 1) {
    h.clock.t += h.timers.next().ms;
    await h.timers.fire(h.sup);
  }
  assert.equal(h.log.lines.filter(l => l.level === 'WARN').length, 2);
  h.sup.stop();
  assert.equal(h.timers.pending.size, 0);
});

test('supervisor: a refused relay token is an ERROR at most once a minute, and keeps retrying', async () => {
  const h = harness();
  h.answers.next = new ApiError(401, { error: 'unauthorized', reason: 'no_credentials' });
  await h.sup.start();
  for (let i = 0; i < 5; i += 1) {
    h.clock.t += h.timers.next().ms;
    await h.timers.fire(h.sup);
  }
  // 1+2+4+8+16 = 31s: still one ERROR.
  let errors = h.log.lines.filter(l => l.level === 'ERROR');
  assert.equal(errors.length, 1);
  assert.match(errors[0].msg, /^Uptight API refused UPTIGHT_WEB_TOKEN; check that it is one of central's relay tokens \(auth\.web_tokens in server\.yaml, or UPTIGHT_WEB_TOKEN in central's env\)$/);
  assert.ok(!JSON.stringify(h.log.lines).includes(RELAY), 'the token is never logged');
  for (let i = 0; i < 2; i += 1) {
    h.clock.t += h.timers.next().ms;
    await h.timers.fire(h.sup);
  }
  errors = h.log.lines.filter(l => l.level === 'ERROR');
  assert.equal(errors.length, 2, 'again after a minute');
  assert.equal(h.timers.pending.size, 1, 'still retrying');

  h.answers.next = new ApiError(404, { error: 'not found' });
  h.clock.t += h.timers.next().ms;
  await h.timers.fire(h.sup);
  assert.match(h.log.lines.at(-1).msg, /^central too old: GET \/api\/v1\/auth\/config answered 404/);
  h.sup.stop();
});

test('supervisor: an answer builds the app; a header→native change swaps it; the same answer does not', async () => {
  const h = harness();
  h.answers.next = HEADER;
  await h.sup.start();
  assert.equal(h.built.length, 1);
  assert.equal(h.built[0].auth, 'header');
  assert.equal(h.sup.current().auth, 'header');
  const ready = h.log.lines.find(l => l.msg === 'uptight-web ready');
  assert.deepEqual({ ...ready }, { level: 'INFO', msg: 'uptight-web ready', mode: 'header', public_url: '', transport: '', tls: 'off', listen: '127.0.0.1:8091' });
  // Polls every 60s ±10%.
  assert.equal(h.timers.next().ms, 60000);

  // The same shape: nothing is rebuilt.
  h.answers.next = { ...HEADER, admins: false };
  h.clock.t += 60000;
  await h.timers.fire(h.sup);
  assert.equal(h.built.length, 1);

  h.answers.next = NATIVE;
  h.clock.t += 60000;
  await h.timers.fire(h.sup);
  assert.equal(h.built.length, 2);
  assert.equal(h.sup.current().auth, 'native');
  assert.equal(h.sup.current().sessionCookie, '__Host-uptight_session');
  const changed = h.log.lines.at(-1);
  assert.equal(changed.level, 'INFO');
  assert.match(changed.msg, /sign-in settings changed/);
  assert.equal(changed.old_mode, 'header');
  assert.equal(changed.new_mode, 'native');
  assert.equal(changed.new_public_url, 'https://uptight.example.com');
  h.sup.stop();
});

test('supervisor: a failed poll, an invalid answer or a failed rebuild keeps the current app', async () => {
  let fail = false;
  const built = [];
  const h = harness({ build: async config => { if (fail) throw new Error('boom'); built.push(config); return { tls: 'self-signed' }; } });
  h.answers.next = NATIVE;
  await h.sup.start();
  assert.equal(built.length, 1);
  assert.equal(h.sup.current().tlsActive, 'self-signed', 'build says what the listener serves');
  const app = h.sup.current();

  h.answers.next = new ApiError(503, { error: 'starting' });
  h.clock.t += 60000;
  await h.timers.fire(h.sup);
  assert.equal(h.sup.current(), app);
  assert.equal(h.log.lines.at(-1).level, 'ERROR', 'a failed poll is an ERROR');
  assert.match(h.log.lines.at(-1).msg, /keeps its current settings/);
  assert.equal(h.timers.next().ms, 60000, 'back to polling');

  h.answers.next = { ...NATIVE, mode: 'saml' };
  h.clock.t += 60000;
  await h.timers.fire(h.sup);
  assert.equal(h.sup.current(), app);
  assert.match(h.log.lines.at(-1).msg, /auth\.mode is "saml"; uptight-web serves native or header; uptight-web keeps its current settings/);

  fail = true;
  h.answers.next = { ...NATIVE, public_url: 'https://new.example.com', public_origin: 'https://new.example.com' };
  h.clock.t += 60000;
  await h.timers.fire(h.sup);
  assert.equal(h.sup.current(), app);
  assert.match(h.log.lines.at(-1).msg, /cannot apply central's new settings/);

  fail = false;
  h.clock.t += 60000;
  await h.timers.fire(h.sup);
  assert.equal(h.sup.current().publicOrigin, 'https://new.example.com', 'retried at the next poll');
  h.sup.stop();
});

test('supervisor: a pinned native web.env stays on the holding page against a header central', async () => {
  const pin = loadLocal({ UPTIGHT_API_URL: 'http://x', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_WEB_AUTH: 'native' });
  const h = harness({ local: pin });
  h.answers.next = HEADER;
  await h.sup.start();
  assert.equal(h.built.length, 0);
  assert.equal(h.sup.current(), null);
  assert.match(h.log.lines.at(-1).msg, /^web\.env pins native but central's auth\.mode is header/);
  assert.equal(h.timers.next().ms, 1000, 'retried');
  h.sup.stop();
});

test('supervisor: a nudge refetches at once, at most every 5 seconds', async () => {
  const h = harness();
  h.answers.next = HEADER;
  await h.sup.start();
  assert.equal(h.fetches(), 1);
  h.answers.next = NATIVE;
  h.sup.current().onModeMismatch();
  await h.sup.runOnce();
  assert.equal(h.fetches(), 2);
  assert.equal(h.sup.current().auth, 'native');
  assert.equal(h.timers.pending.size, 1, 'the poll timer is replaced, not doubled');

  h.clock.t += 4999;
  h.sup.nudge();
  assert.equal(h.fetches(), 2, 'rate-limited');
  h.clock.t += 1;
  h.sup.nudge();
  await h.sup.runOnce();
  assert.equal(h.fetches(), 3);
  h.sup.stop();
  h.sup.nudge();
  h.clock.t += 10000;
  h.sup.nudge();
  assert.equal(h.fetches(), 3, 'a stopped supervisor fetches nothing');
});

test('createFetchConfig reads the auth config with the relay token and no user', async t => {
  const api = await startFakeApi({ 'GET /api/v1/auth/config': () => [200, NATIVE] });
  t.after(() => api.close());
  const local = loadLocal({ UPTIGHT_API_URL: api.url, UPTIGHT_WEB_TOKEN: RELAY });
  assert.deepEqual(await createFetchConfig(local)(), NATIVE);
  const call = api.calls.at(-1);
  assert.equal(call.headers.authorization, `Bearer ${RELAY}`);
  assert.equal(call.headers['x-forwarded-user'], undefined, 'no user is created at central');
  assert.equal(call.headers['x-uptight-session'], undefined);
});
