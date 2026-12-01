'use strict';

// What uptight-web sends central (src/api.js): the relay token, the actor,
// the relay-only headers (client address and User-Agent, the proxy's
// groups, the session, CSRF, background activity), the CSRF key from the
// relay token, the status listener's credential, and native mode's stub.

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, startStatusApp, RELAY: RELAY_DEFAULT } = require('./helpers');
const { createApi, requestContext } = require('../src/api');
const { csrfKey, issueToken, sessionCsrf } = require('../src/csrf');

const RELAY = 'relay-0123456789abcdefghijklmnopqrstuv';
const SESSION = 'S'.repeat(43);
const RELAY_ONLY = ['x-uptight-session', 'x-uptight-client-ip', 'x-uptight-client-ua', 'x-uptight-csrf', 'x-uptight-activity', 'x-uptight-proxy-groups'];

function relayHeadersOf(call) {
  return Object.keys(call.headers).filter(h => RELAY_ONLY.includes(h)).sort();
}

test('the relay-only headers go out only with the relay token', async t => {
  const api = await startFakeApi({ 'GET /api/v1/x': () => [200, {}], 'POST /api/v1/x': () => [200, {}] });
  t.after(() => api.close());
  const ctx = { clientIP: '203.0.113.7', userAgent: 'Mozilla/5.0', groups: 'sre,ops', session: SESSION, csrf: 'c5rf', background: true };

  const relay = createApi({ baseURL: api.url, token: RELAY, relay: true });
  await requestContext.run(ctx, () => relay.request('POST', '/api/v1/x', { actor: 'alice' }));
  let h = api.calls.at(-1).headers;
  assert.equal(h.authorization, `Bearer ${RELAY}`);
  assert.equal(h['x-forwarded-user'], 'alice');
  assert.equal(h['x-uptight-client-ip'], '203.0.113.7');
  assert.equal(h['x-uptight-client-ua'], 'Mozilla/5.0');
  assert.equal(h['x-uptight-proxy-groups'], 'sre,ops');
  assert.equal(h['x-uptight-session'], SESSION);
  assert.equal(h['x-uptight-csrf'], 'c5rf');
  assert.equal(h['x-uptight-activity'], 'background');

  // CSRF goes on unsafe methods only.
  await requestContext.run(ctx, () => relay.request('GET', '/api/v1/x', { actor: 'alice' }));
  assert.equal(api.calls.at(-1).headers['x-uptight-csrf'], undefined);

  // Groups describe a named user: none without X-Forwarded-User.
  await requestContext.run({ ...ctx, omitActor: true }, () => relay.request('GET', '/api/v1/x', { actor: 'alice' }));
  h = api.calls.at(-1).headers;
  assert.equal(h['x-forwarded-user'], undefined);
  assert.equal(h['x-uptight-proxy-groups'], undefined);
  assert.equal(h['x-uptight-session'], SESSION);

  // The API token never carries them: central answers 400 to any.
  const legacy = createApi({ baseURL: api.url, token: 'tok' });
  await requestContext.run(ctx, () => legacy.request('POST', '/api/v1/x', { actor: 'alice' }));
  h = api.calls.at(-1).headers;
  assert.equal(h.authorization, 'Bearer tok');
  assert.equal(h['x-forwarded-user'], 'alice');
  assert.deepEqual(relayHeadersOf(api.calls.at(-1)), []);

  // Outside a request, or with useContext false, nothing is forwarded.
  await relay.request('GET', '/api/v1/x', { actor: 'alice' });
  assert.deepEqual(relayHeadersOf(api.calls.at(-1)), []);
  const bare = createApi({ baseURL: api.url, token: RELAY, relay: true, useContext: false, forwardActor: false });
  await requestContext.run(ctx, () => bare.request('GET', '/api/v1/x', { actor: 'alice' }));
  assert.deepEqual(relayHeadersOf(api.calls.at(-1)), []);
  assert.equal(api.calls.at(-1).headers['x-forwarded-user'], undefined);
});

// withRelay starts a fake API and uptight-web with the relay token.
async function withRelay(t, env = {}, routes = {}) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, {}],
    'POST /api/v1/incidents/5/ack': () => [200, { id: 5 }],
    ...routes,
  });
  const app = await startApp(api.url, { UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: '', ...env });
  t.after(async () => { await app.close(); await api.close(); });
  return { api, app };
}

test('a page request forwards the client address, User-Agent and proxy groups', async t => {
  const { api, app } = await withRelay(t, { UPTIGHT_WEB_GROUPS_HEADER: 'X-Forwarded-Groups' });
  const res = await fetch(`${app.url}/nowhere`, {
    headers: {
      'X-Forwarded-User': 'alice',
      'X-Forwarded-For': '198.51.100.4',
      'X-Forwarded-Groups': 'uptight-admins, sre',
      'User-Agent': 'Mozilla/5.0\t(X11)',
      // A browser's own X-Uptight-* headers are never passed on.
      'X-Uptight-Session': 'forged',
      'X-Uptight-Client-IP': '10.0.0.1',
      'X-Uptight-Activity': 'forged',
      Cookie: 'uptight_session=forged; other=1',
    },
  });
  assert.equal(res.status, 404);
  await res.text();
  const call = api.calls.find(c => c.path === '/api/v1/summary');
  const h = call.headers;
  assert.equal(h.authorization, `Bearer ${RELAY}`);
  assert.equal(h['x-forwarded-user'], 'alice');
  assert.equal(h['x-uptight-client-ip'], '198.51.100.4', 'X-Forwarded-For is trusted from loopback');
  assert.equal(h['x-uptight-client-ua'], 'Mozilla/5.0(X11)', 'control characters removed');
  assert.equal(h['x-uptight-proxy-groups'], 'uptight-admins, sre');
  assert.equal(h['x-uptight-session'], undefined);
  assert.equal(h['x-uptight-activity'], undefined);
  assert.equal(h.cookie, undefined);
  assert.equal(h['x-forwarded-for'], undefined);

  // No identity header: the default user, and no groups.
  await (await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-Groups': 'uptight-admins' } })).text();
  const anon = api.calls.filter(c => c.path === '/api/v1/summary').at(-1).headers;
  assert.equal(anon['x-forwarded-user'], 'web');
  assert.equal(anon['x-uptight-proxy-groups'], undefined);
  assert.equal(anon['x-uptight-client-ip'], '127.0.0.1');
});

test('X-Forwarded-For is ignored unless UPTIGHT_WEB_TRUST_PROXY trusts the peer', async t => {
  const { api, app } = await withRelay(t, { UPTIGHT_WEB_TRUST_PROXY: '10.0.0.0/8' });
  await (await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-For': '198.51.100.4' } })).text();
  assert.equal(api.calls.find(c => c.path === '/api/v1/summary').headers['x-uptight-client-ip'], '127.0.0.1');
});

test('a polled partial is background activity', async t => {
  const { api, app } = await withRelay(t);
  await (await fetch(`${app.url}/?partial=1`, { headers: { 'X-Forwarded-User': 'alice' } })).text();
  const call = api.calls.find(c => c.path === '/api/v1/summary');
  assert.equal(call.headers['x-uptight-activity'], 'background');
});

test('the groups header goes out only when central names one (auth.header.groups_header)', async t => {
  const api = await startFakeApi({ 'GET /api/v1/summary': () => [200, {}] });
  const app = await startApp(api.url);
  t.after(async () => { await app.close(); await api.close(); });
  await (await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-User': 'alice', 'X-Forwarded-Groups': 'admins' } })).text();
  const call = api.calls.find(c => c.path === '/api/v1/summary');
  assert.equal(call.headers.authorization, `Bearer ${RELAY_DEFAULT}`);
  assert.equal(call.headers['x-uptight-proxy-groups'], undefined);
});

test('a 400 that says central changed its auth.mode asks for its settings again', async t => {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [400, { error: 'bad_request', reason: 'header_not_accepted' }],
    'GET /api/v1/dashboard': () => [400, { error: 'bad_request', reason: 'header_not_accepted' }],
  });
  let nudges = 0;
  const app = await startApp(api.url, {}, { extra: { onModeMismatch: () => { nudges += 1; } } });
  t.after(async () => { await app.close(); await api.close(); });
  const res = await fetch(`${app.url}/`, { headers: { 'X-Forwarded-User': 'alice' } });
  assert.equal(res.status, 503);
  assert.match(await res.text(), /changed how people sign in/);
  assert.ok(nudges >= 1, 'the supervisor is nudged');
});

test('the header-mode CSRF key comes from the relay token', async t => {
  const { api, app } = await withRelay(t);
  const now = Math.floor(Date.now() / 1000);
  const post = token => fetch(`${app.url}/incidents/5/ack`, {
    method: 'POST',
    headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ _csrf: token, return_to: '/incidents' }),
    redirect: 'manual',
  });
  const old = await post(issueToken(csrfKey('t0k'), 'alice', now));
  assert.equal(old.status, 403, 'a token keyed from another credential is refused');
  await old.text();
  const ok = await post(issueToken(csrfKey(RELAY), 'alice', now));
  assert.equal(ok.status, 303);
  const ack = api.calls.find(c => c.path === '/api/v1/incidents/5/ack');
  assert.equal(ack.headers['x-forwarded-user'], 'alice');
  assert.equal(ack.headers['x-uptight-csrf'], undefined, 'header mode has no session CSRF');

  // The page carries a token for the relay key.
  const page = await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-User': 'alice' } });
  const html = await page.text();
  const meta = /<meta name="csrf-token" content="([^"]+)">/.exec(html)[1];
  assert.equal((await post(meta)).status, 303);
});

test('the status listener sends the relay token alone', async t => {
  const api = await startFakeApi({
    'GET /api/v1/status-pages/acme/public': () => [200, { title: 'Acme', overall: 'operational', services: [], generated_at: new Date().toISOString() }],
  });
  t.after(() => api.close());
  const status = await startStatusApp(api.url, { UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: '' });
  t.after(() => status.close());
  const res = await fetch(`${status.url}/acme`, { headers: { 'X-Forwarded-User': 'mallory', Cookie: `uptight_session=${SESSION}`, 'X-Forwarded-For': '198.51.100.4' } });
  assert.equal(res.status, 200);
  await res.text();
  const call = api.calls.at(-1);
  assert.equal(call.headers.authorization, `Bearer ${RELAY}`);
  assert.equal(call.headers['x-forwarded-user'], undefined, 'no user: the relay token alone reads public pages');
  assert.deepEqual(relayHeadersOf(call), []);
  assert.equal(call.headers.cookie, undefined);
});

// withNative starts uptight-web in native mode (stubbed: no sign-in pages
// yet) against a fake API.
async function withNative(t, routes = {}, env = {}) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, {}],
    ...routes,
  });
  const { port } = new URL(api.url);
  const app = await startApp(api.url, {
    UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: '', UPTIGHT_WEB_PUBLIC_URL: `http://127.0.0.1:${port}`, ...env,
  });
  t.after(async () => { await app.close(); await api.close(); });
  return { api, app, origin: `http://127.0.0.1:${port}` };
}

test('native mode forwards the session, never a user name, and keys CSRF by the session', async t => {
  const { api, app, origin } = await withNative(t, { 'POST /api/v1/incidents/5/ack': () => [200, { id: 5 }] });
  const cookie = `uptight_session=${SESSION}`;
  const page = await fetch(`${app.url}/nowhere`, { headers: { Cookie: cookie, 'X-Forwarded-User': 'mallory' } });
  const html = await page.text();
  assert.equal(/<meta name="csrf-token" content="([^"]*)">/.exec(html)[1], sessionCsrf(SESSION));
  const sum = api.calls.find(c => c.path === '/api/v1/summary').headers;
  assert.equal(sum['x-uptight-session'], SESSION);
  assert.equal(sum['x-forwarded-user'], undefined, 'native mode without UPTIGHT_WEB_PROXY_ADDRS names no user');

  const post = (headers, token = sessionCsrf(SESSION)) => fetch(`${app.url}/incidents/5/ack`, {
    method: 'POST', headers: { Cookie: cookie, ...headers }, body: new URLSearchParams({ _csrf: token, return_to: '/' }), redirect: 'manual',
  });
  const ok = await post({ Origin: origin });
  assert.equal(ok.status, 303);
  const ack = api.calls.find(c => c.path === '/api/v1/incidents/5/ack').headers;
  assert.equal(ack['x-uptight-session'], SESSION);
  assert.equal(ack['x-uptight-csrf'], sessionCsrf(SESSION));

  const viaReferer = await post({ Referer: `${origin}/incidents` });
  assert.equal(viaReferer.status, 303);
  for (const [headers, token] of [[{ Origin: 'https://evil.example' }, undefined], [{}, undefined], [{ Origin: origin }, 'wrong']]) {
    const r = await post(headers, token);
    assert.equal(r.status, 403, JSON.stringify(headers));
    await r.text();
  }
  // No session: refused before any API call.
  const before = api.calls.length;
  const anon = await fetch(`${app.url}/incidents/5/ack`, { method: 'POST', headers: { Origin: origin }, body: new URLSearchParams({ _csrf: sessionCsrf(SESSION) }) });
  assert.equal(anon.status, 403);
  await anon.text();
  assert.equal(api.calls.length, before);
});

test('native mode: a 401 asking for sign-in redirects to the login page', async t => {
  const { app } = await withNative(t, {
    'GET /api/v1/incidents': () => [401, { error: 'unauthorized', reason: 'login_required' }],
    'GET /api/v1/checks': () => [401, { error: 'unauthorized', reason: 'session_expired' }],
  });
  const res = await fetch(`${app.url}/incidents?state=open`, { redirect: 'manual' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), `/auth/login?return_to=${encodeURIComponent('/incidents?state=open')}`);
  const poll = await fetch(`${app.url}/incidents?partial=1`, { redirect: 'manual' });
  assert.equal(poll.status, 401, 'a poll gets 401 so the page reloads');
  await poll.text();
});

test('native mode with UPTIGHT_WEB_PROXY_ADDRS forwards a proxy-named user (combined mode)', async t => {
  const { api, app } = await withNative(t, {}, { UPTIGHT_WEB_PROXY_ADDRS: '127.0.0.1, ::1', UPTIGHT_WEB_GROUPS_HEADER: 'X-Forwarded-Groups' });
  await (await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-User': 'alice', 'X-Forwarded-Groups': 'sre' } })).text();
  const h = api.calls.filter(c => c.path === '/api/v1/summary').at(-1).headers;
  assert.equal(h['x-forwarded-user'], 'alice');
  assert.equal(h['x-uptight-proxy-groups'], 'sre');
  // Without the header (and with no session) nobody is signed in: the
  // default user is not sent, and central is not even asked for the summary.
  const before = api.calls.length;
  await (await fetch(`${app.url}/nowhere`)).text();
  assert.equal(api.calls.filter(c => c.path === '/api/v1/summary').length, 1);
  for (const c of api.calls.slice(before)) assert.equal(c.headers['x-forwarded-user'], undefined, c.path);
});

test('a 403 asking to sign in again redirects to reauth', async t => {
  const { app } = await withRelay(t, {}, { 'GET /api/v1/incidents': () => [403, { error: 'reauthenticate', reauth: true }] });
  const res = await fetch(`${app.url}/incidents`, { headers: { 'X-Forwarded-User': 'alice' }, redirect: 'manual' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), `/auth/reauth?return_to=${encodeURIComponent('/incidents')}`);
});
