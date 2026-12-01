'use strict';

// The public status listener: an isolated Express app that serves only
// status pages, from a 30s single-flight cache.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { startFakeApi, startStatusApp, RELAY } = require('./helpers');

const T0 = Date.parse('2026-11-10T12:00:00Z');
const GENERATED = '2026-11-10T11:58:00Z';

function days(n, state = 'up') {
  return Array.from({ length: n }, (_, i) => ({ date: new Date(T0 - (n - 1 - i) * 86400000).toISOString().slice(0, 10), state }));
}

function pub(o = {}) {
  return {
    title: 'Acme status',
    logo_url: '',
    overall: 'operational',
    note: null,
    services: [
      { display: 'Customer Portal', status: 'operational', uptime_pct: 99.95, days: days(90) },
      { display: 'Public API', status: 'unknown', uptime_pct: null, days: days(90, 'unknown') },
    ],
    generated_at: GENERATED,
    ...o,
  };
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

// withStatus starts a fake API whose acme page answers state.reply() (default
// 200 with state.page) and a status app on an injectable clock.
async function withStatus(t, state = {}, routes = {}) {
  const s = { page: pub(), reply: null, delay: 0, clock: T0, ...state };
  const api = await startFakeApi({
    'GET /api/v1/status-pages/acme/public': async () => {
      if (s.delay) await sleep(s.delay);
      return s.reply ? s.reply() : [200, s.page];
    },
    ...routes,
  });
  t.after(() => api.close());
  const app = await startStatusApp(api.url, {}, { now: () => s.clock });
  t.after(() => app.close());
  return { api, app, s };
}

async function get(url, init) {
  const res = await fetch(url, init);
  return { res, body: await res.text() };
}

function requestLines(app) {
  return app.logLines.map(l => JSON.parse(l)).filter(l => l.msg === 'request');
}

test('renders the page with friendly names only', async t => {
  const { app } = await withStatus(t);
  const { res, body } = await get(`${app.url}/acme`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/html/);
  assert.ok(body.includes('Acme status'), body);
  assert.ok(body.includes('Customer Portal'));
  assert.ok(body.includes('99.95%'));
  assert.ok(body.includes('—'), 'unknown uptime is a dash');
  assert.ok(body.includes('All systems operational'));
  assert.ok(body.includes('Updated 11:58 UTC'));
  assert.match(body, /<meta http-equiv="refresh" content="60">/);
  assert.match(body, /href="\/assets\/status\.css\?v=[0-9a-f]{12}" media="\(prefers-color-scheme: no-preference\), \(prefers-color-scheme: light\)"/);
  assert.match(body, /href="\/assets\/status\.dark\.css\?v=[0-9a-f]{12}" media="\(prefers-color-scheme: dark\)"/);
  const hist = body.match(/class="hist[^"]*">(.*?)<\/span>/s);
  assert.ok(hist, 'a history bar');
  assert.equal((hist[1].match(/<i/g) || []).length, 90);
  assert.equal((body.match(/class="svc"/g) || []).length, 2);
  for (const bad of ['csrf-token', '<header id="header"', '/static/main.js', '<script']) {
    assert.ok(!body.includes(bad), bad);
  }
});

test('banner and note', async t => {
  const { app, s } = await withStatus(t);
  const cases = [
    ['degraded', 'alert warning', 'Some systems are degraded'],
    ['outage', 'alert danger', 'Service outage'],
    ['unknown', 'alert info', 'Status unknown'],
  ];
  for (const [i, [overall, cls, text]] of cases.entries()) {
    s.clock = T0 + i * 60000;
    s.page = pub({ overall, note: { message: 'Slow logins', level: 'degraded', posted_at: '2026-11-10T11:40:00Z' } });
    const { body } = await get(`${app.url}/acme`);
    assert.ok(body.includes(`class="${cls}`), `${overall}: ${body}`);
    assert.ok(body.includes(text), overall);
    assert.ok(body.includes('Slow logins'));
    assert.ok(body.includes('Posted 11:40 UTC'));
  }
});

test('escapes title, display and note', async t => {
  const payloads = ['<script>alert(1)</script>', '<img src=x onerror=1>'];
  for (const p of payloads) {
    const { app } = await withStatus(t, {
      page: pub({
        title: p,
        note: { message: p, level: 'outage', posted_at: GENERATED },
        services: [{ display: p, status: 'outage', uptime_pct: 50, days: days(90, 'down') }],
      }),
    });
    const { res, body } = await get(`${app.url}/acme`);
    assert.equal(res.status, 200);
    assert.ok(!body.includes(p), `raw ${p}`);
    const escaped = p.replace(/</g, '&lt;').replace(/>/g, '&gt;');
    assert.ok((body.split(escaped).length - 1) >= 3, `escaped ${p} in title, display and note`);
  }
});

test('logo goes in img src and CSP img-src', async t => {
  const { app, s } = await withStatus(t);
  const cases = [
    ['https://cdn.example.com/a.svg', true, "img-src 'self' data: https://cdn.example.com;"],
    ['', false, "img-src 'self' data:;"],
    ['https://cdn example.com/a.svg', false, "img-src 'self' data:;"],
    ['https://cdn.example.com;script-src/a.svg', false, "img-src 'self' data:;"],
    ['http://cdn.example.com/a.svg', false, "img-src 'self' data:;"],
    ['https://*.example.com/a.svg', false, "img-src 'self' data:;"],
    ['https://u@cdn.example.com/a.svg', false, "img-src 'self' data:;"],
  ];
  for (const [i, [logo, shown, csp]] of cases.entries()) {
    s.clock = T0 + i * 60000;
    s.page = pub({ logo_url: logo });
    const { res, body } = await get(`${app.url}/acme`);
    assert.equal(res.status, 200);
    const header = res.headers.get('content-security-policy');
    assert.ok(header.includes(csp), `${logo}: ${header}`);
    assert.ok(!header.includes('script-src'), header);
    if (shown) {
      assert.ok(body.includes(`<img src="${logo}"`), body);
    } else {
      assert.ok(!body.includes('<img'), logo);
    }
  }
});

test('only GET and HEAD', async t => {
  const { app, api } = await withStatus(t);
  const post = await get(`${app.url}/acme`, { method: 'POST', body: 'x=1' });
  assert.equal(post.res.status, 405);
  assert.equal(post.res.headers.get('allow'), 'GET, HEAD');
  assert.equal(post.body, 'Method not allowed');
  assert.equal(api.calls.length, 0);
  for (const method of ['PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
    const r = await get(`${app.url}/acme`, { method });
    assert.equal(r.res.status, 405, method);
  }
  const head = await get(`${app.url}/acme`, { method: 'HEAD' });
  assert.equal(head.res.status, 200);
  assert.equal(head.body, '');
});

test('internal paths 404 without API calls', async t => {
  const { app, api } = await withStatus(t);
  for (const p of ['/', '/static/main.js', '/static/uptight.css', '/settings/channels/x/edit', '/checks/a/edit', '/incidents/1']) {
    const { res, body } = await get(`${app.url}${p}`);
    assert.equal(res.status, 404, p);
    assert.ok(body.includes('Page not found'), p);
    assert.ok(!body.includes('<header id="header"') && !body.includes('csrf-token'), p);
  }
  assert.equal(api.calls.length, 0);

  const slugs = ['checks', 'settings', 'incidents', 'discovered', 'mutes', 'status-pages'];
  for (const p of slugs) {
    const { res, body } = await get(`${app.url}/${p}`);
    assert.equal(res.status, 404, p);
    assert.ok(body.includes('Page not found'), p);
    assert.ok(!body.includes('<header id="header"') && !body.includes('csrf-token'), p);
  }
  assert.deepEqual(api.calls.map(c => c.path), slugs.map(p => `/api/v1/status-pages/${p}/public`));
});

test('malformed escapes', async t => {
  const { app, api } = await withStatus(t);
  const { res, body } = await get(`${app.url}/%E0%A4%A`);
  assert.equal(res.status, 404);
  assert.ok(!body.includes('URIError'));
  assert.ok(!body.includes('node_modules'));
  assert.ok(res.headers.get('content-security-policy').includes("frame-ancestors 'none'"));
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(api.calls.length, 0);
});

test('bad slugs never reach the API', async t => {
  const { app, api } = await withStatus(t);
  for (const p of ['/A', '/-x', '/a%20b', '/..%2f', `/${'a'.repeat(64)}`]) {
    const { res } = await get(`${app.url}${p}`);
    assert.equal(res.status, 404, p);
  }
  assert.equal(api.calls.length, 0);
  for (const p of ['acme.portal', 'a_b', 'a'.repeat(63)]) {
    await get(`${app.url}/${p}`);
  }
  assert.deepEqual(api.calls.map(c => c.path), ['/api/v1/status-pages/acme.portal/public', '/api/v1/status-pages/a_b/public',
    `/api/v1/status-pages/${'a'.repeat(63)}/public`]);
});

test('no user and a single API path', async t => {
  const { app, api } = await withStatus(t);
  const { res } = await get(`${app.url}/acme`, { headers: { 'X-Forwarded-User': 'mallory', Authorization: 'Bearer evil', Cookie: 'a=b' } });
  assert.equal(res.status, 200);
  assert.equal(api.calls.length, 1);
  assert.equal(api.calls[0].method, 'GET');
  assert.equal(api.calls[0].path, '/api/v1/status-pages/acme/public');
  assert.equal(api.calls[0].headers['x-forwarded-user'], undefined, 'the relay token alone reads public pages');
  assert.equal(api.calls[0].headers.authorization, `Bearer ${RELAY}`);
  assert.equal(api.calls[0].headers.cookie, undefined);
});

test('api auth failure shows a generic page', async t => {
  const { app } = await withStatus(t, { reply: () => [401, { error: 'missing or invalid API token' }] });
  const { res, body } = await get(`${app.url}/acme`);
  assert.equal(res.status, 503);
  assert.ok(body.includes('Status temporarily unavailable'));
  for (const bad of ['UPTIGHT_API_TOKEN', 'web.env', 'server.yaml', 'API token']) {
    assert.ok(!body.includes(bad), bad);
  }
  const fails = app.logLines.map(l => JSON.parse(l)).filter(l => l.msg === 'status page fetch failed');
  assert.equal(fails.length, 1);
  assert.equal(fails[0].api_status, 401);
  assert.equal(fails[0].listener, 'status');
  assert.equal(fails[0].page, 'acme');
});

test('the 503 page reloads itself, the 404 page does not', async t => {
  const { app, s } = await withStatus(t, { reply: () => [503, { error: 'not leader' }] });
  const down = await get(`${app.url}/acme`);
  assert.equal(down.res.status, 503);
  assert.match(down.body, /<meta http-equiv="refresh" content="30">/);
  s.reply = () => [404, { error: 'status page not found' }];
  s.clock = T0 + 31000;
  const missing = await get(`${app.url}/acme`);
  assert.equal(missing.res.status, 404);
  assert.ok(!missing.body.includes('http-equiv="refresh"'), missing.body);
  const other = await get(`${app.url}/a/b`);
  assert.equal(other.res.status, 404);
  assert.ok(!other.body.includes('http-equiv="refresh"'));
});

test('an unreachable API logs api_status 0', async t => {
  const api = await startFakeApi({});
  t.after(() => api.close());
  const app = await startStatusApp(api.url, {}, {
    now: () => T0,
    fetchImpl: () => Promise.reject(new TypeError('fetch failed')),
  });
  t.after(() => app.close());
  const { res } = await get(`${app.url}/acme`);
  assert.equal(res.status, 503);
  const fails = app.logLines.map(l => JSON.parse(l)).filter(l => l.msg === 'status page fetch failed');
  assert.equal(fails.length, 1);
  assert.equal(fails[0].api_status, 0);
});

test('favicon and robots never reach the API', async t => {
  const { app, api } = await withStatus(t);
  for (const p of ['/favicon.ico', '/robots.txt']) {
    const { res } = await get(`${app.url}${p}`);
    assert.equal(res.status, 404, p);
  }
  assert.equal(api.calls.length, 0);
  assert.equal(requestLines(app).length, 0, app.logLines.join('\n'));
  const { body } = await get(`${app.url}/acme`);
  assert.ok(body.includes('<link rel="icon" href="data:,">'));
});

test('security headers on every response', async t => {
  const { app } = await withStatus(t);
  const responses = [
    [200, await fetch(`${app.url}/acme`)],
    [404, await fetch(`${app.url}/a/b`)],
    [405, await fetch(`${app.url}/acme`, { method: 'POST' })],
    [null, await fetch(`${app.url}/assets/status.css`)],
    [null, await fetch(`${app.url}/assets/status.dark.css`)],
    [200, await fetch(`${app.url}/healthz`)],
  ];
  for (const [status, res] of responses) {
    await res.arrayBuffer();
    if (status !== null) assert.equal(res.status, status);
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(res.headers.get('cross-origin-resource-policy'), 'same-origin');
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp.includes("frame-ancestors 'none'"), csp);
    assert.ok(csp.startsWith("default-src 'none'; style-src 'self'; img-src 'self' data:"), csp);
    assert.equal(res.headers.get('x-powered-by'), null);
  }
  const dist = path.join(__dirname, '..', 'public', 'dist');
  if (fs.existsSync(path.join(dist, 'status.css'))) {
    assert.equal(responses[3][1].status, 200);
    assert.match(responses[3][1].headers.get('content-type'), /text\/css/);
    assert.match(responses[3][1].headers.get('cache-control'), /max-age=3600/);
  }
});

test('caches 30s with single flight', async t => {
  const { app, api, s } = await withStatus(t, { delay: 50 });
  const all = await Promise.all(Array.from({ length: 5 }, () => fetch(`${app.url}/acme`)));
  for (const res of all) {
    assert.equal(res.status, 200);
    assert.ok((await res.text()).includes('Customer Portal'));
  }
  assert.equal(api.calls.length, 1);
  assert.equal(all[0].headers.get('cache-control'), 'public, max-age=30');
  s.clock = T0 + 29000;
  await get(`${app.url}/acme`);
  assert.equal(api.calls.length, 1);
  s.clock = T0 + 30000;
  await get(`${app.url}/acme`);
  assert.equal(api.calls.length, 2);
});

test('serves stale on API failure up to 10 minutes', async t => {
  const { app, s } = await withStatus(t);
  assert.equal((await get(`${app.url}/acme`)).res.status, 200);
  s.reply = () => [500, { error: 'internal error' }];
  s.clock = T0 + 31000;
  const stale = await get(`${app.url}/acme`);
  assert.equal(stale.res.status, 200);
  assert.ok(stale.body.includes('Showing the last known status from 11:58 UTC'), stale.body);
  assert.ok(stale.body.includes('Customer Portal'));
  s.clock = T0 + 11 * 60000;
  const gone = await get(`${app.url}/acme`);
  assert.equal(gone.res.status, 503);
  assert.equal(gone.res.headers.get('retry-after'), '30');
  assert.equal(gone.res.headers.get('cache-control'), 'no-store');
  assert.ok(gone.body.includes('Status temporarily unavailable'));
  assert.ok(!gone.body.includes('Customer Portal'));
});

test('recovers after a failure once the entry expires', async t => {
  const { app, s } = await withStatus(t, { reply: () => [503, { error: 'not leader' }] });
  assert.equal((await get(`${app.url}/acme`)).res.status, 503);
  s.reply = null;
  s.clock = T0 + 30000;
  const ok = await get(`${app.url}/acme`);
  assert.equal(ok.res.status, 200);
  assert.ok(!ok.body.includes('last known status'));
});

test('negative caches 404', async t => {
  const { app, api, s } = await withStatus(t, { reply: () => [404, { error: 'status page not found' }] });
  const first = await get(`${app.url}/acme`);
  assert.equal(first.res.status, 404);
  assert.equal(first.res.headers.get('cache-control'), 'public, max-age=30');
  assert.ok(first.body.includes('Page not found'));
  s.clock = T0 + 29000;
  assert.equal((await get(`${app.url}/acme`)).res.status, 404);
  assert.equal(api.calls.length, 1);
});

test('failures are cached too', async t => {
  const { app, api, s } = await withStatus(t);
  await get(`${app.url}/acme`);
  assert.equal(api.calls.length, 1);
  s.reply = () => [500, { error: 'internal error' }];
  s.clock = T0 + 31000;
  await get(`${app.url}/acme`);
  assert.equal(api.calls.length, 2);
  for (const sec of [32, 40, 50, 55, 60]) {
    s.clock = T0 + sec * 1000;
    assert.equal((await get(`${app.url}/acme`)).res.status, 200);
  }
  assert.equal(api.calls.length, 2);
  s.clock = T0 + 62000;
  await get(`${app.url}/acme`);
  assert.equal(api.calls.length, 3);
});

test('cache is capped', async t => {
  const { app, api } = await withStatus(t);
  const names = Array.from({ length: 1001 }, (_, i) => `p${i}`);
  for (let i = 0; i < names.length; i += 50) {
    await Promise.all(names.slice(i, i + 50).map(n => fetch(`${app.url}/${n}`).then(r => r.arrayBuffer())));
  }
  assert.equal(api.calls.length, 1001);
  assert.ok(app.app.locals.cacheSize() <= 1000, String(app.app.locals.cacheSize()));
  // The oldest was evicted: it is fetched again; the newest is still cached.
  await get(`${app.url}/p0`);
  await get(`${app.url}/p1000`);
  assert.equal(api.calls.length, 1002);
});

test('a real page outlives a flood of bogus slugs', async t => {
  const { app, api } = await withStatus(t);
  assert.equal((await get(`${app.url}/acme`)).res.status, 200);
  const names = Array.from({ length: 1000 }, (_, i) => `x${i}`);
  for (let i = 0; i < names.length; i += 50) {
    await Promise.all(names.slice(i, i + 50).map(n => fetch(`${app.url}/${n}`).then(r => r.arrayBuffer())));
    if (i === 500) assert.equal((await get(`${app.url}/acme`)).res.status, 200);
  }
  assert.ok(app.app.locals.cacheSize() <= 1000);
  const calls = api.calls.length;
  assert.equal((await get(`${app.url}/acme`)).res.status, 200);
  assert.equal(api.calls.length, calls, 'acme is still cached');
});

test('healthz needs no API', async t => {
  const { app, api } = await withStatus(t);
  const { res, body } = await get(`${app.url}/healthz`);
  assert.equal(res.status, 200);
  assert.equal(body, 'ok');
  assert.equal(api.calls.length, 0);
});

test('logs only failures', async t => {
  const { app } = await withStatus(t);
  assert.equal((await get(`${app.url}/acme?x=1`)).res.status, 200);
  assert.equal((await get(`${app.url}/a/b?secret=1`)).res.status, 404);
  const lines = requestLines(app);
  assert.equal(lines.length, 1, app.logLines.join('\n'));
  assert.equal(lines[0].listener, 'status');
  assert.equal(lines[0].status, 404);
  assert.equal(lines[0].method, 'GET');
  assert.equal(lines[0].path, '/a/b');
  assert.equal(typeof lines[0].ms, 'number');
  assert.ok(!app.logLines.some(l => l.includes('secret')));
});

test('the listener needs nothing of central\'s mode: it reads pages with web.env\'s relay token alone', async t => {
  const relay = 'r'.repeat(40);
  const api = await startFakeApi({ 'GET /api/v1/status-pages/acme/public': () => [200, pub()] });
  t.after(() => api.close());
  // A native central, as a new install runs.
  const app = await startStatusApp(api.url, {
    UPTIGHT_WEB_AUTH: '', UPTIGHT_WEB_TOKEN: relay, UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.example.com',
  }, { now: () => T0 });
  t.after(() => app.close());
  const { res, body } = await get(`${app.url}/acme`);
  assert.equal(res.status, 200);
  assert.ok(body.includes('Acme status'));
  assert.equal(api.calls[0].headers.authorization, `Bearer ${relay}`);
  assert.equal(api.calls[0].headers['x-forwarded-user'], undefined, 'no user, not even the fixed one');
});
