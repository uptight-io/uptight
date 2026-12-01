'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const WEB = path.join(__dirname, '..');

const SUMMARY = {
  up: 45, down: 1, warning: 2, unknown: 0, muted: 0, waiting: 3,
  agents_total: 4, agents_silent: 0, open_incidents: 1,
  failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

function summaryRoutes(summary = SUMMARY) {
  return { 'GET /api/v1/summary': () => [200, summary] };
}

async function withApp(t, { routes = summaryRoutes(), env = {} } = {}) {
  const api = await startFakeApi(routes);
  t.after(() => api.close());
  const app = await startApp(api.url, env);
  t.after(() => app.close());
  return { api, app };
}

function closedPort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(`http://127.0.0.1:${port}`));
    });
  });
}

function form(fields) {
  return new URLSearchParams(fields);
}

test('ui components render escaped html', () => {
  const ui = require('../src/ui');
  assert.match(ui.alert({ text: 'x' }), /class="alert info"/);
  assert.ok(ui.alert({ text: '<b>' }).includes('&lt;b&gt;'));
  assert.ok(ui.alert({ text: '<b>ok</b>', textSafe: true }).includes('<b>ok</b>'));
  assert.throws(() => ui.alert({ level: 'bogus', text: 'x' }));
  const table = ui.table({
    headers: [{ title: 'Name' }, { title: 'Note', nowrap: false, modifiers: { cellValueSafe: true } }],
    data: [['id"1', '<x>', '<i>raw</i>']],
    settings: { currentUrl: '/list?q=a&page=2', results: { total: 60, perPage: 25, text: '60 rows' } },
  });
  assert.ok(table.includes('<tr data-id="id&#34;1"><td class="nowrap">&lt;x&gt;</td><td><i>raw</i></td></tr>'), table);
  assert.ok(table.includes('<a href="/list?q=a&amp;page=3" data-tooltip="Next Page"'), table);
  assert.ok(table.includes('<a href="/list?q=a&amp;page=1" data-tooltip="Previous Page"'), table);
  assert.ok(ui.table({ headers: [{ title: 'A' }], data: [], settings: { emptyMessage: 'None' } }).includes('<td colspan="1">None</td>'));
  assert.ok(ui.pageHeader({ title: 'T<', breadcrumbs: [{ title: 'Up', url: '/up' }] }).includes('<a href="/up">Up</a><span>T&lt;</span>'));
});

test('uptight-web depends on express and ejs only', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(WEB, 'package.json'), 'utf8'));
  assert.deepEqual(Object.keys(pkg.dependencies).sort(), ['ejs', 'express']);
});

test('loadConfig defaults and errors', () => {
  const { loadConfig } = require('../src/config');
  const base = { UPTIGHT_API_URL: 'http://127.0.0.1:8090', UPTIGHT_WEB_AUTH: 'header', UPTIGHT_API_TOKEN: 'tok' };
  const c = loadConfig(base);
  assert.equal(c.host, '127.0.0.1');
  assert.equal(c.port, 8091);
  assert.equal(c.apiURL, 'http://127.0.0.1:8090');
  assert.equal(c.apiToken, 'tok');
  assert.equal(c.identityHeader, 'X-Forwarded-User');
  assert.equal(c.logFile, '');
  assert.equal(c.publicOrigin, '');
  assert.equal(c.defaultUser, 'web');

  assert.throws(() => loadConfig({ UPTIGHT_API_TOKEN: 'tok' }), /UPTIGHT_API_URL is required/);
  assert.throws(() => loadConfig({ UPTIGHT_API_URL: 'http://x', UPTIGHT_WEB_AUTH: 'header' }), /UPTIGHT_WEB_TOKEN \(or the older UPTIGHT_API_TOKEN\) is required when UPTIGHT_WEB_AUTH is header/);
  assert.throws(() => loadConfig({ ...base, UPTIGHT_WEB_LISTEN: 'nope' }), /UPTIGHT_WEB_LISTEN must be host:port/);

  const listen = loadConfig({ ...base, UPTIGHT_WEB_LISTEN: '0.0.0.0:9000' });
  assert.equal(listen.host, '0.0.0.0');
  assert.equal(listen.port, 9000);

  assert.equal(loadConfig({ ...base, UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.company/x' }).publicOrigin, 'https://uptight.company');
  assert.throws(() => loadConfig({ ...base, UPTIGHT_WEB_PUBLIC_URL: 'ftp://x' }), /UPTIGHT_WEB_PUBLIC_URL/);

  assert.equal(c.statusHost, null);
  assert.equal(c.statusPort, null);
  const status = loadConfig({ ...base, UPTIGHT_WEB_STATUS_LISTEN: '0.0.0.0:8092' });
  assert.equal(status.statusHost, '0.0.0.0');
  assert.equal(status.statusPort, 8092);
  assert.throws(() => loadConfig({ ...base, UPTIGHT_WEB_STATUS_LISTEN: 'nope' }), /UPTIGHT_WEB_STATUS_LISTEN must be host:port/);
  assert.throws(() => loadConfig({ ...base, UPTIGHT_WEB_LISTEN: '0.0.0.0:9000', UPTIGHT_WEB_STATUS_LISTEN: '0.0.0.0:9000' }),
    /UPTIGHT_WEB_STATUS_LISTEN must differ from UPTIGHT_WEB_LISTEN/);
  assert.throws(() => loadConfig({ ...base, UPTIGHT_WEB_STATUS_LISTEN: '127.0.0.1:8091' }), /must differ/);
});

test('UPTIGHT_WEB_DEFAULT_USER is cleaned like an identity; empty means web', () => {
  const { loadConfig } = require('../src/config');
  const user = v => loadConfig({ UPTIGHT_API_URL: 'http://x', UPTIGHT_WEB_AUTH: 'header', UPTIGHT_API_TOKEN: 'tok', UPTIGHT_WEB_DEFAULT_USER: v }).defaultUser;
  assert.equal(user('  ops-console '), 'ops-console');
  assert.equal(user(''), 'web');
  assert.equal(user('   '), 'web');
  assert.equal(user('\u0000\u001b\u007f'), 'web');
  assert.equal(user('b\u0000o\tb'), 'bob');
  assert.equal(user('a'.repeat(300)), 'a'.repeat(256));
  // a UTF-8 value becomes its bytes, one latin1 character per byte, like a header
  assert.equal(Buffer.from(user('josé'), 'latin1').toString('utf8'), 'josé');
  assert.equal(user('é'.repeat(200)).length, 256);
});

test('identity falls back to the default user', () => {
  const { identity } = require('../src/identity');
  const req = h => ({ get: name => (name === 'X-Forwarded-User' ? h : undefined) });
  assert.equal(identity(req(undefined), 'X-Forwarded-User'), 'web');
  assert.equal(identity(req('  '), 'X-Forwarded-User'), 'web');
  assert.equal(identity(req(''), 'X-Forwarded-User', 'ops'), 'ops');
  assert.equal(identity(req(' alice '), 'X-Forwarded-User', 'ops'), 'alice');
});

test('a request without the identity header acts as web, or UPTIGHT_WEB_DEFAULT_USER', async t => {
  for (const [env, want] of [[{}, 'web'], [{ UPTIGHT_WEB_DEFAULT_USER: ' kiosk ' }, 'kiosk'], [{ UPTIGHT_WEB_DEFAULT_USER: ' ' }, 'web']]) {
    const { api, app } = await withApp(t, { env });
    for (const headers of [{}, { 'X-Forwarded-User': '  ' }]) {
      api.calls.length = 0;
      const res = await fetch(`${app.url}/nowhere`, { headers });
      const body = await res.text();
      assert.equal(res.status, 404);
      const call = api.calls.find(c => c.path === '/api/v1/summary');
      assert.equal(call.headers['x-forwarded-user'], want, JSON.stringify(env));
      assert.ok(body.includes(`<a class="help-text" href="/account" title="Your account">${want}</a>`), 'shown as the user');
      assert.ok(!body.includes('unknown</span>'));
    }
    // the CSRF token is issued and checked for the default user
    const post = await fetch(`${app.url}/nowhere`, { method: 'POST', body: form({ _csrf: tokenFor(want) }) });
    assert.equal(post.status, 404, JSON.stringify(env));
    const wrong = await fetch(`${app.url}/nowhere`, { method: 'POST', body: form({ _csrf: tokenFor('unknown') }) });
    assert.equal(wrong.status, 403, JSON.stringify(env));
  }
});

test('csrf round trip', () => {
  const { csrfKey, issueToken, verifyToken } = require('../src/csrf');
  const k = csrfKey('tok');
  const tok = issueToken(k, 'alice', 1000);
  assert.equal(verifyToken(k, 'alice', tok, 1000 + 43199), true);
  assert.equal(verifyToken(k, 'bob', tok, 1000 + 43199), false);
  assert.equal(verifyToken(k, 'alice', tok, 1000 + 43201), false);
  const last = tok.at(-1);
  const tampered = tok.slice(0, -1) + (last === 'A' ? 'B' : 'A');
  assert.equal(verifyToken(k, 'alice', tampered, 1001), false);
  assert.equal(verifyToken(csrfKey('other'), 'alice', tok, 1001), false);
  assert.equal(verifyToken(k, 'alice', undefined, 1001), false);
});

test('api client sends fresh identity and token', async t => {
  const { api, app } = await withApp(t, { env: { UPTIGHT_WEB_IDENTITY_HEADER: 'X-Auth-User' } });
  const res = await fetch(`${app.url}/nowhere`, {
    headers: { 'X-Auth-User': 'alice', 'X-Forwarded-User': 'mallory', Authorization: 'Bearer evil' },
  });
  assert.equal(res.status, 404);
  const call = api.calls.find(c => c.path === '/api/v1/summary');
  assert.ok(call, 'summary was requested');
  assert.equal(call.headers.authorization, 'Bearer t0k');
  assert.equal(call.headers['x-forwarded-user'], 'alice');
  assert.equal(call.headers['x-auth-user'], undefined);
});

test('post without csrf is 403; origin checked only against the public URL', async t => {
  {
    const { app } = await withApp(t);
    const noToken = await fetch(`${app.url}/nowhere`, {
      method: 'POST', headers: { 'X-Forwarded-User': 'alice' }, body: form({}),
    });
    assert.equal(noToken.status, 403);
    assert.match(await noToken.text(), /form expired/i);

    const crossOrigin = await fetch(`${app.url}/nowhere`, {
      method: 'POST',
      headers: { 'X-Forwarded-User': 'alice', Origin: 'https://evil.example' },
      body: form({ _csrf: tokenFor('alice') }),
    });
    assert.equal(crossOrigin.status, 404);
  }
  {
    const { app } = await withApp(t, { env: { UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.company' } });
    const evil = await fetch(`${app.url}/nowhere`, {
      method: 'POST',
      headers: { 'X-Forwarded-User': 'alice', Origin: 'https://evil.example' },
      body: form({ _csrf: tokenFor('alice') }),
    });
    assert.equal(evil.status, 403);
    assert.match(await evil.text(), /Cross-origin request refused/);

    // Behind the SSO console the Host is 127.0.0.1:<port> while the browser
    // sends the public origin: the token decides, Host is never compared.
    const proxied = await fetch(`${app.url}/nowhere`, {
      method: 'POST',
      headers: { 'X-Forwarded-User': 'alice', Origin: 'https://uptight.company' },
      body: form({ _csrf: tokenFor('alice') }),
    });
    assert.equal(proxied.status, 404);

    const header = await fetch(`${app.url}/nowhere`, {
      method: 'POST',
      headers: { 'X-Forwarded-User': 'alice', 'X-CSRF-Token': tokenFor('alice') },
    });
    assert.equal(header.status, 404);

    const otherActor = await fetch(`${app.url}/nowhere`, {
      method: 'POST', headers: { 'X-Forwarded-User': 'bob' }, body: form({ _csrf: tokenFor('alice') }),
    });
    assert.equal(otherActor.status, 403);
  }
});

test('header badge and nav', async t => {
  const { app } = await withApp(t);
  const res = await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-User': 'alice' } });
  const body = await res.text();
  assert.equal(res.status, 404);
  assert.match(body, /<header id="header"/);
  assert.match(body, /Discovered\s*<span class="badge pending">3<\/span>/);
  for (const [href, text] of [['/', 'Dashboard'], ['/checks', 'Checks'], ['/incidents', 'Incidents'], ['/oncall', 'On-call'], ['/status-pages', 'Status Pages'], ['/settings', 'Settings']]) {
    assert.match(body, new RegExp(`href="${href}"[^>]*>\\s*${text}`));
  }
  assert.match(body, /Status Pages/);
  const incidents = body.indexOf('href="/incidents"');
  const oncall = body.indexOf('href="/oncall"');
  const pages = body.indexOf('href="/status-pages"');
  const settings = body.indexOf('href="/settings"');
  assert.ok(incidents >= 0 && pages > incidents && settings > pages, 'Status Pages between Incidents and Settings');
  assert.ok(oncall > incidents && pages > oncall, 'On-call between Incidents and Status Pages');
  assert.match(body, /Page not found/);
  assert.match(body, /<meta name="csrf-token" content="\d+\.[A-Za-z0-9_-]+">/);
  // Asset URLs carry a content version, so an upgrade never pairs old
  // cached JS or CSS with new HTML.
  const m = /<script type="module" src="\/static\/main\.js\?v=([0-9a-f]{12})"><\/script>/.exec(body);
  assert.ok(m, 'versioned script tag');
  assert.equal((body.match(/<script/g) || []).length, 1, 'main.js is the only script');
  assert.ok(body.includes(`href="/static/uptight.css?v=${m[1]}"`));
  assert.ok(body.includes(`href="/static/uptight.dark.css?v=${m[1]}"`));
});

test('api 503 shows unavailable', async t => {
  const { app } = await withApp(t, {
    routes: {
      'GET /api/v1/summary': () => [503, { error: 'not leader' }],
      'GET /api/v1/dashboard': () => [503, { error: 'not leader' }],
    },
  });
  const res = await fetch(`${app.url}/`, { headers: { 'X-Forwarded-User': 'alice' } });
  const body = await res.text();
  assert.equal(res.status, 503);
  assert.ok(body.includes('Uptight API unavailable'));
  assert.ok(body.includes('changing leader'));
  assert.ok(!body.includes('Something went wrong'));
});

test('header shows a UTF-8 SSO name decoded; the API gets the bytes', async t => {
  const { api, app } = await withApp(t);
  const res = await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-User': Buffer.from('josé@example.com', 'utf8').toString('latin1') } });
  const body = await res.text();
  assert.ok(body.includes('<a class="help-text" href="/account" title="Your account">josé@example.com</a>'), 'decoded for display');
  assert.ok(!body.includes('josÃ©'));
  const sent = api.calls.find(c => c.path === '/api/v1/summary');
  assert.equal(Buffer.from(sent.headers['x-forwarded-user'], 'latin1').toString('utf8'), 'josé@example.com');
});

test('a refused API token names UPTIGHT_API_TOKEN; a 409 is not a 500', async t => {
  const { app } = await withApp(t, {
    routes: {
      'GET /api/v1/summary': () => [401, { error: 'unauthorized' }],
      'GET /api/v1/dashboard': () => [401, { error: 'unauthorized' }],
      'GET /api/v1/incidents': () => [409, { error: 'busy' }],
    },
  });
  const res = await fetch(`${app.url}/`, { headers: { 'X-Forwarded-User': 'alice' } });
  const body = await res.text();
  assert.equal(res.status, 502);
  assert.ok(body.includes('UPTIGHT_API_TOKEN'));
  assert.ok(!body.includes('Something went wrong'));

  const conflict = await fetch(`${app.url}/incidents`, { headers: { 'X-Forwarded-User': 'alice' } });
  assert.equal(conflict.status, 409);
  assert.ok((await conflict.text()).includes('busy'));
});

test('polls and downloads that do not show the summary skip it', async t => {
  const { api, app } = await withApp(t);
  const summaries = () => api.calls.filter(c => c.path === '/api/v1/summary').length;
  const { needsSummary } = require('../src/app');
  const req = (method, p, partial) => ({ method, path: p, query: partial ? { partial: '1' } : {} });
  assert.equal(needsSummary(req('GET', '/discovered', true)), false);
  assert.equal(needsSummary(req('GET', '/checks/www/export', false)), false);
  assert.equal(needsSummary(req('GET', '/checks/www/latest-result', false)), false);
  assert.equal(needsSummary(req('GET', '/settings/channels/x/export', false)), false);
  assert.equal(needsSummary(req('POST', '/mutes', false)), false);
  assert.equal(needsSummary(req('GET', '/', true)), true, 'dashboard tiles');
  assert.equal(needsSummary(req('GET', '/incidents', true)), true, 'open count');
  assert.equal(needsSummary(req('GET', '/discovered', false)), true);
  // A check or channel named like an action still shows the summary.
  assert.equal(needsSummary(req('GET', '/checks/latest-result', false)), true);
  assert.equal(needsSummary(req('GET', '/checks/export', false)), true);
  assert.equal(needsSummary(req('GET', '/settings/channels/export', false)), true);
  assert.equal(needsSummary(req('GET', '/checks/a%2Fb/latest-result', false)), false);

  const before = summaries();
  await (await fetch(`${app.url}/discovered?partial=1`, { headers: { 'X-Forwarded-User': 'alice' } })).text();
  assert.equal(summaries(), before);
  await (await fetch(`${app.url}/nowhere`, { headers: { 'X-Forwarded-User': 'alice' } })).text();
  assert.equal(summaries(), before + 1);
  await (await fetch(`${app.url}/checks/latest-result`, { headers: { 'X-Forwarded-User': 'alice' } })).text();
  assert.equal(summaries(), before + 2, 'the detail page of a check named latest-result requests the summary');
});

test('flash is fixed text, subject escaped', async t => {
  const { app } = await withApp(t);
  const res = await fetch(`${app.url}/nowhere?flash=acked&subject=${encodeURIComponent('<script>x</script>')}`);
  const body = await res.text();
  assert.match(body, /alert success/);
  assert.ok(body.includes('Incident acknowledged'));
  assert.ok(body.includes('&lt;script&gt;x&lt;/script&gt;'));
  assert.ok(!body.includes('<script>x'));

  const bogus = await (await fetch(`${app.url}/nowhere?flash=bogus&subject=hi`)).text();
  assert.ok(!bogus.includes('alert-box'));
});

test('api down still renders the layout', async t => {
  const app = await startApp(await closedPort());
  t.after(() => app.close());
  const res = await fetch(`${app.url}/nowhere`);
  const body = await res.text();
  assert.equal(res.status, 404);
  assert.match(body, /<header id="header"/);
  assert.doesNotMatch(body, /class="badge (?:actionable|pending)"/);
  const errors = app.logLines.map(l => JSON.parse(l)).filter(l => l.level === 'ERROR');
  assert.equal(errors.length, 1);
  assert.match(errors[0].msg, /summary/);
});

test('logger never writes query strings or headers', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-web-log-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const logFile = path.join(dir, 'web.log');
  const api = await startFakeApi(summaryRoutes());
  t.after(() => api.close());
  const app = await startApp(api.url, { UPTIGHT_WEB_LOG_FILE: logFile });
  try {
    const res = await fetch(`${app.url}/nowhere?q=s3cr3t`, {
      headers: { Authorization: 'Bearer zz', 'X-Forwarded-User': 'alice' },
    });
    await res.text();
  } finally {
    await app.close();
  }
  const request = app.logLines.map(l => JSON.parse(l)).find(l => l.path === '/nowhere');
  assert.ok(request, 'request line written');
  assert.equal(request.level, 'INFO');
  assert.equal(request.method, 'GET');
  assert.equal(request.status, 404);
  assert.equal(request.user, 'alice');
  assert.equal(typeof request.ms, 'number');
  assert.ok(app.logLines.some(l => l.includes('"path":"/nowhere"')));
  for (const line of app.logLines) {
    assert.ok(!line.includes('s3cr3t'), line);
    assert.ok(!line.includes('zz'), line);
  }
  const fileLines = fs.readFileSync(logFile, 'utf8').split('\n').filter(Boolean);
  assert.deepEqual(fileLines, app.logLines);
});

test('logger reports an unopenable file once and keeps logging', () => {
  const { createLogger } = require('../src/logger');
  const lines = [];
  const logger = createLogger({ stdout: { write: s => lines.push(s) }, file: path.join(os.tmpdir(), 'no-such-dir-uptight', 'x.log') });
  logger.info('hello', { a: 1 });
  logger.close();
  assert.equal(lines.length, 2);
  const [err, info] = lines.map(l => JSON.parse(l));
  assert.equal(err.level, 'ERROR');
  assert.deepEqual(Object.keys(info), ['time', 'level', 'msg', 'a']);
  assert.equal(info.level, 'INFO');
  assert.equal(info.msg, 'hello');
  assert.ok(lines.every(l => l.endsWith('}\n')));
});

test('view helpers escape', () => {
  const view = require('../src/view');
  const { safeReturn, flashURL, readFlash } = require('../src/flash');
  const { apiPath, ApiError } = require('../src/api');

  assert.equal(view.historyBar('ow-d'), '<span class="hist"><i></i><i class="w"></i><i class="u"></i><i class="d"></i></span>');
  assert.equal(view.historyBar('o', true), '<span class="hist wide"><i></i></span>');
  assert.equal(view.checkHref('web1:pm2:a/b'), '/checks/web1%3Apm2%3Aa%2Fb');
  assert.ok(!view.statusBadge('<x>').includes('<x>'));
  assert.equal(view.statusBadge('down'), '<span class="badge negative">Down</span>');
  assert.equal(view.statusBadge('degraded'), '<span class="badge actionable">Degraded</span>');
  assert.equal(view.esc('"\'<>&'), '&#34;&#39;&lt;&gt;&amp;');
  assert.equal(view.esc(null), '');

  const badges = view.stateBadges({ muted: true, held: true });
  assert.ok(badges.includes('badge designation">muted'));
  assert.ok(badges.includes('badge designation">held'));
  assert.ok(!badges.includes('acked'));
  assert.equal(view.stateBadges({}), '');
  assert.equal(view.stateBadges({ intermittent: true, muted: true }),
    ' <span class="badge actionable">INTERMITTENT</span> <span class="badge designation">muted</span>');
  assert.equal(view.stateBadges({ kind: 'intermittent' }), ' <span class="badge actionable">INTERMITTENT</span>');
  assert.equal(view.stateBadges({ intermittent: 'true', kind: 'status' }), '');

  const now = Date.parse('2026-11-09T12:00:00Z');
  assert.equal(view.ago('2026-11-09T11:59:56Z', now), '4s ago');
  assert.equal(view.ago('2026-11-09T11:49:00Z', now), '11 min ago');
  assert.equal(view.ago('2026-11-09T09:00:00Z', now), '3 h ago');
  assert.equal(view.ago('2026-11-06T12:00:00Z', now), '3 days ago');
  assert.equal(view.ago(null, now), 'never');
  assert.equal(view.duration(45000), '45s');
  assert.equal(view.duration(12 * 60000), '12m');
  assert.equal(view.duration(65 * 60000), '1h 5m');
  assert.equal(view.duration(28 * 3600000), '1d 4h');
  assert.equal(view.shortRev('0123456789abcdef'), '0123456');
  assert.equal(view.qs({ a: '1', b: '', c: undefined, tag: ['x:y', 'z'] }), 'a=1&tag=x%3Ay&tag=z');

  for (const bad of ['//evil', '/\\evil', '/a\nb', 'http://x', '', undefined, ['/a']]) {
    assert.equal(safeReturn(bad), '/', String(bad));
  }
  assert.equal(safeReturn('/checks/a?b=1'), '/checks/a?b=1');
  assert.equal(flashURL('/checks', 'saved', 'a b'), '/checks?flash=saved&subject=a%20b');
  assert.equal(flashURL('/incidents?state=muted', 'unmuted', 7), '/incidents?state=muted&flash=unmuted&subject=7');
  assert.equal(flashURL('/', 'reloaded'), '/?flash=reloaded');
  assert.equal(flashURL('/', 'error', 'x'.repeat(300)), `/?flash=error&subject=${'x'.repeat(200)}`);
  assert.deepEqual(readFlash({ flash: 'acked' }), { level: 'success', text: 'Incident acknowledged' });
  assert.equal(readFlash({ flash: 'bogus' }), null);
  assert.equal(readFlash({ flash: 'toString' }), null);
  assert.equal(readFlash({}), null);

  for (const seg of ['..', '.', '']) {
    assert.throws(() => apiPath('checks', seg), err => err instanceof ApiError && err.status === 404);
  }
  assert.equal(apiPath('checks', 'web1:pm2'), '/api/v1/checks/web1%3Apm2');
});

test('selfURL drops transport params', () => {
  const view = require('../src/view');
  const req = {
    path: '/incidents',
    query: { state: 'open', partial: '1', flash: 'acked', subject: 'x', before_id: '9' },
  };
  assert.equal(view.selfURL(req), '/incidents?state=open&before_id=9');
  assert.equal(view.selfURL(req, ['before_id']), '/incidents?state=open');
  assert.equal(view.selfURL({ path: '/', query: { partial: '1' } }), '/');
  assert.equal(view.selfURL({ path: '/a"b', query: { q: `it's <x>` } }), '/a%22b?q=it%27s%20%3Cx%3E');
});

test('api client maps statuses and failures', async t => {
  const { createApi, ApiError } = require('../src/api');
  const api = await startFakeApi({
    'GET /api/v1/things': () => [200, { ok: true }],
    'POST /api/v1/things': (req, body) => [201, { got: body }],
    'GET /api/v1/conflict': () => [409, { error: 'incident resolved' }],
    'GET /api/v1/export': () => [200, 'checks: []\n', { 'Content-Type': 'application/yaml' }],
  });
  t.after(() => api.close());
  const client = createApi({ baseURL: api.url, token: 'tk' });

  const got = await client.request('GET', '/api/v1/things', { actor: 'alice', query: { a: '1', b: '', tag: ['x', 'y'] } });
  assert.equal(got.status, 200);
  assert.deepEqual(got.data, { ok: true });
  assert.equal(api.calls[0].query.toString(), 'a=1&tag=x&tag=y');
  assert.equal(api.calls[0].headers.accept, 'application/json');

  const created = await client.request('POST', '/api/v1/things', { actor: 'alice', json: { n: 1 }, expect: [201] });
  assert.deepEqual(created.data, { got: { n: 1 } });

  await assert.rejects(client.request('GET', '/api/v1/conflict', { actor: 'alice' }),
    err => err instanceof ApiError && err.status === 409 && err.data.error === 'incident resolved');

  const yaml = await client.request('GET', '/api/v1/export', { actor: 'alice', accept: 'application/yaml' });
  assert.equal(yaml.text, 'checks: []\n');
  assert.equal(api.calls.at(-1).headers.accept, 'application/yaml');

  await client.request('GET', '/api/v1/things');
  assert.equal(api.calls.at(-1).headers['x-forwarded-user'], 'web', 'a request with no actor is sent as web');

  const down = createApi({ baseURL: await closedPort(), token: 'tk' });
  await assert.rejects(down.request('GET', '/api/v1/things', { actor: 'alice' }),
    err => err instanceof ApiError && err.status === 502 && err.data.error === 'Uptight API unavailable');

  const slow = createApi({ baseURL: api.url, token: 'tk', timeoutMs: 1, fetchImpl: (url, opts) => new Promise((_, reject) => {
    opts.signal.addEventListener('abort', () => reject(opts.signal.reason));
  }) });
  await assert.rejects(slow.request('GET', '/api/v1/things', { actor: 'alice' }),
    err => err instanceof ApiError && err.status === 502);
});

test('healthz', async t => {
  const { api, app } = await withApp(t);
  const res = await fetch(`${app.url}/healthz`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /^text\/plain/);
  assert.equal(await res.text(), 'ok');
  assert.equal(api.calls.length, 0);
});

test('a 400 error renders the Bad request page without a stack', async t => {
  const { app } = await withApp(t);
  // body-parser rejects malformed JSON with status 400, as Express 5 does for
  // a malformed escape in a route param.
  const res = await fetch(`${app.url}/nowhere`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{',
  });
  const body = await res.text();
  assert.equal(res.status, 400);
  assert.match(body, /Bad request/);
  assert.match(body, /<header id="header"/);
  assert.doesNotMatch(body, /SyntaxError|at .*\.js:\d+/);
  const errors = app.logLines.map(l => JSON.parse(l)).filter(l => l.level === 'ERROR');
  assert.equal(errors.length, 1);
  assert.equal(errors[0].status, 400);
});

test('security headers', async t => {
  const { app } = await withApp(t);
  const responses = [
    await fetch(`${app.url}/nowhere`),
    await fetch(`${app.url}/nowhere`, { method: 'POST', body: form({}) }),
    await fetch(`${app.url}/static/main.js`),
  ];
  assert.equal(responses[1].status, 403);
  for (const res of responses) {
    await res.arrayBuffer();
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp.includes("frame-ancestors 'self'"), csp);
    assert.ok(csp.includes("script-src 'self'"), csp);
    assert.equal(res.headers.get('x-frame-options'), 'SAMEORIGIN');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('referrer-policy'), 'same-origin');
  }
});

test('server.js exits 78 (EX_CONFIG) on a config error', () => {
  const { spawnSync } = require('node:child_process');
  const r = spawnSync(process.execPath, [path.join(WEB, 'server.js')], {
    env: { PATH: process.env.PATH, UPTIGHT_API_URL: 'http://127.0.0.1:9', UPTIGHT_WEB_AUTH: 'header' },
    encoding: 'utf8',
    timeout: 10000,
  });
  assert.equal(r.status, 78, r.stderr);
  assert.match(r.stderr, /^uptight-web: config error: UPTIGHT_WEB_TOKEN \(or the older UPTIGHT_API_TOKEN\) is required when UPTIGHT_WEB_AUTH is header; set it in \/etc\/uptight\/web\.env/);
  assert.equal(r.stderr.trim().split('\n').length, 1);
});

test('server.js opens the status listener', () => {
  const text = fs.readFileSync(path.join(WEB, 'server.js'), 'utf8');
  assert.match(text, /createStatusApp\(/);
  assert.match(text, /statusServer\.on\('error'/);
  assert.match(text, /statusServer\.close\(/);
  assert.match(text, /statusServer\.closeIdleConnections\(\)/);
});

test('no Security page in the open source build', async t => {
  // In a Pro build (src/routes/pro.js present) the page exists; its own tests cover it.
  if (require('../src/routes').includes('security')) return t.skip('Pro build');
  const { app } = await withApp(t, { routes: summaryRoutes({ ...SUMMARY, vulnerabilities: { enabled: false } }) });
  const headers = { 'X-Forwarded-User': 'alice' };
  const page = await fetch(`${app.url}/security`, { headers });
  await page.text();
  assert.equal(page.status, 404);
  const other = await fetch(`${app.url}/nowhere`, { headers });
  assert.ok(!(await other.text()).includes('href="/security"'), 'no Security nav item');
});
