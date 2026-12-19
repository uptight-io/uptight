'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const { startFakeApi, startApp, tokenFor } = require('./helpers');
const { fmtTime } = require('../src/view');

const NOW = Date.now();
const MIN_AGO = new Date(NOW - 12 * 60000).toISOString();
const HOUR_AGO = new Date(NOW - 3600 * 1000 - 5000).toISOString();

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

function checkRow(o = {}) {
  return {
    name: 'portal', type: 'http', env: 'prod', severity: 'critical', status: 'down', since: MIN_AGO,
    message: 'HTTP 500', open_incident_id: null, id: 1, owner: 'git', source: 'config', agent_id: '', host: '',
    file: 'checks/portal.yaml', tags: {}, services: [], interval_ms: 60000, last_result_at: MIN_AGO,
    acked: false, held: false, muted: false, ...o,
  };
}

function detail(o = {}) {
  const check = checkRow(o.check);
  return {
    retired_at: null,
    definition_yaml: `name: ${check.name}\ntype: http\nurl: https://portal.example.com/\n`,
    ownership: { owner: 'git', file: 'checks/portal.yaml', revision: 'a81cbed0123', editable: false, version: 0 },
    settings: { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 },
    routing: { rules: ['prod-critical'], channels: ['email-ops'], remind_every_ms: 3600000 },
    services: [],
    open_incident_id: check.open_incident_id,
    mutes: [],
    stats_24h: { up_pct: 99.2, avg_ms: 410, total: 1440 },
    ...o,
    check,
  };
}

function result(o = {}) {
  return { time: MIN_AGO, status: 'up', latency_ms: 120, message: 'ok', steps: [], certs: [], ...o };
}

function step(o = {}) {
  return { index: 1, name: '', method: 'GET', url: 'https://portal.example.com/', http_status: 200, status: 'up', latency_ms: 40, message: 'ok', ...o };
}

function utcDayStart(ms) {
  const d = new Date(ms);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
}

// checkApi returns fake API routes for the check whose API path segment is
// seg, answering from state s (mutable by the test).
function checkApi(seg, s) {
  const base = `/api/v1/checks/${seg}`;
  return {
    [`GET ${base}`]: () => (s.detail ? [200, s.detail] : [404, { error: 'check not found' }]),
    [`GET ${base}/results`]: req => {
      const q = new URL(req.url, 'http://x').searchParams;
      if (q.get('limit') === '1') return [200, { items: s.latest ? [s.latest] : [], next_cursor: null }];
      return [200, { items: s.results, next_cursor: s.nextCursor }];
    },
    [`GET ${base}/history`]: req => {
      const range = new URL(req.url, 'http://x').searchParams.get('range');
      return [200, { range, step: '1h', buckets: s.buckets }];
    },
    [`GET ${base}/incidents`]: () => [200, { items: s.incidents, next_cursor: null }],
  };
}

async function withApp(t, state = {}, extra = {}) {
  const s = {
    detail: detail(), latest: null, results: [], nextCursor: null, buckets: [], incidents: [],
    notices: [], list: [], total: 0, ...state,
  };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/checks': () => [200, s.list, { 'X-Total-Count': String(s.total) }],
    'GET /api/v1/config/notices': () => [200, { items: s.notices, next_cursor: null }],
    ...checkApi('portal', s),
    ...checkApi('ui-a', s),
    ...checkApi('web1%3Apm2%3Aworker', s),
    ...extra,
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app, state: s };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' }, redirect: 'manual' });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

async function post(app, path, fields, headers = {}) {
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': 'alice', ...headers },
    body: new URLSearchParams({ _csrf: tokenFor('alice'), ...fields }),
  });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

async function postPartial(app, path, token = tokenFor('alice')) {
  const headers = { 'X-Forwarded-User': 'alice' };
  if (token) headers['X-CSRF-Token'] = token;
  const res = await fetch(`${app.url}${path}`, { method: 'POST', redirect: 'manual', headers });
  return { status: res.status, body: await res.text() };
}

// raw sends a request whose path reaches the app unchanged (fetch would
// collapse dot segments).
function raw(app, method, path, headers = {}) {
  const { port } = new URL(app.url);
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path, headers: { 'X-Forwarded-User': 'alice', ...headers } }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    req.end();
  });
}

// closeOf returns the index just after the </div> that closes the <div>
// starting at from.
function closeOf(body, from) {
  const re = /<div[\s>]|<\/div>/g;
  re.lastIndex = from;
  let depth = 0;
  for (let m = re.exec(body); m; m = re.exec(body)) {
    depth += m[0] === '</div>' ? -1 : 1;
    if (depth === 0) return re.lastIndex;
  }
  return -1;
}

// section returns the HTML of the <div id="<id>"> element.
function section(body, id) {
  const start = body.indexOf(`<div id="${id}"`);
  assert.ok(start >= 0, `#${id} present`);
  const end = closeOf(body, start);
  assert.ok(end > start, `#${id} closes`);
  return body.slice(start, end);
}

function tabLink(body, id) {
  const m = new RegExp(`<a href="#${id}"[^>]*>`).exec(body);
  assert.ok(m, `tab link #${id}`);
  return m[0];
}

function textarea(body) {
  const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
  assert.ok(m, 'spec textarea present');
  return m[1];
}

function lastCall(api, method, path) {
  return api.calls.filter(c => c.method === method && c.path === path).at(-1);
}

test('check detail encodes agent names and 404s on slash', async t => {
  const { api, app } = await withApp(t, {
    detail: detail({ check: { name: 'web1:pm2:worker', type: 'pm2', owner: 'agent', agent_id: 'a1', host: 'web1' }, definition_yaml: '', ownership: { owner: 'agent', file: '', revision: '', editable: false, version: 0 } }),
  });
  const res = await get(app, '/checks/web1%3Apm2%3Aworker');
  assert.equal(res.status, 200);
  assert.ok(api.calls.some(c => c.path === '/api/v1/checks/web1%3Apm2%3Aworker'));
  assert.ok(res.body.includes('web1:pm2:worker'));

  const rawColon = await get(app, '/checks/web1:pm2:worker');
  assert.equal(rawColon.status, 200);
  assert.equal(api.calls.filter(c => c.path === '/api/v1/checks/web1%3Apm2%3Aworker').length, 2);

  const slash = await get(app, '/checks/a%2Fb');
  assert.ok(api.calls.some(c => c.path === '/api/v1/checks/a%2Fb'));
  assert.equal(slash.status, 404);
  assert.match(slash.body, /Check not found/);

  const bad = await get(app, '/checks/%E0%A4%A');
  assert.equal(bad.status, 400);
  assert.match(bad.body, /Bad request/);
  assert.doesNotMatch(bad.body, /at .*\.js:\d+/);

  api.calls.length = 0;
  const dots = await raw(app, 'GET', '/checks/%2E%2E');
  assert.equal(dots.status, 404);
  assert.ok(!api.calls.some(c => c.path.startsWith('/api/v1/checks')), JSON.stringify(api.calls.map(c => c.path)));

  api.calls.length = 0;
  const dotsTest = await raw(app, 'POST', '/checks/%2E%2E/test', { 'X-CSRF-Token': tokenFor('alice') });
  assert.equal(dotsTest.status, 404);
  assert.equal(api.calls.length, 0);
});

test('git check is read-only', async t => {
  const { app } = await withApp(t);
  const { status, body } = await get(app, '/checks/portal');
  assert.equal(status, 200);
  assert.ok(body.includes('Managed in git · checks/portal.yaml · rev a81cbed'), body);
  assert.ok(!body.includes('/edit"'));
  assert.ok(!body.includes('/delete"'));
  assert.ok(!body.includes('/export"'));
});

test('check page keeps the nav badges (its history line does not shadow the header summary)', async t => {
  const summary = { ...SUMMARY, waiting: 2, vulnerabilities: { enabled: true, pending: false, actionable: 3 } };
  const { app } = await withApp(t, {}, { 'GET /api/v1/summary': () => [200, summary] });
  const { status, body } = await get(app, '/checks/portal');
  assert.equal(status, 200);
  // The Security page is part of the Pro edition.
  if (require('../src/routes').includes('security')) {
    assert.ok(body.includes('<a href="/security">Security <span class="badge danger">3</span></a>'), body);
  }
  assert.ok(body.includes('<a href="/discovered">Discovered <span class="badge pending">2</span></a>'), body);
  assert.ok(/<p data-history-summary>[^<]+ · last 24h<\/p>/.test(body), body);
});

test('ui check shows edit, export, delete', async t => {
  const { app } = await withApp(t, {
    detail: detail({
      check: { name: 'ui-a', owner: 'ui', file: 'ui' },
      ownership: { owner: 'ui', file: 'ui', revision: '', editable: true, version: 3, updated_by: 'alice', updated_at: HOUR_AGO },
    }),
  });
  const { status, body } = await get(app, '/checks/ui-a');
  assert.equal(status, 200);
  assert.ok(body.includes('UI-owned · version 3 · updated by alice 1 h ago'), body);
  assert.ok(body.includes('href="/checks/ui-a/edit"'));
  assert.ok(body.includes('href="/checks/ui-a/export"'));
  assert.match(body, /<form[^>]*action="\/checks\/ui-a\/delete"[^>]*data-confirm="/);
});

test('a retired check offers no dead actions', async t => {
  const { app } = await withApp(t, {
    detail: detail({
      retired_at: HOUR_AGO,
      definition_yaml: '',
      check: { name: 'ui-a', owner: 'ui', file: 'ui', open_incident_id: null },
      ownership: { owner: 'ui', file: '', revision: '', editable: false, version: 0, updated_by: '' },
      settings: {},
      routing: { rules: [], channels: [], remind_every_ms: 0 },
    }),
  });
  const { status, body } = await get(app, '/checks/ui-a');
  assert.equal(status, 200);
  assert.ok(body.includes('Retired 1 h ago'));
  for (const dead of ['href="/checks/ui-a/edit"', 'href="/checks/ui-a/export"', 'action="/checks/ui-a/delete"',
    'data-fetch-partial="/checks/ui-a/test"', 'data-fill-kind="check"', 'UI-owned · version 0', 'no definition here', 'Interval:']) {
    assert.ok(!body.includes(dead), dead);
  }
  assert.ok(body.includes('This check was deleted or retired; its history is kept.'));
});

test('history buckets fill every range', async t => {
  const view = require('../src/view');
  const now = NOW;
  const twoDaysAgo = new Date(utcDayStart(now) - 2 * 86400000).toISOString();
  const month = view.bucketsHistory([{ t: twoDaysAgo, total: 1, up: 0, warning: 0, down: 1 }], '30d', now);
  assert.equal(month.length, 30);
  assert.equal(month[27], 'd');
  assert.equal(month.replace(/-/g, '').length, 1);
  assert.equal(view.bucketsHistory([], '7d', now), '-'.repeat(168));
  assert.equal(view.bucketsHistory([], '24h', now).length, 24);
  assert.equal(view.bucketsHistory([], '90d', now).length, 90);

  const hourStart = Math.floor(now / 3600000) * 3600000;
  const day = view.bucketsHistory([
    { t: new Date(hourStart).toISOString(), total: 2, up: 1, warning: 1, down: 0 },
    { t: new Date(hourStart - 3600000).toISOString(), total: 1, up: 1, warning: 0, down: 0 },
    { t: new Date(hourStart - 23 * 3600000).toISOString(), total: 0, up: 0, warning: 0, down: 0 },
  ], '24h', now);
  assert.equal(day, `${'-'.repeat(22)}ow`);

  const today = new Date(utcDayStart(now)).toISOString();
  const yesterday = new Date(utcDayStart(now) - 86400000).toISOString();
  const { api, app } = await withApp(t, {
    buckets: [
      { t: yesterday, total: 40, up: 40, warning: 0, down: 0, avg_ms: 200, min_ms: 100, max_ms: 300 },
      { t: today, total: 60, up: 50, warning: 0, down: 10, avg_ms: 100, min_ms: 50, max_ms: 900 },
    ],
  });
  const { status, body } = await get(app, '/checks/portal?range=30d');
  assert.equal(status, 200);
  const call = lastCall(api, 'GET', '/api/v1/checks/portal/history');
  assert.equal(call.query.get('range'), '30d');
  assert.ok(body.includes('<svg class="uptight-hbar"'));
  assert.ok(tabLink(body, 'tab-history').includes('class="active"'));
  assert.ok(!tabLink(body, 'tab-latest').includes('class="active"'));
  const hist = section(body, 'tab-history');
  assert.ok(hist.includes('90.0% up'), hist);
  assert.ok(hist.includes('avg 140 ms'), hist);
  assert.ok(hist.includes('last 30d'), hist);
  assert.ok(hist.match(/<rect class="uptight-hbar-[a-z]"/g).at(-1).includes('uptight-hbar-d'), 'today is down');

  const plain = await get(app, '/checks/portal');
  assert.equal(lastCall(api, 'GET', '/api/v1/checks/portal/history').query.get('range'), '24h');
  assert.ok(tabLink(plain.body, 'tab-latest').includes('class="active"'));

  const older = await get(app, '/checks/portal?before=2026-11-09T10:00:00Z');
  assert.ok(tabLink(older.body, 'tab-results').includes('class="active"'));
  assert.ok(!tabLink(older.body, 'tab-latest').includes('class="active"'));
  const pages = api.calls.filter(c => c.path === '/api/v1/checks/portal/results' && c.query.get('limit') === '20');
  assert.equal(pages.at(-1).query.get('before'), '2026-11-09T10:00:00Z');
});

test('history with no data says so', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/checks/portal?range=90d');
  const hist = section(body, 'tab-history');
  assert.ok(hist.includes('No data'), hist);
  assert.ok(hist.includes('last 90d'), hist);
});

test('older link encodes the cursor', async t => {
  const { app } = await withApp(t, {
    results: [result({ time: '2026-11-06T11:00:02.5Z' })],
    nextCursor: '2026-11-06T12:00:02.5+01:00',
  });
  const { body } = await get(app, '/checks/portal');
  const m = /<a href="([^"]*)"[^>]*>Older/.exec(body);
  assert.ok(m, 'older link');
  assert.ok(m[1].includes('before=2026-11-06T12%3A00%3A02.5%2B01%3A00'), m[1]);
});

test('check detail escapes message, steps, results, incidents and definition', async t => {
  const { app } = await withApp(t, {
    detail: detail({
      check: { message: '<img src=x onerror=1>' },
      definition_yaml: "name: portal\nheaders:\n  X: '<script>d</script>'\n",
    }),
    results: [
      result({ status: 'down', message: 'down', steps: [step({ status: 'down', message: '<b>m' })] }),
      result({ message: '<b>r' }),
    ],
    incidents: [{ id: 9, check: 'portal', level: 'down', opened_at: MIN_AGO, resolved_at: null, duration_ms: 60000, message: '<b>i', acked_at: null, acked_by: '', held: false, muted: false }],
  });
  const { status, body } = await get(app, '/checks/portal');
  assert.equal(status, 200);
  for (const s of ['&lt;img src=x', '&lt;script&gt;d&lt;/script&gt;', '&lt;b&gt;m', '&lt;b&gt;r', '&lt;b&gt;i']) {
    assert.ok(body.includes(s), s);
  }
  for (const s of ['<img src=x', '<script>d', '<b>m', '<b>r', '<b>i']) {
    assert.ok(!body.includes(s), s);
  }
  assert.ok(section(body, 'tab-latest').includes('&lt;b&gt;m'), 'the latest run shows the failing step');
  assert.ok(section(body, 'tab-incidents').includes('href="/incidents/9"'));
});

test('latest run says all steps passed when up', async t => {
  const { app } = await withApp(t, { results: [result({ status: 'up', steps: [step()] })] });
  const { body } = await get(app, '/checks/portal');
  assert.ok(section(body, 'tab-latest').includes('All steps passed'));
});

test('failing step body is shown escaped', async t => {
  const steps = [{ index: 1, status: 'down', http_status: 500, body: '<b>x' }];
  const { app } = await withApp(t, { results: [result({ status: 'down', message: 'HTTP 500', steps })] }, {
    'POST /api/v1/checks/portal/test': () => [200, { status: 'down', message: 'HTTP 500', latency_ms: 40, at: MIN_AGO, steps, certs: [] }],
  });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('Response body of the failing step (first 4 KB, secrets redacted):'));
  assert.match(body, /<pre class="body">&lt;b&gt;x<\/pre>/);
  assert.ok(!body.includes('<b>x'));

  const partial = await postPartial(app, '/checks/portal/test');
  assert.equal(partial.status, 200);
  assert.match(partial.body, /<pre class="body">&lt;b&gt;x<\/pre>/);
  assert.ok(!partial.body.includes('<b>x'));
});

test('recent results expose steps', async t => {
  const { app } = await withApp(t, {
    results: [
      result({ status: 'up' }),
      result({ status: 'down', message: 'flow failed', steps: [step({ name: 'login-step' }), step({ index: 2, name: 'orders-step', status: 'down', http_status: 500 })] }),
    ],
  });
  const { body } = await get(app, '/checks/portal');
  const recent = section(body, 'tab-results');
  assert.match(recent, /data-collapse="[^"]+"/);
  const key = /data-collapse="([^"]+)"/.exec(recent)[1];
  assert.ok(recent.includes(`class="${key}"`), 'the steps row carries the collapse class');
  assert.ok(recent.includes('login-step'));
  assert.ok(recent.includes('orders-step'));
  assert.equal((recent.match(/data-collapse=/g) || []).length, 1, 'only results with steps get a toggle');
});

test('ack button hidden when acked', async t => {
  const { app, state } = await withApp(t, { detail: detail({ check: { open_incident_id: 482, acked: true } }) });
  const acked = (await get(app, '/checks/portal')).body;
  assert.ok(!acked.includes('action="/incidents/482/ack"'));

  state.detail = detail({ check: { open_incident_id: 482, acked: false } });
  const open = (await get(app, '/checks/portal')).body;
  const m = /<form[^>]*action="\/incidents\/482\/ack"[^>]*>([\s\S]*?)<\/form>/.exec(open);
  assert.ok(m, 'ack form');
  assert.ok(m[1].includes('name="return_to" value="/checks/portal"'), m[1]);
  assert.match(m[1], /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/);
});

test('check detail shows mutes and incident', async t => {
  const ends = new Date(NOW + 3600000).toISOString();
  const { app } = await withApp(t, {
    detail: detail({
      check: { open_incident_id: 482, muted: true },
      mutes: [
        { id: 5, kind: 'check', target: 'portal', target_display: 'portal', tags: {}, reason: '<script>r</script>', starts_at: MIN_AGO, ends_at: ends, created_by: 'alice', ended_at: null, ended_by: '', active: true },
        { id: 6, kind: 'check', target: 'portal', target_display: 'portal', tags: {}, reason: 'old', starts_at: MIN_AGO, ends_at: MIN_AGO, created_by: 'bob', ended_at: MIN_AGO, ended_by: 'bob', active: false },
      ],
    }),
  });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('href="/incidents/482"'));
  assert.ok(body.includes('Incident #482'));
  const end = /<form[^>]*action="\/mutes\/5\/end"[^>]*>([\s\S]*?)<\/form>/.exec(body);
  assert.ok(end, 'end mute form');
  assert.ok(end[1].includes('name="return_to" value="/checks/portal"'));
  assert.ok(!body.includes('action="/mutes/6/end"'), 'inactive mutes are not shown');
  assert.ok(body.includes('Muted by alice until'));
  assert.ok(body.includes('badge designation">muted'));
  assert.ok(body.includes('&lt;script&gt;r'));
  assert.ok(!body.includes('<script>r'));

  const trigger = /<button[^>]*data-open-panel="mute-panel"[^>]*>/.exec(body);
  assert.ok(trigger, 'mute trigger');
  assert.ok(trigger[0].includes('data-fill-kind="check"'), trigger[0]);
  assert.ok(trigger[0].includes('data-fill-target="portal"'), trigger[0]);
  assert.ok(trigger[0].includes('data-fill-label="portal"'), trigger[0]);
  assert.equal((body.match(/id="mute-panel"/g) || []).length, 1);
  assert.ok(body.includes('name="return_to" value="/checks/portal"'));
});

test('mute trigger escapes the check name', async t => {
  const { app } = await withApp(t, {}, checkApi('x%22%3E%3Cscript%3E', { detail: detail({ check: { name: 'x"><script>' } }), results: [], buckets: [], incidents: [] }));
  const { status, body } = await get(app, '/checks/x%22%3E%3Cscript%3E');
  assert.equal(status, 200);
  const trigger = /<button[^>]*data-open-panel="mute-panel"[^>]*>/.exec(body)[0];
  assert.ok(trigger.includes('data-fill-target="x&#34;&gt;&lt;script&gt;"'), trigger);
  assert.ok(!body.includes('<script>"'));
  assert.ok(!body.includes('x"><script>'));
});

test('test now returns escaped partial', async t => {
  const { api, app } = await withApp(t, {}, {
    'POST /api/v1/checks/portal/test': () => [200, {
      status: 'down', message: 'flow failed', latency_ms: 812, at: MIN_AGO,
      steps: [step({ status: 'down', message: '<img src=x onerror=1>' })],
      certs: [{ host: 'portal.example.com', not_after: '2027-01-01T00:00:00Z', days_left: 53 }],
    }],
  });
  const res = await postPartial(app, '/checks/portal/test');
  assert.equal(res.status, 200);
  assert.ok(lastCall(api, 'POST', '/api/v1/checks/portal/test'), 'the fake got the test');
  assert.equal(lastCall(api, 'POST', '/api/v1/checks/portal/test').headers['x-forwarded-user'], 'alice');
  assert.ok(res.body.includes('&lt;img src=x onerror=1&gt;'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(res.body.includes('badge negative'));
  assert.ok(res.body.includes('812 ms'));
  assert.ok(res.body.includes('portal.example.com'));
  assert.ok(!res.body.includes('<html'));

  const before = api.calls.length;
  const forbidden = await postPartial(app, '/checks/portal/test', null);
  assert.equal(forbidden.status, 403);
  assert.equal(api.calls.length, before);
});

test('test now of an agent check shows the refusal', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/checks/web1%3Apm2%3Aworker/test': () => [409, { error: 'agent checks run on their agent, not on central: each result appears on the check page as it arrives' }],
  });
  const res = await postPartial(app, '/checks/web1%3Apm2%3Aworker/test');
  assert.equal(res.status, 409);
  assert.ok(res.body.includes('warning'));
  assert.ok(res.body.includes('agent checks run on their agent, not on central: each result appears on the check page as it arrives'));
  assert.ok(!res.body.includes('<html'));
});

// The time of a Run now click, as central's queued_at.
const Q = new Date(NOW - 2000).toISOString();
const AGENT_SEG = 'web1%3Apm2%3Aworker';

function agentDetail(o = {}) {
  return detail({
    settings: { interval_ms: 30000, timeout_ms: 10000 },
    definition_yaml: '',
    ownership: { owner: 'agent', file: '', revision: '', editable: false, version: 0 },
    check: { name: 'web1:pm2:worker', type: 'pm2', owner: 'agent', agent_id: 'a1', host: 'web1', ...o },
  });
}

function queued(o = {}) {
  return [202, { queued: true, host: 'web1', agent_id: 'a1', expected_within_ms: 40000, queued_at: Q, run_now_since: '0.3.8', ...o }];
}

test('agent checks offer Run now; heartbeat and internal keep their help text', async t => {
  for (const type of ['pm2', 'java', 'node', 'systemd', 'disk', 'cpu', 'memory', 'io', 'agent-tcp', 'agent-http']) {
    const { app } = await withApp(t, { detail: agentDetail({ type, host: '<b>web1</b>' }) });
    const res = await get(app, `/checks/${AGENT_SEG}`);
    assert.equal(res.status, 200, type);
    assert.ok(res.body.includes(`data-fetch-partial="/checks/${AGENT_SEG}/test?type=${type}"`), type);
    assert.ok(res.body.includes('>Run now on &lt;b&gt;web1&lt;/b&gt;</button>'), type);
    assert.ok(!res.body.includes('>Test now<'), type);
    assert.ok(!res.body.includes('<b>web1'), `${type}: host is escaped`);
  }

  const hb = await withApp(t, { detail: agentDetail({ name: 'web1:agent', type: 'agent' }) });
  const r1 = await get(hb.app, `/checks/${AGENT_SEG}`);
  assert.equal(r1.status, 200);
  assert.ok(!r1.body.includes('Run now'));
  assert.ok(r1.body.includes('Runs on the agent on web1 every 30s'));

  const internal = await withApp(t, { detail: detail({ check: { type: 'internal' } }) });
  const r2 = await get(internal.app, '/checks/portal');
  assert.equal(r2.status, 200);
  assert.ok(!r2.body.includes('Run now'));
  assert.ok(!r2.body.includes('>Test now<'));
  assert.ok(r2.body.includes("Uptight's own check"));

  const noHost = await withApp(t, { detail: agentDetail({ host: '' }) });
  const r3 = await get(noHost.app, `/checks/${AGENT_SEG}`);
  assert.ok(r3.body.includes('>Run now on a1</button>'));
});

test('run now queues and renders the waiting partial', async t => {
  const { api, app } = await withApp(t, {}, { [`POST /api/v1/checks/${AGENT_SEG}/test`]: () => queued() });
  const res = await postPartial(app, `/checks/${AGENT_SEG}/test`);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes(`data-run-now-poll="/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}"`), res.body);
  assert.ok(res.body.includes('data-run-now-timeout-ms="70000"'));
  assert.ok(res.body.includes('data-run-now-give-up-ms="670000"'));
  assert.ok(res.body.includes('Queued; waiting for web1 (usually under 40s)'));
  assert.ok(res.body.includes('<template data-run-now-timeout>'));
  assert.ok(!res.body.includes('<html'));
  assert.ok(!res.body.includes('<script'));
  assert.equal(lastCall(api, 'POST', `/api/v1/checks/${AGENT_SEG}/test`).headers['x-forwarded-user'], 'alice');

  const before = api.calls.length;
  const forbidden = await postPartial(app, `/checks/${AGENT_SEG}/test`, null);
  assert.equal(forbidden.status, 403);
  assert.equal(api.calls.length, before);
});

test('run now queued partial carries the timeout text', async t => {
  const { app } = await withApp(t, {}, { [`POST /api/v1/checks/${AGENT_SEG}/test`]: () => queued() });
  const res = await postPartial(app, `/checks/${AGENT_SEG}/test`);
  const m = /<template data-run-now-timeout>([\s\S]*?)<\/template>/.exec(res.body);
  assert.ok(m, 'timeout template present');
  assert.ok(m[1].includes('warning'), 'a warning alert');
  assert.ok(m[1].includes('No result yet from web1. Its agent may be busy or older than 0.3.8; the next scheduled result will appear on this page.'), m[1]);
});

test('run now partial escapes host and check name', async t => {
  const seg = 'x%22%3E%3Cscript%3E';
  const { app } = await withApp(t, {}, { [`POST /api/v1/checks/${seg}/test`]: () => queued({ host: '<img src=x onerror=1>' }) });
  const res = await postPartial(app, `/checks/${seg}/test`);
  assert.equal(res.status, 200);
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(!res.body.includes('"><script>'));
  assert.ok(!res.body.includes('<script>'));
  assert.ok(res.body.includes('waiting for &lt;img src=x onerror=1&gt;'));
  assert.ok(res.body.includes('No result yet from &lt;img src=x onerror=1&gt;.'));
  assert.ok(res.body.includes(`data-run-now-poll="/checks/${seg}/latest-result?after=`));
});

test('run now defaults when expected and queued_at are missing', async t => {
  const { app } = await withApp(t, {}, { [`POST /api/v1/checks/${AGENT_SEG}/test`]: () => [202, { queued: true, host: 'web1' }] });
  const res = await postPartial(app, `/checks/${AGENT_SEG}/test`);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('usually under 60s'));
  assert.ok(res.body.includes('data-run-now-timeout-ms="90000"'));
  const m = /latest-result\?after=([^"&]+)"/.exec(res.body);
  assert.ok(m, 'poll url has after');
  const after = Date.parse(decodeURIComponent(m[1]));
  assert.ok(Math.abs(after - Date.now()) < 5000, `after ${decodeURIComponent(m[1])} is now`);
  assert.ok(res.body.includes('may be busy; the next scheduled result'));
  assert.ok(!res.body.includes('older than ;'));
});

test('run now refusal shows its message escaped', async t => {
  const { app } = await withApp(t, {}, {
    [`POST /api/v1/checks/${AGENT_SEG}/test`]: () => [409, { error: 'agent <b>web1</b> is silent (last seen 5m ago); it cannot run checks now' }],
  });
  const res = await postPartial(app, `/checks/${AGENT_SEG}/test`);
  assert.equal(res.status, 409);
  assert.ok(res.body.includes('warning'));
  assert.ok(res.body.includes('agent &lt;b&gt;web1&lt;/b&gt; is silent (last seen 5m ago); it cannot run checks now'));
  assert.ok(!res.body.includes('<b>web1'));
  assert.ok(!res.body.includes('<html'));
});

test('latest-result keeps waiting for older results', async t => {
  const { api, app } = await withApp(t, { results: [result({ time: new Date(NOW - 5000).toISOString() })] });
  const summaries = () => api.calls.filter(c => c.path === '/api/v1/summary').length;
  const before = summaries();
  const res = await get(app, `/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}`);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('data-run-now-waiting'));
  assert.ok(!res.body.includes('First result since Run now'));
  assert.equal(lastCall(api, 'GET', `/api/v1/checks/${AGENT_SEG}/results`).query.get('limit'), '20');
  assert.equal(summaries(), before, 'no summary request for a poll');
});

test('latest-result returns the first result at or after the click', async t => {
  const T1 = Q;
  const T3 = new Date(Date.parse(Q) + 3000).toISOString();
  const OLD = new Date(Date.parse(Q) - 5000).toISOString();
  const { app } = await withApp(t, {
    results: [
      result({ time: T3, status: 'down', message: 'later' }),
      result({
        time: T1, status: 'warning', message: '<img src=x onerror=1>', latency_ms: 812,
        steps: [step({ name: '<b>s</b>', message: '<img src=y onerror=1>', url: 'http://h/"><script>', body: '<script>alert(1)</script>', status: 'down' })],
      }),
      result({ time: OLD }),
    ],
  });
  const res = await get(app, `/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}`);
  assert.equal(res.status, 200);
  const b = res.body;
  assert.ok(b.includes('First result since Run now'), b);
  assert.ok(b.includes('badge actionable'));
  assert.ok(b.includes('812 ms'));
  assert.ok(b.includes(fmtTime(T1)));
  assert.ok(b.includes('&lt;img src=x onerror=1&gt;'));
  assert.ok(b.includes('&lt;b&gt;s&lt;/b&gt;'));
  assert.ok(b.includes('&lt;img src=y onerror=1&gt;'));
  assert.ok(b.includes('http://h/&#34;&gt;&lt;script&gt;'));
  assert.ok(b.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(b.includes('Counts as one result toward the check&#39;s thresholds'));
  assert.ok(b.includes(`href="/checks/${AGENT_SEG}"`));
  assert.ok(!b.includes('later'));
  assert.ok(!b.includes('<img src='));
  assert.ok(!b.includes('<script'));
  assert.ok(!b.includes('<b>s'));
  assert.ok(!b.includes('data-run-now-waiting'));
});

test('latest-result reload link escapes the check name', async t => {
  const seg = 'x%22%3E%3Cscript%3E';
  const s2 = { results: [result({ time: Q })] };
  const { app } = await withApp(t, {}, checkApi(seg, s2));
  const res = await get(app, `/checks/${seg}/latest-result?after=${encodeURIComponent(Q)}`);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes(`href="/checks/${seg}"`));
  assert.ok(!res.body.includes('<script'));
});

test('latest-result of an up result has no message', async t => {
  const { app } = await withApp(t, { results: [result({ time: Q, status: 'up', message: '' })] });
  const res = await get(app, `/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}`);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('badge positive'));
  assert.ok(res.body.includes('First result since Run now'));
  assert.match(res.body, /ms<\/p>/);
});

test('latest-result rejects a bad after', async t => {
  const { api, app } = await withApp(t);
  for (const path of [`/checks/${AGENT_SEG}/latest-result?after=nope`, `/checks/${AGENT_SEG}/latest-result`]) {
    const res = await get(app, path);
    assert.equal(res.status, 400, path);
    assert.ok(res.body.includes('invalid after'), path);
  }
  assert.ok(!lastCall(api, 'GET', `/api/v1/checks/${AGENT_SEG}/results`), 'no results call');
});

test('latest-result of an unknown check', async t => {
  const { app } = await withApp(t);
  const res = await get(app, `/checks/x/latest-result?after=${encodeURIComponent(Q)}`);
  assert.equal(res.status, 404);
  assert.ok(res.body.includes('Check not found'));
  assert.ok(!res.body.includes('<html'));
});

test('new form uses the type template', async t => {
  const { app } = await withApp(t);
  const http0 = await get(app, '/checks/new');
  assert.equal(http0.status, 200);
  assert.match(textarea(http0.body), /type: http\n/);
  const tcp = await get(app, '/checks/new?type=tcp');
  assert.match(textarea(tcp.body), /type: tcp\n/);
  assert.match(tcp.body, /<button[^>]*name="op" value="test"/);
  assert.match(tcp.body, /<button[^>]*name="op" value="validate"/);
  assert.match(tcp.body, /<button[^>]*name="op" value="save"/);
  const unknown = await get(app, '/checks/new?type=nope');
  assert.match(textarea(unknown.body), /type: http\n/);
});

test('new form templates show a commented basic_auth example', async t => {
  const { app } = await withApp(t);
  for (const path of ['/checks/new', '/checks/new?type=http-flow']) {
    const { status, body } = await get(app, path);
    assert.equal(status, 200, path);
    const ta = textarea(body);
    assert.ok(ta.includes('# basic_auth:'), path);
    assert.ok(ta.includes('#   password: ${secret:http_basic_password}'), path);
  }
  const cert = textarea((await get(app, '/checks/new?type=cert')).body);
  assert.ok(!cert.includes('warn_days: 21'), cert);
  assert.ok(cert.includes('#   warn_days: 14'), cert);
});

test('check page shows the effective certificate warn days', async t => {
  const base = { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 };
  const { app, state: s } = await withApp(t, { detail: detail({ settings: { ...base, cert_warn_days: 14 } }) });
  let { body } = await get(app, '/checks/portal');
  assert.ok(section(body, 'tab-config').includes('Certificate warning: 14 days before expiry'));

  s.detail = detail({ settings: base });
  ({ body } = await get(app, '/checks/portal'));
  assert.ok(!body.includes('Certificate warning'));

  s.detail = detail({ settings: { ...base, cert_warn_days: '<b>9' } });
  ({ body } = await get(app, '/checks/portal'));
  assert.ok(!body.includes('Certificate warning'));
  assert.ok(!body.includes('<b>9'));
});

test('check page shows the effective max_ms', async t => {
  const base = { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 };
  const { app, state: s } = await withApp(t, { detail: detail({ settings: { ...base, max_ms: 16000 } }) });
  let { body } = await get(app, '/checks/portal');
  assert.ok(section(body, 'tab-config').includes('Degraded when slower than: 16 s'));

  for (const [ms, text] of [[500, '500 ms'], [1500, '1500 ms'], [15999, '15999 ms'], [3600000, '3600 s']]) {
    s.detail = detail({ settings: { ...base, max_ms: ms } });
    ({ body } = await get(app, '/checks/portal'));
    assert.ok(section(body, 'tab-config').includes(`Degraded when slower than: ${text}`), String(ms));
  }

  s.detail = detail({ settings: base });
  ({ body } = await get(app, '/checks/portal'));
  assert.ok(!body.includes('Degraded when'));

  s.detail = detail({ settings: { ...base, max_ms: '<b>9' } });
  ({ body } = await get(app, '/checks/portal'));
  assert.ok(!body.includes('Degraded when'));
  assert.ok(!body.includes('<b>9'));

  for (const bad of [-1, 0, 1.5, 3600001, '16000', null]) {
    s.detail = detail({ settings: { ...base, max_ms: bad } });
    ({ body } = await get(app, '/checks/portal'));
    assert.ok(!body.includes('Degraded when'), String(bad));
  }
});

test('check page shows max_ms of a flow as a step default', async t => {
  const base = { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 };
  const { app } = await withApp(t, { detail: detail({ check: { type: 'http-flow' }, settings: { ...base, max_ms: 16000 } }) });
  const { body } = await get(app, '/checks/portal');
  const cfg = section(body, 'tab-config');
  assert.ok(cfg.includes('Degraded when a step is slower than: 16 s (steps without their own expect.max_ms)'));
  assert.ok(!cfg.includes('Degraded when slower than'));
});

test('check page shows the effective retry_interval when valid', async t => {
  const base = { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 };
  const { app, state: s } = await withApp(t, { detail: detail({ settings: { ...base, retry_interval_ms: 15000 } }) });
  let { body } = await get(app, '/checks/portal');
  assert.ok(section(body, 'tab-config').includes('Retry interval (while down): 15s'));

  s.detail = detail({ settings: { ...base, retry_interval_ms: 500 } });
  ({ body } = await get(app, '/checks/portal'));
  assert.ok(section(body, 'tab-config').includes('Retry interval (while down): 500ms'));

  for (const bad of [-1, 0, 1.5, '<b>9', '15000', null]) {
    s.detail = detail({ settings: { ...base, retry_interval_ms: bad } });
    ({ body } = await get(app, '/checks/portal'));
    assert.ok(!body.includes('Retry interval'), String(bad));
    assert.ok(!body.includes('<b>9'));
  }
});

test('check definition escapes basic_auth values', async t => {
  const { app } = await withApp(t, {
    detail: detail({
      definition_yaml: "name: portal\nbasic_auth:\n  username: '<script>u</script>'\n  password: '[redacted]'\n",
    }),
  });
  const { status, body } = await get(app, '/checks/portal');
  assert.equal(status, 200);
  assert.ok(body.includes('&lt;script&gt;u&lt;/script&gt;'));
  assert.ok(body.includes('[redacted]'));
  assert.ok(!body.includes('<script>u'));
});

test('create validate shows problems and keeps spec', async t => {
  const { api, app } = await withApp(t, {}, {
    'POST /api/v1/config/checks/validate': () => [422, { ok: false, problems: ['ui: check "x": channels: unknown channel "<img src=x onerror=1>"'], warnings: [] }],
  });
  const res = await post(app, '/checks/new', { op: 'validate', spec: 'name: x<script>' });
  assert.equal(res.status, 422);
  assert.ok(res.body.includes('ui: check &#34;x&#34;: channels: unknown channel &#34;&lt;img src=x'), res.body);
  assert.ok(textarea(res.body).includes('name: x&lt;script&gt;'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(!res.body.includes('x<script>'));
  assert.equal(lastCall(api, 'POST', '/api/v1/config/checks/validate').body.spec, 'name: x<script>');
});

test('validate success shows warnings', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/config/checks/validate': () => [200, { ok: true, warnings: ['check "x": <w>'] }],
  });
  const res = await post(app, '/checks/new', { op: 'validate', spec: 'name: x' });
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('check &#34;x&#34;: &lt;w&gt;'));
  assert.ok(res.body.includes('warning'));
  assert.ok(textarea(res.body).includes('name: x'));
});

test('create save redirects', async t => {
  const { api, app } = await withApp(t, {}, {
    'POST /api/v1/config/checks': () => [201, { name: 'x', kind: 'checks', owner: 'ui', version: 1 }],
  });
  const res = await post(app, '/checks/new', { op: 'save', spec: 'name: x\ntype: http\n' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/checks/x?flash=saved&subject=x');
  assert.deepEqual(lastCall(api, 'POST', '/api/v1/config/checks').body, { spec: 'name: x\ntype: http\n' });
});

test('create name clash links back to the list', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/config/checks': () => [409, { error: 'name "x" already exists' }],
  });
  const res = await post(app, '/checks/new', { op: 'save', spec: 'name: x' });
  assert.equal(res.status, 409);
  assert.ok(res.body.includes('name &#34;x&#34; already exists'));
  assert.match(res.body, /already exists[^<]*<a href="\/checks">/);
  assert.ok(textarea(res.body).includes('name: x'));
});

test('edit validate and test send replace', async t => {
  const { api, app } = await withApp(t, {}, {
    'POST /api/v1/config/checks/validate': () => [200, { ok: true, warnings: [] }],
    'POST /api/v1/config/checks/test': () => [200, { status: 'up', message: 'ok <t>', latency_ms: 5, at: MIN_AGO, steps: [], certs: [] }],
  });
  const v = await post(app, '/checks/ui-a/edit', { op: 'validate', version: '3', spec: 'name: ui-a' });
  assert.equal(v.status, 200);
  assert.equal(lastCall(api, 'POST', '/api/v1/config/checks/validate').body.replace, 'ui-a');
  assert.match(v.body, /name="version" value="3"/);

  const tr = await post(app, '/checks/ui-a/edit', { op: 'test', version: '3', spec: 'name: ui-a' });
  assert.equal(tr.status, 200);
  assert.deepEqual(lastCall(api, 'POST', '/api/v1/config/checks/test').body, { spec: 'name: ui-a', replace: 'ui-a' });
  assert.ok(tr.body.includes('ok &lt;t&gt;'));
  assert.ok(textarea(tr.body).includes('name: ui-a'));

  await post(app, '/checks/new', { op: 'validate', spec: 'name: n' });
  const created = lastCall(api, 'POST', '/api/v1/config/checks/validate').body;
  assert.ok(!('replace' in created), JSON.stringify(created));
  await post(app, '/checks/new', { op: 'test', spec: 'name: n' });
  assert.ok(!('replace' in lastCall(api, 'POST', '/api/v1/config/checks/test').body));
});

test('edit form loads spec and version; git checks redirect', async t => {
  const { app } = await withApp(t, {}, {
    'GET /api/v1/config/checks/ui-a': () => [200, { kind: 'checks', name: 'ui-a', owner: 'ui', file: 'ui', version: 4, spec: 'name: ui-a\nurl: "<u>"\n' }],
    'GET /api/v1/config/checks/portal': () => [200, { kind: 'checks', name: 'portal', owner: 'git', file: 'checks/portal.yaml', version: 0, spec: 'name: portal\n' }],
  });
  const res = await get(app, '/checks/ui-a/edit');
  assert.equal(res.status, 200);
  assert.ok(textarea(res.body).includes('url: &#34;&lt;u&gt;&#34;'));
  assert.match(res.body, /name="version" value="4"/);
  assert.ok(res.body.includes('href="/checks/ui-a"'), 'cancel goes to the detail');

  const git = await get(app, '/checks/portal/edit');
  assert.ok([302, 303].includes(git.status), String(git.status));
  assert.equal(git.headers.get('location'), '/checks/portal?flash=git_managed&subject=checks%2Fportal.yaml');
  const shown = await get(app, git.headers.get('location'));
  assert.ok(shown.body.includes('Managed in git; change it in the config repository: checks/portal.yaml'));
});

test('edit conflict re-renders form with typed spec', async t => {
  const { api, app } = await withApp(t, {}, {
    'PUT /api/v1/config/checks/ui-a': () => [409, { error: 'object changed since you opened it', current_version: 4 }],
  });
  const spec = 'severity: critical\nname: ui-a\n';
  const res = await post(app, '/checks/ui-a/edit', { op: 'save', version: '3', spec });
  assert.equal(res.status, 409);
  assert.deepEqual(lastCall(api, 'PUT', '/api/v1/config/checks/ui-a').body, { version: 3, spec });
  assert.ok(res.body.includes('object changed since you opened it'));
  assert.ok(textarea(res.body).includes('severity: critical'));
  assert.match(res.body, /<a href="\/checks\/ui-a\/edit">Reload to see the latest version<\/a>/);
  assert.match(res.body, /name="version" value="3"/);
});

test('edit after git supersede', async t => {
  const { app } = await withApp(t, {}, {
    'PUT /api/v1/config/checks/ui-a': () => [409, { error: 'name "ui-a" is managed in git (checks/ui-a.yaml)' }],
  });
  const res = await post(app, '/checks/ui-a/edit', { op: 'save', version: '3', spec: 'name: ui-a\nseverity: info\n' });
  assert.equal(res.status, 409);
  assert.ok(res.body.includes('name &#34;ui-a&#34; is managed in git (checks/ui-a.yaml)'));
  assert.match(res.body, /managed in git \(checks\/ui-a\.yaml\)[^<]*<a href="\/checks\/ui-a">/);
  assert.ok(!res.body.includes('Reload to see the latest version'));
  assert.ok(textarea(res.body).includes('severity: info'));
});

test('edit after delete keeps spec', async t => {
  const { app } = await withApp(t, {}, {
    'PUT /api/v1/config/checks/ui-a': () => [404, { error: 'config object not found' }],
  });
  const res = await post(app, '/checks/ui-a/edit', { op: 'save', version: '3', spec: 'name: ui-a\nenv: typed\n' });
  assert.equal(res.status, 404);
  assert.ok(res.body.includes('config object not found'));
  assert.ok(res.body.includes('This object no longer exists'));
  assert.ok(textarea(res.body).includes('env: typed'));
  assert.match(res.body, /This object no longer exists[^<]*<a href="\/checks">/);
});

test('edit rename keeps spec', async t => {
  const { app } = await withApp(t, {}, {
    'PUT /api/v1/config/checks/ui-a': () => [400, { error: 'name cannot change' }],
  });
  const res = await post(app, '/checks/ui-a/edit', { op: 'save', version: '3', spec: 'name: ui-b\ntype: http\n' });
  assert.equal(res.status, 400);
  assert.ok(res.body.includes('name cannot change'));
  assert.ok(textarea(res.body).includes('name: ui-b'));
});

test('save apply failure keeps spec', async t => {
  const { app } = await withApp(t, {}, {
    'PUT /api/v1/config/checks/ui-a': () => [500, { error: 'apply failed: boom' }],
  });
  const res = await post(app, '/checks/ui-a/edit', { op: 'save', version: '3', spec: 'name: ui-a\nenv: kept\n' });
  assert.equal(res.status, 500);
  assert.ok(res.body.includes('apply failed: boom'));
  assert.ok(textarea(res.body).includes('env: kept'));
});

test('check delete', async t => {
  let answer = [204];
  const { api, app } = await withApp(t, {}, {
    'DELETE /api/v1/config/checks/ui-a': () => answer,
  });
  const ok = await post(app, '/checks/ui-a/delete', {});
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get('location'), '/checks?flash=deleted&subject=ui-a');
  assert.equal(lastCall(api, 'DELETE', '/api/v1/config/checks/ui-a').headers['x-forwarded-user'], 'alice');

  answer = [422, { ok: false, problems: ['service "s": check "ui-a" is referenced'], warnings: [] }];
  const referenced = (await post(app, '/checks/ui-a/delete', {})).headers.get('location');
  assert.ok(referenced.startsWith('/checks?flash=error&subject='), referenced);
  assert.ok(referenced.includes('referenced'), referenced);

  // A rejection without problems still says why.
  answer = [422, { error: 'apply failed: boom' }];
  const why = (await post(app, '/checks/ui-a/delete', {})).headers.get('location');
  assert.equal(why, '/checks?flash=error&subject=apply%20failed%3A%20boom');
  answer = [422, {}];
  const fixed = (await post(app, '/checks/ui-a/delete', {})).headers.get('location');
  assert.equal(fixed, '/checks?flash=error&subject=The%20change%20was%20rejected.');

  answer = [404, { error: 'config object not found' }];
  const gone = (await post(app, '/checks/ui-a/delete', {})).headers.get('location');
  assert.equal(gone, '/checks?flash=error&subject=config%20object%20not%20found');
});

test('check delete refused', async t => {
  const { api, app } = await withApp(t, {}, {
    'DELETE /api/v1/config/checks/ui-a': () => [409, { error: 'name "ui-a" is managed in git (checks/ui-a.yaml)' }],
  });
  const refused = await post(app, '/checks/ui-a/delete', {});
  assert.equal(refused.status, 303);
  const loc = refused.headers.get('location');
  assert.ok(loc.startsWith('/checks?flash=error&subject='), loc);
  assert.ok(loc.includes(encodeURIComponent('managed in git')), loc);
  assert.ok(lastCall(api, 'DELETE', '/api/v1/config/checks/ui-a'), 'DELETE reached the API');
});

test('export proxies yaml', async t => {
  const yaml = 'checks:\n  - name: ui-a\n    type: http\n';
  const { app } = await withApp(t, {}, {
    'GET /api/v1/config/checks/ui-a/export': () => [200, yaml, { 'Content-Type': 'text/yaml; charset=utf-8' }],
  });
  const res = await get(app, '/checks/ui-a/export');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('content-type'), 'text/yaml; charset=utf-8');
  assert.equal(res.headers.get('content-disposition'), 'attachment; filename="ui-a.yaml"');
  assert.equal(res.body, yaml);
});

test('export of a git-managed check redirects with the reason', async t => {
  const { app } = await withApp(t, {}, {
    'GET /api/v1/config/checks/www/export': () => [409, { error: 'name "www" is managed in git (checks.yaml)' }],
  });
  const res = await get(app, '/checks/www/export');
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), `/checks/www?flash=error&subject=${encodeURIComponent('name "www" is managed in git (checks.yaml)')}`);
  const errors = app.logLines.map(l => JSON.parse(l)).filter(l => l.level === 'ERROR');
  assert.deepEqual(errors, []);
});

test('a 422 without problems still explains itself in the editor', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/config/checks/validate': () => [422, { error: 'spec too large' }],
  });
  const res = await post(app, '/checks/new', { op: 'validate', spec: 'name: x\n' });
  assert.equal(res.status, 422);
  assert.ok(res.body.includes('spec too large'));
});

test('list paging and notices', async t => {
  const list = [
    checkRow({ name: 'portal', owner: 'git' }),
    checkRow({ name: 'ui-a', owner: 'ui', status: 'up' }),
    checkRow({ name: 'web1:pm2:q<script>x</script>', owner: 'agent', type: 'pm2', message: '<b>q' }),
  ];
  const { api, app } = await withApp(t, {
    list,
    total: 120,
    notices: [{ id: 7, kind: 'checks', name: 'd<script>n</script>', file: 'checks/<img src=x>.yaml', revision: 'abc', retired_at: MIN_AGO }],
  });
  const res = await get(app, '/checks');
  assert.equal(res.status, 200);
  const { body } = res;
  assert.match(body, /of 3\s/);
  const call = lastCall(api, 'GET', '/api/v1/checks');
  assert.equal(call.query.get('limit'), '50');
  assert.equal(call.query.get('offset'), '0');

  assert.ok(body.includes('d&lt;script&gt;'));
  assert.ok(body.includes('checks/&lt;img src=x&gt;.yaml'));
  assert.ok(!body.includes('<script>n'));
  assert.ok(!body.includes('<img src=x'));
  assert.ok(!body.includes('<script>x'));
  assert.ok(!body.includes('<b>q'));
  assert.ok(body.includes('href="/settings?tab=config"'));
  const form = /<form[^>]*action="\/settings\/notices\/7\/dismiss"[^>]*>([\s\S]*?)<\/form>/.exec(body);
  assert.ok(form, 'dismiss form');
  assert.ok(form[1].includes('name="return_to" value="/checks"'), form[1]);
  assert.match(form[1], /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/);

  assert.ok(body.includes('href="/checks/web1%3Apm2%3Aq%3Cscript%3Ex%3C%2Fscript%3E"'));
  assert.ok(body.includes('badge designation">git'));
  assert.ok(body.includes('badge designation">UI'));
  assert.ok(body.includes('badge designation">agent'));
  assert.ok(body.includes('href="/checks/new"'));
  for (const h of ['Status', 'Check', 'Owner', 'Type', 'Env', 'Severity', 'Interval', 'Last change']) {
    assert.ok(body.includes(`data-title="${h}"`), h);
  }

  await get(app, '/checks?page=3&owner=ui&type=http&status=down&q=web');
  const paged = lastCall(api, 'GET', '/api/v1/checks');
  assert.equal(paged.query.get('offset'), '100');
  assert.equal(paged.query.get('owner'), 'ui');
  assert.equal(paged.query.get('type'), 'http');
  assert.equal(paged.query.get('status'), 'down');
  assert.equal(paged.query.get('q'), 'web');

  const filtered = (await get(app, '/checks?status=down&q=web')).body;
  const next = /<a\s+href="([^"]*)"\s+data-tooltip="Next Page"/.exec(filtered);
  assert.ok(next, 'next page link');
  assert.ok(next[1].includes('page=2') && next[1].includes('status=down') && next[1].includes('q=web'), next[1]);
});

test('flapping badge', async t => {
  const { app } = await withApp(t, { list: [checkRow({ flapping: true }), checkRow({ id: 2, name: 'calm' })], total: 2 });
  const res = await get(app, '/checks');
  assert.equal(res.status, 200);
  assert.equal((res.body.match(/badge actionable">flapping/g) || []).length, 1);

  const { app: d } = await withApp(t, { detail: detail({ check: { flapping: true } }) });
  const det = await get(d, '/checks/portal');
  assert.ok(det.body.includes('badge actionable">flapping'));
});

test('maintenance on check detail', async t => {
  const ends = new Date(NOW + 3600000).toISOString();
  const { app } = await withApp(t, {
    detail: detail({ check: { muted: true }, maintenance: [{ name: 'w<1>', ends_at: ends, reason: 'r<2>' }] }),
  });
  const { body } = await get(app, '/checks/portal');
  const fmt = `${new Date(ends).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
  assert.ok(body.includes(`In maintenance window w&lt;1&gt; until ${fmt} (r&lt;2&gt;)`), 'maintenance line');
  assert.ok(!body.includes('w<1>') && !body.includes('r<2>'));

  const { app: none } = await withApp(t);
  const n = await get(none, '/checks/portal');
  assert.ok(!n.body.includes('In maintenance window'));
});

test('check page shows a deploy window', async t => {
  const ends = new Date(NOW + 3600000).toISOString();
  const fmt = `${new Date(ends).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
  const { app } = await withApp(t, {
    detail: detail({
      check: { muted: true },
      maintenance: [
        { name: '#7', id: 7, source: 'api', created_by: 'jenkins', reason: 'Deploy shop #482', ends_at: ends },
        { name: 'nightly', source: 'config', reason: '', ends_at: ends },
      ],
    }),
  });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes(`In maintenance window #7 (started by jenkins) until ${fmt} (Deploy shop #482)`), 'deploy window line');
  assert.ok(body.includes(`In maintenance window nightly until ${fmt}</span>`), 'config window line unchanged');
});

test('check page escapes deploy window fields', async t => {
  const ends = new Date(NOW + 3600000).toISOString();
  const { app } = await withApp(t, {
    detail: detail({
      check: { muted: true },
      maintenance: [{ name: '#<b>7</b>', id: 7, source: 'api', created_by: '<img src=x onerror=alert(1)>', reason: '<script>alert(2)</script>', ends_at: ends }],
    }),
  });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('In maintenance window #7 (started by &lt;img src=x onerror=alert(1)&gt;)'));
  assert.ok(body.includes('(&lt;script&gt;alert(2)&lt;/script&gt;)'));
  for (const raw of ['<img src=x', '<script>alert(2)', '<b>7</b>']) assert.ok(!body.includes(raw), raw);
});

const DISK = {
  mount: '/var', fstype: 'xfs', device: '/dev/mapper/vg0-var', size_bytes: 53687091200,
  used_bytes: 48533131264, avail_bytes: 5153959936, used_pct: 91, inodes_used_pct: 12,
};

const DISK_OWNERSHIP = { owner: 'agent', file: '', revision: '', editable: false, version: 0 };

// diskDetail is the detail of the discovered disk check app-01:disk:var.
function diskDetail(o = {}) {
  return detail({
    definition_yaml: '',
    ownership: DISK_OWNERSHIP,
    disk: DISK,
    discovery: null,
    disk_spec: null,
    ...o,
    check: {
      name: 'app-01:disk:var', type: 'disk', owner: 'agent', source: 'discovered', agent_id: 'a1', host: 'app-01',
      status: 'warning', message: '/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free)', ...o.check,
    },
  });
}

async function withDisk(t, state = {}, extra = {}) {
  const s = { detail: diskDetail(), latest: null, results: [], nextCursor: null, buckets: [], incidents: [], ...state };
  // The disk routes answer from s; portal keeps withApp's own default state.
  const r = await withApp(t, {}, { ...checkApi('app-01%3Adisk%3Avar', s), ...extra });
  return { ...r, state: s };
}

test('a disk check page shows its forecast', async t => {
  const disk_forecast = {
    state: 'filling', resource: 'space', critical_in_hours: 66, full_in_hours: 109, summary: 'full in about 5 days',
    space: { state: 'filling', method: 'hourly', rate_pct_per_day: 2.9, now_pct: 87, critical_pct: 95, critical_in_hours: 66,
      full_in_hours: 109, critical_in: 'about 3 days', full_in: 'about 5 days' },
    inodes: { state: 'not_filling', reason: 'flat', method: 'hourly', rate_pct_per_day: 0, now_pct: 4, critical_pct: 95,
      critical_in_hours: null, full_in_hours: null },
  };
  const settings = { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2, forecast_warn_days: 7,
    forecast_warn_days_not_running: 'disk forecast warnings (forecast_warn_days) need an Uptight Team license' };
  const { app } = await withDisk(t, { detail: diskDetail({ disk_spec: SPEC, disk_forecast, settings }) });
  const { status, body } = await get(app, '/checks/app-01%3Adisk%3Avar');
  assert.equal(status, 200);
  const latest = section(body, 'tab-latest');
  assert.match(latest, /<tr data-forecast-row><th>Forecast<\/th><td><span class="uptight-forecast soon">full in about 5 days<\/span>/);
  assert.ok(latest.includes('Space: critical (95%) in about 3 days, full in about 5 days (+2.9 points a day over the last week).'), latest);
  assert.ok(latest.includes('Inodes: not filling (flat over the last week).'), latest);
  const hist = section(body, 'tab-history');
  assert.match(hist, /<p data-forecast><strong>Forecast:<\/strong> full in about 5 days/);
  assert.ok(body.includes('<li data-forecast-warn>Forecast warning: when critical is 7 days away or less (not running: disk forecast warnings (forecast_warn_days) need an Uptight Team license)</li>'));

  // An older central sends no forecast: no row.
  const old = await withDisk(t, { detail: diskDetail({ disk_spec: SPEC }) });
  const page = await get(old.app, '/checks/app-01%3Adisk%3Avar');
  assert.ok(!page.body.includes('data-forecast'));
});

test('check detail shows disk usage', async t => {
  const { app } = await withDisk(t, { results: [result({ status: 'warning', message: '/var 91% used (45.2 of 50.0 GiB, 4.8 GiB free)' })] });
  const { status, body } = await get(app, '/checks/app-01%3Adisk%3Avar');
  assert.equal(status, 200);
  assert.ok(body.includes('<span class="badge designation">disk</span>'));
  const latest = section(body, 'tab-latest');
  assert.ok(latest.includes('<table class="uptight-disk">'), latest);
  for (const s of ['50.0 GiB', '45.2 GiB', '4.8 GiB', '91%', '12%', 'xfs', '/dev/mapper/vg0-var', '/var']) {
    assert.ok(latest.includes(s), s);
  }
  for (const h of ['Mount', 'Filesystem', 'Device', 'Size', 'Used', 'Available', 'Used %', 'Inodes used %']) {
    assert.ok(latest.includes(`<th>${h}</th>`), h);
  }
  assert.equal(latest.split('<th>Used</th>').length - 1, 1, 'one Used row');
  assert.match(latest, /<th>Used %<\/th><td>91%<\/td>/);
});

test('check detail escapes disk mount and device', async t => {
  const mount = '/mnt/<script>alert(1)</script>';
  const msg = `${mount} 91% used (45.2 of 50.0 GiB, 4.8 GiB free)`;
  const { app } = await withDisk(t, {
    detail: diskDetail({
      check: { message: msg },
      disk: { ...DISK, mount, device: '<img src=x onerror=alert(1)>', fstype: '"><b>x' },
    }),
    results: [result({ status: 'warning', message: msg })],
  });
  const { status, body } = await get(app, '/checks/app-01%3Adisk%3Avar');
  assert.equal(status, 200);
  assert.ok(!body.includes('<script>alert(1)'));
  assert.ok(!body.includes('<img src=x'));
  assert.ok(!body.includes('"><b>x'));
  assert.ok(body.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(body.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(section(body, 'tab-latest').includes('&#34;&gt;&lt;b&gt;x'));
});

test('latest run of an up disk check shows usage, not steps', async t => {
  const msg = '/ 40% used (4.0 of 10.0 GiB, 6.0 GiB free)';
  const { app } = await withDisk(t, {
    detail: diskDetail({ check: { status: 'up', message: msg } }),
    results: [result({ status: 'up', message: '' })],
  });
  const latest = section((await get(app, '/checks/app-01%3Adisk%3Avar')).body, 'tab-latest');
  assert.ok(latest.includes(msg), latest);
  assert.ok(!latest.includes('All steps passed'), latest);
});

test('disk detail without inode figure', async t => {
  const { inodes_used_pct: _, ...noInodes } = DISK;
  const { app } = await withDisk(t, { detail: diskDetail({ disk: noInodes }) });
  const latest = section((await get(app, '/checks/app-01%3Adisk%3Avar')).body, 'tab-latest');
  assert.match(latest, /<th>Inodes used %<\/th><td>not reported<\/td>/);
});

test('disk detail shows with no results', async t => {
  const { app } = await withDisk(t);
  const latest = section((await get(app, '/checks/app-01%3Adisk%3Avar')).body, 'tab-latest');
  assert.ok(latest.includes('No results yet.'));
  assert.ok(latest.includes('<table class="uptight-disk">'), latest);

  const plain = section((await get(app, '/checks/portal')).body, 'tab-latest');
  assert.ok(!plain.includes('uptight-disk'));
});

// discovery returns a CheckDetail.discovery for the disk check app-01:disk:var.
function discovery(o = {}) {
  return {
    agent_id: 'a1', kind: 'disk', identity: '/var', reason: 'default', rule: '', rule_file: '',
    decision_id: 0, decision_scope: '', decided_by: '', decided_at: null, watched_on: 1, ...o,
  };
}

// stopForms returns every Stop monitoring form on the page.
function stopForms(body) {
  return body.match(/<form[^>]*action="\/discovered\/decide"[^>]*>[\s\S]*?<\/form>/g) || [];
}

// watchReason returns the inner HTML of the watch reason line, or null.
function watchReason(body) {
  const m = /<p class="no-margin help-text" data-watch-reason>([\s\S]*?)<\/p>/.exec(body);
  return m ? m[1] : null;
}

function hasHidden(form, k, v) {
  assert.ok(form.includes(`<input type="hidden" name="${k}" value="${v}">`), `${k}=${v} in ${form}`);
}

const SERVER_CONFIRM = 'data-confirm="Stop monitoring /var on app-01? Its check is removed and any open incident resolves'
  + ' (a resolve notification is sent). It moves to Discovered &gt; Ignored, where you can watch it again."';
// noAllServers asserts the page offers no all-servers stop.
function noAllServers(body) {
  assert.ok(!body.includes('clear_server_watches'), 'no clear_server_watches field');
  assert.ok(!body.includes('On all servers'), 'no On all servers button');
  assert.ok(!body.includes('on all servers?'), 'no all-servers confirm');
  assert.ok(!body.includes('<input type="hidden" name="agent_id" value="">'), 'no global agent_id');
}

test('discovered check offers stop monitoring on its server only', async t => {
  const { app } = await withDisk(t, { detail: diskDetail({ discovery: discovery({ watched_on: 3 }) }) });
  const body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  const forms = stopForms(body);
  assert.equal(forms.length, 1, body);
  const [here] = forms;
  for (const [k, v] of [['agent_id', 'a1'], ['kind', 'disk'], ['identity', '/var'], ['action', 'ignore'], ['tab', 'ignored']]) {
    hasHidden(here, k, v);
  }
  assert.match(here, /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/);
  assert.ok(here.includes('>Stop monitoring on app-01</button>'), here);
  assert.ok(here.includes(SERVER_CONFIRM), here);
  noAllServers(body);
  assert.ok(!body.includes('Stop watching on'), 'old button gone');
  assert.ok(!body.includes('It is watched on'), 'no watched_on text');
});

test('a discovered java check names its Java runtime, escaped', async t => {
  const java = discovery({ kind: 'java', identity: 'orders.jar', vendor: '<b>Eclipse Temurin</b>', version: '17.0.9', vendor_source: 'release' });
  const { app, state } = await withDisk(t, { detail: diskDetail({ discovery: java }) });
  let body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  assert.ok(body.includes('<p class="no-margin help-text" data-java-runtime title="Read from the JDK&#39;s release file (IMPLEMENTOR)">'
    + 'Java runtime: &lt;b&gt;Eclipse Temurin&lt;/b&gt; 17.0.9 (from release) · <a href="/inventory/java?q=orders.jar">all Java processes</a></p>'), body);
  // no line for another kind, nor without a runtime (an older agent or central)
  state.detail = diskDetail({ discovery: discovery({ vendor: 'X' }) });
  body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  assert.ok(!body.includes('data-java-runtime'));
  state.detail = diskDetail({ discovery: discovery({ kind: 'java', identity: 'orders.jar' }) });
  body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  assert.ok(!body.includes('data-java-runtime'));
});

test('stop monitoring names the agent id when the check has no host', async t => {
  const { app } = await withDisk(t, { detail: diskDetail({ check: { host: '' }, discovery: discovery() }) });
  const [here] = stopForms((await get(app, '/checks/app-01%3Adisk%3Avar')).body);
  assert.ok(here.includes('>Stop monitoring on a1</button>'), here);
  assert.ok(here.includes('data-confirm="Stop monitoring /var on a1?'), here);
});

test('stop monitoring works from the deprecated discovered field of an older central', async t => {
  const evil = '/mnt/<script>alert(1)</script>';
  const { app, state } = await withDisk(t, {
    detail: diskDetail({ discovery: undefined, discovered: { agent_id: 'a1', kind: 'disk', identity: '/var' } }),
  });
  let body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  const [here] = stopForms(body);
  assert.equal(stopForms(body).length, 1, body);
  assert.equal(watchReason(body), null);
  for (const [k, v] of [['agent_id', 'a1'], ['kind', 'disk'], ['identity', '/var'], ['action', 'ignore'], ['tab', 'ignored']]) {
    hasHidden(here, k, v);
  }
  assert.match(here, /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/);
  assert.ok(here.includes(SERVER_CONFIRM), here);
  assert.ok(here.includes('>Stop monitoring on app-01</button>'), here);
  noAllServers(body);

  state.detail = diskDetail({ discovery: undefined, discovered: { agent_id: 'a1', kind: 'disk', identity: evil } });
  body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  assert.equal(stopForms(body).length, 1, body);
  assert.ok(!body.includes('<script>alert(1)'), 'identity escaped');
  assert.ok(body.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

  state.detail = diskDetail({ retired_at: HOUR_AGO, discovery: undefined, discovered: { agent_id: 'a1', kind: 'disk', identity: '/var' } });
  assert.deepEqual(stopForms((await get(app, '/checks/app-01%3Adisk%3Avar')).body), [], 'retired');
});

test('stop monitoring hidden for config, agent_check, heartbeat and retired checks', async t => {
  const { app, state } = await withDisk(t);
  const page = async () => (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  for (const [label, d] of [
    ['agent_check', diskDetail({ discovery: null, check: { source: 'agent_check' } })],
    ['heartbeat', diskDetail({ discovery: null, check: { source: 'heartbeat' } })],
    ['retired', diskDetail({ retired_at: HOUR_AGO, discovery: discovery() })],
  ]) {
    state.detail = d;
    const body = await page();
    assert.deepEqual(stopForms(body), [], label);
    assert.equal(watchReason(body), null, label);
    assert.ok(!body.includes('data-watch-reason'), label);
  }
  const portal = (await get(app, '/checks/portal')).body;
  assert.deepEqual(stopForms(portal), [], 'config check');
  assert.ok(!portal.includes('data-watch-reason'), 'config check');
});

test('stop monitoring posts and redirects to the ignored tab', async t => {
  const { api, app } = await withDisk(t, {}, {
    'POST /api/v1/discovery/decisions': (req, body) =>
      body.identity === '/bad' ? [400, { error: 'clear_server_watches needs agent_id "" and action ignore' }]
        : body.identity === '/old' ? [201, { id: 1 }] // an older central: no `cleared`
          : [201, { id: 1, ...(body.clear_server_watches ? { cleared: [] } : {}) }],
  });
  const sent = () => lastCall(api, 'POST', '/api/v1/discovery/decisions').body;
  const base = { agent_id: 'a1', kind: 'disk', identity: '/var', action: 'ignore' };

  let res = await post(app, '/discovered/decide', { ...base, tab: 'ignored' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=stopped&subject=%2Fvar');
  assert.deepEqual(sent(), base);

  res = await post(app, '/discovered/decide', { ...base, agent_id: '', tab: 'ignored', clear_server_watches: '1' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=stopped&subject=%2Fvar');
  assert.deepEqual(sent(), { ...base, agent_id: '', clear_server_watches: true });

  res = await post(app, '/discovered/decide', { ...base, agent_id: '', tab: 'ignored', clear_server_watches: 'yes' });
  assert.deepEqual(sent(), { ...base, agent_id: '' });

  res = await post(app, '/discovered/decide', { ...base, agent_id: '', identity: '/bad', tab: 'ignored', clear_server_watches: '1' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=error&subject='
    + encodeURIComponent('clear_server_watches needs agent_id "" and action ignore'));

  res = await post(app, '/discovered/decide', { ...base, agent_id: '', identity: '/old', tab: 'ignored', clear_server_watches: '1' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=error&subject='
    + encodeURIComponent('central is older than uptight-web: per-server approvals were not removed; upgrade central'));

  res = await post(app, '/discovered/decide', { ...base, tab: 'evil' });
  assert.equal(res.headers.get('location'), '/discovered?flash=ignored&subject=%2Fvar');
});

test('check page explains why a discovered check is watched', async t => {
  const { app, state } = await withDisk(t);
  const cases = [
    [{ reason: 'decision', decision_scope: 'server', decided_by: 'alice', decided_at: HOUR_AGO }, 'Approved on this server by alice 1 h ago'],
    [{ reason: 'decision', decision_scope: 'all', decided_by: 'bob', decided_at: HOUR_AGO }, 'Approved on all servers by bob 1 h ago'],
    [{ reason: 'decision', decision_scope: 'server', decided_by: '', decided_at: null }, 'Approved on this server'],
    [{ reason: 'rule', rule: 'web-units', rule_file: 'config.yaml' }, 'Watched by discovery rule web-units (config.yaml)'],
    [{ reason: 'default' }, 'Watched by default (pm2, java, node, disk, cpu, memory and io are watched automatically)'],
    [{ reason: 'kept' }, 'Still watched because it was watched before; no rule or decision decides it now'],
  ];
  for (const [o, want] of cases) {
    state.detail = diskDetail({ discovery: discovery(o) });
    assert.equal(watchReason((await get(app, '/checks/app-01%3Adisk%3Avar')).body), want, o.reason); // exact: no <a> for a git rule
  }

  state.detail = diskDetail({ discovery: discovery({ reason: 'rule', rule: 'web units', rule_file: 'ui' }) });
  const ui = watchReason((await get(app, '/checks/app-01%3Adisk%3Avar')).body);
  assert.ok(ui.includes('<a href="/settings/discovery-rules/web%20units/edit">web units</a>'), ui);
  assert.ok(ui.startsWith('Watched by discovery rule '), ui);

  for (const reason of ['unknown', 'bogus']) {
    state.detail = diskDetail({ discovery: discovery({ reason }) });
    const body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
    assert.ok(!body.includes('data-watch-reason'), reason);
    assert.equal(stopForms(body).length, 1, `${reason} still offers stop`);
  }
});

const AGENT_OWNERSHIP = { owner: 'agent', file: 'agents.yaml', revision: '', editable: false, version: 0 };

function agentCheckDetail(o = {}) {
  return detail({
    definition_yaml: '',
    ownership: { ...AGENT_OWNERSHIP, ...o.ownership },
    discovery: null,
    check: { name: 'web1:db-port', owner: 'agent', source: 'agent_check', agent_id: 'a1', host: 'web1', ...o.check },
  });
}

test('agent check shows its config file', async t => {
  const agentState = { detail: agentCheckDetail(), latest: null, results: [], nextCursor: null, buckets: [], incidents: [] };
  const hbState = {
    ...agentState,
    detail: agentCheckDetail({ ownership: { file: '' }, check: { name: 'web1:agent', source: 'heartbeat' } }),
  };
  const { app } = await withApp(t, {}, { ...checkApi('web1%3Adb-port', agentState), ...checkApi('web1%3Aagent', hbState) });
  const agent = (await get(app, '/checks/web1%3Adb-port')).body;
  assert.ok(agent.includes('Agent check · web1 · Defined in config agents.yaml'), agent);
  assert.deepEqual(stopForms(agent), []);
  const hb = (await get(app, '/checks/web1%3Aagent')).body;
  assert.ok(hb.includes('Agent check · web1'), hb);
  assert.ok(!hb.includes('Defined in config'), hb);
  assert.deepEqual(stopForms(hb), []);
});

test('agent check page shows the server IP', async t => {
  const state = { detail: agentCheckDetail({ check: { tags: { ip: '10.20.30.106' } } }), latest: null, results: [], nextCursor: null, buckets: [], incidents: [] };
  const { app } = await withApp(t, {}, checkApi('web1%3Adb-port', state));
  const body = (await get(app, '/checks/web1%3Adb-port')).body;
  assert.ok(body.includes('Agent check · web1 · 10.20.30.106 · Defined in config agents.yaml'), body);
});

test('agent check page escapes the server IP', async t => {
  const one = { detail: agentCheckDetail({ check: { tags: { ip: '<img src=x onerror=1>' } } }), latest: null, results: [], nextCursor: null, buckets: [], incidents: [] };
  const two = {
    ...one,
    detail: agentCheckDetail({ check: { name: 'web1:agent', source: 'heartbeat', tags: { 'ec2.local_ipv4': '<svg onload=1>' } } }),
  };
  const { app } = await withApp(t, {}, { ...checkApi('web1%3Adb-port', one), ...checkApi('web1%3Aagent', two) });
  const a = (await get(app, '/checks/web1%3Adb-port')).body;
  assert.ok(!a.includes('<img src=x'), a);
  assert.ok(a.includes('Agent check · web1 · &lt;img src=x onerror=1&gt;'), a);
  const b = (await get(app, '/checks/web1%3Aagent')).body;
  assert.ok(!b.includes('<svg onload'), b);
  assert.ok(b.includes('Agent check · web1 · &lt;svg onload=1&gt;'), b);
});

test('stop monitoring and watch reason escape user strings', async t => {
  const identity = '/mnt/"><script>alert(1)</script>';
  const evilAgent = {
    detail: agentCheckDetail({ ownership: { file: '<svg onload=x>' } }),
    latest: null, results: [], nextCursor: null, buckets: [], incidents: [],
  };
  const { app, state } = await withDisk(t, {
    detail: diskDetail({
      check: { host: '<b>h</b>' },
      discovery: discovery({ identity, reason: 'decision', decision_scope: 'server', decided_by: '<img src=x>', decided_at: HOUR_AGO }),
    }),
  }, checkApi('web1%3Adb-port', evilAgent));
  const forbidden = ['<script>', '<img src=x>', '<b>h</b>', '<i>f</i>', '<svg onload'];
  const clean = (body, label) => { for (const f of forbidden) assert.ok(!body.includes(f), `${label}: raw ${f}`); };

  let body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  clean(body, 'decision');
  const escId = '/mnt/&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;';
  assert.ok(body.includes(`value="${escId}"`), body);
  const forms = stopForms(body);
  assert.equal(forms.length, 1, body);
  assert.ok(forms[0].includes(`data-confirm="Stop monitoring ${escId} on &lt;b&gt;h&lt;/b&gt;?`), forms[0]);
  assert.ok(forms[0].includes('>Stop monitoring on &lt;b&gt;h&lt;/b&gt;</button>'), forms[0]);
  noAllServers(body);
  assert.ok(watchReason(body).includes('by &lt;img src=x&gt;'), watchReason(body));

  state.detail = diskDetail({ discovery: discovery({ identity, reason: 'rule', rule: 'r"><script>x</script>', rule_file: 'ui' }) });
  body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  clean(body, 'ui rule');
  assert.ok(body.includes('href="/settings/discovery-rules/r%22%3E%3Cscript%3Ex%3C%2Fscript%3E/edit"'), body);
  assert.ok(watchReason(body).includes('>r&#34;&gt;&lt;script&gt;x&lt;/script&gt;</a>'), watchReason(body));

  state.detail = diskDetail({ discovery: discovery({ identity, reason: 'rule', rule: 'r"><script>x</script>', rule_file: '<i>f</i>' }) });
  body = (await get(app, '/checks/app-01%3Adisk%3Avar')).body;
  clean(body, 'git rule');
  assert.ok(watchReason(body).includes('(&lt;i&gt;f&lt;/i&gt;)'), watchReason(body));

  body = (await get(app, '/checks/web1%3Adb-port')).body;
  clean(body, 'agent check');
  assert.ok(body.includes('Defined in config &lt;svg onload=x&gt;'), body);
});

test('bytes formats IEC units', () => {
  const view = require('../src/view');
  assert.equal(view.bytes(0), '0 B');
  assert.equal(view.bytes(512), '512 B');
  assert.equal(view.bytes(1023), '1023 B');
  assert.equal(view.bytes(1024), '1.0 KiB');
  assert.equal(view.bytes(1536), '1.5 KiB');
  assert.equal(view.bytes(53687091200), '50.0 GiB');
  assert.equal(view.bytes(2199023255552), '2.0 TiB');
  assert.equal(view.bytes(3 * 1024 ** 5), '3.0 PiB');
  assert.equal(view.bytes(2048 * 1024 ** 5), '2048.0 PiB');
  for (const bad of [null, undefined, 'x', '1024', -1, NaN, Infinity]) assert.equal(view.bytes(bad), '', String(bad));
});

// Disk usage panel (History tab of a disk check).

const HOUR = 3600000;
const hourStart = Math.floor(NOW / HOUR) * HOUR;
const iso = ms => new Date(ms).toISOString();
// fmtSlot is the hourly slot label of the chart.
const fmtSlot = ms => `${new Date(ms).toISOString().slice(0, 13).replace('T', ' ')}:00 UTC`;
const DISK_PATH = '/checks/app-01%3Adisk%3Avar';
const DISK_HISTORY = '/api/v1/checks/app-01%3Adisk%3Avar/history';

function bucket(t, o = {}) {
  return { t: iso(t), total: 1, up: 1, warning: 0, down: 0, avg_ms: 1, min_ms: 1, max_ms: 1, max_value: null, max_value2: null, ...o };
}

const SPEC = { warn_pct: 85, crit_pct: 95, inode_warn_pct: 85, inode_crit_pct: 95 };

test('disk check page charts peak usage', async t => {
  const { api, app } = await withDisk(t, {
    detail: diskDetail({ disk_spec: SPEC }),
    buckets: [
      bucket(hourStart, { max_value: 70, max_value2: 12 }),
      bucket(hourStart - HOUR, { max_value: 40, max_value2: 11 }),
      bucket(hourStart - 5 * HOUR, { max_value: 91 }),
    ],
  });
  const { status, body } = await get(app, `${DISK_PATH}?range=24h`);
  assert.equal(status, 200);
  const hist = section(body, 'tab-history');
  for (const s of [
    '<h3 id="disk-usage-h">Disk usage</h3>',
    '<path class="uptight-usage-used" fill="none" stroke="currentColor" d="M',
    'class="uptight-usage-warn"',
    'class="uptight-usage-crit"',
    'warn 85%',
    'crit 95%',
    'class="uptight-usage-inodes"',
    `<title>${fmtSlot(hourStart - 5 * HOUR)}: used 91%</title>`,
    `<title>${fmtSlot(hourStart)}: used 70%, inodes 12%</title>`,
    'dashed: current warn and crit thresholds',
    'lighter line: inodes used %',
    'Peak used % per hour',
    `Peak 91% on ${fmtSlot(hourStart - 5 * HOUR)}; now 91%`,
    'Disk usage of /var, last 24h</title>',
    '<rect class="uptight-usage-hit" fill="transparent"',
    'width="100%"',
    'viewBox="0 0 720 160"',
  ]) {
    assert.ok(hist.includes(s), s);
  }
  assert.match(hist, /<text class="uptight-usage-axis" x="712" y="39\.2" text-anchor="end">warn 85%<\/text>/);
  assert.ok(hist.indexOf('uptight-usage') < hist.indexOf('<svg class="uptight-hbar"'), 'the panel sits above the history bar');
  assert.ok(!/<script|\son\w+=|\sstyle=/i.test(hist), 'no script, handler or style attribute');
  assert.equal(api.calls.filter(c => c.method === 'GET' && c.path === DISK_HISTORY).length, 1, 'one history call');
});

test('disk usage escapes the mount label in the svg title', async t => {
  const evil = '</title><script>alert(1)</script>';
  const escaped = '&lt;/title&gt;&lt;script&gt;alert(1)&lt;/script&gt;';
  const buckets = [bucket(hourStart, { max_value: 50 })];

  const { app, state } = await withDisk(t, { detail: diskDetail({ disk: { ...DISK, mount: evil } }), buckets });
  let body = (await get(app, DISK_PATH)).body;
  assert.ok(!body.includes('<script>alert(1)'));
  assert.ok(body.includes(`Disk usage of ${escaped}, last 24h</title>`), section(body, 'tab-history'));

  state.detail = diskDetail({ disk: null, discovery: discovery({ identity: '<b>x</b>' }) });
  body = (await get(app, DISK_PATH)).body;
  assert.ok(!body.includes('<b>x</b>'));
  assert.ok(section(body, 'tab-history').includes('Disk usage of &lt;b&gt;x&lt;/b&gt;, last 24h</title>'));

  const name = `x${evil}`;
  const s2 = { detail: diskDetail({ disk: null, discovery: null, check: { name } }), latest: null, results: [], nextCursor: null, buckets, incidents: [] };
  const { app: app2 } = await withDisk(t, {}, checkApi(encodeURIComponent(name), s2));
  const res = await get(app2, `/checks/${encodeURIComponent(name)}`);
  assert.equal(res.status, 200);
  assert.ok(!res.body.includes('<script>alert(1)'));
  assert.ok(res.body.includes(`Disk usage of x${escaped}, last 24h</title>`), section(res.body, 'tab-history'));
});

test('disk usage empty state', async t => {
  const { app, state } = await withDisk(t, {
    buckets: [bucket(hourStart), bucket(hourStart - HOUR)],
  });
  const check = async what => {
    const hist = section((await get(app, `${DISK_PATH}?range=24h`)).body, 'tab-history');
    assert.ok(hist.includes('<h3 id="disk-usage-h">Disk usage</h3>'), what);
    assert.ok(hist.includes('No usage history yet'), what);
    assert.ok(!hist.includes('<svg class="uptight-usage-chart"'), what);
    assert.ok(hist.includes('<svg class="uptight-hbar"'), what);
  };
  await check('null values');
  state.buckets = [];
  await check('no buckets');
  state.buckets = [{ t: iso(hourStart), total: 1, up: 1, warning: 0, down: 0, avg_ms: 1, min_ms: 1, max_ms: 1 }];
  await check('no max_value key');
});

test('disk usage is hidden for an older central', async t => {
  const d = diskDetail();
  delete d.disk_spec;
  const { app } = await withDisk(t, { detail: d, buckets: [bucket(hourStart, { max_value: 50 })] });
  const hist = section((await get(app, `${DISK_PATH}?range=24h`)).body, 'tab-history');
  assert.ok(!hist.includes('Disk usage'), hist);
  assert.ok(!hist.includes('uptight-usage-chart') && !hist.includes('disk-usage-h'), hist);
  assert.ok(hist.includes('<svg class="uptight-hbar"'), hist);
});

test('disk usage without thresholds or inodes', async t => {
  const { app } = await withDisk(t, {
    detail: diskDetail({ disk_spec: null }),
    buckets: [bucket(hourStart, { max_value: 50 }), bucket(hourStart - HOUR, { max_value: 40 })],
  });
  const hist = section((await get(app, `${DISK_PATH}?range=24h`)).body, 'tab-history');
  assert.ok(hist.includes('<path class="uptight-usage-used"'), hist);
  for (const s of ['uptight-usage-warn', 'uptight-usage-crit', 'uptight-usage-inodes', 'lighter line', 'dashed:']) {
    assert.ok(!hist.includes(s), s);
  }
});

test('disk usage follows the range tabs', async t => {
  const day = utcDayStart(NOW) - 2 * 86400000;
  const { api, app } = await withDisk(t, { buckets: [bucket(day, { max_value: 72 })] });
  const hist = section((await get(app, `${DISK_PATH}?range=30d`)).body, 'tab-history');
  assert.ok(hist.includes(`<title>${iso(day).slice(0, 10)}: used 72%</title>`), hist);
  assert.ok(hist.includes('Peak used % per day'), hist);
  assert.ok(hist.includes('Disk usage of /var, last 30d</title>'), hist);
  assert.equal(lastCall(api, 'GET', DISK_HISTORY).query.get('range'), '30d');
});

test('non-disk check page has no disk usage panel', async t => {
  const { app } = await withApp(t, { buckets: [bucket(hourStart, { max_value: 50 })], detail: detail({ disk_spec: null }) });
  const { status, body } = await get(app, '/checks/portal?range=24h');
  assert.equal(status, 200);
  for (const s of ['Disk usage', 'uptight-usage-chart', 'disk-usage-h']) assert.ok(!body.includes(s), s);
  assert.ok(section(body, 'tab-history').includes('<svg class="uptight-hbar"'));
});

test('usage chart colors follow the theme', () => {
  const path = require('node:path');
  const fs = require('node:fs');
  const css = path.join(__dirname, '..', 'assets', 'css');
  // A built stylesheet is a theme's colours followed by the shared rules.
  const compile = theme => fs.readFileSync(path.join(css, `theme.${theme}.css`), 'utf8') + fs.readFileSync(path.join(css, 'base.css'), 'utf8');
  for (const theme of ['light', 'dark']) {
    const css = compile(theme);
    const used = /\.uptight-usage-used\s*\{([^}]*)\}/.exec(css);
    assert.ok(used, `${theme}: .uptight-usage-used rule`);
    const stroke = /stroke:\s*([^;]+)/.exec(used[1]);
    assert.ok(stroke && stroke[1].trim() === 'var(--accent)', `${theme}: ${used[1]}`);
    assert.match(css, /--accent:\s*#[0-9a-f]{6}/i, `${theme}: the theme sets --accent`);
    assert.match(css, /\.uptight-usage-hit\s*\{[^}]*fill:\s*transparent/, theme);
    for (const cls of ['uptight-usage-inodes', 'uptight-usage-warn', 'uptight-usage-crit', 'uptight-usage-grid', 'uptight-usage-axis', 'uptight-usage-chart']) {
      assert.ok(css.includes(`.${cls}`), `${theme}: ${cls}`);
    }
  }
});

// run_from (probe locations).

function loc(o = {}) {
  return { name: 'app-qa-01', status: 'down', since: MIN_AGO, last_result_at: MIN_AGO, latency_ms: 35, message: 'connect timeout', stale: false, steps: [], ...o };
}

function probeDetail(o = {}) {
  return detail({
    locations: [
      loc(),
      loc({ name: 'app-qa-02', status: 'unknown', since: null, last_result_at: null, latency_ms: 0, message: 'agent app-qa-02 is silent', stale: true }),
    ],
    quorum: 1,
    locations_note: '',
    ...o,
  });
}

test('check page shows the Locations table', async t => {
  const { app } = await withApp(t, { detail: probeDetail() });
  const { status, body } = await get(app, '/checks/portal');
  assert.equal(status, 200);
  assert.ok(body.includes('data-locations'));
  assert.ok(body.includes('<h2>Locations</h2>'));
  assert.ok(body.includes('Down or warning when 1 of 2 locations agree; stale locations count as neither.'));
  assert.ok(body.includes('app-qa-01'));
  assert.ok(body.includes('35 ms'));
  assert.ok(body.includes('connect timeout'));
  assert.equal(body.split('<span class="badge designation">stale</span>').length - 1, 1);
  assert.match(body, /app-qa-02<\/td>.*?<td>—<\/td>/s);
  assert.ok(!body.includes('data-locations-note'), 'no note when empty');
  // The section sits before the actions.
  assert.ok(body.indexOf('data-locations') < body.indexOf('uptight-actions'));
});

test('Locations with no location and a note', async t => {
  const { app } = await withApp(t, { detail: probeDetail({ locations: [], quorum: 0, locations_note: '12 agents matched; using the first 10' }) });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('No location: no live agent matches run_from.agents.'));
  assert.match(body, /<p class="help-text" data-locations-note>12 agents matched; using the first 10<\/p>/);
});

test('locations table escapes every field', async t => {
  const X = '<img src=x onerror=1>';
  const { app } = await withApp(t, { detail: probeDetail({ locations: [loc({ name: X, message: X })], locations_note: X }) });
  const { body } = await get(app, '/checks/portal');
  assert.ok(!body.includes('<img src=x'));
  assert.equal(body.split('&lt;img src=x onerror=1&gt;').length - 1, 5);
});

test('no Locations section for a plain check', async t => {
  const { app } = await withApp(t, { detail: detail({ locations: null }) });
  const { body } = await get(app, '/checks/portal');
  assert.ok(!body.includes('data-locations'));
  assert.match(body, /<a href="#tab-latest"[^>]*>Latest run<\/a>/);
  assert.ok(!body.includes('Latest run per location'));
  assert.ok(!body.includes('up results do not record their location'));
});

test('run_from check latest tab shows per-location runs, not the newest row', async t => {
  const { app } = await withApp(t, {
    results: [result({ status: 'up', steps: [step()] })],
    detail: probeDetail({
      locations: [
        loc({ steps: [step({ name: 'GET /', status: 'down', message: '503' }), step({ index: 2, status: 'down', message: '<img src=x onerror=1>' })] }),
      ],
    }),
  });
  const { body } = await get(app, '/checks/portal');
  assert.match(body, /<a href="#tab-latest"[^>]*>Latest run per location<\/a>/);
  const latest = section(body, 'tab-latest');
  assert.ok(latest.includes('<h3>app-qa-01</h3>'));
  assert.ok(latest.includes('503'));
  assert.ok(latest.includes('connect timeout'));
  assert.ok(latest.includes(fmtTime(MIN_AGO)));
  assert.ok(!body.includes('All steps passed'));
  assert.ok(latest.includes('&lt;img src=x onerror=1&gt;'));
  assert.ok(!body.includes('<img src=x'));
  assert.ok(section(body, 'tab-history').includes('Results from every location; up results do not record their location.'));
  assert.ok(section(body, 'tab-results').includes('Results from every location; up results do not record their location.'));
});

test('run_from test now renders queued, refused and central', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/checks/portal/test': () => [202, {
      probe: true,
      locations: [
        { name: 'app-qa-01', queued: true, message: '', expected_within_ms: 40000 },
        { name: '<b>x</b>', queued: false, message: '<i>silent</i>', expected_within_ms: 0 },
      ],
      central: { status: 'up', message: '200 · 3ms', latency_ms: 3, at: MIN_AGO, steps: [], certs: [] },
      run_now_since: '0.5.0',
    }],
  });
  const res = await postPartial(app, '/checks/portal/test');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('Queued on app-qa-01; result in about 40s'));
  assert.ok(res.body.includes('&lt;b&gt;x&lt;/b&gt;: &lt;i&gt;silent&lt;/i&gt;'));
  assert.ok(res.body.includes('<h3>central</h3>'));
  assert.ok(res.body.includes('200 · 3ms'));
  assert.ok(res.body.includes('Results arrive per location'));
  assert.ok(!res.body.includes('<b>x'));
  assert.ok(!res.body.includes('<script'));
  assert.ok(!res.body.includes('data-run-now-poll'));
  assert.ok(!res.body.includes('<html'));
});

test('run_from test now shows a central failure after queueing', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/checks/portal/test': () => [202, {
      probe: true,
      locations: [{ name: 'app-qa-01', queued: true, message: '', expected_within_ms: 0 }],
      central: null,
      central_error: '<b>dial</b> refused',
      run_now_since: '0.5.0',
    }],
  });
  const res = await postPartial(app, '/checks/portal/test');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('Queued on app-qa-01; result in about 60s'));
  assert.ok(res.body.includes('central: &lt;b&gt;dial&lt;/b&gt; refused'));
  assert.ok(!res.body.includes('<b>dial'));
  assert.ok(!res.body.includes('<h3>central</h3>'));
});

test('new form templates show a commented run_from example', async t => {
  const { app } = await withApp(t);
  for (const type of ['http', 'http-flow', 'tcp', 'cert', 'dns']) {
    const ta = textarea((await get(app, `/checks/new?type=${type}`)).body);
    assert.ok(ta.includes('# run_from:'), type);
    assert.ok(ta.includes('#   quorum: 1'), type);
    assert.ok(ta.includes('probes.secret_hosts'), type);
  }
  const ping = textarea((await get(app, '/checks/new?type=ping')).body);
  assert.ok(!ping.includes('run_from'), ping);
});

const HOST = {
  kind: 'memory', source: 'host', pct: 91, pressure_pct: 3, window_s: 300, covered_s: 300, warming_up: false,
  used_bytes: 7816840192, total_bytes: 8589934592, oom_kills: 0,
};
const HOST_SPEC = { warn_pct: 90, crit_pct: 95, window_s: 300, pressure_warn_pct: 40 };
const HOST_PATH = '/checks/app-01%3Amemory';

// hostDetail is the detail of the discovered memory check app-01:memory.
function hostDetail(o = {}) {
  return detail({
    definition_yaml: '',
    ownership: DISK_OWNERSHIP,
    host: HOST,
    discovery: null,
    host_spec: HOST_SPEC,
    ...o,
    check: {
      name: 'app-01:memory', type: 'memory', owner: 'agent', source: 'discovered', agent_id: 'a1', host: 'app-01',
      status: 'warning', message: 'memory 91% used (7.3 of 8.0 GiB, 5m avg)', ...o.check,
    },
  });
}

async function withHost(t, state = {}, extra = {}) {
  const s = { detail: hostDetail(), latest: null, results: [], nextCursor: null, buckets: [], incidents: [], ...state };
  const r = await withApp(t, {}, { ...checkApi('app-01%3Amemory', s), ...extra });
  return { ...r, state: s };
}

test('host check page shows the latest measurement', async t => {
  const { app, state } = await withHost(t, { results: [result({ status: 'warning', message: 'memory 91% used (7.3 of 8.0 GiB, 5m avg)' })] });
  const { status, body } = await get(app, HOST_PATH);
  assert.equal(status, 200);
  let latest = section(body, 'tab-latest');
  for (const s of ['<table class="uptight-host">', '91%', '7.3 GiB of 8.0 GiB', '5m average', '3% of the window', 'this host']) {
    assert.ok(latest.includes(s), s);
  }
  assert.match(latest, /<th>Used<\/th><td>91%<\/td>/);
  assert.match(latest, /<th>OOM kills in window<\/th><td>0<\/td>/);
  assert.ok(!latest.includes('uptight-disk'), latest);

  const msg = 'memory 41% used (3.3 of 8.0 GiB, 5m avg)';
  state.detail = hostDetail({ check: { status: 'up', message: msg } });
  state.results = [result({ status: 'up', message: '' })];
  latest = section((await get(app, HOST_PATH)).body, 'tab-latest');
  assert.ok(latest.includes(msg), latest);
  assert.ok(!latest.includes('All steps passed'), latest);
});

test('host check page charts usage', async t => {
  const { app } = await withHost(t, {
    buckets: [bucket(hourStart, { max_value: 91, max_value2: 3 }), bucket(hourStart - HOUR, { max_value: 80 })],
  });
  const hist = section((await get(app, `${HOST_PATH}?range=24h`)).body, 'tab-history');
  for (const s of [
    '<h3 id="disk-usage-h">Memory used %</h3>',
    'class="uptight-usage-warn"',
    'class="uptight-usage-crit"',
    'warn 90%',
    'crit 95%',
    'Memory used % of app-01, last 24h</title>',
    `<title>${fmtSlot(hourStart)}: used 91%, pressure 3%</title>`,
    'Peak used % per hour',
    'lighter line: pressure % (tasks stalled)',
    `Peak 91% on ${fmtSlot(hourStart)}; now 91%`,
  ]) {
    assert.ok(hist.includes(s), s);
  }
  assert.ok(!hist.includes('Disk usage'), hist);
  assert.ok(!/<script|\son\w+=|\sstyle=/i.test(hist), 'no script, handler or style attribute');
});

test('host check page without host_spec has no chart', async t => {
  const d = hostDetail();
  delete d.host_spec;
  const { app } = await withHost(t, { detail: d, buckets: [bucket(hourStart, { max_value: 50 })] });
  const hist = section((await get(app, `${HOST_PATH}?range=24h`)).body, 'tab-history');
  assert.ok(!hist.includes('uptight-usage-chart'), hist);
  assert.ok(!hist.includes('Memory used %'), hist);
  assert.ok(hist.includes('class="uptight-hbar"'), 'the status bar still renders');
});

test('check detail escapes host fields', async t => {
  const msg = '<script>m</script>';
  const { app } = await withHost(t, {
    detail: hostDetail({
      check: { name: 'app-01:memory', type: 'io', host: 'h<script>x</script>', message: msg },
      host: { kind: 'io', source: '"><b>x', pct: 96, pressure_pct: null, window_s: 300, covered_s: 300, warming_up: false, device: '<img src=x onerror=alert(1)>' },
      host_spec: { warn_pct: 90, crit_pct: 98, window_s: 300, pressure_warn_pct: 40 },
    }),
    results: [result({ status: 'warning', message: msg })],
    buckets: [bucket(hourStart, { max_value: 96 })],
  });
  const { status, body } = await get(app, HOST_PATH);
  assert.equal(status, 200);
  assert.ok(body.includes('&lt;img src=x onerror=alert(1)&gt;'), body);
  assert.ok(body.includes('&#34;&gt;&lt;b&gt;x'), body);
  assert.ok(body.includes('&lt;script&gt;m&lt;/script&gt;'), body);
  const hist = section(body, 'tab-history');
  assert.ok(hist.includes('Disk busy % of h&lt;script&gt;x&lt;/script&gt;, last 24h</title>'), hist);
  for (const raw of ['<img src=x', '"><b>x', '<script>m</script>', 'h<script>x</script>']) {
    assert.ok(!body.includes(raw), raw);
  }
});

test('host warm-up and missing values', async t => {
  const { app, state } = await withHost(t, {
    detail: hostDetail({ host: { ...HOST, warming_up: true, covered_s: 120, pressure_pct: null, oom_kills: null } }),
  });
  let latest = section((await get(app, HOST_PATH)).body, 'tab-latest');
  assert.ok(latest.includes('collecting samples: 2m of 5m'), latest);
  assert.ok(latest.includes('not available on this kernel'), latest);
  assert.match(latest, /<th>OOM kills in window<\/th><td>not reported<\/td>/);
  assert.ok(!latest.includes('5m average'), latest);

  state.detail = hostDetail({
    check: { type: 'io' },
    host: { kind: 'io', source: 'cgroup v2', pct: null, pressure_pct: 12, window_s: 300, covered_s: 300, warming_up: false },
  });
  latest = section((await get(app, HOST_PATH)).body, 'tab-latest');
  assert.match(latest, /<th>Busy<\/th><td>not measured<\/td>/);
  assert.match(latest, /<th>Busiest disk<\/th><td[^>]*>not visible<\/td>/);
  assert.ok(latest.includes('container (cgroup v2)'), latest);
  assert.ok(latest.includes('12% of the window'), latest);

  state.detail = hostDetail({
    check: { type: 'io' },
    host: { kind: 'io', source: 'cgroup v1', pct: 96, pressure_pct: null, window_s: 300, covered_s: 300, warming_up: false, device: 'sda', host_device: true },
  });
  latest = section((await get(app, HOST_PATH)).body, 'tab-latest');
  assert.match(latest, /<th>Busiest disk<\/th><td[^>]*>sda \(host disk\)<\/td>/);
  assert.ok(latest.includes('container (cgroup v1)'), latest);
});

test('container cpu detail', async t => {
  const { app } = await withHost(t, {
    detail: hostDetail({
      check: { type: 'cpu', message: 'cpu 93% busy (5m avg, of container limit 2 CPUs)' },
      host: { kind: 'cpu', source: 'cgroup v2', pct: 93, pressure_pct: 5, window_s: 300, covered_s: 300, warming_up: false, cpus: 2, limited: true },
    }),
  });
  const latest = section((await get(app, HOST_PATH)).body, 'tab-latest');
  assert.ok(latest.includes('2 (container limit)'), latest);
  assert.ok(latest.includes('container (cgroup v2)'), latest);
  assert.match(latest, /<th>Busy<\/th><td>93%<\/td>/);
  assert.ok(!latest.includes('OOM kills'), latest);
});

test('memory limit detail', async t => {
  const { app } = await withHost(t, {
    detail: hostDetail({ host: { ...HOST, source: 'cgroup v2', limited: true, used_bytes: 488636416, total_bytes: 536870912, oom_kills: 2 } }),
  });
  const latest = section((await get(app, HOST_PATH)).body, 'tab-latest');
  assert.ok(latest.includes('466.0 MiB of 512.0 MiB limit'), latest);
  assert.match(latest, /<th>OOM kills in window<\/th><td>2<\/td>/);
});

// criticalDisk is withDisk state for app-01:disk:var down for an hour, with
// a down latest result, a warning result, a down incident and one down
// history bucket; labels adds the 0.7.1 status_label and level_label.
function criticalDisk(labels) {
  const lab = (k, v) => (labels ? { [k]: v } : {});
  const hourStart = Math.floor(NOW / 3600000) * 3600000;
  return {
    detail: diskDetail({ check: { status: 'down', since: HOUR_AGO, message: '/var 96% used', ...lab('status_label', 'critical') } }),
    results: [
      result({ status: 'down', message: '/var 96% used', ...lab('status_label', 'critical') }),
      result({ time: HOUR_AGO, status: 'warning', message: '/var 91% used', ...lab('status_label', 'warning') }),
    ],
    incidents: [{ id: 7, opened_at: HOUR_AGO, resolved_at: null, level: 'down', duration_ms: 3600000, message: '/var 96% used', acked_by: '', ...lab('level_label', 'critical') }],
    buckets: [{ t: new Date(hourStart).toISOString(), total: 4, up: 3, warning: 0, down: 1 }],
  };
}

function assertCriticalDisk(body) {
  const CRIT = '<span class="badge negative">Critical</span>';
  assert.ok(body.includes(`app-01:disk:var ${CRIT}</h1>`), 'h1 badge');
  assert.ok(body.includes('critical for 1h'), 'help line');
  assert.ok(section(body, 'tab-latest').includes(CRIT), 'latest badge');
  const results = section(body, 'tab-results');
  assert.ok(results.includes(`<td>${CRIT}</td>`), results);
  assert.ok(results.includes('<td><span class="badge actionable">Warning</span></td>'), results);
  assert.ok(section(body, 'tab-incidents').includes(`<td>${CRIT}</td>`), 'incidents tab badge');
  const history = section(body, 'tab-history');
  assert.ok(history.includes('<i class="uptight-key uptight-key-d"></i> critical <i'), history);
  assert.match(history, /data-history-summary>[^<]*% critical/);
  assert.ok(!body.includes('<span class="badge negative">Down</span>'), 'no Down badge');
}

test('check page reads critical for a down disk', async t => {
  const { app } = await withDisk(t, criticalDisk(true));
  const { status, body } = await get(app, '/checks/app-01%3Adisk%3Avar');
  assert.equal(status, 200);
  assertCriticalDisk(body);
});

test('older central: check page derives critical from the type', async t => {
  const { app } = await withDisk(t, criticalDisk(false));
  const { body } = await get(app, '/checks/app-01%3Adisk%3Avar');
  assertCriticalDisk(body);
});

test('check page keeps down for an http check', async t => {
  const hourStart = Math.floor(NOW / 3600000) * 3600000;
  const { app } = await withApp(t, {
    detail: detail({ check: { status: 'down', since: HOUR_AGO, status_label: 'down' } }),
    results: [result({ status: 'down', message: 'HTTP 500', status_label: 'down' })],
    incidents: [{ id: 8, opened_at: HOUR_AGO, resolved_at: null, level: 'down', level_label: 'down', duration_ms: 1, message: 'm', acked_by: '' }],
    buckets: [{ t: new Date(hourStart).toISOString(), total: 2, up: 1, warning: 0, down: 1 }],
  });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('portal <span class="badge negative">Down</span></h1>'), 'h1 badge');
  assert.ok(section(body, 'tab-incidents').includes('<td><span class="badge negative">Down</span></td>'));
  assert.ok(!body.includes('Critical'));
  assert.ok(!body.includes('critical for'));
  assert.ok(body.includes('down for 1h'));
  assert.ok(section(body, 'tab-history').includes('</i> down <i'));
  assert.match(section(body, 'tab-history'), /data-history-summary>[^<]*% down/);
});

test('checks list badges a down disk critical', async t => {
  const list = [
    checkRow({ id: 1, name: 'app-01:disk:var', type: 'disk', owner: 'agent' }),
    checkRow({ id: 2, name: 'portal' }),
  ];
  const { app } = await withApp(t, { list, total: 2 });
  const { body } = await get(app, '/checks?status=down');
  const tr = name => {
    const m = new RegExp(`<tr[^>]*>(?:(?!</tr>)[\\s\\S])*/checks/${name}"(?:(?!</tr>)[\\s\\S])*</tr>`).exec(body);
    assert.ok(m, name);
    return m[0];
  };
  assert.ok(tr('app-01%3Adisk%3Avar').includes('<span class="badge negative">Critical</span>'));
  const portal = tr('portal');
  assert.ok(portal.includes('<span class="badge negative">Down</span>'), portal);
  assert.ok(!portal.includes('Critical'), portal);
  assert.ok(body.includes('<option value="down" selected>Down / Critical</option>'), 'filter option');
});

test('run-now result uses status_label', async t => {
  const { app, state } = await withApp(t, { results: [result({ time: Q, status: 'down', status_label: 'critical', message: 'x' })] });
  let res = await get(app, `/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}`);
  assert.ok(res.body.includes('<span class="badge negative">Critical</span>'), res.body);
  state.results = [result({ time: Q, status: 'down', message: 'x' })];
  res = await get(app, `/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}`);
  assert.ok(res.body.includes('<span class="badge negative">Down</span>'), res.body);
});

test('run-now poll carries the check type', async t => {
  const { api, app } = await withApp(t, {}, { [`POST /api/v1/checks/${AGENT_SEG}/test`]: () => queued() });
  const res = await postPartial(app, `/checks/${AGENT_SEG}/test?type=disk`);
  assert.equal(res.status, 200);
  assert.ok(res.body.includes(`data-run-now-poll="/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}&amp;type=disk"`), res.body);
  assert.equal(lastCall(api, 'POST', `/api/v1/checks/${AGENT_SEG}/test`).query.get('type'), null, 'type is not sent to central');

  const hostile = await postPartial(app, `/checks/${AGENT_SEG}/test?type=${encodeURIComponent('"><script>&x=1')}`);
  assert.equal(hostile.status, 200);
  assert.ok(!hostile.body.includes('<script>'));
  assert.ok(hostile.body.includes(`&amp;type=${encodeURIComponent('"><script>&x=1')}"`), hostile.body);
});

test('run-now result derives Critical from the type on an older central', async t => {
  const { app, state } = await withApp(t, { results: [result({ time: Q, status: 'down', message: 'x' })] });
  const at = `/checks/${AGENT_SEG}/latest-result?after=${encodeURIComponent(Q)}`;
  let res = await get(app, `${at}&type=disk`);
  assert.ok(res.body.includes('<span class="badge negative">Critical</span>'), res.body);
  res = await get(app, `${at}&type=pm2`);
  assert.ok(res.body.includes('<span class="badge negative">Down</span>'), res.body);
  // central's label wins over the type.
  state.results = [result({ time: Q, status: 'down', status_label: 'down', message: 'x' })];
  res = await get(app, `${at}&type=disk`);
  assert.ok(res.body.includes('<span class="badge negative">Down</span>'), res.body);
});

test('check page ignores hostile labels', async t => {
  const X = '<script>l</script>';
  const s = criticalDisk(false);
  s.detail.check.status_label = X;
  s.results = s.results.map(r => ({ ...r, status_label: X }));
  s.incidents = s.incidents.map(i => ({ ...i, level_label: X }));
  const { app } = await withDisk(t, s);
  const { body } = await get(app, '/checks/app-01%3Adisk%3Avar');
  assert.ok(!body.includes('<script>l'), 'hostile label not rendered raw');
  assert.ok(!body.includes('&lt;script&gt;l'), 'hostile label not rendered at all');
  assertCriticalDisk(body);
});

test('checks owner filter offers security alerts', async t => {
  const withVulns = { ...SUMMARY, vulnerabilities: { enabled: true, pending: false, actionable: 1 } };
  const { api, app } = await withApp(t, {}, { 'GET /api/v1/summary': () => [200, withVulns] });
  const res = await get(app, '/checks?owner=central');
  assert.ok(res.body.includes('<option value="central" selected>security</option>'));
  assert.equal(lastCall(api, 'GET', '/api/v1/checks').query.get('owner'), 'central');

  const old = await withApp(t);
  const r2 = await get(old.app, '/checks');
  assert.ok(!r2.body.includes('<option value="central"'));

  const list = [checkRow({ name: 'vuln:prod:CVE-2024-6387', owner: 'central', type: 'vulnerability', source: 'vulnerability' })];
  const listed = await withApp(t, { list, total: 1 });
  assert.ok((await get(listed.app, '/checks?owner=central')).body.includes('badge designation">security'));
});

test('vulnerability check page has no Test now', async t => {
  const seg = 'vuln%3Aprod%3ACVE-2024-6387';
  const s = { detail: detail({ check: { name: 'vuln:prod:CVE-2024-6387', type: 'vulnerability', owner: 'central', source: 'vulnerability' },
    ownership: { owner: 'central', editable: false } }), latest: null, results: [], nextCursor: null, buckets: [], incidents: [] };
  const { app } = await withApp(t, s, checkApi(seg, s));
  const res = await get(app, `/checks/${seg}`);
  assert.equal(res.status, 200);
  assert.ok(!res.body.includes('>Test now<'));
  assert.ok(!res.body.includes('/test"'));
  assert.ok(res.body.includes("Central's vulnerability check; it is evaluated every 5 minutes."));
  assert.ok(res.body.includes('<a class="button" href="/security/CVE-2024-6387">See CVE-2024-6387</a>'));

  const bseg = 'vuln%3Aprod%3A%3Cscript%3E';
  const b = { ...s, detail: detail({ check: { name: 'vuln:prod:<script>', type: 'vulnerability', owner: 'central' } }) };
  const bad = await withApp(t, b, checkApi(bseg, b));
  const r2 = await get(bad.app, `/checks/${bseg}`);
  assert.equal(r2.status, 200);
  assert.ok(!r2.body.includes('href="/security/'));
  assert.ok(!r2.body.includes('<script>'));
  assert.ok(r2.body.includes('vuln:prod:&lt;script&gt;'));
});

const IM_MESSAGE = 'INTERMITTENT: <b>n [<i>e] 3 of the last 10 runs failed (<script>m</script>)';

function imDetail(im = {}) {
  return detail({
    check: { name: '<b>n', env: '<i>e', status: 'warning', status_label: 'warning', intermittent: true, message: IM_MESSAGE },
    intermittent: {
      incident_id: 7, opened_at: MIN_AGO, failures: 3, runs: 10, of: 10, location: '<b>loc',
      last_failure: '<img src=x onerror=1>', last_failure_at: MIN_AGO, message: IM_MESSAGE, ...im,
    },
  });
}

test('intermittent banner shows the counts and the last failure, escaped', async t => {
  const { app } = await withApp(t, { detail: imDetail() });
  const { status, body } = await get(app, '/checks/portal');
  assert.equal(status, 200);
  for (const s of [
    'data-intermittent', 'Intermittent: 3 of the last 10 runs failed at &lt;b&gt;loc',
    '&lt;img src=x onerror=1&gt;', 'href="/incidents/7"', 'INTERMITTENT</span>', '12 min ago',
  ]) {
    assert.ok(body.includes(s), s);
  }
  for (const s of ['<img src=x', '<script>m', '<b>n', '<i>e', '<b>loc']) {
    assert.ok(!body.includes(s), s);
  }
  const banner = /<div class="alert warning" data-intermittent>[\s\S]*?<\/div>/.exec(body);
  assert.ok(banner, 'banner present');
  assert.ok(banner[0].includes('icon-warning'));
  assert.ok(banner[0].includes('Incident #7</a>'));
});

test('intermittent banner falls back to the incident message before the leader has counts', async t => {
  const { app } = await withApp(t, { detail: imDetail({ runs: 0, failures: 0, last_failure: '', last_failure_at: null, location: '' }) });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('data-intermittent'));
  assert.ok(body.includes('Intermittent: INTERMITTENT: &lt;b&gt;n [&lt;i&gt;e] 3 of the last 10 runs failed (&lt;script&gt;m&lt;/script&gt;)'));
  assert.ok(!body.includes('of the last 0 runs'));
  assert.ok(!body.includes('<script>m'));
});

test('intermittent banner falls back to the incident message while no failure is counted', async t => {
  const { app } = await withApp(t, { detail: imDetail({ runs: 4, failures: 0, last_failure: '', last_failure_at: null }) });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('data-intermittent'));
  assert.ok(body.includes('Intermittent: INTERMITTENT: &lt;b&gt;n [&lt;i&gt;e] 3 of the last 10 runs failed (&lt;script&gt;m&lt;/script&gt;)'));
  assert.ok(!body.includes('0 of the last 4 runs'));
  assert.ok(!body.includes('Last failure'));
  assert.ok(!body.includes('<script>m'));
});

test('intermittent banner links its incident only when the id is an integer', async t => {
  const { app } = await withApp(t, { detail: imDetail({ incident_id: '7"><b>x' }) });
  const { body } = await get(app, '/checks/portal');
  assert.ok(body.includes('data-intermittent'));
  assert.ok(!body.includes('href="/incidents/7&quot;'));
  assert.ok(!body.includes('<b>x'));
});

test('no intermittent banner or badge from an older central', async t => {
  const { app } = await withApp(t, { list: [checkRow()], total: 1 });
  const det = await get(app, '/checks/portal');
  assert.ok(!det.body.includes('data-intermittent'));
  assert.ok(!det.body.includes('INTERMITTENT</span>'));
  const list = await get(app, '/checks');
  assert.ok(!list.body.includes('INTERMITTENT</span>'));
});

test('check page incidents tab labels the intermittent incident, escaped', async t => {
  const base = { check: 'portal', opened_at: MIN_AGO, resolved_at: null, duration_ms: 60000, acked_at: null, acked_by: '', held: false, muted: false };
  const { app } = await withApp(t, {
    incidents: [
      { ...base, id: 9, kind: 'intermittent', level: 'warning', level_label: 'warning', message: 'INTERMITTENT: <b>n [<i>e] 3 of the last 10 runs failed (<script>x</script>)' },
      { ...base, id: 8, kind: 'status', level: 'down', level_label: 'down', message: 'HTTP 500', resolved_at: MIN_AGO },
    ],
  });
  const { body } = await get(app, '/checks/portal');
  const tab = section(body, 'tab-incidents');
  assert.equal((tab.match(/INTERMITTENT<\/span>/g) || []).length, 1);
  assert.ok(tab.includes('INTERMITTENT: &lt;b&gt;n [&lt;i&gt;e] 3 of the last 10 runs failed (&lt;script&gt;x&lt;/script&gt;)'));
  assert.ok(!body.includes('<script>x'));
});

test('checks list shows an intermittent check as warning with the INTERMITTENT badge', async t => {
  const { app } = await withApp(t, {
    list: [checkRow({ name: '<b>c', status: 'warning', status_label: 'warning', intermittent: true, message: '<script>x</script>' })],
    total: 1,
  });
  const { status, body } = await get(app, '/checks');
  assert.equal(status, 200);
  assert.ok(body.includes('<span class="badge actionable">Warning</span>'));
  assert.equal((body.match(/INTERMITTENT<\/span>/g) || []).length, 1);
  assert.ok(body.includes('&lt;b&gt;c'));
  assert.ok(!body.includes('<b>c'));
  assert.ok(!body.includes('<script>x'));
});

test('check page explains how the check works; data source checks offer no Test now', async t => {
  const { app, state: s } = await withApp(t, { detail: detail() });
  let { body } = await get(app, '/checks/portal');
  assert.match(body, /<details class="frame frame-section margin-bottom" data-how-check-works>/);
  assert.match(body, /Run by central every 1m: an HTTP request, defined in checks\/portal\.yaml\./);
  assert.ok(body.includes('Test now'));

  s.detail = detail({ check: { type: 'disk', owner: 'source', source: 'data_source', host: 'db-<01>', file: '',
    tags: { source: 'tele<graf>', host: 'db-<01>' } },
    disk: { mount: '/var', fstype: '', device: '', size_bytes: 0, used_bytes: 0, avail_bytes: 0, used_pct: 96 } });
  ({ body } = await get(app, '/checks/portal'));
  assert.match(body, /Reported by the data source tele&lt;graf&gt; for db-&lt;01&gt;\./);
  assert.ok(!body.includes('tele<graf>'));
  assert.ok(!body.includes('Test now'));
  assert.match(body, /<span class="help-text" data-source-run>Reported by the data source tele&lt;graf&gt; for db-&lt;01&gt;; each result appears below/);
  assert.ok(!body.includes('Runs on the agent'));
  // A source that reported no sizes, filesystem or device: those rows are left out.
  assert.match(body, /<tr><th>Mount<\/th><td class="word-break">\/var<\/td><\/tr>/);
  assert.ok(!body.includes('<th>Size</th>'));
  assert.ok(!body.includes('<th>Filesystem</th>'));
  assert.match(body, /<tr><th>Used %<\/th><td>96%<\/td><\/tr>/);
});

test('zip download check keeps file count and size on up runs and shows setting', async t => {
  const d = detail({
    check: { type: 'http', status: 'up', message: '200 · 42ms · 3 files, 1.2 KiB' },
    settings: { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2, zip: true },
  });
  const { app } = await withApp(t, {
    detail: d,
    results: [result({ status: 'up', message: '200 · 42ms · 3 files, 1.2 KiB <script>x</script>' })],
  });
  const { body } = await get(app, '/checks/portal');
  const latest = section(body, 'tab-latest');
  assert.ok(latest.includes('200 · 42ms · 3 files, 1.2 KiB &lt;script&gt;x&lt;/script&gt;'));
  assert.ok(!latest.includes('All steps passed'));
  assert.ok(!latest.includes('<script>x'));
  const results = section(body, 'tab-results');
  assert.ok(results.includes('200 · 42ms · 3 files, 1.2 KiB &lt;script&gt;x&lt;/script&gt;'));
  const cfg = section(body, 'tab-config');
  assert.ok(cfg.includes('<li>Zip download: verified (must open)</li>'));
});

test('HTTP phase timings and download size render across latest, results, steps, test now, and run now', async t => {
  const timing = { dns_ms: 5, connect_ms: 8, tls_ms: 12, wait_ms: 24, download_ms: 6, bytes: 4096 };
  const steps = [{ index: 1, name: 'fetch', method: 'GET', url: 'https://example.test/', http_status: 200, status: 'up', latency_ms: 55, message: 'ok', timing }];
  const { app } = await withApp(t, {
    detail: detail({ check: { type: 'http', status: 'up' } }),
    results: [result({ status: 'up', latency_ms: 55, steps, timing })],
  }, {
    'POST /api/v1/checks/portal/test': () => [200, { status: 'up', message: '200 · 55ms', latency_ms: 55, at: MIN_AGO, timing, steps, certs: [] }],
  });

  const { body } = await get(app, '/checks/portal');
  const wantText = 'DNS 5 ms · connect 8 ms · TLS 12 ms · wait 24 ms · download 6 ms · size 4.0 KiB';
  assert.ok(section(body, 'tab-latest').includes(wantText));
  const recent = section(body, 'tab-results');
  assert.ok(recent.includes(wantText));
  assert.equal((recent.match(/data-http-timing/g) || []).length, 2, 'result row and its step row both display timing');

  const partial = await postPartial(app, '/checks/portal/test');
  assert.equal(partial.status, 200);
  assert.ok(partial.body.includes(wantText));

  const runNow = await get(app, `/checks/portal/latest-result?after=${encodeURIComponent(new Date(NOW - 3600000).toISOString())}`);
  assert.equal(runNow.status, 200);
  assert.ok(runNow.body.includes(wantText));
});
