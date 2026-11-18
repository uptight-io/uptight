'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const NOW = Date.now();
const MIN_AGO = new Date(NOW - 12 * 60000).toISOString();
const HOUR_AGO = new Date(NOW - 3600 * 1000 - 5000).toISOString();

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

function item(o = {}) {
  return {
    name: 'acme', title: 'Acme status', owner: 'git', file: 'status.yaml', overall: 'operational', version: 0,
    services: 2, note: null, ...o,
  };
}

function days(n, state = 'up') {
  return Array.from({ length: n }, (_, i) => ({ date: new Date(NOW - (n - 1 - i) * 86400000).toISOString().slice(0, 10), state }));
}

function note(o = {}) {
  return {
    id: 7, page: 'acme', level: 'degraded', message: 'Slow logins', created_by: 'alice', created_at: MIN_AGO,
    cleared_at: null, cleared_by: '', ...o,
  };
}

function page(o = {}) {
  return {
    title: 'Acme status', logo_url: '', overall: 'degraded',
    note: { message: 'Slow logins', level: 'degraded', posted_at: MIN_AGO },
    services: [
      { display: 'Portal', status: 'degraded', uptime_pct: 99.95, days: days(90) },
      { display: 'API', status: 'unknown', uptime_pct: null, days: days(90, 'unknown') },
    ],
    generated_at: MIN_AGO,
    name: 'acme', owner: 'ui', file: 'ui', service_names: ['portal', 'api'],
    notes: [note(), note({ id: 6, level: 'info', message: 'Old', cleared_at: HOUR_AGO, cleared_by: 'bob', created_at: HOUR_AGO })],
    ...o,
  };
}

async function withApp(t, state = {}, extra = {}) {
  const s = { items: [item()], detail: page(), ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/status-pages': () => [200, { items: s.items, next_cursor: null }],
    'GET /api/v1/status-pages/acme': () => [200, s.detail],
    'POST /api/v1/status-pages/acme/notes': () => [201, note()],
    'DELETE /api/v1/status-pages/acme/notes/7': () => [204],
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

async function post(app, path, fields = {}) {
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ _csrf: tokenFor('alice'), ...fields }),
  });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

function lastCall(api, method, path) {
  return api.calls.filter(c => c.method === method && c.path === path).at(-1);
}

function textarea(body) {
  const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
  assert.ok(m, 'spec textarea present');
  return m[1].replace(/^\n/, '');
}

test('list shows pages, owner and status', async t => {
  const { app } = await withApp(t, {
    items: [
      item(),
      item({ name: 'ui-p', title: 'UI page', owner: 'ui', file: 'ui', version: 3, overall: 'outage', note: note({ level: 'outage' }) }),
    ],
  });
  const res = await get(app, '/status-pages');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('href="/status-pages" class="active" aria-current="page"'));
  assert.ok(res.body.includes('managed in git'));
  assert.ok(res.body.includes('git · status.yaml'));
  assert.ok(res.body.includes('href="/status-pages/acme"'));
  assert.ok(res.body.includes('href="/status-pages/ui-p"'));
  assert.ok(res.body.includes('href="/status-pages/ui-p/edit"'));
  assert.ok(res.body.includes('href="/status-pages/ui-p/export"'));
  assert.match(res.body, /<form[^>]*action="\/status-pages\/ui-p\/delete"[^>]*data-confirm="Delete status page ui-p\?"/);
  assert.ok(!res.body.includes('href="/status-pages/acme/edit"'));
  assert.ok(res.body.includes('UI · v3'));
  assert.ok(res.body.includes('badge negative">Outage'));
  assert.ok(res.body.includes('badge positive">Operational'));
  assert.ok(res.body.includes('badge negative">outage'), 'note level badge');
  assert.match(res.body, /href="\/status-pages\/new"/);
  assert.ok(!res.body.includes('/settings/status-pages/'));
});

test('list marks a page past the edition limit as not served', async t => {
  const why = 'more than one status page needs the Pro edition <b>';
  const { app } = await withApp(t, { items: [item(), item({ name: 'second', overall: 'operational', inactive: why })] });
  const res = await get(app, '/status-pages');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('<span class="badge designation" title="more than one status page needs the Pro edition &lt;b&gt;">not served</span>'), res.body);
  assert.equal(res.body.split('not served</span>').length - 1, 1, 'only the inactive page');
});

test('detail preview and notes', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/status-pages/acme');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('href="/status-pages" class="active" aria-current="page"'));
  const start = res.body.indexOf('<span class="hist wide">');
  assert.ok(start >= 0, 'day bar');
  const bar = res.body.slice(start, res.body.indexOf('</span>', start));
  assert.equal((bar.match(/<i/g) || []).length, 90);
  assert.ok(res.body.includes('<i class="u"></i>'), 'unknown days');
  assert.ok(res.body.includes('99.95%'));
  assert.ok(res.body.includes('—'));
  assert.ok(res.body.includes('badge actionable">Degraded'));
  assert.ok(res.body.includes('badge designation">Unknown'));
  assert.ok(res.body.includes('Portal') && res.body.includes('(portal)'));
  assert.ok(res.body.includes('(api)'));
  assert.ok(res.body.includes('Slow logins'));

  const form = /<form[^>]*action="\/status-pages\/acme\/notes"[^>]*>([\s\S]*?)<\/form>/.exec(res.body);
  assert.ok(form, 'note form');
  assert.match(form[1], /name="_csrf" value="[^"]+"/);
  assert.match(form[1], /<textarea[^>]*name="message"[^>]*maxlength="1000"|<textarea[^>]*maxlength="1000"[^>]*name="message"/);
  for (const level of ['info', 'degraded', 'outage']) assert.ok(form[1].includes(`<option value="${level}"`), level);

  const clear = /<form[^>]*action="\/status-pages\/acme\/notes\/7\/clear"[^>]*>([\s\S]*?)<\/form>/.exec(res.body);
  assert.ok(clear, 'clear form');
  assert.match(clear[0], /data-confirm=/);
  assert.match(clear[1], /name="_csrf"/);
  assert.ok(!res.body.includes('/notes/6/clear'), 'cleared notes have no clear form');
  assert.ok(res.body.includes('Posted by'));
  assert.ok(res.body.includes('bob'));

  const none = await withApp(t, { detail: page({ note: null, notes: [note({ cleared_at: MIN_AGO, cleared_by: 'bob' })] }) });
  const r2 = await get(none.app, '/status-pages/acme');
  assert.equal(r2.status, 200);
  assert.ok(!r2.body.includes('/clear"'));

  const missing = await get(app, '/status-pages/nope');
  assert.equal(missing.status, 404);
});

test('post note', async t => {
  const { app, api } = await withApp(t);
  const res = await post(app, '/status-pages/acme/notes', { message: 'Slow', level: 'degraded' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/status-pages/acme?flash=note_posted');
  const call = lastCall(api, 'POST', '/api/v1/status-pages/acme/notes');
  assert.deepEqual(call.body, { message: 'Slow', level: 'degraded' });
  assert.equal(call.headers['x-forwarded-user'], 'alice');

  const { app: bad } = await withApp(t, {}, {
    'POST /api/v1/status-pages/acme/notes': () => [400, { error: 'invalid message' }],
  });
  const r2 = await post(bad, '/status-pages/acme/notes', { message: '', level: 'degraded' });
  assert.equal(r2.status, 303);
  assert.equal(r2.headers.get('location'), '/status-pages/acme?flash=error&subject=invalid%20message');

  const flashed = await get(app, '/status-pages/acme?flash=note_posted');
  assert.ok(flashed.body.includes('Incident note posted'));
});

test('clear note', async t => {
  const { app, api } = await withApp(t);
  const res = await post(app, '/status-pages/acme/notes/7/clear');
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/status-pages/acme?flash=note_cleared');
  assert.ok(lastCall(api, 'DELETE', '/api/v1/status-pages/acme/notes/7'));

  const before = api.calls.length;
  const bad = await post(app, '/status-pages/acme/notes/x/clear');
  assert.equal(bad.status, 404);
  assert.equal(api.calls.filter(c => c.method === 'DELETE').length, 1);
  assert.ok(api.calls.slice(before).every(c => c.path === '/api/v1/summary' || c.method !== 'DELETE'));

  const gone = await post(app, '/status-pages/acme/notes/8/clear');
  assert.equal(gone.status, 303);
  assert.equal(gone.headers.get('location'), '/status-pages/acme?flash=error&subject=not%20found');

  const flashed = await get(app, '/status-pages/acme?flash=note_cleared');
  assert.ok(flashed.body.includes('Incident note cleared'));
});

test('new and edit use the editor with status-pages active', async t => {
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/config/status-pages': (req, body) => [201, { kind: 'status-pages', name: 'acme', owner: 'ui', version: 1, spec: body.spec }],
    'GET /api/v1/config/status-pages/ui-p': () => [200, { kind: 'status-pages', name: 'ui-p', owner: 'ui', file: 'ui', version: 3, spec: 'name: ui-p\n' }],
    'GET /api/v1/config/status-pages/g': () => [200, { kind: 'status-pages', name: 'g', owner: 'git', file: 'status.yaml', version: 0, spec: '' }],
    'PUT /api/v1/config/status-pages/ui-p': (req, body) => [200, { name: 'ui-p', version: body.version + 1 }],
    'DELETE /api/v1/config/status-pages/ui-p': () => [204],
    'GET /api/v1/config/status-pages/ui-p/export': () => [200, 'status_pages:\n  - name: ui-p\n', { 'Content-Type': 'text/yaml' }],
  });
  const res = await get(app, '/status-pages/new');
  assert.equal(res.status, 200);
  assert.equal(textarea(res.body), 'name:\ntitle:\nservices:\n  - service:\n    display:\n');
  assert.ok(res.body.includes('href="/status-pages" class="active" aria-current="page"'));
  assert.ok(!res.body.includes('href="/settings" class="active"'));

  const saved = await post(app, '/status-pages/new', { op: 'save', spec: 'name: acme\n' });
  assert.equal(saved.status, 303);
  assert.equal(saved.headers.get('location'), '/status-pages/acme?flash=saved&subject=acme');
  assert.deepEqual(lastCall(api, 'POST', '/api/v1/config/status-pages').body, { spec: 'name: acme\n' });

  const edit = await get(app, '/status-pages/ui-p/edit');
  assert.equal(edit.status, 200);
  assert.match(edit.body, /name="version" value="3"/);
  assert.ok(edit.body.includes('href="/status-pages" class="active" aria-current="page"'));
  const put = await post(app, '/status-pages/ui-p/edit', { op: 'save', version: '3', spec: 'name: ui-p\n' });
  assert.equal(put.status, 303);
  assert.equal(put.headers.get('location'), '/status-pages/ui-p?flash=saved&subject=ui-p');
  assert.deepEqual(lastCall(api, 'PUT', '/api/v1/config/status-pages/ui-p').body, { version: 3, spec: 'name: ui-p\n' });

  const git = await get(app, '/status-pages/g/edit');
  assert.equal(git.status, 303);
  assert.equal(git.headers.get('location'), '/status-pages?flash=git_managed&subject=status.yaml');

  const del = await post(app, '/status-pages/ui-p/delete');
  assert.equal(del.status, 303);
  assert.equal(del.headers.get('location'), '/status-pages?flash=deleted&subject=ui-p');

  const exp = await get(app, '/status-pages/ui-p/export');
  assert.equal(exp.status, 200);
  assert.equal(exp.body, 'status_pages:\n  - name: ui-p\n');
  assert.equal(exp.headers.get('content-disposition'), 'attachment; filename="ui-p.yaml"');
});

test('escapes title, display, note and service names', async t => {
  const x = n => `<img src=x onerror=${n}>`;
  const { app } = await withApp(t, {
    items: [item({ title: x(1), note: note({ message: x(9) }) })],
    detail: page({
      title: x(2),
      note: { message: x(3), level: 'outage', posted_at: MIN_AGO },
      services: [{ display: x(4), status: 'operational', uptime_pct: 100, days: days(3) }],
      service_names: [x(5)],
      notes: [note({ message: x(6), created_by: x(7) }), note({ id: 5, message: 'c', cleared_at: MIN_AGO, cleared_by: x(8) })],
    }),
  });
  const list = await get(app, '/status-pages');
  assert.equal(list.status, 200);
  assert.ok(list.body.includes('&lt;img src=x onerror=1&gt;'));
  assert.ok(!list.body.includes('<img'));

  const res = await get(app, '/status-pages/acme');
  assert.equal(res.status, 200);
  for (const n of [2, 3, 4, 5, 6, 7, 8]) assert.ok(res.body.includes(`&lt;img src=x onerror=${n}&gt;`), String(n));
  assert.ok(!res.body.includes('<img'));
});

test('public view helpers', () => {
  const view = require('../src/view');
  assert.equal(view.publicBadge('operational'), '<span class="badge positive">Operational</span>');
  assert.equal(view.publicBadge('degraded'), '<span class="badge actionable">Degraded</span>');
  assert.equal(view.publicBadge('outage'), '<span class="badge negative">Outage</span>');
  assert.equal(view.publicBadge('<x>'), '<span class="badge designation">Unknown</span>');
  assert.equal(view.dayBar([{ state: 'up' }, { state: 'degraded' }, { state: 'down' }, { state: 'unknown' }, { state: '<x>' }, null]),
    '<span class="hist wide"><i></i><i class="w"></i><i class="d"></i><i class="u"></i><i class="u"></i><i class="u"></i></span>');
  assert.equal(view.dayBar(undefined), '<span class="hist wide"></span>');
  assert.equal(view.pct(null), '—');
  assert.equal(view.pct(undefined), '—');
  assert.equal(view.pct(0), '0.00%');
  assert.equal(view.pct(99.951), '99.95%');
  assert.equal(view.stateBadges({ muted: true, flapping: true }),
    ' <span class="badge designation">muted</span> <span class="badge actionable">flapping</span>');
});
