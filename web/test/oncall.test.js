'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

function shift(channel, start, end, o = {}) {
  return {
    channel,
    start: `${start}:00Z`.replace(' ', 'T'),
    end: `${end}:00Z`.replace(' ', 'T'),
    start_local: `${start} PST`,
    end_local: `${end} PST`,
    override_id: 0,
    ...o,
  };
}

function override(o = {}) {
  return {
    id: 7, channel: 'pushover-carol', starts_at: '2026-12-04T18:00:00Z', ends_at: '2026-12-05T18:00:00Z',
    reason: 'dentist', created_by: 'bob', created_at: '2026-11-10T12:00:00Z', active: false, stale: false, ...o,
  };
}

function rotation(o = {}) {
  const shifts = [
    shift('pushover-alice', '2026-11-11 09:00', '2026-11-16 10:00'),
    shift('pushover-bob', '2026-11-16 10:00', '2026-11-23 10:00'),
    shift('pushover-carol', '2026-11-23 10:00', '2026-11-30 10:00'),
    shift('pushover-alice', '2026-11-30 10:00', '2026-12-07 10:00'),
  ];
  return {
    name: 'sre-primary',
    timezone: 'America/Los_Angeles',
    every: '1w',
    handoff: { day: 'monday', at: '10:00' },
    file: 'oncall.yaml',
    rotation: ['pushover-alice', 'pushover-bob', 'pushover-carol'],
    current: shifts[0],
    shifts,
    overrides: [override()],
    ...o,
  };
}

function channels(names) {
  return names.map(name => ({ kind: 'channels', name, owner: 'git', file: 'channels.yaml', version: 0, spec: '' }));
}

const ALL_CHANNELS = ['pushover-alice', 'pushover-bob', 'pushover-carol', 'slack-prod'];

async function withApp(t, state = {}, extra = {}) {
  const s = { items: [rotation()], channels: channels(ALL_CHANNELS), oncallStatus: 200, ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/oncall': () => (s.oncallStatus === 200 ? [200, { items: s.items }] : [s.oncallStatus, { error: 'not found' }]),
    'GET /api/v1/config/channels': () => [200, { items: s.channels, next_cursor: null }],
    'POST /api/v1/oncall/sre-primary/overrides': () => [201, override({ id: 8 })],
    'DELETE /api/v1/oncall/sre-primary/overrides/7': () => [204],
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

async function post(app, path, fields = {}, csrf = true) {
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ ...(csrf ? { _csrf: tokenFor('alice') } : {}), ...fields }),
  });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

function between(body, from, to) {
  const a = body.indexOf(from);
  assert.ok(a >= 0, from);
  const b = body.indexOf(to, a);
  assert.ok(b > a, to);
  return body.slice(a, b);
}

test('on-call page lists rotations', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/oncall');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('href="/oncall" class="active" aria-current="page"'));
  assert.ok(res.body.includes('sre-primary'));
  assert.ok(res.body.includes('America/Los_Angeles'));
  assert.ok(res.body.includes('weekly, monday 10:00 America/Los_Angeles'));
  // Now: the current channel until the next change.
  const now = between(res.body, 'Now:', '</p>');
  assert.ok(now.includes('pushover-alice'), now);
  assert.ok(now.includes('until 2026-11-16 10:00 PST'), now);
  assert.ok(!now.includes('(override)'));
  // Next 4 weeks: one row per shift.
  const shifts = between(res.body, 'Next 4 weeks', '</table>');
  assert.equal((shifts.match(/<tr>/g) || []).length - 1, 4, shifts);
  assert.ok(shifts.includes('2026-11-23 10:00 PST'));
  // Overrides with a confirmed delete form.
  const overrides = between(res.body, '<h4>Overrides</h4>', '</table>');
  assert.ok(overrides.includes('dentist') && overrides.includes('bob') && overrides.includes('pushover-carol'));
  assert.match(overrides, /<form method="post" action="\/oncall\/sre-primary\/overrides\/7\/delete"[^>]*data-confirm="Delete override 7\?"/);
  assert.match(overrides, /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/);
  // Add override form.
  const form = between(res.body, 'action="/oncall/sre-primary/overrides"', '</form>');
  assert.match(form, /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/);
  assert.equal((form.match(/type="datetime-local"/g) || []).length, 2);
  assert.ok(form.includes('America/Los_Angeles'));
  const members = between(form, '<optgroup label="Rotation">', '</optgroup>');
  assert.equal((members.match(/<option/g) || []).length, 3);
  for (const m of ['pushover-alice', 'pushover-bob', 'pushover-carol']) assert.ok(members.includes(`value="${m}"`), m);
  const others = between(form, '<optgroup label="Other channels">', '</optgroup>');
  assert.equal((others.match(/<option/g) || []).length, 1);
  assert.ok(others.includes('value="slack-prod"'));
  assert.ok(form.includes('name="reason"'));
  assert.ok(!res.body.includes('Edit rotation'));
});

test('on-call current override is marked', async t => {
  const cur = shift('pushover-carol', '2026-11-11 09:00', '2026-11-12 09:00', { override_id: 7 });
  const { app } = await withApp(t, { items: [rotation({ current: cur, shifts: [cur], overrides: [override({ active: true })] })] });
  const now = between((await get(app, '/oncall')).body, 'Now:', '</p>');
  assert.ok(now.includes('pushover-carol') && now.includes('(override)'), now);
});

test('on-call daily rotations show no handoff day', async t => {
  const { app } = await withApp(t, { items: [rotation({ every: '1d', handoff: { day: '', at: '09:00' }, timezone: 'UTC' })] });
  const res = await get(app, '/oncall');
  assert.ok(res.body.includes('daily, 09:00 UTC'));
});

test('on-call page escapes', async t => {
  const evil = 'p<img src=x onerror=1>';
  const cur = shift(evil, '2026-11-11 09:00', '2026-11-12 09:00');
  const { app } = await withApp(t, {
    items: [rotation({
      name: 'r<i>',
      rotation: [evil],
      current: cur,
      shifts: [cur],
      overrides: [override({ reason: '<script>r</script>', created_by: 'b<b>', channel: evil, stale: true })],
    })],
    channels: channels([evil, 'o<svg>']),
  });
  const res = await get(app, '/oncall');
  assert.equal(res.status, 200);
  for (const raw of ['r<i>', '<img src=x', 'o<svg>', '<script>r', 'b<b>']) assert.ok(!res.body.includes(raw), raw);
  for (const safe of ['r&lt;i&gt;', 'p&lt;img src=x onerror=1&gt;', 'o&lt;svg&gt;', '&lt;script&gt;r&lt;/script&gt;', 'b&lt;b&gt;']) {
    assert.ok(res.body.includes(safe), safe);
  }
  assert.ok(res.body.includes('<span class="badge designation">stale</span>'));
});

test('override form posts', async t => {
  const { api, app } = await withApp(t);
  const res = await post(app, '/oncall/sre-primary/overrides', {
    channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00', reason: 'swap',
  });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/oncall?flash=override_added');
  const call = api.calls.find(c => c.method === 'POST' && c.path === '/api/v1/oncall/sre-primary/overrides');
  assert.ok(call, 'API POST');
  assert.deepEqual(call.body, { channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00', reason: 'swap' });
  assert.equal(call.headers['x-forwarded-user'], 'alice');
  const page = await get(app, '/oncall?flash=override_added');
  assert.ok(page.body.includes('Override added'));
});

test('override form rejects bad input', async t => {
  const { api, app } = await withApp(t, {}, {
    'POST /api/v1/oncall/other/overrides': () => [400, { error: 'ends_at must be in the future' }],
  });
  const missing = await post(app, '/oncall/sre-primary/overrides', { channel: 'pushover-bob', ends_at: '2026-12-02T10:00' });
  assert.equal(missing.status, 303);
  assert.equal(missing.headers.get('location'), '/oncall?flash=error&subject=starts_at%20required');
  const noChannel = await post(app, '/oncall/sre-primary/overrides', { starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00' });
  assert.equal(noChannel.headers.get('location'), '/oncall?flash=error&subject=channel%20required');
  assert.equal(api.calls.filter(c => c.method === 'POST').length, 0);

  const bad = await post(app, '/oncall/other/overrides', { channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-11-01T10:00' });
  assert.equal(bad.status, 303);
  assert.equal(bad.headers.get('location'), '/oncall?flash=error&subject=ends_at%20must%20be%20in%20the%20future');

  const unknown = await post(app, '/oncall/nope/overrides', { channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00' });
  assert.equal(unknown.status, 303);
  assert.equal(unknown.headers.get('location'), '/oncall?flash=error&subject=not%20found');

  const dots = await post(app, '/oncall/../x/overrides', { channel: 'a', starts_at: 'b', ends_at: 'c' });
  assert.equal(dots.status, 404);
  const upper = await post(app, '/oncall/Bad%20Name/overrides', { channel: 'a', starts_at: 'b', ends_at: 'c' });
  assert.equal(upper.status, 404);
});

test('override delete', async t => {
  const { api, app } = await withApp(t);
  const res = await post(app, '/oncall/sre-primary/overrides/7/delete');
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/oncall?flash=override_deleted');
  assert.ok(api.calls.find(c => c.method === 'DELETE' && c.path === '/api/v1/oncall/sre-primary/overrides/7'));

  const gone = await post(app, '/oncall/sre-primary/overrides/9/delete');
  assert.equal(gone.status, 303);
  assert.equal(gone.headers.get('location'), '/oncall?flash=error&subject=not%20found');

  const abc = await post(app, '/oncall/sre-primary/overrides/abc/delete');
  assert.equal(abc.status, 404);
});

test('on-call empty state', async t => {
  const { app } = await withApp(t, { items: [] });
  const res = await get(app, '/oncall');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('No on-call rotations'));
  assert.ok(res.body.includes('href="/settings?tab=oncall"'));
});

test('on-call page against an older central', async t => {
  const { app } = await withApp(t, { oncallStatus: 404 });
  const res = await get(app, '/oncall');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('Central does not support on-call yet (upgrade central to 0.5)'));
  // The header's theme toggle is a form; the page itself has none.
  assert.ok(!res.body.slice(res.body.indexOf('</header>')).includes('<form'));
});

test('on-call form falls back to members when channels fail', async t => {
  const { app } = await withApp(t, {}, { 'GET /api/v1/config/channels': () => [500, { error: 'boom' }] });
  const res = await get(app, '/oncall');
  assert.equal(res.status, 200);
  const form = between(res.body, 'action="/oncall/sre-primary/overrides"', '</form>');
  assert.ok(form.includes('<optgroup label="Rotation">'));
  assert.ok(!form.includes('slack-prod'));
});

test('override routes require CSRF', async t => {
  const { api, app } = await withApp(t);
  const add = await post(app, '/oncall/sre-primary/overrides', {
    channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00',
  }, false);
  assert.equal(add.status, 403);
  const del = await post(app, '/oncall/sre-primary/overrides/7/delete', {}, false);
  assert.equal(del.status, 403);
  assert.equal(api.calls.filter(c => c.method === 'POST' || c.method === 'DELETE').length, 0);
});

test('on-call edit link only for UI rotations', async t => {
  const ui = await withApp(t, { items: [rotation({ file: 'ui' })] });
  const body = (await get(ui.app, '/oncall')).body;
  assert.ok(body.includes('href="/settings/oncall/sre-primary/edit"'));
  assert.ok(body.includes('Edit rotation'));
  const git = await withApp(t, { items: [rotation({ file: 'oncall.yaml' })] });
  assert.ok(!(await get(git.app, '/oncall')).body.includes('Edit rotation'));
});

const NOT_RUNNING = 'escalation and on-call need an Uptight Team license';

test('on-call page says when rotations are not running and hides the add form', async t => {
  const { app } = await withApp(t, { items: [rotation({ not_running: NOT_RUNNING })] });
  const res = await get(app, '/oncall');
  assert.equal(res.status, 200);
  const callout = between(res.body, 'data-oncall-not-running', '</div>');
  assert.ok(callout.includes('On-call rotations are configured but not running: they need an Uptight Team license.'), callout);
  assert.ok(callout.includes("Alerts still go to each rule&#39;s channels."), callout);
  assert.ok(res.body.includes('sre-primary'), 'the schedule still shows');
  assert.ok(res.body.includes('Next 4 weeks'));
  assert.ok(!res.body.includes('<h4>Add override</h4>'));
  assert.ok(!res.body.includes('action="/oncall/sre-primary/overrides"'), 'no add form');
  assert.ok(res.body.includes('action="/oncall/sre-primary/overrides/7/delete"'), 'overrides can still be deleted');
});

test('on-call page without not_running shows no callout', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/oncall');
  assert.ok(!res.body.includes('data-oncall-not-running'));
  assert.ok(res.body.includes('<h4>Add override</h4>'));
});

test('override form reports a 403 from central as a license notice', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/oncall/sre-primary/overrides': () => [403, { error: NOT_RUNNING, needs: 'escalations' }],
  });
  const res = await post(app, '/oncall/sre-primary/overrides', {
    channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00',
  });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), `/oncall?flash=needs_license&subject=${encodeURIComponent(NOT_RUNNING)}`);
  const page = await get(app, res.headers.get('location'));
  assert.ok(page.body.includes(`Not available in this edition: ${NOT_RUNNING}`));
});
