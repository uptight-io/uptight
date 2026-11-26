'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const SUMMARY = { up: 3, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true };

async function withApp(t, env) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/incidents': () => [200, { items: [], next_cursor: null }],
    'POST /api/v1/incidents/7/ack': () => [200, {}],
  });
  t.after(() => api.close());
  const app = await startApp(api.url, env);
  t.after(() => app.close());
  return { api, app };
}

test('demo mode shows a banner and refuses every change', async t => {
  const { api, app } = await withApp(t, { UPTIGHT_WEB_DEMO: '1' });
  const page = await fetch(`${app.url}/incidents`, { headers: { 'X-Forwarded-User': 'visitor' } });
  const body = await page.text();
  assert.equal(page.status, 200);
  assert.match(body, /class="uptight-demo-banner"/);
  assert.match(body, /Live demo/);

  // A form post goes back where it came from, with a note, and never reaches the API.
  const form = await fetch(`${app.url}/incidents/7/ack`, {
    method: 'POST', redirect: 'manual',
    headers: { 'X-Forwarded-User': 'visitor', Referer: `${app.url}/incidents?state=open&flash=acked` },
    body: new URLSearchParams({ _csrf: tokenFor('visitor') }),
  });
  assert.equal(form.status, 303);
  assert.equal(form.headers.get('location'), '/incidents?state=open&flash=demo_readonly');
  // A foreign Referer or an unsafe return_to falls back to the dashboard.
  const foreign = await fetch(`${app.url}/incidents/7/ack`, {
    method: 'POST', redirect: 'manual', headers: { Referer: 'https://evil.example/x' }, body: new URLSearchParams({ return_to: '//evil.example' }),
  });
  assert.equal(foreign.headers.get('location'), '/?flash=demo_readonly');
  // A script request gets a 403.
  const script = await fetch(`${app.url}/checks/x/test`, { method: 'POST', headers: { 'X-CSRF-Token': 'x' } });
  assert.equal(script.status, 403);
  assert.match(await script.text(), /read-only demo/);
  assert.equal(api.calls.filter(c => c.method !== 'GET').length, 0, 'no write reached the API');

  const noted = await fetch(`${app.url}/incidents?flash=demo_readonly`, { headers: { 'X-Forwarded-User': 'visitor' } });
  assert.match(await noted.text(), /read-only demo: changes are turned off/);
});

test('without demo mode there is no banner and writes go through', async t => {
  const { api, app } = await withApp(t, {});
  const page = await fetch(`${app.url}/incidents`, { headers: { 'X-Forwarded-User': 'alice' } });
  assert.ok(!(await page.text()).includes('uptight-demo-banner'));
  const res = await fetch(`${app.url}/incidents/7/ack`, {
    method: 'POST', redirect: 'manual', headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ _csrf: tokenFor('alice'), return_to: '/incidents' }),
  });
  assert.equal(res.status, 303);
  assert.equal(api.calls.filter(c => c.method === 'POST').length, 1);
});
