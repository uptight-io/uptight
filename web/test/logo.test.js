'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { startFakeApi, startApp } = require('./helpers');

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

async function withApp(t) {
  const api = await startFakeApi({ 'GET /api/v1/summary': () => [200, SUMMARY] });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app };
}

test('every page names the tab icon and shows the logo in the header', async t => {
  const { app } = await withApp(t);
  // The 404 page has the same shell as every other page.
  const res = await fetch(`${app.url}/no-such-page`);
  const body = await res.text();
  assert.match(body, /<link rel="icon" type="image\/svg\+xml" href="\/static\/favicon\.svg\?v=[0-9a-f]{12}">/);
  const header = /<header id="header"[\s\S]*?<\/header>/.exec(body)[0];
  // A styled span, not an <img>: the XSS tests assert that no page has one.
  assert.match(header, /<span class="uptight-logo-mark" aria-hidden="true"><\/span><strong>Uptight<\/strong>/);
  assert.ok(!body.includes('<img'));
  assert.match(header, /<strong>Uptight<\/strong>/, 'the name stays next to the mark');
});

test('/favicon.ico points at the icon without asking the API', async t => {
  const { api, app } = await withApp(t);
  const res = await fetch(`${app.url}/favicon.ico`, { redirect: 'manual' });
  assert.equal(res.status, 301);
  assert.equal(res.headers.get('location'), '/static/favicon.svg');
  assert.equal(api.calls.length, 0, 'no summary request for an icon');
});

test('the icon is a small, script-free SVG', () => {
  const svg = fs.readFileSync(path.join(__dirname, '..', 'assets', 'img', 'favicon.svg'), 'utf8');
  assert.match(svg, /^<svg xmlns="http:\/\/www\.w3\.org\/2000\/svg" viewBox="0 0 64 64"/);
  assert.ok(svg.length < 2000);
  assert.ok(!/<script|href=|on\w+=/i.test(svg));
});
