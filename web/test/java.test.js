'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const javaRoute = require('../src/routes/java');
const javaRuntime = require('../src/javaruntime');
const { javaVendors } = require('../src/routes/discovered');

const SUMMARY = { up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, open_incidents: 0, config_ok: true };
const ID1 = '0123456789abcdef0123456789abcdef';
const ID2 = 'fedcba9876543210fedcba9876543210';

function row(o = {}) {
  return {
    server_id: ID1, host: 'web1', identity: 'orders.jar', display: 'orders.jar', state: 'running', description: 'pid 812',
    vendor: 'Eclipse Temurin', version: '17.0.9', vendor_source: 'release', verdict: 'watch', watched: true,
    check: 'web1:java:orders.jar', ...o,
  };
}

function body(rows, o = {}) {
  return {
    page: 1, per_page: 100, total: rows.length, matched: rows.length,
    vendors: [{ vendor: 'Eclipse Temurin', count: 2 }, { vendor: 'Azul Zulu', count: 1 }, { vendor: '', count: 1 }],
    rows, ...o,
  };
}

const ROWS = [
  row(),
  row({ server_id: ID2, host: 'web2', identity: 'billing.jar', display: 'billing.jar', vendor: 'Azul Zulu', version: '21',
    vendor_source: 'path', verdict: 'waiting', watched: false, check: '' }),
  row({ host: 'web1', identity: 'old.jar', display: 'old.jar', vendor: '', version: '', vendor_source: '', verdict: 'ignore',
    watched: false, check: '' }),
];

async function withApp(t, state = {}) {
  const s = { java: [200, body(ROWS)], ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/java': () => s.java,
    'GET /api/v1/servers': () => [200, { sort: 'problems', page: 1, per_page: 50, total: 0, matched: 0, statuses: {}, servers: [] }],
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app, state: s };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' } });
  return { status: res.status, body: await res.text() };
}

// tr is the table row of identity on server id.
function tr(html, id, identity) {
  const start = html.indexOf(`<tr data-server="${id}" data-identity="${identity}">`);
  assert.ok(start >= 0, `row ${identity} on ${id}`);
  return html.slice(start, html.indexOf('</tr>', start));
}

test('the Java page lists every process with its vendor, version and watch state', async t => {
  const { app, api } = await withApp(t);
  const { status, body: html } = await get(app, '/inventory/java');
  assert.equal(status, 200);
  assert.match(html, /<title>Java · Inventory · Uptight<\/title>/);
  // under Servers in the main nav, with the inventory links
  assert.match(html, /<a href="\/servers" class="active" aria-current="page">Inventory<\/a>/);
  assert.match(html, /<nav class="tabs margin-bottom" aria-label="Inventory" data-inventory-tabs>\n<a href="\/servers">Servers<\/a>\n<a href="\/inventory\/disks">Disks<\/a>\n<a href="\/inventory\/java" class="active" aria-current="page">Java<\/a>/);
  assert.match(html, /3 Java processes/);

  const temurin = tr(html, ID1, 'orders.jar');
  assert.match(temurin, new RegExp(`<a href="/servers/${ID1}">web1</a>`));
  assert.match(temurin, /<strong>orders\.jar<\/strong><div class="help-text">pid 812<\/div>/);
  assert.match(temurin, /Eclipse Temurin<div class="help-text" title="Read from the JDK&#39;s release file \(IMPLEMENTOR\)">from release<\/div>/);
  assert.match(temurin, /17\.0\.9/);
  assert.match(temurin, /Yes<div class="help-text"><a href="\/checks\/web1%3Ajava%3Aorders\.jar">web1:java:orders\.jar<\/a><\/div>/);

  const zulu = tr(html, ID2, 'billing.jar');
  assert.match(zulu, /Azul Zulu<div class="help-text" title="Guessed from where Java is installed[^"]*">from path<\/div>/);
  assert.match(zulu, /No: waiting for approval/);

  const unknown = tr(html, ID1, 'old.jar');
  assert.match(unknown, /<span class="help-text">Unknown<\/span><\/td>/);
  assert.ok(!unknown.includes('from '), 'no source note without a vendor');
  assert.match(unknown, /<span class="help-text">–<\/span>/);
  assert.match(unknown, /No: ignored/);

  const call = api.calls.find(c => c.path === '/api/v1/java');
  assert.equal(call.query.get('page'), '1');
  assert.equal(call.query.get('vendor'), null);
});

test('vendor chips count and filter, and keep the other filters', async t => {
  const { app, api } = await withApp(t);
  const { body: html } = await get(app, '/inventory/java?host=web&q=jar');
  const chips = html.slice(html.indexOf('data-vendor-chips'), html.indexOf('</div>', html.indexOf('data-vendor-chips')));
  assert.match(chips, /<a class="button small primary" href="\/inventory\/java\?host=web&amp;q=jar" aria-current="true">All <span class="badge designation">4<\/span><\/a>/);
  assert.match(chips, /<a class="button small" href="\/inventory\/java\?vendor=Eclipse%20Temurin&amp;host=web&amp;q=jar">Eclipse Temurin <span class="badge designation">2<\/span><\/a>/);
  assert.match(chips, /href="\/inventory\/java\?vendor=unknown&amp;host=web&amp;q=jar">Unknown <span class="badge designation">1<\/span>/);
  assert.ok(chips.indexOf('Eclipse Temurin') < chips.indexOf('Azul Zulu'), 'most first');
  const call = api.calls.find(c => c.path === '/api/v1/java');
  assert.equal(call.query.get('host'), 'web');
  assert.equal(call.query.get('q'), 'jar');

  // the chosen chip is marked; choosing it again clears the vendor
  const picked = (await get(app, '/inventory/java?vendor=azul%20zulu')).body;
  assert.match(picked, /<a class="button small primary" href="\/inventory\/java" aria-current="true">Azul Zulu <span/);
  assert.match(picked, /<input type="hidden" name="vendor" value="azul zulu">/);
  const last = api.calls.filter(c => c.path === '/api/v1/java').at(-1);
  assert.equal(last.query.get('vendor'), 'azul zulu');
});

test('the Java page escapes what agents report', async t => {
  const evil = '<script>alert(1)</script>';
  const { app } = await withApp(t, {
    java: [200, body([row({ host: `<b>h</b>`, identity: evil, display: evil, description: '<i>d</i>', vendor: '<img src=x>',
      version: '"><svg>', check: `c${evil}` })], { vendors: [{ vendor: '<u>v</u>', count: 1 }] })],
  });
  const { body: html } = await get(app, `/inventory/java?q=${encodeURIComponent('"><x')}`);
  for (const raw of ['<script>alert(1)', '<b>h</b>', '<i>d</i>', '<img src=x>', '"><svg>', '<u>v</u>', '"><x']) {
    assert.ok(!html.includes(raw), raw);
  }
  assert.ok(html.includes('&lt;img src=x&gt;'));
  assert.ok(html.includes('&lt;u&gt;v&lt;/u&gt;'));
});

test('empty, no match, too-long filters and an older central', async t => {
  const empty = await withApp(t, { java: [200, body([], { vendors: [] })] });
  assert.match((await get(empty.app, '/inventory/java')).body, /No Java processes discovered yet/);

  const none = await withApp(t, { java: [200, body([], { total: 5, matched: 0 })] });
  const html = (await get(none.app, '/inventory/java?vendor=Oracle')).body;
  assert.match(html, /No Java process matches these filters/);
  assert.match(html, /0 of 5 Java processes/);

  const long = await withApp(t);
  await get(long.app, `/inventory/java?q=${'x'.repeat(300)}&page=abc`);
  const call = long.api.calls.find(c => c.path === '/api/v1/java');
  assert.equal(call.query.get('q'), null);
  assert.equal(call.query.get('page'), '1');

  const old = await withApp(t, { java: [404, { error: 'not found' }] });
  const page = await get(old.app, '/inventory/java');
  assert.equal(page.status, 200);
  assert.match(page.body, /data-java-note>This central does not provide the Java inventory yet/);
});

test('a page past 100 matches gets a pager', async t => {
  const { app } = await withApp(t, { java: [200, body([row()], { matched: 250, total: 300 })] });
  const html = (await get(app, '/inventory/java?page=2')).body;
  assert.match(html, /250 of 300 Java processes/);
  assert.match(html, /class="pagination"/);
});

test('the Servers page links the Java page', async t => {
  const { app } = await withApp(t);
  const html = (await get(app, '/servers')).body;
  assert.match(html, /data-inventory-tabs>\n<a href="\/servers" class="active" aria-current="page">Servers<\/a>\n<a href="\/inventory\/disks">Disks<\/a>\n<a href="\/inventory\/java">Java<\/a>/);
});

test('chips and hrefs', () => {
  const filters = { vendor: '', host: 'a b', q: '' };
  const c = javaRoute.chips([{ vendor: 'Azul Zulu', count: 2 }, { vendor: '', count: 1 }], filters);
  assert.deepEqual(c.map(x => [x.text, x.count, x.active, x.href]), [
    ['All', 3, true, '/inventory/java?host=a%20b'],
    ['Azul Zulu', 2, false, '/inventory/java?vendor=Azul%20Zulu&host=a%20b'],
    ['Unknown', 1, false, '/inventory/java?vendor=unknown&host=a%20b'],
  ]);
  assert.equal(javaRoute.pageHref({ vendor: '', host: '', q: '' }), '/inventory/java');
  assert.equal(javaRoute.verdictText({ state: 'ignored-builtin', verdict: 'ignore' }), 'No: a build-tool daemon, never watched');
});

test('runtime text helpers', () => {
  assert.equal(javaRuntime.runtimeText({ vendor: 'Eclipse Temurin', version: '17.0.9', vendor_source: 'release' }), 'Eclipse Temurin 17.0.9 (from release)');
  assert.equal(javaRuntime.runtimeText({ vendor: 'Azul Zulu', vendor_source: 'path' }), 'Azul Zulu (from path)');
  assert.equal(javaRuntime.runtimeText({ version: '21', vendor_source: 'path' }), 'Unknown vendor 21');
  assert.equal(javaRuntime.runtimeText({ vendor: 'X', vendor_source: 'bogus' }), 'X');
  assert.equal(javaRuntime.runtimeText({}), '');
  assert.equal(javaRuntime.runtimeText(null), '');
  assert.equal(javaRuntime.vendorSummary([{ vendor: 'A', count: 2 }, { vendor: '', count: 1 }]), 'A (2), Unknown (1)');
  assert.equal(javaRuntime.vendorSummary([{ vendor: '', count: 3 }]), '');
  assert.equal(javaRuntime.vendorSummary(undefined), '');
});

test('Discovered java groups name their vendors, escaped', () => {
  assert.equal(javaVendors({ kind: 'systemd', vendors: [{ vendor: 'A', count: 1 }] }), '');
  assert.equal(javaVendors({ kind: 'java', identity: 'a.jar' }), '');
  const html = javaVendors({ kind: 'java', identity: 'a&b.jar', vendors: [{ vendor: '<b>Zulu</b>', count: 2 }] });
  assert.equal(html, '<div class="help-text" data-java-vendors>Java: <a href="/inventory/java?q=a%26b.jar">&lt;b&gt;Zulu&lt;/b&gt; (2)</a></div>');
});

test('the Discovered page shows a java group\'s vendors', async t => {
  const group = {
    kind: 'java', identity: 'orders.jar', display: 'orders.jar', status: 'waiting', agents: ['web1'], count: 1, description: 'pid 1',
    hosts: [{ agent_id: 'a1', display_host: 'web1', state: 'running', vendor: 'Eclipse Temurin', version: '17', vendor_source: 'release' }],
    states: { running: 1 }, decisions: [], rules: [], builtin: 0, vendors: [{ vendor: 'Eclipse Temurin', count: 1 }],
  };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/discovered': req => [200, new URL(req.url, 'http://x').searchParams.get('status') === 'ignored' ? [] : [group]],
    'GET /api/v1/discovery/decisions': () => [200, []],
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const html = (await get(app, '/discovered')).body;
  assert.match(html, /data-java-vendors>Java: <a href="\/inventory\/java\?q=orders\.jar">Eclipse Temurin \(1\)<\/a>/);
});
