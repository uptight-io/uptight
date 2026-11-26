'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const packages = require('../src/routes/packages');

const SUMMARY = { up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, open_incidents: 0, config_ok: true };
const AGO = new Date(Date.now() - 3 * 3600000).toISOString();
const ID1 = '0123456789abcdef0123456789abcdef';
const ID2 = 'fedcba9876543210fedcba9876543210';
const EVIL = '<script>alert("x")</script>';

const COVERAGE = {
  servers: 4, reporting: 2, no_report: 1, truncated: 0,
  unsupported: [{ reason: 'report_packages is false in agent.yaml', servers: 1 }],
};

function listBody(o = {}) {
  return {
    q: '', host: '', page: 1, per_page: 50, matched: 3, coverage: COVERAGE, exact: null,
    packages: [
      { name: 'libssl3t64', servers: 2, version_count: 12, versions: [{ version: '3.0.13-0ubuntu3.5', servers: 1 }, { version: '3.0.13-0ubuntu3.4', servers: 1 }] },
      { name: 'openssl', servers: 1, version_count: 1, versions: [{ version: '3.0.13-0ubuntu3.4', servers: 1 }] },
      { name: EVIL, servers: 1, version_count: 1, versions: [{ version: '1"><b>', servers: 1 }] },
    ],
    ...o,
  };
}

function exactBody() {
  return listBody({
    q: 'libssl3t64', matched: 1,
    packages: [listBody().packages[0]],
    exact: {
      name: 'libssl3t64', servers: 2, rows_total: 2, truncated: false,
      versions: [{ version: '3.0.13-0ubuntu3.5', servers: 1 }, { version: '3.0.13-0ubuntu3.4', servers: 1 }],
      rows: [
        { server_id: ID1, host: 'web1', version: '3.0.13-0ubuntu3.4', arch: 'amd64', source: 'openssl', source_version: '',
          format: 'dpkg', reported_at: AGO },
        { server_id: ID2, host: EVIL, version: '3.0.13-0ubuntu3.5', arch: 'amd64', source: '', source_version: '',
          format: 'dpkg', reported_at: AGO },
      ],
    },
  });
}

function serverRow(o = {}) {
  return {
    id: ID1, source: 'agent', display_host: 'web1', hostname: 'web1', last_seen_at: AGO, silent: false,
    status: 'up', status_label: 'up', facts: {}, tags: {}, agent: { id: ID1, version: '0.9.2', revoked: false, enrolled_at: AGO },
    counts: { total: 1, up: 1, warning: 0, down: 0, unknown: 0, critical: 0 }, checks: [], incidents: [], ...o,
  };
}

function serverPackages(o = {}) {
  return {
    server_id: ID1, host: 'web1', agent_version: '0.9.2', reported: true, format: 'dpkg', os: 'ubuntu', release: '24.04',
    codename: 'noble', kernel: '6.8.0', unsupported: '', truncated: false, count: 3, reported_at: AGO,
    q: '', page: 1, per_page: 100, matched: 3,
    packages: [
      { name: 'bash', version: '5.2.21-2ubuntu4', arch: 'amd64', source: '', source_version: '' },
      { name: 'libssl3t64', version: '3.0.13-0ubuntu3.4', arch: 'amd64', source: 'openssl', source_version: '' },
      { name: EVIL, version: '1"<i>', arch: '', source: '', source_version: '' },
    ],
    ...o,
  };
}

async function withApp(t, state = {}) {
  const s = { list: [200, listBody()], server: [200, serverRow()], pkgs: [200, serverPackages()], ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/packages': () => s.list,
    [`GET /api/v1/servers/${ID1}`]: () => s.server,
    [`GET /api/v1/servers/${ID1}/packages`]: () => s.pkgs,
    'GET /api/v1/servers/push-edge1': () => [200, serverRow({ id: 'push-edge1', source: 'push:node', agent: null })],
    'GET /api/v1/servers/push-edge1/packages': () => [200, serverPackages({
      server_id: 'push-edge1', agent_version: '', reported: false, format: '', count: 0, reported_at: null, matched: 0, packages: [] })],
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

function tr(html, attr) {
  const start = html.indexOf(`<tr ${attr}>`);
  assert.ok(start >= 0, `row ${attr}`);
  return html.slice(start, html.indexOf('</tr>', start));
}

test('the Packages tab lists names with their servers and version spread', async t => {
  const { app, api } = await withApp(t);
  const { status, body } = await get(app, '/inventory/packages');
  assert.equal(status, 200);
  assert.match(body, /<title>Packages · Inventory · Uptight<\/title>/);
  assert.match(body, /<a href="\/servers" class="active" aria-current="page">Inventory<\/a>/);
  assert.match(body, /data-inventory-tabs>\n<a href="\/servers">Servers<\/a>\n<a href="\/inventory\/disks">Disks<\/a>\n<a href="\/inventory\/java">Java<\/a>\n<a href="\/inventory\/packages" class="active" aria-current="page">Packages<\/a>/);
  assert.match(body, /3 package names/);
  assert.match(body, /data-coverage>2 of 4 servers report packages · 1 server without a list: report_packages is false in agent\.yaml · 1 sent no package report yet/);

  const ssl = tr(body, 'data-package="libssl3t64"');
  assert.match(ssl, /<a href="\/inventory\/packages\?q=libssl3t64"><strong>libssl3t64<\/strong><\/a>/);
  assert.match(ssl, /<td class="nowrap">2<\/td>/);
  assert.match(ssl, /<a class="badge designation" href="\/inventory\/packages\?q=libssl3t64&amp;version=3\.0\.13-0ubuntu3\.5" title="1 server on 3\.0\.13-0ubuntu3\.5">3\.0\.13-0ubuntu3\.5 <strong>×1<\/strong><\/a>/);
  assert.ok(ssl.indexOf('ubuntu3.5') < ssl.indexOf('ubuntu3.4'), 'newest first, as central sent them');
  assert.match(ssl, /\+10 more/);

  // Names and versions are escaped everywhere.
  assert.ok(!body.includes(EVIL));
  assert.ok(!body.includes('1"><b>'));
  assert.match(body, /&lt;script&gt;alert\(&#34;x&#34;\)&lt;\/script&gt;/);

  const call = api.calls.find(c => c.path === '/api/v1/packages');
  assert.equal(call.query.get('page'), '1');
  assert.equal(call.query.get('q'), null);
  assert.equal(call.headers['x-forwarded-user'], 'alice');
});

test('a search for one name shows its servers, versions and filters', async t => {
  const { app, api } = await withApp(t, { list: [200, exactBody()] });
  const { body } = await get(app, '/inventory/packages?q=libssl3t64&host=web&version=3.0.13-0ubuntu3.4&page=2');
  const call = api.calls.find(c => c.path === '/api/v1/packages');
  assert.equal(call.query.get('q'), 'libssl3t64');
  assert.equal(call.query.get('host'), 'web');
  assert.equal(call.query.get('version'), '3.0.13-0ubuntu3.4');
  assert.equal(call.query.get('page'), '2');

  assert.match(body, /<h2 class="word-break" data-exact="libssl3t64">libssl3t64 <span class="badge designation">2 servers<\/span><\/h2>/);
  assert.match(body, /2 versions installed, newest first; showing 3\.0\.13-0ubuntu3\.4 only/);
  assert.match(body, /data-version-bar/);
  assert.match(body, /<a class="button small primary" href="\/inventory\/packages\?q=libssl3t64&amp;host=web" aria-current="true">3\.0\.13-0ubuntu3\.4 <span class="badge designation">1<\/span><\/a>/);
  const web1 = tr(body, `data-server="${ID1}" data-version="3.0.13-0ubuntu3.4"`);
  assert.match(web1, new RegExp(`<a href="/servers/${ID1}#packages">web1</a>`));
  assert.match(web1, /openssl/);
  assert.match(web1, /3 h ago/);
  const evil = tr(body, `data-server="${ID2}" data-version="3.0.13-0ubuntu3.5"`);
  assert.match(evil, /&lt;script&gt;/);
  assert.ok(!body.includes(EVIL));
  assert.match(body, /value="libssl3t64"/);
  assert.match(body, /value="web"/);
});

test('a name passed as name= fills the search box and links', async t => {
  const { app, api } = await withApp(t, { list: [200, exactBody()] });
  const { body } = await get(app, '/inventory/packages?name=libssl3t64');
  const call = api.calls.find(c => c.path === '/api/v1/packages');
  assert.equal(call.query.get('name'), 'libssl3t64');
  assert.match(body, /id="f-q" type="search" name="q" value="libssl3t64"/);
  assert.match(body, /1 package name containing “libssl3t64”/);
});

test('empty states say which platforms report packages', async t => {
  const none = listBody({ matched: 0, packages: [], coverage: { servers: 2, reporting: 0, no_report: 2, truncated: 0, unsupported: [] } });
  const { app, state } = await withApp(t, { list: [200, none] });
  let { body } = await get(app, '/inventory/packages');
  assert.match(body, /No server reports packages yet\. uptight-agent 0\.9\.0 and later report the installed OS packages on Ubuntu, Debian and their derivatives \(dpkg\) and on NixOS; macOS, Windows and FreeBSD do not report packages yet\. An agent with report_packages: false in agent\.yaml sends no list\./);

  state.list = [200, listBody({ matched: 0, packages: [] })];
  ({ body } = await get(app, `/inventory/packages?q=${encodeURIComponent(EVIL)}`));
  assert.match(body, /No package name contains “&lt;script&gt;alert\(&#34;x&#34;\)&lt;\/script&gt;”/);
  assert.ok(!body.includes(EVIL));

  state.list = [404, { error: 'not found' }];
  ({ body } = await get(app, '/inventory/packages'));
  assert.match(body, /data-packages-note>This central does not provide the package inventory yet/);
});

test('a host filter that matches no server says so, not that no server reports packages', async t => {
  const none = listBody({ host: 'zzz', matched: 0, packages: [], coverage: { servers: 0, reporting: 0, no_report: 0, truncated: 0, unsupported: [] } });
  const { app, state } = await withApp(t, { list: [200, none] });
  let { body } = await get(app, `/inventory/packages?host=${encodeURIComponent(EVIL)}`);
  assert.match(body, /data-coverage>No server matches host “&lt;script&gt;alert\(&#34;x&#34;\)&lt;\/script&gt;”</);
  assert.match(body, /data-packages-empty>No server matches host “&lt;script&gt;alert\(&#34;x&#34;\)&lt;\/script&gt;”\.</);
  assert.ok(!body.includes('No server reports packages yet'));
  assert.ok(!body.includes(EVIL));

  ({ body } = await get(app, '/inventory/packages'));
  assert.match(body, /data-coverage>No agent is enrolled</);
  assert.match(body, /data-packages-empty>No agent is enrolled yet\.</);

  state.list = [200, listBody({ matched: 0, packages: [], coverage: { ...COVERAGE, building: 2 } })];
  ({ body } = await get(app, '/inventory/packages'));
  assert.match(body, /data-coverage>2 of 4 servers report packages · .* · 2 lists still being indexed after an upgrade, not in the results yet</);
  assert.match(body, /data-packages-empty>Central is still indexing the package lists after an upgrade/);
});

test('filters are bounded in bytes and pages as central bounds them; a refused search keeps the form', async t => {
  const { app, api, state } = await withApp(t);
  const lastCall = () => api.calls.filter(c => c.path === '/api/v1/packages').at(-1);
  await get(app, `/inventory/packages?q=${encodeURIComponent('包'.repeat(100))}&page=2000000`);
  assert.equal(lastCall().query.get('q'), null, '300 bytes of UTF-8: dropped, as central would refuse it');
  assert.equal(lastCall().query.get('page'), '1000000');
  await get(app, `/inventory/packages?q=${encodeURIComponent('包'.repeat(85))}`);
  assert.equal(lastCall().query.get('q'), '包'.repeat(85), '255 bytes pass');

  state.list = [400, { error: 'invalid page' }];
  const { status, body } = await get(app, '/inventory/packages?q=ssl&page=3');
  assert.equal(status, 200);
  assert.match(body, /data-packages-invalid>Central could not run this search: invalid page\.</);
  assert.match(body, /id="f-q" type="search" name="q" value="ssl"/);
  assert.ok(!body.includes('id="packages-table"'));
});

test('the pager shows when the names fill more than a page', async t => {
  const { app } = await withApp(t, { list: [200, listBody({ matched: 120, per_page: 50 })] });
  const { body } = await get(app, '/inventory/packages?q=lib');
  assert.match(body, /class="pagination"/);
  assert.match(body, /120 package names containing “lib”/);
});

test('a server page lists its packages with a filter, count, format and report time', async t => {
  const { app, api } = await withApp(t);
  const { status, body } = await get(app, `/servers/${ID1}?pkg=ssl&pkg_page=1`);
  assert.equal(status, 200);
  const call = api.calls.find(c => c.path === `/api/v1/servers/${ID1}/packages`);
  assert.equal(call.query.get('q'), 'ssl');
  assert.equal(call.query.get('page'), '1');
  assert.equal(call.query.get('per_page'), '100');

  assert.match(body, /<h2 id="packages">Packages <span class="badge designation" data-package-count>3<\/span><\/h2>/);
  assert.match(body, /data-packages-report>Reported through dpkg on ubuntu 24\.04 \(noble\) · list stored <span title="[^"]+ UTC">3 h ago<\/span>/);
  assert.match(body, new RegExp(`<form method="get" action="/servers/${ID1}#packages" class="frame frame-section margin-bottom uptight-filters" data-packages-filter>`));
  assert.match(body, /name="pkg" value="ssl"/);
  assert.match(body, /3 of 3 packages match “ssl”/);
  const ssl = tr(body, 'data-package="libssl3t64"');
  assert.match(ssl, /<a href="\/inventory\/packages\?q=libssl3t64" title="Every server with libssl3t64">libssl3t64<\/a>/);
  assert.match(ssl, /3\.0\.13-0ubuntu3\.4/);
  assert.match(ssl, /openssl/);
  assert.ok(!body.includes(EVIL));
  assert.ok(!body.includes('1"<i>'));
  assert.match(body, /&lt;script&gt;alert/);
});

test('a server page pages its packages with pkg_page', async t => {
  const { app } = await withApp(t, { pkgs: [200, serverPackages({ matched: 250, count: 250, page: 2 })] });
  const { body } = await get(app, `/servers/${ID1}?pkg_page=2`);
  assert.match(body, /250 packages · 101–103/);
  assert.match(body, new RegExp(`<a class="button" href="/servers/${ID1}#packages" aria-label="Previous packages">`));
  assert.match(body, new RegExp(`<a class="button" href="/servers/${ID1}\\?pkg_page=3#packages" aria-label="Next packages">`));
});

test('a server page says why it lists no packages', async t => {
  const { app, state } = await withApp(t, {
    pkgs: [200, serverPackages({ reported: false, format: '', count: 0, matched: 0, reported_at: null, packages: [] })],
  });
  let { body } = await get(app, `/servers/${ID1}`);
  assert.match(body, /data-packages-empty>No package list from this server yet\. uptight-agent 0\.9\.0 and later report the installed OS packages on Ubuntu, Debian/);
  assert.ok(!body.includes('data-packages-filter'));
  assert.ok(!body.includes('data-package-count'));

  state.pkgs = [200, serverPackages({ agent_version: '0.8.4', reported: false, format: '', count: 0, matched: 0, reported_at: null, packages: [] })];
  ({ body } = await get(app, `/servers/${ID1}`));
  assert.match(body, /data-packages-empty>This agent runs 0\.8\.4\./);

  state.pkgs = [200, serverPackages({ format: '', unsupported: 'report_packages is false in agent.yaml', count: 0, matched: 0, packages: [] })];
  ({ body } = await get(app, `/servers/${ID1}`));
  assert.match(body, /data-packages-empty>This server sends no package list: report_packages is false in agent\.yaml\. Remove the setting/);
  assert.match(body, /data-packages-report>Report received <span/);

  state.pkgs = [200, serverPackages({ format: '', os: 'macos', unsupported: 'macos: no supported package manager', count: 0, matched: 0, packages: [] })];
  ({ body } = await get(app, `/servers/${ID1}`));
  assert.match(body, /data-packages-empty>This server sends no package list: macos: no supported package manager\. uptight-agent 0\.9\.0/);

  state.pkgs = [200, serverPackages({ q: 'zzz', matched: 0, packages: [] })];
  ({ body } = await get(app, `/servers/${ID1}?pkg=zzz`));
  assert.match(body, /data-packages-empty>No package matches “zzz”\./);

  state.pkgs = [200, serverPackages({ revoked: true, reported: false, format: '', count: 0, matched: 0, reported_at: null, packages: [] })];
  ({ body } = await get(app, `/servers/${ID1}`));
  assert.match(body, /data-packages-empty>This agent is revoked: central no longer takes its pushes and lists none of its packages\./);
  assert.ok(!body.includes('data-packages-report'));
  assert.ok(!body.includes('confirms it on every push'));

  state.pkgs = [404, { error: 'not found' }];
  ({ body } = await get(app, `/servers/${ID1}`));
  assert.match(body, /data-packages-note>This central does not provide the package inventory yet/);

  state.pkgs = [500, { error: 'boom' }];
  const res = await get(app, `/servers/${ID1}`);
  assert.equal(res.status, 200, 'the rest of the page still renders');
  assert.match(res.body, /data-packages-note>The package list could not be loaded/);

  ({ body } = await get(app, '/servers/push-edge1'));
  assert.match(body, /data-packages-empty>Only uptight-agent reports installed packages/);
});

test('helpers', () => {
  assert.equal(packages.olderThan090('0.8.4'), true);
  assert.equal(packages.olderThan090('0.9.0'), false);
  assert.equal(packages.olderThan090('1.0.0'), false);
  assert.equal(packages.olderThan090('dev'), false);
  assert.equal(packages.sectionHref('a b', 'x&y', 2), '/servers/a%20b?pkg=x%26y&pkg_page=2#packages');
  assert.equal(packages.sectionHref('a', '', 1), '/servers/a#packages');
  assert.equal(packages.formatLabel('nix'), 'Nix (system closure)');
  assert.equal(packages.spreadBar([{ version: '1', servers: 3 }]), '');
  assert.match(packages.spreadBar([{ version: '<b>', servers: 3 }, { version: '1', servers: 1 }]), /flex:0 0 75%.*title="&lt;b&gt;: 3 servers"/);
  assert.deepEqual(packages.cleanPackages([{ name: 'x', servers: -1, version_count: 'a', versions: [{ version: '' }, { version: '1', servers: 2 }] }, { name: 3 }]),
    [{ name: 'x', servers: 0, versionCount: 1, versions: [{ version: '1', servers: 2 }] }]);
  assert.equal(packages.cleanExact({ name: '' }), null);
  assert.equal(packages.coverageText(packages.cleanCoverage({ servers: 1, reporting: 1, truncated: 1 })), '1 of 1 server reports packages · 1 list cut at 20,000 packages');
  assert.equal(packages.coverageText(packages.cleanCoverage({ servers: 1, reporting: 1, building: 1 })), '1 of 1 server reports packages · 1 list still being indexed after an upgrade, not in the results yet');
  assert.equal(packages.coverageText(packages.cleanCoverage({}), 'web'), 'No server matches host “web”');
});
