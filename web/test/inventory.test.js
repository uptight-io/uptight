'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const inventory = require('../src/routes/inventory');

const SUMMARY = { up: 3, down: 1, warning: 0, unknown: 0, muted: 0, waiting: 0, open_incidents: 1, config_ok: true };
const ID = '0123456789abcdef0123456789abcdef';

// disk is an agent's disk row; o overrides fields.
function disk(o = {}) {
  return {
    check: 'web1:disk:data', host: 'web1', server_id: ID, source: 'agent', mount: '/data', fstype: 'xfs',
    device: '/dev/sdb', status: 'down', status_label: 'critical', message: '/data 96% used', last_result_at: null,
    used_pct: 96, inodes_used_pct: 4, size_bytes: 107374182400, used_bytes: 103079215104, avail_bytes: 4294967296,
    thresholds: { warn_pct: 80, crit_pct: 90, inode_warn_pct: 85, inode_crit_pct: 95 },
    threshold_source: 'discovery_rule', threshold_name: 'big-disks', threshold_file: 'discovery.yaml',
    ...o,
  };
}

// sourceDisk is a data source's disk that reports only its used %.
function sourceDisk(o = {}) {
  return disk({
    check: 'db-01:disk:srv', host: 'db-01', server_id: 'source-db-01', source: 'push:telegraf', mount: '/srv',
    fstype: '', device: '', status: 'up', status_label: 'up', used_pct: 61, inodes_used_pct: null,
    size_bytes: null, used_bytes: null, avail_bytes: null,
    thresholds: { warn_pct: 85, crit_pct: 95, inode_warn_pct: 85, inode_crit_pct: 95 },
    threshold_source: 'default', threshold_name: '', threshold_file: '', ...o,
  });
}

function listBody(rows, o = {}) {
  return {
    sort: 'used', page: 1, per_page: 50, total: rows.length, matched: rows.length,
    statuses: { total: rows.length, up: 1, warning: 0, down: 1, unknown: 0, critical: 1 }, disks: rows, ...o,
  };
}

async function withApp(t, state = {}) {
  const s = { list: [200, listBody([disk(), sourceDisk()])], ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/inventory/disks': () => s.list,
    'GET /api/v1/servers': () => [200, { sort: 'problems', page: 1, per_page: 50, total: 0, matched: 0, statuses: {}, servers: [] }],
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' } });
  return { status: res.status, body: await res.text() };
}

// rowOf is the <tr> of check name.
function rowOf(body, name) {
  const i = body.indexOf(`data-check="${name}"`);
  assert.ok(i >= 0, `no row for ${name}`);
  const tr = body.slice(i);
  return tr.slice(0, tr.indexOf('</tr>'));
}

test('the Servers and Disks pages share the inventory tabs; the nav keeps Servers', async t => {
  const { app } = await withApp(t);
  const disks = await get(app, '/inventory/disks');
  assert.equal(disks.status, 200);
  assert.match(disks.body, /<nav class="tabs margin-bottom" aria-label="Inventory" data-inventory-tabs>\n<a href="\/servers">Servers<\/a>\n<a href="\/inventory\/disks" class="active" aria-current="page">Disks<\/a>\n<a href="\/inventory\/java">Java<\/a>/);
  assert.match(disks.body, /<a href="\/servers" class="active" aria-current="page">Inventory<\/a>/, 'nav marks Inventory');
  assert.match(disks.body, /<title>[^<]*Disks/);

  const servers = await get(app, '/servers');
  assert.equal(servers.status, 200);
  assert.match(servers.body, /data-inventory-tabs>\n<a href="\/servers" class="active" aria-current="page">Servers<\/a>\n<a href="\/inventory\/disks">Disks<\/a>/);
});

test('disks list: usage, inodes, free space, thresholds and links', async t => {
  const { app, api } = await withApp(t);
  const { body } = await get(app, '/inventory/disks');
  assert.match(body, /data-disks-intro>Disks reported by agents and <a href="\/settings\?tab=sources">data sources<\/a>/);
  assert.match(body, /2 disks/);
  assert.match(body, /<option value="down">Down \/ Critical \(1\)<\/option>/);

  const data = rowOf(body, 'web1:disk:data');
  assert.match(data, /<span class="badge negative">Critical<\/span>/);
  assert.match(data, new RegExp(`<a href="/servers/${ID}">web1</a>`));
  assert.ok(!data.includes('badge designation'), 'an agent disk has no source badge');
  assert.match(data, /<a href="\/checks\/web1%3Adisk%3Adata" title="web1:disk:data">\/data<\/a>/);
  assert.match(data, /xfs · \/dev\/sdb/);
  assert.match(data, /width:96%;background:var\(--down\)/);
  assert.match(data, /<strong>96%<\/strong>/);
  assert.match(data, />4%</);
  assert.match(data, /4\.0 GiB<div class="help-text">of 100\.0 GiB<\/div>/);
  assert.match(data, /80\/90% · inodes 85\/95%/);
  assert.match(data, /data-threshold-source="discovery_rule">discovery rule big-disks</);
  assert.match(data, /Set in discovery\.yaml/);

  const srv = rowOf(body, 'db-01:disk:srv');
  assert.match(srv, /<a href="\/servers\/source-db-01">db-01<\/a> <span class="badge designation" title="Reported by push:telegraf, not by an uptight-agent">push:telegraf<\/span>/);
  assert.match(srv, /width:61%;background:var\(--up\)/);
  assert.match(srv, /title="Not reported for this disk">–/);
  assert.match(srv, /title="No sizes reported">–/);
  assert.match(srv, /title="Warning at 85%[^"]*">85\/95%<\/span>/, 'equal inode thresholds are not repeated');
  assert.match(srv, />built-in default</);

  const call = api.calls.find(c => c.path === '/api/v1/inventory/disks');
  assert.equal(call.query.get('sort'), 'used');
  assert.equal(call.query.get('page'), '1');
  assert.equal(call.query.get('status'), null);
  assert.equal(call.query.get('q'), null);
});

test('the Forecast column, and sorting by it', async t => {
  const fc = {
    state: 'filling', resource: 'space', critical_in_hours: 50, full_in_hours: 90, summary: 'full in about 4 days',
    space: { state: 'filling', method: 'hourly', rate_pct_per_day: 3, now_pct: 86, critical_pct: 90, critical_in_hours: 50,
      full_in_hours: 90, critical_in: 'about 2 days', full_in: 'about 4 days' },
    inodes: null,
  };
  const { api, app } = await withApp(t, { list: [200, listBody([disk({ forecast: fc }), sourceDisk({ forecast: null })])] });
  const { body } = await get(app, '/inventory/disks?sort=fill');
  assert.match(body, /<a href="[^"]*"[^>]*class="active">Forecast ▾<\/a>/);
  const row = rowOf(body, 'web1:disk:data');
  assert.match(row, /<span class="uptight-forecast soon"[^>]*>full in about 4 days<\/span>/);
  assert.match(row, /critical in about 2 days/);
  assert.match(rowOf(body, 'db-01:disk:srv'), /No forecast yet/);
  const call = api.calls.find(c => c.path === '/api/v1/inventory/disks');
  assert.equal(call.query.get('sort'), 'fill');
});

test('filters, sort and page are passed to the API and kept in links', async t => {
  const { app, api } = await withApp(t, {
    list: [200, listBody([disk()], { sort: 'free', page: 2, matched: 120, total: 130 })],
  });
  const { body } = await get(app, '/inventory/disks?status=down&q=web&sort=free&page=2');
  const call = api.calls.find(c => c.path === '/api/v1/inventory/disks');
  assert.equal(call.query.get('status'), 'down');
  assert.equal(call.query.get('q'), 'web');
  assert.equal(call.query.get('sort'), 'free');
  assert.equal(call.query.get('page'), '2');
  assert.match(body, /120 of 130 disks/);
  assert.match(body, /<option value="down" selected>/);
  assert.match(body, /<input type="hidden" name="sort" value="free">/);
  assert.match(body, /value="web"/);
  assert.match(body, /class="pagination"/);
  // The headers link the sorts, keeping the filters; the default sort is
  // left out of the URL.
  assert.match(body, /<th scope="col" class="nowrap" aria-sort="ascending"><a href="\/inventory\/disks\?status=down&amp;q=web&amp;sort=free" class="active">Free ▾<\/a><\/th>/);
  assert.match(body, /<a href="\/inventory\/disks\?status=down&amp;q=web">Used %<\/a>/);
  assert.match(body, /<a href="\/inventory\/disks\?status=down&amp;q=web&amp;sort=host">Host<\/a>/);
  assert.match(body, /<a href="\/inventory\/disks\?status=down&amp;q=web&amp;sort=mount">Mount<\/a>/);
});

test('bad filters are dropped, not sent', async t => {
  const { app, api } = await withApp(t);
  const { status } = await get(app, `/inventory/disks?status=critical&sort=size&page=-1&q=${'x'.repeat(300)}`);
  assert.equal(status, 200);
  const call = api.calls.find(c => c.path === '/api/v1/inventory/disks');
  assert.equal(call.query.get('status'), null);
  assert.equal(call.query.get('sort'), 'used');
  assert.equal(call.query.get('page'), '1');
  assert.equal(call.query.get('q'), null);
});

test('an older central without the disks API shows a note', async t => {
  const { app } = await withApp(t, { list: [404, { error: 'not found' }] });
  const { status, body } = await get(app, '/inventory/disks');
  assert.equal(status, 200);
  assert.match(body, /data-disks-note>This central does not provide the disk inventory yet/);
  assert.ok(!body.includes('disks-table'));
});

test('no disks and no match read differently', async t => {
  const empty = await withApp(t, { list: [200, listBody([])] });
  assert.match((await get(empty.app, '/inventory/disks')).body, /No disks yet: an enrolled agent reports its disks/);
  const none = await withApp(t, { list: [200, listBody([], { total: 4, matched: 0 })] });
  assert.match((await get(none.app, '/inventory/disks?q=zzz')).body, /No disk matches these filters/);
});

test('everything central sends is escaped', async t => {
  const evil = '<img src=x onerror=alert(1)>"\'';
  const { app } = await withApp(t, {
    list: [200, listBody([disk({
      check: `h:disk:${evil}`, host: evil, server_id: evil, source: evil, mount: evil, fstype: evil, device: evil,
      status_label: evil, threshold_source: 'discovery_rule', threshold_name: evil, threshold_file: evil,
    })])],
  });
  const { status, body } = await get(app, '/inventory/disks');
  assert.equal(status, 200);
  assert.ok(!body.includes('<img src=x'), 'no raw markup');
  assert.match(body, /&lt;img src=x onerror=alert\(1\)&gt;&#34;&#39;/);
  assert.match(body, /href="\/servers\/%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E%22%27"/);
  assert.match(body, /href="\/checks\/h%3Adisk%3A%3Cimg%20src%3Dx%20onerror%3Dalert\(1\)%3E%22&#39;"/);
});

test('a server id that cannot be a path is not linked', async t => {
  const { app } = await withApp(t, { list: [200, listBody([disk({ server_id: 'a/b' })])] });
  const { body } = await get(app, '/inventory/disks');
  assert.ok(!body.includes('/servers/a'));
  assert.match(rowOf(body, 'web1:disk:data'), /<td>web1<\/td>/);
});

test('helpers', () => {
  const { thresholdNote, usageCell, freeCell, cleanRows, thresholdsCell } = inventory;
  assert.equal(thresholdNote({ threshold_source: 'default', threshold_name: 'discovery.disk' }), 'discovery.disk default');
  assert.equal(thresholdNote({ threshold_source: 'default', threshold_name: '' }), 'built-in default');
  assert.equal(thresholdNote({ threshold_source: 'discovery_rule', threshold_name: 'big-disks' }), 'discovery rule big-disks');
  assert.equal(thresholdNote({ threshold_source: 'agent_check', threshold_name: 'data-disk' }), 'agent check data-disk');
  assert.equal(thresholdNote({ threshold_source: 'data_source', threshold_name: 'telegraf' }), 'data source telegraf');
  assert.equal(thresholdNote({ threshold_source: 'decision' }), 'decision');
  assert.equal(thresholdNote({}), 'unknown origin');

  const [r] = cleanRows([{ check: 'a', used_pct: 101, inodes_used_pct: '5', size_bytes: -1, avail_bytes: 1.5,
    thresholds: { warn_pct: 0, crit_pct: 95, inode_warn_pct: 85, inode_crit_pct: 95 } }, { check: '' }, null]);
  assert.deepEqual([r.used_pct, r.inodes_used_pct, r.size_bytes, r.avail_bytes, r.thresholds], [null, null, null, null, null]);
  assert.equal(cleanRows('nope').length, 0);
  assert.match(usageCell(r), /No measurement yet/);
  assert.match(freeCell(r), /No sizes reported/);
  assert.match(thresholdsCell(r), /not known yet/);

  // Without thresholds the bar uses the built-in 85/95.
  assert.match(usageCell({ used_pct: 86, thresholds: null }), /var\(--warn\)/);
  assert.match(usageCell({ used_pct: 95, thresholds: null }), /var\(--down\)/);
  assert.match(usageCell({ used_pct: 50, thresholds: { warn_pct: 40, crit_pct: 60 } }), /var\(--warn\)/);
  assert.match(thresholdsCell({ thresholds: { warn_pct: 70, crit_pct: 95, inode_warn_pct: 70, inode_crit_pct: 95 },
    threshold_source: 'agent_check', threshold_name: 'x', threshold_file: 'ui' }), /Set in the web UI/);
});
