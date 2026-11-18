'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const SUMMARY = { up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 1, open_incidents: 0, config_ok: true };

function hosts(n, state = 'active') {
  return Array.from({ length: n }, (_, i) => ({ agent_id: `a${i}`, display_host: `host${i}.example`, state }));
}

function grp(o = {}) {
  const hs = o.hosts || hosts(1);
  return {
    kind: 'systemd', identity: 'redis.service', display: 'redis.service', status: 'waiting',
    agents: hs.map(h => h.display_host), count: hs.length, description: '', hosts: hs,
    states: { active: hs.length }, decisions: [], rules: [], builtin: 0, ...o,
  };
}

async function withApp(t, state = {}, extra = {}) {
  const s = { waiting: [grp()], ignored: [], decisions: [], ...state };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/discovered': req => {
      const status = new URL(req.url, 'http://x').searchParams.get('status');
      return [200, status === 'ignored' ? s.ignored : s.waiting];
    },
    'GET /api/v1/discovery/decisions': () => [200, s.decisions],
    'POST /api/v1/discovery/decisions': () => [201, { id: 1 }],
    'DELETE /api/v1/discovery/decisions/9': () => [204],
    'DELETE /api/v1/discovery/decisions/22': () => [204],
    'POST /api/v1/config/discovery-rules': () => [201, { name: 'x' }],
    ...extra,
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

function post(app, path, fields) {
  return fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': 'alice' },
    body: new URLSearchParams({ _csrf: tokenFor('alice'), ...fields }),
  });
}

const apiCalls = (api, method, path) => api.calls.filter(c => c.method === method && c.path === path);

const HOUR_AGO = new Date(Date.now() - 3600 * 1000 - 5000).toISOString();
const CSRF = /name="_csrf" value="\d+\.[A-Za-z0-9_-]+"/;
// NO_REASON is the Ignored tab text for a group with no decision, rule or builtin ignore (an older central).
const NO_REASON = 'No ignore decision or rule is listed for this item (central may be older than uptight-web; upgrade central).';

// rows are the table rows of a page, in order.
const rows = body => body.match(/<tr data-id=[\s\S]*?<\/tr>/g) || [];
// forms are the forms posting to action (decide or undecide) in html.
const forms = (html, action) => html.match(new RegExp(`<form[^>]*action="/discovered/${action}"[\\s\\S]*?</form>`, 'g')) || [];
// val is the value of the hidden input name in a form, or null.
function val(form, name) {
  const m = new RegExp(`<input type="hidden" name="${name}" value="([^"]*)">`).exec(form);
  return m ? m[1] : null;
}
const confirmOf = form => (/data-confirm="([^"]*)"/.exec(form) || [])[1];
function dec(o) {
  return {
    id: 1, agent_id: '', kind: 'systemd', identity: 'nginx.service', action: 'watch',
    created_by: 'alice', created_at: HOUR_AGO, display_host: '', agent_retired: false, ...o,
  };
}

test('discovered actions', async t => {
  const big = grp({ identity: 'big.service', count: 250, hosts: hosts(200), states: { active: 247, failed: 3 } });
  const one = grp({ identity: 'one.service', hosts: [{ agent_id: 'a7', display_host: 'web7', state: 'active' }] });
  const mid = grp({ identity: 'mid.service', count: 140, hosts: hosts(140) });
  const { api, app } = await withApp(t, { waiting: [big, one, mid] });
  const { status, body } = await get(app, '/discovered');
  assert.equal(status, 200);

  const calls = apiCalls(api, 'GET', '/api/v1/discovered');
  assert.deepEqual(calls.map(c => c.query.get('status')).sort(), ['ignored', 'waiting']);
  for (const c of calls) assert.equal(c.query.get('hosts_limit'), '200');

  assert.match(body, /<span class="badge negative">failed<\/span> 3/);
  assert.match(body, /<span class="badge positive">active<\/span> 247/);
  assert.ok(!body.includes('active</span> 200'));
  assert.match(body, /Showing the first 200 of 250 servers/);
  assert.match(body, /Watch on all 140/);
  assert.match(body, /and any server that reports it later/);
  assert.match(body, /Waiting \(3\)/);
  assert.match(body, /Watched \(0\)/);
  assert.match(body, /Ignored \(0\)/);
  const at = l => body.indexOf(l);
  assert.ok(at('Waiting (3)') < at('Watched (0)') && at('Watched (0)') < at('Ignored (0)'), 'tab order');
  assert.equal(apiCalls(api, 'GET', '/api/v1/discovery/decisions').length, 1);
  assert.match(body, /href="\/settings\?tab=discovery-rules"/);

  const selects = body.match(/<select name="agent_id">[\s\S]*?<\/select>/g);
  assert.equal(selects.length, 3);
  assert.equal((selects[1].match(/<option/g) || []).length, 1);
  assert.match(selects[1], /<option value="a7" selected>web7<\/option>/);
  assert.equal((selects[2].match(/<option/g) || []).length, 140);
});

test('discovered decide posts the decision', async t => {
  const { api, app } = await withApp(t);
  let res = await post(app, '/discovered/decide', { kind: 'systemd', identity: 'redis.service', agent_id: 'a7', action: 'watch' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?flash=approved&subject=redis.service');
  assert.deepEqual(apiCalls(api, 'POST', '/api/v1/discovery/decisions')[0].body,
    { agent_id: 'a7', kind: 'systemd', identity: 'redis.service', action: 'watch' });

  res = await post(app, '/discovered/decide', { kind: 'systemd', identity: 'redis.service', agent_id: '', action: 'ignore' });
  assert.equal(res.headers.get('location'), '/discovered?flash=ignored&subject=redis.service');
  assert.deepEqual(apiCalls(api, 'POST', '/api/v1/discovery/decisions')[1].body,
    { agent_id: '', kind: 'systemd', identity: 'redis.service', action: 'ignore' });
});

test('watch by tag creates rule', async t => {
  const { api, app } = await withApp(t);
  const res = await post(app, '/discovered/rule', { name: 'watch-redis', kind: 'systemd', identity: 'redis.service', tags: 'role=web\nenv=prod' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?flash=rule_created&subject=watch-redis');
  const call = apiCalls(api, 'POST', '/api/v1/config/discovery-rules')[0];
  assert.deepEqual(JSON.parse(call.body.spec), {
    name: 'watch-redis', action: 'watch', kind: 'systemd', identity: ['redis.service'], on: { tags: { role: ['web'], env: ['prod'] } },
  });
});

test('watch by tag repeats keys and reports API problems', async t => {
  const { api, app } = await withApp(t);
  await post(app, '/discovered/rule', { name: 'r', kind: 'systemd', identity: 'x.service', tags: 'role=web\n\n role = db ' });
  assert.deepEqual(JSON.parse(apiCalls(api, 'POST', '/api/v1/config/discovery-rules')[0].body.spec).on, { tags: { role: ['web', 'db'] } });
});

test('watch by tag rejects empty tags and slugs names', async t => {
  const { api, app } = await withApp(t);
  for (const tags of ['', 'nonsense', 'a=b\nnonsense']) {
    const res = await post(app, '/discovered/rule', { kind: 'systemd', identity: 'redis.service', tags });
    const loc = new URL(res.headers.get('location'), 'http://x');
    assert.equal(res.status, 303);
    assert.equal(loc.searchParams.get('flash'), 'error');
    assert.ok(loc.searchParams.get('subject').startsWith('tags required'));
  }
  assert.equal(apiCalls(api, 'POST', '/api/v1/config/discovery-rules').length, 0);

  await post(app, '/discovered/rule', { kind: 'systemd', identity: 'Redis Server@2.service', tags: 'a=b' });
  await post(app, '/discovered/rule', { kind: 'systemd', identity: 'x'.repeat(100), tags: 'a=b' });
  const [first, second] = apiCalls(api, 'POST', '/api/v1/config/discovery-rules').map(c => JSON.parse(c.body.spec).name);
  assert.equal(first, 'watch-redis-server-2.service');
  assert.ok(second.length <= 63);
  assert.match(second, /^[a-z0-9][a-z0-9._-]{0,62}$/);
});

test('watch by tag rule maps API failures to an error flash', async t => {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'POST /api/v1/config/discovery-rules': () => [422, { ok: false, problems: ['bad kind'] }],
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const res = await post(app, '/discovered/rule', { name: 'r', kind: 'systemd', identity: 'x.service', tags: 'a=b' });
  const loc = new URL(res.headers.get('location'), 'http://x');
  assert.equal(loc.searchParams.get('flash'), 'error');
  assert.equal(loc.searchParams.get('subject'), 'bad kind');
});

test('discovered escapes identities', async t => {
  const evil = 'a"><script>x</script>.service';
  const { app } = await withApp(t, { waiting: [grp({ identity: evil, description: '<img src=x>' })] });
  const { body } = await get(app, '/discovered');
  assert.ok(!body.includes('<script>x'));
  assert.ok(!body.includes('<img src=x>'));
  assert.ok(body.includes('&lt;img src=x&gt;'));
  assert.ok(body.includes('a&#34;&gt;&lt;script&gt;'));
  assert.ok(body.includes('value="a&#34;&gt;&lt;script&gt;'));
  assert.ok(body.includes('data-fill-identity="a&#34;&gt;&lt;script&gt;'));
});

test('ignored tab un-ignore', async t => {
  const ign = grp({
    identity: 'fluent-bit.service', status: 'ignored',
    decisions: [dec({ id: 9, identity: 'fluent-bit.service', action: 'ignore' })],
  });
  const byRule = grp({ identity: 'rule-ignored.service', status: 'ignored' });
  const { api, app } = await withApp(t, {
    waiting: [grp()], ignored: [ign, byRule],
    decisions: [
      dec({ id: 9, identity: 'fluent-bit.service', action: 'ignore' }),
      dec({ id: 10, agent_id: 'a1', identity: 'other.service', action: 'ignore', display_host: 'web1' }),
      dec({ id: 11, identity: 'rule-ignored.service', action: 'watch' }),
    ],
  });
  const ignored = (await get(app, '/discovered?tab=ignored')).body;
  assert.match(ignored, /Waiting \(1\)/);
  assert.match(ignored, /Watched \(1\)/);
  assert.match(ignored, /Ignored \(2\)/);
  assert.ok(ignored.includes('fluent-bit.service'));
  assert.ok(!ignored.includes('redis.service'));
  const un = forms(ignored, 'undecide');
  assert.equal(un.length, 1);
  assert.equal(val(un[0], 'id'), '9');
  assert.equal(val(un[0], 'expect_action'), 'ignore');
  assert.equal(val(un[0], 'tab'), 'ignored');
  assert.equal(val(un[0], 'identity'), 'fluent-bit.service');
  assert.match(un[0], CSRF);
  assert.ok(ignored.includes(NO_REASON));
  assert.ok(!forms(ignored, 'decide').some(f => val(f, 'identity') === 'rule-ignored.service'), 'watch decision 11 not on Ignored');

  const watched = (await get(app, '/discovered?tab=watched')).body;
  assert.deepEqual(rows(watched).map(r => /<strong>([^<]*)<\/strong>/.exec(r)[1]), ['rule-ignored.service']);

  const waiting = (await get(app, '/discovered?tab=waiting')).body;
  assert.ok(!waiting.includes('fluent-bit.service'));
  assert.ok(waiting.includes('redis.service'));
  assert.ok(apiCalls(api, 'GET', '/api/v1/discovery/decisions').length >= 1);

  const res = await post(app, '/discovered/undecide', { id: '9' });
  assert.equal(res.headers.get('location'), '/discovered?flash=unignored');
  assert.equal(apiCalls(api, 'DELETE', '/api/v1/discovery/decisions/9').length, 1);
});

test('discovered pages groups', async t => {
  const waiting = Array.from({ length: 120 }, (_, i) => grp({ identity: `u${i}.service` }));
  const { app } = await withApp(t, { waiting });
  const count = b => (b.match(/<tr[^>]*data-id=/g) || b.match(/Watch on all/g) || []).length;
  assert.equal(count((await get(app, '/discovered')).body), 50);
  assert.equal(count((await get(app, '/discovered?page=3')).body), 20);
  for (const q of ['', '?partial=1']) {
    const { body } = await get(app, `/discovered${q}`);
    const m = /<a\s+href="([^"]*)"\s+data-tooltip="Next Page"/.exec(body);
    assert.ok(m, 'next link');
    assert.match(m[1], /page=2/);
    assert.match(m[1], /tab=waiting/);
    assert.ok(!m[1].includes('partial='));
  }
});

test('watch by tag uses one shared modal', async t => {
  const { app } = await withApp(t, { waiting: [grp({ identity: 'a.service' }), grp({ identity: 'b.service' })] });
  const { body } = await get(app, '/discovered');
  const ids = [...body.matchAll(/data-open="watch-tag-modal"[^>]*data-fill-identity="([^"]*)"/g)].map(m => m[1]);
  assert.deepEqual(ids, ['a.service', 'b.service']);
  assert.equal(body.split('id="watch-tag-modal"').length - 1, 1);
  assert.ok(body.indexOf('id="watch-tag-modal"') > body.indexOf('id="live"'));
  const live = body.indexOf('id="live"');
  assert.ok(body.indexOf('id="watch-tag-modal"') > body.indexOf('Watch by tag', live));
  assert.match(body, /id="watch-tag-modal"[\s\S]*action="\/discovered\/rule"[\s\S]*name="kind"[\s\S]*name="identity"/);
});

test('discovered partial poll', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/discovered?partial=1');
  assert.ok(body.includes('id="live"'));
  assert.ok(!body.includes('id="header"'));
  assert.ok(body.includes('data-poll="5000"'));
  assert.match(body, /data-csrf="\d+\.[A-Za-z0-9_-]+"/);
});

test('discovered lists ignored disk mounts', async t => {
  const efi = grp({
    kind: 'disk', identity: '/boot/efi', display: '/boot/efi', status: 'ignored', description: 'vfat on /dev/nvme0n1p1',
    hosts: hosts(3, 'mounted'), states: { mounted: 3 },
  });
  const { app } = await withApp(t, { ignored: [efi] });
  const { status, body } = await get(app, '/discovered?tab=ignored');
  assert.equal(status, 200);
  assert.ok(body.includes('<strong>/boot/efi</strong>'));
  assert.ok(body.includes('vfat on /dev/nvme0n1p1'));
  assert.match(body, /<td[^>]*>\s*disk\s*<\/td>/);
  assert.ok(body.includes('mounted</span> 3'));
  assert.ok(body.includes('3 servers'));
  assert.ok(body.includes('data-title="Item"'));
  assert.ok(!body.includes('data-title="Unit"'));
  assert.ok(body.includes(NO_REASON));
});

test('discovered escapes disk mount paths', async t => {
  const evil = '/mnt/<script>alert(1)</script>';
  const g = o => grp({ kind: 'disk', identity: evil, display: evil, description: evil, states: { mounted: 1 }, ...o });
  const { app } = await withApp(t, { waiting: [g()], ignored: [g({ status: 'ignored' })] });
  const esc = '/mnt/&lt;script&gt;alert(1)&lt;/script&gt;';
  for (const tab of ['waiting', 'ignored']) {
    const { body } = await get(app, `/discovered?tab=${tab}`);
    assert.ok(!body.includes('<script>alert(1)'), tab);
    assert.ok(body.includes(`<strong>${esc}</strong>`), tab);
  }
  const { body } = await get(app, '/discovered?tab=waiting');
  assert.ok(body.includes(`data-fill-identity="${esc}"`));
  assert.ok(body.includes(`<input type="hidden" name="identity" value="${esc}">`));
  assert.ok(body.includes('Covers every server that reports this item now and any server that reports it later, not just the current 1.'));
});

test('discovered ignore posts disk decision', async t => {
  const { api, app } = await withApp(t);
  const res = await post(app, '/discovered/decide', { kind: 'disk', identity: '/boot/efi', agent_id: '', action: 'ignore' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?flash=ignored&subject=%2Fboot%2Fefi');
  assert.deepEqual(apiCalls(api, 'POST', '/api/v1/discovery/decisions')[0].body,
    { agent_id: '', kind: 'disk', identity: '/boot/efi', action: 'ignore' });
});

test('ignored tab un-ignores per-server decisions', async t => {
  const evil = '/mnt/<script>alert(1)</script>';
  const hs = [
    { agent_id: 'a0', display_host: 'app-01', state: 'mounted' },
    { agent_id: 'a1', display_host: 'db-<b>01</b>', state: 'mounted' },
  ];
  const d = o => dec({ kind: 'disk', identity: evil, action: 'ignore', ...o });
  const g = grp({
    kind: 'disk', identity: evil, display: evil, status: 'ignored', hosts: hs, states: { mounted: 2 },
    decisions: [
      d({ id: 22, agent_id: 'a1', display_host: 'db-<b>01</b>' }),
      d({ id: 23, agent_id: 'gone', display_host: '' }),
      d({ id: 21, agent_id: 'a0', display_host: 'app-01' }),
    ],
  });
  const { api, app } = await withApp(t, {
    ignored: [g],
    decisions: [d({ id: 24, agent_id: 'a0', kind: 'systemd', display_host: 'app-01' })],
  });
  const { body } = await get(app, '/discovered?tab=ignored');
  assert.ok(!body.includes('<script>alert(1)'));
  assert.ok(!body.includes('<b>01</b>'));
  const un = forms(body, 'undecide');
  assert.deepEqual(un.map(f => val(f, 'id')), ['21', '22', '23']);
  const escEvil = '/mnt/&lt;script&gt;alert(1)&lt;/script&gt;';
  for (const f of un) {
    assert.equal(val(f, 'expect_action'), 'ignore');
    assert.equal(val(f, 'tab'), 'ignored');
    assert.equal(val(f, 'identity'), escEvil);
    assert.match(f, CSRF);
  }
  assert.ok(body.includes('Un-ignore on app-01</button>'));
  assert.ok(body.includes('Un-ignore on db-&lt;b&gt;01&lt;/b&gt;</button>'));
  assert.ok(body.includes('Un-ignore on gone</button>'));
  assert.ok(!body.includes(NO_REASON));

  const res = await post(app, '/discovered/undecide', { id: '22' });
  assert.equal(res.headers.get('location'), '/discovered?flash=unignored');
  assert.equal(apiCalls(api, 'DELETE', '/api/v1/discovery/decisions/22').length, 1);
});

test('undecide guards against changed and removed decisions', async t => {
  const { api, app } = await withApp(t, {}, {
    'DELETE /api/v1/discovery/decisions/8': () => [409, { error: 'decision changed since you opened it' }],
  });
  const deletes = id => apiCalls(api, 'DELETE', `/api/v1/discovery/decisions/${id}`);

  let res = await post(app, '/discovered/undecide', { id: '9', expect_action: 'ignore', tab: 'ignored', identity: 'fluent-bit.service' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=unignored&subject=fluent-bit.service');
  assert.equal(deletes(9).at(-1).query.get('action'), 'ignore');

  res = await post(app, '/discovered/undecide', { id: '9', expect_action: 'drop', tab: 'ignored', identity: 'fluent-bit.service' });
  assert.equal(res.status, 303);
  assert.equal(deletes(9).at(-1).query.has('action'), false);

  res = await post(app, '/discovered/undecide', { id: '8', expect_action: 'ignore', tab: 'ignored' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=error&subject='
    + encodeURIComponent('decision changed since the page loaded; reload and try again'));

  res = await post(app, '/discovered/undecide', { id: '7', tab: 'watched' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=watched&flash=error&subject=decision%20already%20removed');
  res = await post(app, '/discovered/undecide', { id: '7' });
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=error&subject=decision%20already%20removed');

  res = await post(app, '/discovered/undecide', { id: '9' });
  assert.equal(res.headers.get('location'), '/discovered?flash=unignored');
});

test('decide keeps its redirects without a tab', async t => {
  const { api, app } = await withApp(t);
  const res = await post(app, '/discovered/decide', { kind: 'systemd', identity: 'redis.service', agent_id: 'a7', action: 'watch', tab: 'watched' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=watched&flash=rewatched&subject=redis.service');
  assert.deepEqual(apiCalls(api, 'POST', '/api/v1/discovery/decisions').at(-1).body,
    { agent_id: 'a7', kind: 'systemd', identity: 'redis.service', action: 'watch' });

  const flash = (await get(app, '/discovered?tab=ignored&flash=stopped&subject=%2Fvar')).body;
  assert.ok(flash.includes('Stopped monitoring: /var'), 'stopped flash');
  const again = (await get(app, '/discovered?tab=watched&flash=rewatched&subject=%3Cb%3E')).body;
  assert.ok(again.includes('Watching again: &lt;b&gt;'), 'rewatched flash escaped');
  assert.ok(!again.includes('Watching again: <b>'));
});

test('watched tab lists watch decisions', async t => {
  const decisions = [
    dec({ id: 2, agent_id: 'a7', created_by: 'bob', display_host: 'web7' }),
    dec({ id: 1 }),
    dec({ id: 3, kind: 'pm2', identity: 'api', action: 'ignore' }),
  ];
  const { app } = await withApp(t, { decisions });
  const { status, body } = await get(app, '/discovered?tab=watched');
  assert.equal(status, 200);
  assert.match(body, /Watched \(2\)/);
  assert.match(body, /<a href="\/discovered\?tab=watched" class="active" aria-current="page">/);
  const rs = rows(body);
  assert.equal(rs.length, 2);
  assert.ok(rs[0].includes('<strong>nginx.service</strong>'));
  assert.ok(rs[0].includes('All servers'));
  assert.ok(rs[0].includes('by alice 1 h ago'));
  assert.ok(rs[1].includes('web7'));
  assert.ok(rs[1].includes('by bob 1 h ago'));
  assert.ok(!body.includes('<strong>api</strong>'));
  assert.match(body, /2 decisions/);
  for (const h of ['Item', 'Kind', 'Scope', 'Approved', 'Actions']) assert.ok(body.includes(`data-title="${h}"`), h);

  const empty = await withApp(t, { decisions: [] });
  assert.ok((await get(empty.app, '/discovered?tab=watched')).body.includes('No item is watched by a decision'));
});

test('watched tab stop monitoring keeps the scope', async t => {
  const decisions = [dec({ id: 1, reporting: 4 }), dec({ id: 2, agent_id: 'a7', created_by: 'bob', display_host: 'web7' })];
  const { api, app } = await withApp(t, { decisions });
  const { body } = await get(app, '/discovered?tab=watched');
  const [global, server] = rows(body).map(r => forms(r, 'decide')[0]);
  for (const [f, agent] of [[global, ''], [server, 'a7']]) {
    assert.equal(val(f, 'agent_id'), agent);
    assert.equal(val(f, 'kind'), 'systemd');
    assert.equal(val(f, 'identity'), 'nginx.service');
    assert.equal(val(f, 'action'), 'ignore');
    assert.equal(val(f, 'tab'), 'ignored');
    assert.equal(val(f, 'clear_server_watches'), null);
    assert.match(f, CSRF);
  }
  assert.match(server, />Stop monitoring<\/button>/);
  assert.equal(confirmOf(server), 'Stop monitoring nginx.service on web7? Its check is removed and any open incident resolves'
    + ' (a resolve notification is sent). It moves to Ignored, where you can watch it again.');
  assert.match(global, />Stop on all 4 servers<\/button>/);
  assert.equal(confirmOf(global),
    'Stop monitoring nginx.service on all 4 servers? It moves to Discovered &gt; Ignored, where Watch again brings it back.');

  for (const agent of ['a7', '']) {
    const res = await post(app, '/discovered/decide', {
      agent_id: agent, kind: 'systemd', identity: 'nginx.service', action: 'ignore', tab: 'ignored',
    });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=stopped&subject=nginx.service');
    assert.deepEqual(apiCalls(api, 'POST', '/api/v1/discovery/decisions').at(-1).body,
      { agent_id: agent, kind: 'systemd', identity: 'nginx.service', action: 'ignore' });
  }
});

test('watched tab global stop names the reporting servers, or all servers when unknown', async t => {
  const cases = [
    [{ reporting: 1 }, 'all 1 server'],
    [{ reporting: 250 }, 'all 250 servers'],
    [{}, 'all servers'], // an older central sends no count
    [{ reporting: null }, 'all servers'],
    [{ reporting: 0 }, 'all servers'],
    [{ reporting: '3' }, 'all servers'],
    [{ reporting: 2.5 }, 'all servers'],
  ];
  for (const [o, all] of cases) {
    const { app } = await withApp(t, { decisions: [dec({ id: 1, ...o })] });
    const [f] = forms(rows((await get(app, '/discovered?tab=watched')).body)[0], 'decide');
    assert.ok(f.includes(`>Stop on ${all}</button>`), `${JSON.stringify(o)}: ${f}`);
    assert.equal(confirmOf(f),
      `Stop monitoring nginx.service on ${all}? It moves to Discovered &gt; Ignored, where Watch again brings it back.`, JSON.stringify(o));
    assert.equal(val(f, 'agent_id'), '');
  }
  // a per-server decision never shows a count, even if one is sent
  const { app } = await withApp(t, { decisions: [dec({ id: 2, agent_id: 'a7', display_host: 'web7', reporting: 9 })] });
  const [f] = forms(rows((await get(app, '/discovered?tab=watched')).body)[0], 'decide');
  assert.match(f, />Stop monitoring<\/button>/);
  assert.ok(confirmOf(f).startsWith('Stop monitoring nginx.service on web7? Its check is removed'), confirmOf(f));
});

test('watched tab marks retired agents', async t => {
  const decisions = [
    dec({ id: 4, agent_id: 'a8', display_host: 'web8', agent_retired: true }),
    dec({ id: 2, agent_id: 'a7', display_host: 'web7' }),
    dec({ id: 5, agent_id: 'a9', kind: 'pm2', identity: 'api', display_host: 'db-<b>01</b>', agent_retired: true }),
  ];
  const { app } = await withApp(t, { decisions });
  const { body } = await get(app, '/discovered?tab=watched');
  assert.match(body, /Watched \(1\)/);
  assert.ok(!body.includes('<b>01</b>'));
  assert.ok(body.includes('db-&lt;b&gt;01&lt;/b&gt; (retired)'));
  const rs = rows(body).filter(r => r.includes('nginx.service'));
  assert.equal(rs.length, 2);
  assert.ok(rs[0].includes('web7'));
  assert.ok(rs[1].includes('web8 (retired)'));
  assert.equal(val(forms(rs[1], 'decide')[0], 'agent_id'), 'a8');
  assert.match(forms(rs[1], 'decide')[0], />Stop monitoring<\/button>/);
});

test('ignored tab watch again and un-ignore per decision', async t => {
  const fb = grp({
    identity: 'fluent-bit.service', status: 'ignored',
    decisions: [
      dec({ id: 12, agent_id: 'a1', identity: 'fluent-bit.service', action: 'ignore', display_host: 'web1', created_by: 'bob' }),
      dec({ id: 9, identity: 'fluent-bit.service', action: 'ignore' }),
    ],
  });
  const data = grp({
    kind: 'disk', identity: '/data', status: 'ignored', states: { mounted: 1 },
    decisions: [dec({ id: 22, agent_id: 'a0', kind: 'disk', identity: '/data', action: 'ignore', display_host: 'app-01' })],
  });
  const { api, app } = await withApp(t, { ignored: [fb, data] });
  const { body } = await get(app, '/discovered?tab=ignored');

  const again = forms(body, 'decide');
  assert.equal(again.length, 3);
  const want = [['', 'systemd', 'fluent-bit.service', 'Watch again'], ['a1', 'systemd', 'fluent-bit.service', 'Watch again on web1'],
    ['a0', 'disk', '/data', 'Watch again on app-01']];
  again.forEach((f, i) => {
    const [agent, kind, identity, label] = want[i];
    assert.equal(val(f, 'agent_id'), agent);
    assert.equal(val(f, 'kind'), kind);
    assert.equal(val(f, 'identity'), identity);
    assert.equal(val(f, 'action'), 'watch');
    assert.equal(val(f, 'tab'), 'watched');
    assert.match(f, CSRF);
    assert.ok(f.includes(`>${label}</button>`), label);
  });
  assert.equal(confirmOf(again[0]), 'Watch fluent-bit.service again on all servers? A watch on all servers overrides discovery rules'
    + ' that ignore it. To go back to the rules and defaults, use Un-ignore instead.');
  assert.equal(confirmOf(again[1]), 'Watch fluent-bit.service again on web1? Its check comes back on the server&#39;s next push.');

  const un = forms(body, 'undecide');
  assert.deepEqual(un.map(f => val(f, 'id')), ['9', '12', '22']);
  assert.deepEqual(un.map(f => val(f, 'identity')), ['fluent-bit.service', 'fluent-bit.service', '/data']);
  for (const f of un) {
    assert.equal(val(f, 'expect_action'), 'ignore');
    assert.equal(val(f, 'tab'), 'ignored');
    assert.match(f, CSRF);
  }
  assert.ok(un[0].includes('>Un-ignore</button>'));
  assert.ok(un[1].includes('>Un-ignore on web1</button>'));
  assert.equal(confirmOf(un[0]), 'Remove the ignore of fluent-bit.service on all servers? It goes back to Waiting, unless a rule or another decision decides it.');
  assert.equal(confirmOf(un[2]), 'Remove the ignore of /data on app-01? It is watched again by default, unless a rule or another decision ignores it.');
  assert.ok(body.includes('Ignored on all servers by alice 1 h ago'));
  assert.ok(body.includes('Ignored on web1 by bob 1 h ago'));

  let res = await post(app, '/discovered/decide', { agent_id: '', kind: 'systemd', identity: 'fluent-bit.service', action: 'watch', tab: 'watched' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=watched&flash=rewatched&subject=fluent-bit.service');
  assert.deepEqual(apiCalls(api, 'POST', '/api/v1/discovery/decisions').at(-1).body,
    { agent_id: '', kind: 'systemd', identity: 'fluent-bit.service', action: 'watch' });

  res = await post(app, '/discovered/decide', { agent_id: 'a1', kind: 'systemd', identity: 'fluent-bit.service', action: 'watch', tab: 'watched' });
  assert.equal(res.headers.get('location'), '/discovered?tab=watched&flash=rewatched&subject=fluent-bit.service');
  assert.deepEqual(apiCalls(api, 'POST', '/api/v1/discovery/decisions').at(-1).body,
    { agent_id: 'a1', kind: 'systemd', identity: 'fluent-bit.service', action: 'watch' });

  res = await post(app, '/discovered/undecide', { id: '22', expect_action: 'ignore', tab: 'ignored', identity: '/data' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/discovered?tab=ignored&flash=unignored&subject=%2Fdata');
  assert.equal(apiCalls(api, 'DELETE', '/api/v1/discovery/decisions/22').at(-1).query.get('action'), 'ignore');
});

test('ignored tab explains rule and builtin ignores', async t => {
  const ignored = [
    grp({ kind: 'pm2', identity: 'tmp-1', status: 'ignored', rules: [{ name: 'ign tmp', file: 'ui', count: 2 }] }),
    grp({ kind: 'pm2', identity: 'tmp-2', status: 'ignored', rules: [{ name: 'ign-tmp', file: 'config.yaml', count: 1 }] }),
    grp({ kind: 'java', identity: 'GradleDaemon', status: 'ignored', builtin: 3 }),
  ];
  const { app } = await withApp(t, { ignored });
  const { body } = await get(app, '/discovered?tab=ignored');
  assert.ok(body.includes('Ignored by rule <a href="/settings/discovery-rules/ign%20tmp/edit">ign tmp</a> on 2 servers'));
  assert.ok(body.includes('Ignored by rule ign-tmp (config.yaml) on 1 server'));
  assert.ok(body.includes("Never watched by the agent on 3 servers (a build-tool daemon or the agent's own upgrade unit)"));
  assert.ok(!body.includes(NO_REASON));
  const rs = rows(body);
  assert.equal(rs.length, 3);
  for (const r of rs) {
    assert.equal(forms(r, 'decide').length, 0);
    assert.equal(forms(r, 'undecide').length, 0);
  }
});

test('ignored tab lists decisions with no reporting server', async t => {
  const old = grp({
    kind: 'disk', identity: '/old', status: 'ignored', count: 0, hosts: [], states: {},
    decisions: [dec({ id: 30, agent_id: 'a0', kind: 'disk', identity: '/old', action: 'ignore', display_host: 'app-01' })],
  });
  const { app } = await withApp(t, { ignored: [old] });
  const { body } = await get(app, '/discovered?tab=ignored');
  assert.ok(body.includes('0 servers<div class="help-text">No server ignores it now</div>'));
  assert.equal(val(forms(body, 'undecide')[0], 'id'), '30');
  assert.equal(val(forms(body, 'decide')[0], 'agent_id'), 'a0');
  assert.equal(val(forms(body, 'decide')[0], 'action'), 'watch');
});

test('ignored tab caps per-server decisions', async t => {
  const per = Array.from({ length: 12 }, (_, i) => dec({
    id: 100 + i, agent_id: `a${i}`, kind: 'pm2', identity: 'api', action: 'ignore', display_host: `h${String(i).padStart(2, '0')}`,
  }));
  const api = grp({ kind: 'pm2', identity: 'api', status: 'ignored', decisions: [...per.reverse(), dec({ id: 99, kind: 'pm2', identity: 'api', action: 'ignore' })] });
  const other = grp({ kind: 'pm2', identity: 'web', status: 'ignored' });
  const { app } = await withApp(t, { ignored: [api, other] });
  let { body } = await get(app, '/discovered?tab=ignored');
  let un = forms(body, 'undecide');
  assert.equal(un.length, 11);
  assert.deepEqual(un.map(f => val(f, 'id')), ['99', ...Array.from({ length: 10 }, (_, i) => String(100 + i))]);
  assert.ok(body.includes('and 2 more servers: <a href="/discovered?tab=ignored&amp;kind=pm2&amp;identity=api">show all</a>'));
  assert.equal(rows(body).length, 2);

  ({ body } = await get(app, '/discovered?tab=ignored&kind=pm2&identity=api'));
  un = forms(body, 'undecide');
  assert.equal(un.length, 13);
  assert.ok(!body.includes('more servers'));
  assert.equal(rows(body).length, 1);
  assert.ok(body.includes('Showing api only'));
  assert.match(body, /Ignored \(2\)/);

  ({ body } = await get(app, '/discovered?tab=ignored&kind=pm2&identity=%3Cscript%3E'));
  assert.equal(rows(body).length, 0);
  assert.ok(!body.includes('<script>'));
  assert.ok(body.includes('Showing &lt;script&gt; only'));

  ({ body } = await get(app, '/discovered?tab=waiting&kind=pm2&identity=api'));
  assert.ok(!body.includes('Showing api only'));
});

test('discovered tabs escape decision and rule strings', async t => {
  const evil = 'a"><script>x</script>.service';
  const host = 'db-<b>01</b>';
  const author = '<img src=x>';
  const d = o => dec({ identity: evil, display_host: host, agent_id: 'a1', created_by: author, ...o });
  const per = Array.from({ length: 11 }, (_, i) => d({ id: 40 + i, agent_id: `b${i}`, action: 'ignore', display_host: `${host}${i}` }));
  const g = grp({
    identity: evil, status: 'ignored', decisions: per,
    rules: [{ name: 'r"><script>y</script>', file: 'ui', count: 1 }, { name: 'plain', file: '<i>f</i>', count: 1 }],
  });
  const { app } = await withApp(t, { ignored: [g], decisions: [d({ id: 1 }), d({ id: 2, agent_id: '', reporting: 3 })] });
  const escEvil = 'a&#34;&gt;&lt;script&gt;x&lt;/script&gt;.service';
  for (const tab of ['watched', 'ignored']) {
    const { body } = await get(app, `/discovered?tab=${tab}`);
    for (const raw of ['<script>', '<img src=x>', '<b>01</b>', '<i>f</i>']) assert.ok(!body.includes(raw), `${tab} ${raw}`);
    assert.ok(body.includes(`value="${escEvil}"`), tab);
    assert.ok(body.includes('by &lt;img src=x&gt;'), tab);
  }
  const watched = (await get(app, '/discovered?tab=watched')).body;
  assert.ok(watched.includes(`data-confirm="Stop monitoring ${escEvil} on db-&lt;b&gt;01&lt;/b&gt;?`));
  assert.ok(watched.includes(`data-confirm="Stop monitoring ${escEvil} on all 3 servers? It moves to Discovered &gt; Ignored,`), watched);
  const ignored = (await get(app, '/discovered?tab=ignored')).body;
  assert.ok(ignored.includes('href="/settings/discovery-rules/r%22%3E%3Cscript%3Ey%3C%2Fscript%3E/edit"'));
  assert.ok(ignored.includes('(&lt;i&gt;f&lt;/i&gt;)'));
  assert.ok(ignored.includes('and 1 more servers: <a href="/discovered?tab=ignored&amp;kind=systemd&amp;identity=a%22%3E%3Cscript%3Ex%3C%2Fscript%3E.service">show all</a>'));
});

test('ignored host item renders escaped', async t => {
  const cpu = grp({
    kind: 'cpu', identity: 'cpu<x>', display: 'cpu<x>', status: 'ignored', description: 'host<script>',
    hosts: hosts(1, 'measured'), states: { measured: 1 },
  });
  const { app } = await withApp(t, { ignored: [cpu] });
  const { status, body } = await get(app, '/discovered?tab=ignored');
  assert.equal(status, 200);
  assert.ok(body.includes('cpu&lt;x&gt;'), body);
  assert.ok(body.includes('host&lt;script&gt;'), body);
  assert.match(body, /<td[^>]*>\s*cpu\s*<\/td>/);
  assert.ok(!body.includes('cpu<x>'));
  assert.ok(!body.includes('host<script>'));
});
