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

function obj(o = {}) {
  return {
    kind: 'channels', name: 'c1', owner: 'ui', file: 'ui', revision: '', version: 1, spec: '', target: '', ...o,
  };
}

function agent(o = {}) {
  return {
    id: 'id-a', hostname: 'a', display_host: 'a', version: '0.3.0', tags: {}, last_seen_at: MIN_AGO,
    silent: false, revoked: false, check_count: 2, clock_skew_ms: 0, ...o,
  };
}

function status(o = {}) {
  return {
    source: { type: 'git', url: 'https://git.example.com/ops/uptight-config.git', branch: 'main', dir: '/var/lib/uptight/config', poll_ms: 60000 },
    live: { revision: 'a81cbed0123456', applied_at: HOUR_AGO },
    last_reload: {
      at: MIN_AGO, trigger: 'poll', revision: 'a81cbed0123456', applied: true, unchanged: false, problems: [],
      fetch_failures: 0, last_fetch_error: '',
    },
    warnings: [],
    uptight_config: { status: 'up', since: HOUR_AGO, message: 'ok' },
    ui_objects: { checks: 1, channels: 2, 'alert-rules': 0, services: 0, 'discovery-rules': 0, 'tag-rules': 0, maintenance: 0, 'status-pages': 0 },
    notices: 0,
    cluster: { leader_node: 'node-a', leader_since: HOUR_AGO, epoch: 3, nodes: [] },
    deadman: { configured: false, last_ok_at: null, consecutive_failures: 0, last_error: '' },
    ...o,
  };
}

// withApp starts a fake API answering from state s (mutable by the test)
// and uptight-web against it.
async function withApp(t, state = {}, extra = {}) {
  const s = {
    notices: [], objects: {}, services: [], agents: [], status: status(), revisions: [], audit: [], auditNext: null,
    maintenance: [],
    ...state,
  };
  const routes = {
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/config/notices': () => [200, { items: s.notices, next_cursor: null }],
    'GET /api/v1/services': () => [200, s.services],
    'GET /api/v1/agents': () => [200, s.agents],
    'GET /api/v1/config/status': () => [200, s.status],
    'GET /api/v1/config/revisions': () => [200, { items: s.revisions, next_cursor: null }],
    'GET /api/v1/audit': () => [200, { items: s.audit, next_cursor: s.auditNext }],
    'GET /api/v1/maintenance': () => [200, { items: s.maintenance, next_cursor: null }],
    'GET /api/v1/alerting': () => [200, { revision: '', checks: 0, facets: {}, channels: [], rules: [], coverage: [] }],
    'GET /api/v1/sources': () => (s.sources === 404 ? [404, { error: 'not found' }] : [200, { sources: s.sources || [] }]),
  };
  for (const slug of ['channels', 'alert-rules', 'escalations', 'oncall', 'services', 'discovery-rules', 'maintenance', 'tag-rules']) {
    routes[`GET /api/v1/config/${slug}`] = () => [200, { items: s.objects[slug] || [], next_cursor: null }];
  }
  const api = await startFakeApi({ ...routes, ...extra });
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

async function postPartial(app, path) {
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST', redirect: 'manual', headers: { 'X-Forwarded-User': 'alice', 'X-CSRF-Token': tokenFor('alice') },
  });
  return { status: res.status, body: await res.text() };
}

function lastCall(api, method, path) {
  return api.calls.filter(c => c.method === method && c.path === path).at(-1);
}

// tbodyRows returns the <tr> elements of the tbody of table#id.
function tbodyRows(body, id) {
  const start = body.indexOf(`<table id="${id}"`);
  assert.ok(start >= 0, `table #${id} present`);
  const tbody = /<tbody>([\s\S]*?)<\/tbody>/.exec(body.slice(start));
  assert.ok(tbody, `#${id} tbody`);
  return tbody[1].match(/<tr[\s>][\s\S]*?<\/tr>/g) || [];
}

test('settings tabs in order, default alerting, notices on every tab', async t => {
  const { app } = await withApp(t, {
    notices: [{ id: 7, kind: 'channels', name: 'n<script>1</script>', file: 'channels.yaml', revision: 'abc', retired_at: MIN_AGO }],
  });
  const res = await get(app, '/settings');
  assert.equal(res.status, 200);
  // No GET /api/v1/me here (an older central): every tab shows, Users and
  // Tokens included; accounts.test.js covers the tabs per role.
  const labels = ['Alerting', 'Channels', 'Alert rules', 'Escalations', 'On-call rotations', 'Services', 'Discovery rules', 'Maintenance', 'Tag rules', 'Fleet', 'Data sources', 'Config', 'Users', 'Tokens', 'Audit'];
  const tabs = /<div class="tabs vertical[^"]*"[^>]*>([\s\S]*?)<\/div>/.exec(res.body);
  assert.ok(tabs, 'vertical tabs');
  const links = [...tabs[1].matchAll(/<a href="([^"]*)"([^>]*)>([^<]*)<\/a>/g)];
  assert.deepEqual(links.map(m => m[3]), labels);
  assert.deepEqual(links.map(m => m[1]), ['alerting', 'channels', 'alert-rules', 'escalations', 'oncall', 'services', 'discovery-rules', 'maintenance', 'tag-rules', 'fleet', 'sources', 'config', 'users', 'tokens', 'audit']
    .map(k => `/settings?tab=${k}`));
  assert.match(links[0][2], /active/);
  assert.match(res.body, /action="\/settings\/notices\/7\/dismiss"/);
  assert.ok(res.body.includes('n&lt;script&gt;1&lt;/script&gt;'));
  assert.ok(!res.body.includes('<script>1'));
  for (const tab of ['channels', 'alert-rules', 'escalations', 'oncall', 'fleet', 'config', 'audit']) {
    const r = await get(app, `/settings?tab=${tab}`);
    assert.equal(r.status, 200, tab);
    assert.match(r.body, /action="\/settings\/notices\/7\/dismiss"/, tab);
  }
});

test('channels show failure prominently', async t => {
  const { app } = await withApp(t, {
    objects: {
      channels: [
        obj({
          name: 'hook', owner: 'git', file: 'channels.yaml', version: 0, type: 'webhook', target: 'hooks.<img src=x onerror=1>',
          health: { last_at: MIN_AGO, last_status: 'failed', last_error: 'HTTP 503 <x>', failed_24h: 2, retrying: 0 },
        }),
        obj({
          name: 'slack-ops', type: 'slack', target: '#ops',
          health: { last_at: MIN_AGO, last_status: 'pending', last_error: 'timeout', failed_24h: 0, retrying: 1 },
        }),
        obj({ name: 'quiet', type: 'e<script>m</script>', target: 'ops@example.com', health: { last_at: MIN_AGO, last_status: 'sent', last_error: '', failed_24h: 0, retrying: 0 } }),
      ],
    },
  });
  const res = await get(app, '/settings?tab=channels');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('webhook'));
  assert.ok(res.body.includes('badge negative'));
  assert.ok(res.body.includes('HTTP 503 &lt;x&gt;'));
  assert.ok(!res.body.includes('HTTP 503 <x>'));
  assert.match(res.body, /class="uptight-failed"[^>]*>2 failed in 24h/);
  assert.ok(res.body.includes('badge actionable'));
  assert.ok(res.body.includes('retrying'));
  assert.ok(res.body.includes('hooks.&lt;img src=x onerror=1&gt;'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(res.body.includes('e&lt;script&gt;m&lt;/script&gt;'));
  assert.ok(!res.body.includes('<script>m'));
  assert.ok(res.body.includes('badge positive'));
  assert.match(res.body, /data-fetch-partial="\/settings\/channels\/hook\/test"/);
  assert.match(res.body, /href="\/settings\/channels\/new"/);
});

test('send test partial', async t => {
  let answer = { ok: false, error: 'dial tcp: refused' };
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/config/channels/c1/test': () => [200, answer],
  });
  const bad = await postPartial(app, '/settings/channels/c1/test');
  assert.equal(bad.status, 200);
  assert.ok(bad.body.includes('alert'));
  assert.ok(bad.body.includes('danger'));
  assert.ok(bad.body.includes('dial tcp: refused'));
  assert.doesNotMatch(bad.body, /<html[\s>]/);
  assert.ok(lastCall(api, 'POST', '/api/v1/config/channels/c1/test'));

  answer = { ok: false, error: '<script>x</script>' };
  const xss = await postPartial(app, '/settings/channels/c1/test');
  assert.ok(xss.body.includes('&lt;script&gt;x&lt;/script&gt;'));
  assert.ok(!xss.body.includes('<script>x'));

  answer = { ok: true };
  const ok = await postPartial(app, '/settings/channels/c1/test');
  assert.equal(ok.status, 200);
  assert.ok(ok.body.includes('Test sent'));

  const missing = await postPartial(app, '/settings/channels/gone/test');
  assert.equal(missing.status, 404);
  assert.ok(missing.body.includes('danger'));
  assert.doesNotMatch(missing.body, /<html[\s>]/);
});

test('send test failures always answer the partial', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/config/channels/g1/test': () => [409, { error: 'channel "g1" changed; reload' }],
    'POST /api/v1/config/channels/x1/test': () => [500, { error: 'boom' }],
  });
  for (const [name, status, text] of [['g1', 409, 'changed; reload'], ['x1', 500, 'boom']]) {
    const res = await postPartial(app, `/settings/channels/${name}/test`);
    assert.equal(res.status, status);
    assert.ok(res.body.includes('danger'), name);
    assert.ok(res.body.includes(text), name);
    assert.doesNotMatch(res.body, /<html[\s>]/, name);
  }
});

test('git vs ui owner actions', async t => {
  const { app } = await withApp(t, {
    objects: {
      'alert-rules': [
        obj({ kind: 'alert-rules', name: 'default', owner: 'git', file: 'rules/default.yaml', version: 0, summary: 'env=prod → <c>' }),
        obj({ kind: 'alert-rules', name: 'ui-r', owner: 'ui', version: 2, summary: 'env=staging → ops' }),
        obj({ kind: 'alert-rules', name: 'x<script>y</script>', owner: 'ui', version: 1, summary: '' }),
        obj({ kind: 'alert-rules', name: 'g2', owner: 'git', file: 'rules/<img src=x onerror=1>.yaml', version: 0 }),
      ],
    },
  });
  const res = await get(app, '/settings?tab=alert-rules');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('managed in git'));
  assert.ok(res.body.includes('env=prod → &lt;c&gt;'));
  assert.ok(!res.body.includes('<c>'));
  assert.ok(!res.body.includes('href="/settings/alert-rules/default/edit"'));
  assert.ok(res.body.includes('git · rules/default.yaml'));
  assert.ok(res.body.includes('href="/settings/alert-rules/ui-r/edit"'));
  assert.ok(res.body.includes('href="/settings/alert-rules/ui-r/export"'));
  assert.match(res.body, /<form[^>]*action="\/settings\/alert-rules\/ui-r\/delete"[^>]*data-confirm=/);
  assert.ok(res.body.includes('UI · v2'));
  assert.match(res.body, /href="\/settings\/alert-rules\/new"/);
  assert.ok(res.body.includes('<strong>x&lt;script&gt;y&lt;/script&gt;</strong>'));
  assert.ok(res.body.includes('href="/settings/alert-rules/x%3Cscript%3Ey%3C%2Fscript%3E/edit"'));
  assert.ok(res.body.includes('data-confirm="Delete alert rule x&lt;script&gt;y&lt;/script&gt;?"'));
  assert.ok(res.body.includes('git · rules/&lt;img src=x onerror=1&gt;.yaml'));
  assert.ok(!res.body.includes('<script>y'));
  assert.ok(!res.body.includes('<img src=x'));
});

test('services and discovery rules tabs', async t => {
  const { app } = await withApp(t, {
    objects: {
      services: [obj({ kind: 'services', name: 'portal', owner: 'git', file: 'services.yaml', version: 0, summary: '3 members' })],
      'discovery-rules': [
        obj({ kind: 'discovery-rules', name: 'git-first', owner: 'git', file: 'discovery.yaml', version: 0, summary: 'watch pm2 api' }),
        obj({ kind: 'discovery-rules', name: 'ui-second', summary: 'ignore systemd' }),
      ],
    },
    services: [{ name: 'portal', display: 'Portal', status: 'degraded', up: 2, total: 3, members: [] }],
  });
  const svc = await get(app, '/settings?tab=services');
  assert.equal(svc.status, 200);
  assert.match(svc.body, /<span class="badge actionable">Degraded<\/span> 3 members/);

  const disc = await get(app, '/settings?tab=discovery-rules');
  assert.equal(disc.status, 200);
  const first = disc.body.indexOf('git-first');
  const second = disc.body.indexOf('ui-second');
  assert.ok(first > 0 && second > first, 'effective order');
  assert.match(disc.body, /data-title="#"/);
  assert.match(disc.body, />1<\/td>\s*<td[^>]*><strong>git-first<\/strong>/);
  assert.match(disc.body, />2<\/td>\s*<td[^>]*><strong>ui-second<\/strong>/);
});

test('new form per kind and unknown kind', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/settings/tag-rules/new');
  assert.equal(res.status, 200);
  const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(res.body);
  assert.ok(m, 'spec textarea');
  assert.equal(m[1].replace(/^\n/, ''), 'name:\nmatch: { runs: [pm2, node, java] }\ntags: { role: app }\n');

  const nope = await get(app, '/settings/nope/new');
  assert.equal(nope.status, 404);
  const checks = await get(app, '/settings/checks/new');
  assert.equal(checks.status, 404);
});

test('tag rule form offers the runs template', async t => {
  const { app } = await withApp(t);
  const spec = body => {
    const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
    assert.ok(m, 'spec textarea');
    return m[1].replace(/^\n/, '');
  };
  const res = await get(app, '/settings/tag-rules/new');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('<a href="?type=runs">'), 'runs choice');
  assert.ok(res.body.includes('<a href="?type=rule">'), 'rule choice');
  assert.equal(spec((await get(app, '/settings/tag-rules/new?type=runs')).body), 'name:\nmatch: { runs: [pm2, node, java] }\ntags: { role: app }\n');
  assert.equal(spec((await get(app, '/settings/tag-rules/new?type=rule')).body), 'name:\nmatch:\n  host: []\ntags: {}\n');
});

test('new channel offers a template per type', async t => {
  const { app } = await withApp(t);
  const spec = body => {
    const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
    assert.ok(m, 'spec textarea');
    return m[1].replace(/^\n/, '');
  };
  const res = await get(app, '/settings/channels/new');
  assert.equal(res.status, 200);
  const choices = [...res.body.matchAll(/<a href="\?type=([a-z-]+)">([a-z-]+)<\/a>/g)].map(m => m[1]);
  assert.deepEqual(choices, ['slack', 'email', 'pushover', 'ntfy', 'webhook']);
  assert.match(spec(res.body), /^name:\ntype: slack\n/);

  const email = spec((await get(app, '/settings/channels/new?type=email')).body);
  assert.match(email, /^name:\ntype: email\nsmtp_host:\nsmtp_port: 587\n# Port 465 needs smtp_port: 465 and tls: true\. A relay without login needs starttls: false and no username or password lines\.\n/);
  assert.ok(email.includes('password: ${secret:smtp_password}\nfrom:\nto: []\n'));
  const pushover = spec((await get(app, '/settings/channels/new?type=pushover')).body);
  assert.equal(pushover, 'name:\ntype: pushover\ntoken: ${secret:pushover_token}\nuser_key: ${secret:pushover_user}\n');
  const ntfy = spec((await get(app, '/settings/channels/new?type=ntfy')).body);
  assert.equal(ntfy, 'name:\ntype: ntfy\nserver: https://ntfy.sh\n'
    + '# On a public server, anyone who knows the topic reads its alerts: keep it in a secret.\n'
    + 'topic: ${secret:ntfy_topic}\n'
    + '# A protected topic: token: ${secret:ntfy_token}, or username: and password: ${secret:ntfy_password}\n');
  const webhook = spec((await get(app, '/settings/channels/new?type=webhook')).body);
  assert.equal(webhook, 'name:\ntype: webhook\nurl: ${secret:webhook_url}\n# The webhook_auth secret holds the whole header value, such as Bearer &lt;token&gt;.\nheaders:\n  Authorization: ${secret:webhook_auth}\n');
  const slack = spec((await get(app, '/settings/channels/new?type=slack')).body);
  assert.equal(slack, 'name:\ntype: slack\nwebhook_url: ${secret:}\n');
  const unknown = spec((await get(app, '/settings/channels/new?type=nope')).body);
  assert.equal(unknown, slack);
});

test('settings create posts to the kind', async t => {
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/config/tag-rules': (req, body) => [201, { kind: 'tag-rules', name: 't1', owner: 'ui', version: 1, spec: body.spec }],
  });
  const res = await post(app, '/settings/tag-rules/new', { op: 'save', spec: 'name: t1\n' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/settings?tab=tag-rules&flash=saved&subject=t1');
  assert.deepEqual(lastCall(api, 'POST', '/api/v1/config/tag-rules').body, { spec: 'name: t1\n' });
});

test('settings edit form loads the UI object; git objects redirect', async t => {
  const { app } = await withApp(t, {}, {
    'GET /api/v1/config/channels/c1': () => [200, obj({ spec: 'name: c1\ntype: slack\n', version: 4 })],
    'GET /api/v1/config/channels/g1': () => [200, obj({ name: 'g1', owner: 'git', file: 'channels.yaml', version: 0 })],
  });
  const res = await get(app, '/settings/channels/c1/edit');
  assert.equal(res.status, 200);
  assert.match(res.body, /name="version" value="4"/);
  assert.ok(res.body.includes('name: c1\ntype: slack\n'));
  const git = await get(app, '/settings/channels/g1/edit');
  assert.equal(git.status, 303);
  assert.equal(git.headers.get('location'), '/settings?tab=channels&flash=git_managed&subject=channels.yaml');
});

test('settings edit save uses PUT with version', async t => {
  const { app, api } = await withApp(t, {}, {
    'PUT /api/v1/config/channels/c1': (req, body) => [200, obj({ version: body.version + 1, spec: body.spec })],
  });
  const spec = 'name: c1\ntype: slack\nwebhook_url: ${secret:slack}\n';
  const res = await post(app, '/settings/channels/c1/edit', { op: 'save', version: '2', spec });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/settings?tab=channels&flash=saved&subject=c1');
  assert.deepEqual(lastCall(api, 'PUT', '/api/v1/config/channels/c1').body, { version: 2, spec });
});

test('settings save says when an escalation or on-call rotation will not run', async t => {
  const notRunning = 'escalation and on-call need an Uptight Team license';
  const { app } = await withApp(t, {}, {
    'POST /api/v1/config/escalations': (req, body) => [201, { kind: 'escalations', name: 'e1', owner: 'ui', version: 1, spec: body.spec,
      warnings: ['escalations: 1 escalation(s) (e1) is accepted but not running: ' + notRunning], not_running: notRunning }],
    'PUT /api/v1/config/oncall/r1': (req, body) => [200, obj({ kind: 'oncall', name: 'r1', version: body.version + 1, spec: body.spec, not_running: notRunning })],
    'POST /api/v1/config/channels': (req, body) => [201, { kind: 'channels', name: 'c2', owner: 'ui', version: 1, spec: body.spec }],
  });
  const created = await post(app, '/settings/escalations/new', { op: 'save', spec: 'name: e1\n' });
  assert.equal(created.status, 303);
  assert.equal(created.headers.get('location'), '/settings?tab=escalations&flash=saved_not_running&subject=e1');
  const updated = await post(app, '/settings/oncall/r1/edit', { op: 'save', version: '1', spec: 'name: r1\n' });
  assert.equal(updated.headers.get('location'), '/settings?tab=oncall&flash=saved_not_running&subject=r1');
  const plain = await post(app, '/settings/channels/new', { op: 'save', spec: 'name: c2\ntype: slack\n' });
  assert.equal(plain.headers.get('location'), '/settings?tab=channels&flash=saved&subject=c2');

  const page = await get(app, '/settings?tab=escalations&flash=saved_not_running&subject=e1');
  assert.ok(page.body.includes('Saved, but not running: escalation and on-call need an Uptight Team license'), 'the warning shows');
});

test('settings export', async t => {
  const { app } = await withApp(t, {}, {
    'GET /api/v1/config/tag-rules/r%201/export': () => [200, 'tag_rules:\n  - name: r 1\n', { 'Content-Type': 'text/yaml' }],
  });
  const res = await get(app, '/settings/tag-rules/r%201/export');
  assert.equal(res.status, 200);
  assert.equal(res.body, 'tag_rules:\n  - name: r 1\n');
  assert.equal(res.headers.get('content-disposition'), 'attachment; filename="r_1.yaml"');
});

test('settings export of a git-managed object redirects with the reason', async t => {
  const { app } = await withApp(t, {}, {
    'GET /api/v1/config/channels/slack-alerts/export': () => [409, { error: 'name "slack-alerts" is managed in git (channels.yaml)' }],
  });
  const res = await get(app, '/settings/channels/slack-alerts/export');
  assert.equal(res.status, 303);
  assert.ok(res.headers.get('location').startsWith('/settings?tab=channels&flash=error&subject='), res.headers.get('location'));
  assert.ok(decodeURIComponent(res.headers.get('location')).includes('managed in git'));
});

test('fleet retire', async t => {
  const { app, api } = await withApp(t, {}, {
    'DELETE /api/v1/agents/abc': () => [204],
    'POST /api/v1/agents/abc/revoke': () => [204],
    'POST /api/v1/agents/abc/reset-key': () => [204],
  });
  const res = await post(app, '/settings/fleet/abc/retire');
  assert.equal(res.status, 303);
  assert.ok(lastCall(api, 'DELETE', '/api/v1/agents/abc'));
  assert.match(res.headers.get('location'), /^\/settings\?tab=fleet&flash=retired/);

  const revoke = await post(app, '/settings/fleet/abc/revoke');
  assert.ok(lastCall(api, 'POST', '/api/v1/agents/abc/revoke'));
  assert.match(revoke.headers.get('location'), /^\/settings\?tab=fleet&flash=revoked/);

  const reset = await post(app, '/settings/fleet/abc/reset-key');
  assert.ok(lastCall(api, 'POST', '/api/v1/agents/abc/reset-key'));
  assert.match(reset.headers.get('location'), /^\/settings\?tab=fleet&flash=key_reset/);

  const missing = await post(app, '/settings/fleet/zzz/retire');
  assert.equal(missing.status, 303);
  assert.match(missing.headers.get('location'), /^\/settings\?tab=fleet&flash=error/);
});

test('fleet puts silent agents first and filters by status', async t => {
  const { app } = await withApp(t, {
    agents: ['a', 'b', 'c', 'd', 'e'].map(h => agent({ id: `id-${h}`, hostname: h, display_host: h, silent: h === 'c' || h === 'e' })),
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  const rows = tbodyRows(res.body, 'fleet-table');
  assert.equal(rows.length, 5);
  const host = r => /<td data-filterable>\s*<strong>([^<]*)<\/strong>/.exec(r)[1];
  assert.deepEqual(rows.map(host), ['c', 'e', 'a', 'b', 'd']);
  assert.match(rows[0], /<td data-filterable><span class="badge negative">silent<\/span><\/td>/);
  assert.match(rows[2], /<td data-filterable><span class="badge positive">reporting<\/span><\/td>/);
  assert.match(res.body, /<input type="search" data-filter="#fleet-table tbody" data-filter-element="tr"/);
  assert.match(rows[0], /<form[^>]*action="\/settings\/fleet\/id-c\/retire"[^>]*data-confirm=/);
});

test('delete refused while referenced', async t => {
  let answer = [422, { ok: false, problems: ['rule "r1": channel "c1" is referenced'], warnings: [] }];
  const { app, api } = await withApp(t, {}, {
    'DELETE /api/v1/config/channels/c1': () => answer,
  });
  const res = await post(app, '/settings/channels/c1/delete');
  assert.equal(res.status, 303);
  const loc = res.headers.get('location');
  assert.ok(loc.startsWith('/settings?tab=channels&flash=error&subject='), loc);
  assert.ok(decodeURIComponent(loc).includes('r1'), loc);

  answer = [409, { error: 'name "c1" is managed in git (channels.yaml)' }];
  const git = await post(app, '/settings/channels/c1/delete');
  assert.equal(git.status, 303);
  assert.match(git.headers.get('location'), /flash=error/);

  answer = [422, { error: 'apply failed: boom' }];
  const why = await post(app, '/settings/channels/c1/delete');
  assert.equal(why.headers.get('location'), '/settings?tab=channels&flash=error&subject=apply%20failed%3A%20boom');

  answer = [204];
  const ok = await post(app, '/settings/channels/c1/delete');
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get('location'), '/settings?tab=channels&flash=deleted&subject=c1');
  assert.equal(api.calls.filter(c => c.method === 'DELETE').length, 4);
});

test('config tab escapes reload problems', async t => {
  const { app, api } = await withApp(t, {
    status: status({
      last_reload: {
        at: MIN_AGO, trigger: 'poll', revision: 'bad0123456789', applied: false, unchanged: false,
        problems: ['x.yaml: check "a": unknown type "<img src=x onerror=1>"'], fetch_failures: 1, last_fetch_error: '<b>f',
      },
      warnings: ['w <script>1</script>'],
      uptight_config: { status: 'down', since: MIN_AGO, message: 'rejected <i>x</i>' },
      source: { type: 'git', url: 'https://git.example.com/<img src=u>.git', branch: 'm<script>2</script>', dir: '', poll_ms: 60000 },
    }),
    revisions: [
      { id: 2, revision: 'bad0123456789', applied: false, problems: ['p <img src=y>'], created_at: MIN_AGO },
      { id: 1, revision: 'a81cbed0123456', applied: true, problems: [], created_at: HOUR_AGO },
    ],
  });
  const res = await get(app, '/settings?tab=config');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('&lt;img src=x'));
  assert.ok(res.body.includes('&lt;b&gt;f'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(!res.body.includes('<b>f'));
  assert.ok(res.body.includes('w &lt;script&gt;1'));
  assert.ok(!res.body.includes('<script>1'));
  assert.ok(res.body.includes('rejected &lt;i&gt;x'));
  assert.ok(res.body.includes('p &lt;img src=y&gt;'));
  assert.ok(!res.body.includes('<img src=y'));
  assert.ok(res.body.includes('https://git.example.com/&lt;img src=u&gt;.git'));
  assert.ok(res.body.includes('m&lt;script&gt;2'));
  assert.ok(!res.body.includes('<img src=u') && !res.body.includes('<script>2'));
  assert.ok(res.body.includes('a81cbed'));
  assert.ok(!res.body.includes('a81cbed0'));
  assert.ok(res.body.includes('rejected'));
  assert.match(res.body, /action="\/settings\/config\/reload"/);
  const call = lastCall(api, 'GET', '/api/v1/config/revisions');
  assert.equal(call.query.get('limit'), '20');
  assert.ok(!res.body.includes('Older'));
});

test('config reload outcomes', async t => {
  let answer = { revision: 'r', applied: false, problems: ['checks/x.yaml: check "x": url: bad'] };
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/config/reload': () => [200, answer],
  });
  const bad = await post(app, '/settings/config/reload');
  assert.equal(bad.status, 303);
  assert.match(bad.headers.get('location'), /flash=reload_rejected/);
  assert.ok(decodeURIComponent(bad.headers.get('location')).includes('checks/x.yaml'));
  assert.ok(lastCall(api, 'POST', '/api/v1/config/reload'));

  answer = { revision: 'r', applied: true };
  const ok = await post(app, '/settings/config/reload');
  assert.equal(ok.status, 303);
  assert.match(ok.headers.get('location'), /flash=reloaded/);
});

test('audit filters and escaping', async t => {
  const { app, api } = await withApp(t, {
    audit: [{
      id: 9, at: MIN_AGO, actor: 'al<script>i</script>ce', action: 'check.test', target_kind: 'check',
      target: 'a<img src=x onerror=1>', detail: { error: '<script>' },
    }],
    auditNext: '9',
  });
  const res = await get(app, '/settings?tab=audit&target_kind=check&target=a');
  assert.equal(res.status, 200);
  const call = lastCall(api, 'GET', '/api/v1/audit');
  assert.equal(call.query.toString(), 'target_kind=check&target=a');
  assert.ok(res.body.includes('{&#34;error&#34;:&#34;&lt;script&gt;&#34;}'));
  assert.ok(!res.body.includes('"<script>"'));
  assert.ok(res.body.includes('al&lt;script&gt;i&lt;/script&gt;ce'));
  assert.ok(res.body.includes('a&lt;img src=x onerror=1&gt;'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(!res.body.includes('<script>i'));
  assert.ok(res.body.includes('href="/settings?tab=audit&amp;target_kind=check&amp;target=a&amp;before_id=9"'));
  assert.match(res.body, /<option value="check" selected>/);
  assert.match(res.body, /<option value="escalation">escalation<\/option>/);
  assert.match(res.body, /<option value="oncall">oncall<\/option>/);
  await get(app, '/settings?tab=audit&target_kind=oncall');
  assert.equal(lastCall(api, 'GET', '/api/v1/audit').query.get('target_kind'), 'oncall');

  await get(app, '/settings?tab=audit&target_kind=bogus&before_id=x');
  assert.equal(lastCall(api, 'GET', '/api/v1/audit').query.toString(), '');
});

test('notices dismiss', async t => {
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/config/notices/7/dismiss': () => [204],
  });
  const res = await post(app, '/settings/notices/7/dismiss');
  assert.equal(res.status, 303);
  assert.ok(lastCall(api, 'POST', '/api/v1/config/notices/7/dismiss'));
  assert.equal(res.headers.get('location'), '/settings?tab=config&flash=dismissed');

  const back = await post(app, '/settings/notices/7/dismiss', { return_to: '/checks' });
  assert.equal(back.headers.get('location'), '/checks?flash=dismissed');

  const evil = await post(app, '/settings/notices/7/dismiss', { return_to: '/\\evil' });
  assert.equal(evil.headers.get('location'), '/?flash=dismissed');

  const gone = await post(app, '/settings/notices/8/dismiss');
  assert.equal(gone.status, 303);
  assert.equal(gone.headers.get('location'), '/settings?tab=config&flash=error&subject=notice%20already%20dismissed');
});

test('fleet escapes tags and filters', async t => {
  const { app } = await withApp(t, {
    agents: [agent({ id: 'x1', hostname: 'w1', display_host: 'w<script>1</script>', version: '<i>v', tags: { role: '<img src=x onerror=1>' } })],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('role=&lt;img src=x'));
  assert.ok(res.body.includes('w&lt;script&gt;'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(!res.body.includes('<script>1'));
  assert.ok(!res.body.includes('<i>v'));
  assert.ok(res.body.includes('data-filter="#fleet-table tbody"'));
});

// rowOf returns the fleet row whose host cell shows host.
function rowOf(body, host) {
  const r = tbodyRows(body, 'fleet-table').find(x => x.includes(`<strong>${host}</strong>`));
  assert.ok(r, `row for ${host}`);
  return r;
}

test('fleet shows OS and platform', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'a1', hostname: 'h1', display_host: 'h1', tags: { os: 'ubuntu', os_version: '24.04', os_name: 'Ubuntu 24.04.1 LTS', virt: 'ec2', instance_type: 't3.large', availability_zone: 'us-east-1b' } }),
      agent({ id: 'a2', hostname: 'h2', display_host: 'h2', tags: { os: 'debian', os_version: '12', virt: 'kvm' } }),
      agent({ id: 'a3', hostname: 'h3', display_host: 'h3', tags: { virt: 'container', instance_type: 't3.large' } }),
      agent({ id: 'a4', hostname: 'h4', display_host: 'h4', tags: { virt: 'physical' } }),
      agent({ id: 'a5', hostname: 'h5', display_host: 'h5', tags: {} }),
      agent({ id: 'a6', hostname: 'h6', display_host: 'h6', tags: { os_name: 'Debian GNU/Linux 12 (bookworm)', kernel: '6.1.0-25-amd64', arch: 'arm64', role: 'db' } }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('<th>Host</th><th>IP</th><th>OS</th><th>Platform</th><th>Tags</th>'), 'header');
  assert.ok(rowOf(res.body, 'h1').includes('<td data-filterable>Ubuntu 24.04.1 LTS</td><td data-filterable>AWS EC2 t3.large · us-east-1b</td>'));
  const r2 = rowOf(res.body, 'h2');
  assert.match(r2, />debian 12</);
  assert.match(r2, />KVM</);
  const r3 = rowOf(res.body, 'h3');
  assert.ok(r3.includes('<td data-filterable>Container</td>'), r3);
  assert.ok(!r3.includes('t3.large'), r3);
  assert.match(rowOf(res.body, 'h4'), />Physical</);
  assert.ok(rowOf(res.body, 'h5').includes('<td data-filterable></td><td data-filterable></td>'));
  const r6 = rowOf(res.body, 'h6');
  assert.ok(r6.includes('<td data-filterable>Debian GNU/Linux 12 (bookworm)<div class="help-text">6.1.0-25-amd64 · arm64</div></td>'), r6);
  assert.ok(r6.includes('role=db'), r6);
  for (const r of tbodyRows(res.body, 'fleet-table')) {
    assert.doesNotMatch(r, /(?:^|[>\s])(?:os|os_version|os_name|kernel|arch|virt|instance_type|availability_zone|ip|ips|ec2\.local_ipv4|ec2\.public_ipv4)=/, r);
  }
});

test('fleet escapes OS and platform', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'x1', hostname: 'x1', display_host: 'x1', tags: { os_name: '<script>alert(1)</script>', virt: 'ec2', instance_type: '<img src=x onerror=1>', availability_zone: '"><b>z', kernel: '<k>1', arch: '<a>2' } }),
      agent({ id: 'x2', hostname: 'x2', display_host: 'x2', tags: { os: '<i>o', os_version: '<u>v', virt: '"><svg onload=1>' } }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  for (const bad of ['<script>alert(1)', '<img src=x', '"><b>z', '<i>o', '<u>v', '<svg onload', '<k>1', '<a>2']) {
    assert.ok(!res.body.includes(bad), bad);
  }
  for (const good of ['&lt;script&gt;alert(1)&lt;/script&gt;', 'AWS EC2 &lt;img src=x onerror=1&gt; · &#34;&gt;&lt;b&gt;z',
    '&lt;i&gt;o &lt;u&gt;v', '&#34;&gt;&lt;svg onload=1&gt;', '&lt;k&gt;1 · &lt;a&gt;2']) {
    assert.ok(res.body.includes(good), good);
  }
});

// ipCellOf returns the IP cell of a fleet row: the cell right after the
// host cell.
function ipCellOf(row) {
  const m = /<\/strong>(?:<div class="help-text">[^<]*<\/div>)?<\/td>\s*(<td[\s\S]*?<\/td>)/.exec(row);
  assert.ok(m, row);
  return m[1];
}

test('fleet shows the IP column', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'i1', hostname: 'i1', display_host: 'i1', tags: { ip: '10.20.30.106', ips: '10.20.30.106,192.168.50.10', 'ec2.local_ipv4': '10.20.30.106', 'ec2.public_ipv4': '54.1.2.3', role: 'db' } }),
      agent({ id: 'i2', hostname: 'i2', display_host: 'i2', tags: {} }),
      agent({ id: 'i3', hostname: 'i3', display_host: 'i3', tags: { 'ec2.local_ipv4': '10.0.0.7' } }),
      agent({ id: 'i4', hostname: 'i4', display_host: 'i4', tags: { ip: '10.0.0.8' } }),
      agent({ id: 'i5', hostname: 'i5', display_host: 'i5', tags: { ip: '172.17.0.3', ips: '172.17.0.3', virt: 'container' } }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  const r1 = rowOf(res.body, 'i1');
  assert.ok(r1.includes('<td data-filterable title="IPv4: 10.20.30.106, 192.168.50.10">10.20.30.106<div class="help-text">public 54.1.2.3</div><div class="help-text">also 192.168.50.10</div></td>'), r1);
  assert.ok(r1.includes('role=db'), r1);
  for (const bad of ['ip=', 'ips=', 'ec2.public_ipv4=', 'ec2.local_ipv4=']) assert.ok(!r1.includes(bad), bad);
  assert.equal(ipCellOf(rowOf(res.body, 'i2')), '<td data-filterable></td>');
  const c3 = ipCellOf(rowOf(res.body, 'i3'));
  assert.ok(c3.includes('>10.0.0.7<'), c3);
  const c4 = ipCellOf(rowOf(res.body, 'i4'));
  assert.equal(c4, '<td data-filterable>10.0.0.8</td>');
  for (const bad of ['title=', 'public', 'also']) assert.ok(!c4.includes(bad), bad);
  const c5 = ipCellOf(rowOf(res.body, 'i5'));
  assert.ok(c5.includes('title="IPv4: 172.17.0.3 (container network)"'), c5);
  assert.ok(!c5.includes('also'), c5);
  assert.ok(res.body.includes('placeholder="Filter by host, IP, tag or status"'));
});

test('fleet IP filter text includes every address', async t => {
  const { app } = await withApp(t, {
    agents: [agent({ id: 'f1', hostname: 'f1', display_host: 'f1', tags: { ip: '10.0.0.5', ips: '10.0.0.5,10.0.0.6,192.168.50.10' } })],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  const text = ipCellOf(rowOf(res.body, 'f1')).replace(/ title="[^"]*"/, '').replace(/<[^>]*>/g, ' ');
  for (const addr of ['10.0.0.5', '10.0.0.6', '192.168.50.10']) assert.ok(text.includes(addr), `${addr} in ${text}`);
});

test('fleet escapes the IP column', async t => {
  const { app } = await withApp(t, {
    agents: [
      agent({ id: 'x1', hostname: 'x1', display_host: 'x1', tags: { ip: '<script>alert(1)</script>', ips: '"><img src=x onerror=1>,1.2.3.4', 'ec2.public_ipv4': '<b>p' } }),
      agent({ id: 'x2', hostname: 'x2', display_host: 'x2', tags: { 'ec2.local_ipv4': '<svg onload=1>' } }),
    ],
  });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  for (const bad of ['<script>alert(1)', '<img src=x', '<b>p', '<svg onload']) assert.ok(!res.body.includes(bad), bad);
  for (const good of ['&lt;script&gt;alert(1)&lt;/script&gt;', 'title="IPv4: &#34;&gt;&lt;img src=x onerror=1&gt;, 1.2.3.4"',
    'also &#34;&gt;&lt;img src=x onerror=1&gt;, 1.2.3.4', 'public &lt;b&gt;p', '&lt;svg onload=1&gt;']) {
    assert.ok(res.body.includes(good), good);
  }
});

test('fleet empty state spans every column', async t => {
  const { app } = await withApp(t, { agents: [] });
  const res = await get(app, '/settings?tab=fleet');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('<td colspan="10" class="help-text">No agents have enrolled</td>'));
});

test('kind tab lists every object', async t => {
  const rules = Array.from({ length: 120 }, (_, i) => obj({ kind: 'alert-rules', name: `rule-${String(i).padStart(3, '0')}`, summary: '*' }));
  const { app, api } = await withApp(t, { objects: { 'alert-rules': rules } });
  const res = await get(app, '/settings?tab=alert-rules');
  assert.equal(res.status, 200);
  const call = lastCall(api, 'GET', '/api/v1/config/alert-rules');
  assert.equal(call.query.has('limit'), false);
  for (const r of rules) assert.ok(res.body.includes(`>${r.name}<`), r.name);
});

test('maintenance tab badges active and next', async t => {
  const end = new Date(NOW + 3600000).toISOString();
  const next = new Date(NOW + 86400000).toISOString();
  const { app, api } = await withApp(t, {
    objects: {
      maintenance: [
        obj({ kind: 'maintenance', name: 'w1', owner: 'git', file: 'maintenance.yaml', version: 0, summary: 'once' }),
        obj({ kind: 'maintenance', name: 'w2', version: 2, summary: 'sun 02:00 2h UTC' }),
      ],
    },
    maintenance: [
      { name: 'w1', owner: 'git', file: 'maintenance.yaml', reason: '', active: true, current_end: end, next_start: null, next_end: null, summary: 'once' },
      { name: 'w2', owner: 'ui', file: 'ui', reason: '', active: false, current_end: null, next_start: next, next_end: null, summary: 'sun 02:00 2h UTC' },
    ],
  });
  const res = await get(app, '/settings?tab=maintenance');
  assert.equal(res.status, 200);
  assert.ok(lastCall(api, 'GET', '/api/v1/maintenance'), 'maintenance status fetched');
  const tbody = /<tbody>([\s\S]*?)<\/tbody>/.exec(kindPart(res.body));
  assert.ok(tbody, 'table body');
  const rows = tbody[1].match(/<tr[\s>][\s\S]*?<\/tr>/g) || [];
  const w1 = rows.find(r => r.includes('<strong>w1</strong>'));
  const w2 = rows.find(r => r.includes('<strong>w2</strong>'));
  assert.ok(w1 && w2, 'both rows');
  const fmt = iso => `${new Date(iso).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
  assert.ok(w1.includes(`<span class="badge actionable">Active until ${fmt(end)}</span> once`), w1);
  assert.ok(!w1.includes('Next:'));
  assert.ok(w2.includes(`<span class="help-text">Next: ${fmt(next)}</span> sun 02:00 2h UTC`), w2);
  assert.ok(!w2.includes('Active until'));
  assert.ok(res.body.includes('href="/incidents?state=muted"'));
  assert.ok(res.body.includes('Ad-hoc mutes'));
  assert.match(res.body, /href="\/settings\/maintenance\/new"/);
  assert.ok(res.body.includes('href="/settings/maintenance/w2/edit"'));
});

test('maintenance templates', async t => {
  const { app } = await withApp(t);
  const spec = body => {
    const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
    assert.ok(m, 'spec textarea');
    return m[1].replace(/^\n/, '');
  };
  const res = await get(app, '/settings/maintenance/new');
  assert.equal(res.status, 200);
  assert.equal(spec(res.body), 'name:\nreason:\ntargets:\n  - service:\nstart: 2026-01-01T02:00:00Z\nend: 2026-01-01T04:00:00Z\n');
  assert.ok(res.body.includes('href="/settings" class="active" aria-current="page"'));
  const recurring = await get(app, '/settings/maintenance/new?type=recurring');
  assert.equal(recurring.status, 200);
  assert.ok(spec(recurring.body).includes('repeat:'));
  assert.equal(spec(recurring.body), 'name:\nreason:\ntargets:\n  - tags: {env: prod}\nrepeat:\n  days: [sun]\n  at: &#34;02:00&#34;\n  duration: 2h\n  timezone: UTC\n');
});

test('status-pages is not a settings kind', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/settings/status-pages/new');
  assert.equal(res.status, 404);
  const edit = await get(app, '/settings/status-pages/acme/edit');
  assert.equal(edit.status, 404);
});

test('config tab flags nodes whose auth configuration differs from the leader', async t => {
  const node = (n, role, hash) => ({ node: n, addr: `http://${n}:8090`, version: '0.11.0', role, config_ok: true, config_error: '', last_seen_at: MIN_AGO, auth_hash: hash });
  const { app } = await withApp(t, {
    status: status({
      cluster: {
        leader_node: 'node-a', leader_since: HOUR_AGO, epoch: 3,
        nodes: [node('node-a', 'leader', 'aaa'), node('node-b', 'follower', 'bbb'), node('node-c', 'follower', 'aaa'), node('node-old', 'follower', '')],
      },
    }),
  });
  const res = await get(app, '/settings?tab=config');
  assert.equal(res.status, 200, res.body);
  const item = n => new RegExp(`<li>${n} [\\s\\S]*?</li>`).exec(res.body)[0];
  assert.match(item('node-b'), /badge negative">auth differs/);
  for (const n of ['node-a', 'node-c', 'node-old']) assert.doesNotMatch(item(n), /auth differs/, n);
  assert.match(res.body, /auth block, secret key or relay tokens differ/);

  const same = await withApp(t, {
    status: status({ cluster: { leader_node: 'node-a', leader_since: HOUR_AGO, epoch: 3, nodes: [node('node-a', 'leader', 'aaa'), node('node-b', 'follower', 'aaa')] } }),
  });
  const ok = await get(same.app, '/settings?tab=config');
  assert.doesNotMatch(ok.body, /auth differs/);
});

test('config tab shows leader, nodes and dead-man', async t => {
  const { app } = await withApp(t, {
    status: status({
      cluster: {
        leader_node: 'node-a', leader_since: HOUR_AGO, epoch: 3,
        nodes: [
          { node: 'node-a', addr: 'http://a:8090', version: '0.4.0', role: 'leader', config_ok: true, config_error: '', last_seen_at: MIN_AGO },
          { node: 'node-<i>b</i>', addr: 'http://b:8090', version: '0.4.0', role: 'follower', config_ok: false, config_error: '<img src=x onerror=1>', last_seen_at: MIN_AGO },
        ],
      },
      deadman: { configured: true, last_ok_at: MIN_AGO, consecutive_failures: 2, last_error: '<b>x' },
    }),
  });
  const res = await get(app, '/settings?tab=config');
  assert.equal(res.status, 200);
  assert.match(res.body, /<dt>Leader<\/dt>\s*<dd>[^]*?node-a[^]*?epoch 3[^]*?<\/dd>/);
  assert.ok(res.body.includes('<dt>Nodes</dt>'));
  assert.ok(res.body.includes('node-&lt;i&gt;b&lt;/i&gt;'));
  assert.ok(res.body.includes('&lt;img src=x onerror=1&gt;'));
  assert.ok(!res.body.includes('<img src=x'));
  assert.ok(!res.body.includes('<i>b'));
  assert.match(res.body, /badge positive">config ok/);
  assert.match(res.body, /badge negative">config error/);
  assert.ok(res.body.includes('<dt>Dead-man switch</dt>'));
  assert.ok(res.body.includes('&lt;b&gt;x'));
  assert.ok(!res.body.includes('<b>x'));
  assert.match(res.body, /uptight-failed">2 failed/);

  const off = await withApp(t, {
    status: status({ cluster: { leader_node: '', leader_since: null, epoch: 0, nodes: null }, deadman: {} }),
  });
  const r2 = await get(off.app, '/settings?tab=config');
  assert.equal(r2.status, 200);
  assert.match(r2.body, /<dt>Leader<\/dt>\s*<dd><span class="help-text">none<\/span><\/dd>/);
  assert.match(r2.body, /<dt>Dead-man switch<\/dt>\s*<dd><span class="help-text">off<\/span><\/dd>/);

  const bare = await withApp(t, { status: status({ cluster: undefined, deadman: undefined }) });
  const r3 = await get(bare.app, '/settings?tab=config');
  assert.equal(r3.status, 200);
  assert.ok(r3.body.includes('<dt>Leader</dt>'));
});

test('config tab shows the MCP server', async t => {
  const on = await withApp(t, { status: status({ mcp: { enabled: true, tokens: ['default', '<script>x</script>'] } }) });
  const res = await get(on.app, '/settings?tab=config');
  assert.equal(res.status, 200);
  assert.match(res.body, /<dt>MCP server<\/dt>\s*<dd>[^]*?badge positive">on</);
  assert.ok(res.body.includes('<code>default</code>'));
  assert.ok(res.body.includes('<code>&lt;script&gt;x&lt;/script&gt;</code>'));
  assert.ok(!res.body.includes('<script>x'));
  assert.ok(res.body.includes('<code>claude mcp add --transport http uptight https://&lt;hub&gt;/mcp --header &#34;Authorization: Bearer &lt;token&gt;&#34;</code>'));
  assert.ok(!res.body.includes('<token>'));
  assert.ok(!res.body.includes('<hub>'));
  assert.ok(res.body.includes('&lt;hub&gt; is central&#39;s own internal hostname (the one agents push to), not uptight-web&#39;s.'));

  const off = await withApp(t, { status: status({ mcp: { enabled: false, tokens: [] } }) });
  const r2 = await get(off.app, '/settings?tab=config');
  assert.equal(r2.status, 200);
  assert.match(r2.body, /<dt>MCP server<\/dt>\s*<dd><span class="help-text">off<\/span>/);
  assert.ok(!r2.body.includes('claude mcp add'));

  for (const st of [status(), status({ mcp: null })]) {
    const old = await withApp(t, { status: st });
    const r3 = await get(old.app, '/settings?tab=config');
    assert.equal(r3.status, 200);
    assert.ok(!r3.body.includes('<dt>MCP server</dt>'));
  }

  const junk = await withApp(t, { status: status({ mcp: { enabled: true, tokens: 'x' } }) });
  const r4 = await get(junk.app, '/settings?tab=config');
  assert.equal(r4.status, 200);
  assert.match(r4.body, /badge positive">on/);
  assert.ok(!r4.body.includes('<code>x</code>'));
});

test('discovery rule form offers the disk template', async t => {
  const disk = 'name:\naction: watch\nkind: disk\nidentity: []\ndisk:\n  warn_pct: 85\n  crit_pct: 95\n  inode_warn_pct: 85\n  inode_crit_pct: 95\n';
  const spec = body => {
    const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
    assert.ok(m, 'spec textarea');
    return m[1].replace(/^\n/, '');
  };
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/config/discovery-rules': (req, body) => [201, { kind: 'discovery-rules', name: 'data', owner: 'ui', version: 1, spec: body.spec }],
  });
  const res = await get(app, '/settings/discovery-rules/new');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('Start from:'));
  const choices = [...res.body.matchAll(/<a href="\?type=([a-z-]+)">([a-z-]+)<\/a>/g)].map(m => m[1]);
  assert.deepEqual(choices, ['rule', 'disk', 'cpu', 'memory', 'io']);
  assert.equal(spec(res.body), 'name:\naction: watch\nkind: pm2\nidentity: []\n');

  assert.equal(spec((await get(app, '/settings/discovery-rules/new?type=disk')).body), disk);

  const posted = disk.replace(/^name:\n/, 'name: data\n');
  const saved = await post(app, '/settings/discovery-rules/new', { op: 'save', spec: posted });
  assert.equal(saved.status, 303);
  assert.equal(lastCall(api, 'POST', '/api/v1/config/discovery-rules').body.spec, posted);
});

test('escalation and oncall templates', async t => {
  const { app } = await withApp(t);
  const spec = body => {
    const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
    assert.ok(m, 'spec textarea');
    return m[1].replace(/^\n/, '');
  };
  const esc = await get(app, '/settings/escalations/new');
  assert.equal(esc.status, 200);
  assert.equal(spec(esc.body), 'name:\nlevels: [down]\nsteps:\n  - after: 0m\n    notify: []\n  - after: 15m\n    notify: []\n# repeat_last_every: 30m\n');
  const oc = await get(app, '/settings/oncall/new');
  assert.equal(oc.status, 200);
  assert.equal(spec(oc.body), 'name:\ntimezone: UTC\nevery: 1w\nhandoff: { day: monday, at: &#34;09:00&#34; }\nstart: 2026-01-05\nrotation: []\n');

  const tab = await get(app, '/settings?tab=oncall');
  assert.equal(tab.status, 200);
  assert.ok(tab.body.includes('<a href="/oncall">On-call schedule and overrides</a>'));
  assert.match(tab.body, /href="\/settings\/oncall\/new"/);
  const escTab = await get(app, '/settings?tab=escalations');
  assert.ok(!escTab.body.includes('On-call schedule and overrides'));
  assert.match(escTab.body, /href="\/settings\/escalations\/new"/);
});

test('escalation and oncall tabs list objects with summaries', async t => {
  const { app } = await withApp(t, {
    objects: {
      escalations: [obj({ kind: 'escalations', name: 'prod-<b>critical', summary: 'down: 0s slack-prod · 15m oncall:<i>x' })],
      oncall: [obj({ kind: 'oncall', name: 'sre-primary', owner: 'git', file: 'oncall.yaml', summary: '1w monday 10:00 UTC: a, b' })],
    },
  });
  const esc = await get(app, '/settings?tab=escalations');
  assert.ok(esc.body.includes('>Steps<'), 'summary title');
  assert.ok(esc.body.includes('prod-&lt;b&gt;critical'));
  assert.ok(esc.body.includes('15m oncall:&lt;i&gt;x'));
  assert.ok(!esc.body.includes('<b>critical') && !esc.body.includes('<i>x'));
  assert.ok(esc.body.includes('href="/settings/escalations/prod-%3Cb%3Ecritical/edit"'));
  const oc = await get(app, '/settings?tab=oncall');
  assert.ok(oc.body.includes('>Rotation<'), 'summary title');
  assert.ok(oc.body.includes('1w monday 10:00 UTC: a, b'));
  assert.ok(oc.body.includes('managed in git'));
});

test('alert rule template mentions escalation', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/settings/alert-rules/new');
  assert.equal(res.status, 200);
  assert.ok(res.body.includes('# escalation: prod-critical   # page more people when nobody acknowledges'));
});

test('discovery rule form offers host templates', async t => {
  const spec = body => {
    const m = /<textarea[^>]*name="spec"[^>]*>([\s\S]*?)<\/textarea>/.exec(body);
    assert.ok(m, 'spec textarea');
    return m[1].replace(/^\n/, '');
  };
  const { app } = await withApp(t);
  const res = await get(app, '/settings/discovery-rules/new');
  assert.equal(res.status, 200);
  const choices = [...res.body.matchAll(/<a href="\?type=([a-z-]+)">([a-z-]+)<\/a>/g)].map(m => m[1]);
  assert.deepEqual(choices, ['rule', 'disk', 'cpu', 'memory', 'io']);
  const want = {
    cpu: 'name:\naction: watch\nkind: cpu\ncpu:\n  warn_pct: 90\n  crit_pct: 95\n  window: 5m\n  pressure_warn_pct: 40\n',
    memory: 'name:\naction: watch\nkind: memory\nmemory:\n  warn_pct: 90\n  crit_pct: 95\n  window: 5m\n  pressure_warn_pct: 40\n',
    io: 'name:\naction: watch\nkind: io\nio:\n  warn_pct: 90\n  crit_pct: 95\n  window: 5m\n  pressure_warn_pct: 40\n',
  };
  for (const [type, text] of Object.entries(want)) {
    assert.equal(spec((await get(app, `/settings/discovery-rules/new?type=${type}`)).body), text, type);
  }
});

// Deploy maintenance windows (DB windows from the hub API).

function win(o = {}) {
  return {
    id: 7, source: 'api', targets: [{ service: 'shop' }], targets_summary: 'service shop', reason: 'Deploy shop #482',
    starts_at: new Date(NOW - 600000).toISOString(), ends_at: new Date(NOW + 1800000).toISOString(),
    created_by: 'jenkins', announce: ['deploys'], active: true, ended_at: null, ended_by: '', expired: false, ...o,
  };
}

function winItem(w = win()) {
  return { name: `#${w.id}`, owner: 'adhoc', source: w.source, created_by: w.created_by, active: w.active, summary: w.targets_summary, window: w };
}

// deploySection is the deploy windows section of a maintenance tab;
// kindPart is the rest of the page after it (the config windows table).
function deploySection(body) {
  const start = body.indexOf('<section id="deploy-windows"');
  assert.ok(start >= 0, 'deploy windows section');
  const end = body.indexOf('</section>', start);
  return body.slice(start, end);
}

function kindPart(body) {
  const start = body.indexOf('<section id="deploy-windows"');
  return body.slice(body.indexOf('</section>', start));
}

async function postRaw(app, path, body, csrf = true) {
  const p = new URLSearchParams(body);
  if (csrf) p.set('_csrf', tokenFor('alice'));
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST', redirect: 'manual', headers: { 'X-Forwarded-User': 'alice' }, body: p,
  });
  return { status: res.status, headers: res.headers, body: await res.text() };
}

function windowCalls(api) {
  return api.calls.filter(c => c.path.startsWith('/api/v1/maintenance/windows'));
}

const START = { targets: 'service: shop\r\ncheck: web-*', duration: '30m', reason: 'Deploy shop #482', announce: 'deploys' };
const created = (o = {}) => () => [201, { ...win(), covered_checks: 3, ...o }];

test('maintenance tab lists deploy windows', async t => {
  const end = new Date(NOW + 3600000).toISOString();
  const ended = win({ id: 6, source: 'ui', created_by: 'bob', active: false, ended_at: new Date(NOW - 60000).toISOString(), ended_by: 'alice', targets_summary: 'check web-*' });
  const { app } = await withApp(t, {
    objects: {
      maintenance: [obj({ kind: 'maintenance', name: 'w1', owner: 'git', file: 'maintenance.yaml', version: 0, summary: 'once' })],
      channels: [obj({ name: 'ops' }), obj({ name: 'deploys' })],
    },
    maintenance: [
      { name: 'w1', owner: 'git', file: 'maintenance.yaml', source: 'config', reason: '', active: true, current_end: end, next_start: null, next_end: null, summary: 'once' },
      winItem(),
      winItem(ended),
    ],
  });
  const res = await get(app, '/settings?tab=maintenance');
  assert.equal(res.status, 200);
  const section = deploySection(res.body);
  assert.ok(section.includes('Ad-hoc and deploy windows'));
  const rows = section.match(/<tr[\s>][\s\S]*?<\/tr>/g) || [];
  const active = rows.find(r => r.includes('started by jenkins'));
  assert.ok(active, 'active row');
  assert.match(active, /Active until [^<]* · started by jenkins · Deploy shop #482/);
  assert.ok(active.includes('service shop'));
  assert.ok(active.includes('action="/maintenance-windows/7/end"'));
  assert.ok(active.includes('data-confirm="End maintenance window #7 now?"'));
  assert.match(active, /<input type="hidden" name="_csrf" value="[^"]+">/);
  assert.ok(active.includes('End now'));
  const endedRow = rows.find(r => r.includes('check web-*'));
  assert.ok(endedRow, 'ended row');
  assert.match(endedRow, /Ended [^<]* by alice · started by bob · Deploy shop #482/);
  assert.ok(!endedRow.includes('/end"'));
  assert.ok(!endedRow.includes('End now'));

  // The form: targets, duration, reason and one checkbox per channel.
  assert.ok(section.includes('action="/maintenance-windows"'));
  assert.ok(section.includes('Start maintenance window'));
  assert.match(section, /<textarea[^>]*name="targets"[^>]*placeholder="service: shop"/);
  assert.match(section, /<option value="30m" selected>/);
  assert.match(section, /<input[^>]*name="reason"[^>]*maxlength="500"/);
  const boxes = [...section.matchAll(/<input type="checkbox" name="announce" value="([^"]*)"/g)].map(m => m[1]);
  assert.deepEqual(boxes, ['deploys', 'ops']);
  assert.ok(section.includes('None checked: the server default (maintenance_announce)'));

  // The config window keeps its badge; #7 is not a config row.
  const rest = kindPart(res.body);
  const fmt = iso => `${new Date(iso).toISOString().slice(0, 19).replace('T', ' ')} UTC`;
  assert.ok(rest.includes(`<span class="badge actionable">Active until ${fmt(end)}</span> once`));
  assert.ok(!rest.includes('#7'));
});

test('maintenance tab without deploy windows', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/settings?tab=maintenance');
  assert.equal(res.status, 200);
  assert.ok(deploySection(res.body).includes('No ad-hoc windows in the last 7 days'));
});

test('deploy window text is escaped', async t => {
  const hostile = win({
    reason: '<script>alert(1)</script>', targets_summary: 'service <b>x</b>', created_by: '<img src=x onerror=alert(1)>',
  });
  const ended = win({ id: 8, active: false, ended_at: new Date(NOW - 60000).toISOString(), ended_by: '"><svg onload=alert(1)>',
    created_by: '<u>who</u>', reason: '<em>why</em>' });
  const expired = win({ id: 9, active: false, expired: true, ended_at: new Date(NOW - 60000).toISOString(),
    created_by: '<s>ci</s>', reason: '<q>deploy</q>' });
  const { app } = await withApp(t, {
    objects: { channels: [obj({ name: '"><i>c</i>' })] },
    maintenance: [winItem(hostile), winItem(ended), winItem(expired)],
  });
  const res = await get(app, '/settings?tab=maintenance');
  assert.equal(res.status, 200);
  // Ended and expired rows show who opened them and why, escaped.
  assert.ok(res.body.includes('started by &lt;u&gt;who&lt;/u&gt; · &lt;em&gt;why&lt;/em&gt;'));
  assert.ok(res.body.includes('started by &lt;s&gt;ci&lt;/s&gt; · &lt;q&gt;deploy&lt;/q&gt;'));
  for (const raw of ['<u>who', '<em>why', '<s>ci', '<q>deploy']) {
    assert.ok(!res.body.includes(raw), raw);
  }
  assert.ok(res.body.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(res.body.includes('service &lt;b&gt;x&lt;/b&gt;'));
  assert.ok(res.body.includes('&lt;img src=x onerror=alert(1)&gt;'));
  assert.ok(res.body.includes('&#34;&gt;&lt;svg onload=alert(1)&gt;'));
  assert.ok(res.body.includes('value="&#34;&gt;&lt;i&gt;c&lt;/i&gt;"'));
  for (const raw of ['<script>alert(1)', '<b>x</b>', '<img src=x', '<svg onload', '<i>c</i>']) {
    assert.ok(!res.body.includes(raw), raw);
  }
});

test('start maintenance window posts to the hub', async t => {
  const { app, api } = await withApp(t, {}, { 'POST /api/v1/maintenance/windows': created() });
  const res = await post(app, '/maintenance-windows', START);
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/settings?tab=maintenance&flash=window_started&subject=%237');
  const call = lastCall(api, 'POST', '/api/v1/maintenance/windows');
  assert.ok(call, 'API called');
  assert.deepEqual(call.body, {
    targets: [{ service: 'shop' }, { check: 'web-*' }], duration: '30m', reason: 'Deploy shop #482', announce: ['deploys'],
  });
  assert.equal(call.headers['x-forwarded-user'], 'alice');
  const page = await get(app, res.headers.get('location'));
  assert.ok(page.body.includes('Maintenance window started: #7'));
});

test('start maintenance window sends every checked channel', async t => {
  const { app, api } = await withApp(t, {}, { 'POST /api/v1/maintenance/windows': created() });
  const res = await postRaw(app, '/maintenance-windows', [
    ['targets', 'service: shop'], ['duration', '1h'], ['reason', ''], ['announce', 'deploys'], ['announce', 'ops'],
  ]);
  assert.equal(res.status, 303);
  assert.deepEqual(lastCall(api, 'POST', '/api/v1/maintenance/windows').body.announce, ['deploys', 'ops']);
});

test('start maintenance window keeps the server default', async t => {
  const { app, api } = await withApp(t, {}, { 'POST /api/v1/maintenance/windows': created() });
  const res = await post(app, '/maintenance-windows', { targets: 'service: shop', duration: '15m', reason: 'x' });
  assert.equal(res.status, 303);
  const body = lastCall(api, 'POST', '/api/v1/maintenance/windows').body;
  assert.deepEqual(body, { targets: [{ service: 'shop' }], duration: '15m', reason: 'x' });
  assert.ok(!Object.prototype.hasOwnProperty.call(body, 'announce'));
});

test('start maintenance window warns when nothing is covered', async t => {
  const { app } = await withApp(t, {}, {
    'POST /api/v1/maintenance/windows': created({ covered_checks: 0, warnings: ['targets cover no live check right now'] }),
  });
  const res = await post(app, '/maintenance-windows', START);
  assert.equal(res.status, 303);
  const loc = res.headers.get('location');
  assert.ok(loc.includes('flash=window_started_empty'), loc);
  const page = await get(app, loc);
  assert.ok(page.body.includes('Maintenance window started, but its targets cover no live check right now'));
});

test('start maintenance window on an old hub', async t => {
  const { app } = await withApp(t);
  const res = await post(app, '/maintenance-windows', START);
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'),
    `/settings?tab=maintenance&flash=error&subject=${encodeURIComponent('central does not support deploy windows yet (needs 0.7.0)')}`);
});

test('start maintenance window reports hub errors', async t => {
  for (const status of [400, 409]) {
    const msg = status === 400 ? 'targets[0].service: unknown service "<x>"' : 'too many active maintenance windows (50); end one first';
    const { app } = await withApp(t, {}, { 'POST /api/v1/maintenance/windows': () => [status, { error: msg }] });
    const res = await post(app, '/maintenance-windows', START);
    assert.equal(res.status, 303);
    const loc = res.headers.get('location');
    assert.equal(loc, `/settings?tab=maintenance&flash=error&subject=${encodeURIComponent(msg)}`);
    const page = await get(app, loc);
    if (status === 400) {
      assert.ok(page.body.includes('unknown service &#34;&lt;x&gt;&#34;'));
      assert.ok(!page.body.includes('"<x>"'));
    } else {
      assert.ok(page.body.includes('too many active maintenance windows (50)'));
    }
  }
});

test('start maintenance window rejects bad targets locally', async t => {
  const { app, api } = await withApp(t, {}, { 'POST /api/v1/maintenance/windows': created() });
  const bad = await post(app, '/maintenance-windows', { ...START, targets: 'nonsense' });
  assert.equal(bad.status, 303);
  assert.equal(bad.headers.get('location'), `/settings?tab=maintenance&flash=error&subject=${encodeURIComponent(
    'targets: one per line, as check: <glob>, server: <glob>, service: <name> or tags: k=v[,v2]')}`);
  const dur = await post(app, '/maintenance-windows', { ...START, duration: '3d' });
  assert.equal(dur.headers.get('location'), '/settings?tab=maintenance&flash=error&subject=pick%20a%20duration');
  const many = await post(app, '/maintenance-windows', { ...START, targets: Array.from({ length: 21 }, (_, i) => `service: s${i}`).join('\n') });
  assert.equal(many.headers.get('location'), `/settings?tab=maintenance&flash=error&subject=${encodeURIComponent('targets: at most 20')}`);
  assert.equal(windowCalls(api).length, 0);
});

test('end now ends a deploy window', async t => {
  const { app, api } = await withApp(t, {}, {
    'DELETE /api/v1/maintenance/windows/7': () => [200, win({ active: false, ended_at: new Date(NOW).toISOString(), ended_by: 'alice' })],
  });
  const res = await post(app, '/maintenance-windows/7/end');
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/settings?tab=maintenance&flash=window_ended&subject=%237');
  const call = lastCall(api, 'DELETE', '/api/v1/maintenance/windows/7');
  assert.ok(call, 'DELETE sent');
  assert.equal(call.headers['x-forwarded-user'], 'alice');

  const gone = await post(app, '/maintenance-windows/9/end');
  assert.equal(gone.status, 303);
  assert.equal(gone.headers.get('location'), `/settings?tab=maintenance&flash=error&subject=${encodeURIComponent('maintenance window not found')}`);

  const before = windowCalls(api).length;
  const abc = await post(app, '/maintenance-windows/abc/end');
  assert.equal(abc.status, 404);
  assert.equal(windowCalls(api).length, before);
});

test('deploy window forms need the CSRF token', async t => {
  const { app, api } = await withApp(t, {}, {
    'POST /api/v1/maintenance/windows': created(),
    'DELETE /api/v1/maintenance/windows/7': () => [200, win()],
  });
  const a = await postRaw(app, '/maintenance-windows', START, false);
  assert.equal(a.status, 403);
  const b = await postRaw(app, '/maintenance-windows/7/end', {}, false);
  assert.equal(b.status, 403);
  assert.equal(windowCalls(api).length, 0);
});

test('audit filter accepts maintenance_window', async t => {
  const { app, api } = await withApp(t);
  const res = await get(app, '/settings?tab=audit&target_kind=maintenance_window');
  assert.equal(res.status, 200);
  assert.equal(lastCall(api, 'GET', '/api/v1/audit').query.get('target_kind'), 'maintenance_window');
  assert.match(res.body, /<option value="maintenance_window" selected>/);
});

function source(o = {}) {
  return {
    name: 'telegraf', type: 'push', env: 'prod', file: 'sources.yaml', running: true, last_data_at: MIN_AGO,
    last_error: '', last_error_at: null, hosts: 3, checks: 14, conflicts: [], stale_after_s: 300, forget_after_s: 86400,
    push_path: '/ingest/v1/sources/telegraf', ...o,
  };
}

test('data sources tab', async t => {
  const { app, state } = await withApp(t, {
    sources: [
      source(),
      source({ name: 'prom', type: 'prometheus', push_path: undefined, interval_s: 60, running: false,
        not_running: 'a prometheus source needs an Uptight Team license', last_data_at: null, hosts: 0, checks: 0 }),
      source({ name: 'broken', last_error: 'host "" is not a usable host name', last_error_at: MIN_AGO,
        conflicts: ['web1:cpu', 'web1:memory'] }),
      source({ name: 'new<b>', last_data_at: null }),
      source({ name: 'zabbix', type: 'zabbix' }),
    ],
  });
  const { status, body } = await get(app, '/settings?tab=sources');
  assert.equal(status, 200);
  const rows = tbodyRows(body, 'sources-table');
  assert.equal(rows.length, 4, 'an unknown type is left out');
  assert.match(rows[0], /<strong>telegraf<\/strong>/);
  assert.match(rows[0], /Push \(API\)/);
  assert.match(rows[0], /badge positive">receiving/);
  assert.match(rows[0], /<a href="\/servers">3<\/a>/);
  assert.match(rows[1], /Prometheus<div class="help-text">every 1m/);
  assert.match(rows[1], /not running<\/span><div class="help-text">a prometheus source needs an Uptight Team license/);
  assert.match(rows[2], /badge negative">error/);
  assert.match(rows[2], /host &#34;&#34; is not a usable host name|host &quot;&quot; is not a usable host name/);
  assert.match(rows[2], /data-conflicts>2 check names are already used by an agent and ignored: web1:cpu, web1:memory/);
  assert.match(rows[3], /new&lt;b&gt;/);
  assert.match(rows[3], /no data yet/);
  // How to push, with the first push source's path.
  assert.match(body, /data-push-howto/);
  assert.match(body, /https:\/\/&lt;central&gt;\/ingest\/v1\/sources\/telegraf/);
  assert.match(body, /\[\[outputs\.http\]\]/);

  state.sources = [];
  const empty = await get(app, '/settings?tab=sources');
  assert.match(empty.body, /data-sources-empty/);
  assert.match(empty.body, /token: \$\{secret:telegraf_push_token\}/);
  assert.ok(!empty.body.includes('data-push-howto'));

  state.sources = 404;
  const old = await get(app, '/settings?tab=sources');
  assert.equal(old.status, 200);
  assert.match(old.body, /does not have data sources yet/);
});

test('audit tab without the license shows a notice, not an error', async t => {
  const { app, api } = await withApp(t, {}, {
    'GET /api/v1/audit': () => [403, { error: 'the audit log needs an Uptight Team license', needs: 'audit_log' }],
  });
  const res = await get(app, '/settings?tab=audit');
  assert.equal(res.status, 200);
  assert.ok(lastCall(api, 'GET', '/api/v1/audit'));
  assert.ok(res.body.includes('data-audit-needs'));
  assert.ok(res.body.includes('The audit log needs an Uptight Team license. Audit entries are still recorded and appear here when a Team license is installed.'));
  assert.ok(!res.body.includes('No audit entries'), 'no table');
  assert.ok(!res.body.includes('id="f-target-kind"'), 'no filters');
  assert.match(res.body, /href="\/settings\?tab=audit"[^>]*>Audit</, 'the tab stays');
});

test('audit target kinds include remediation and vulnerability', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/settings?tab=audit');
  assert.ok(res.body.includes('<option value="remediation">remediation</option>'));
  assert.ok(res.body.includes('<option value="vulnerability">vulnerability</option>'));
});
