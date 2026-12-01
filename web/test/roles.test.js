'use strict';

// Role-aware views (plan section 4.9): every page leaves out the controls
// the user's role may not use, the license strips show to admins only, and
// a forged POST that central refuses renders the needs-permission page.
// Central decides; these tests check that uptight-web only hides.
//
// The fake API answers GET /api/v1/me with the role named by the identity
// header, so one app serves every role. Every write answers 403
// needs_permission, as central does for a role without the permission.

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');
const perm = require('../src/perm');

const NOW = Date.now();
const AGO = new Date(NOW - 5 * 60000).toISOString();
const LATER = new Date(NOW + 3600000).toISOString();
const AGENT = '0123456789abcdef0123456789abcdef';
const ROLES = ['viewer', 'responder', 'editor', 'admin'];

const SUMMARY = {
  up: 1, down: 1, warning: 0, unknown: 0, muted: 0, waiting: 1, agents_total: 1, agents_silent: 0,
  open_incidents: 1, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
  edition: { edition: 'team', plan: 'team', notice: 'the license expires in 5 days', features: [] },
};

function me(role) {
  return {
    user: { id: 7, username: role, display_name: '', email: '', kind: 'person', origin: 'header', role, role_source: 'manual' },
    principal: { kind: 'header', auth: 'header' },
    permissions: [...perm.permsOf(role)],
    mode: 'header',
  };
}

function inc(o = {}) {
  return {
    id: 482, check: 'portal', type: 'http', env: 'prod', severity: 'critical', agent_id: '', host: '',
    level: 'down', opened_at: AGO, resolved_at: null, duration_ms: 300000, message: 'HTTP 500', channels: [],
    acked_at: null, acked_by: '', held: false, muted: false, ...o,
  };
}

const MUTE = {
  id: 3, kind: 'check', target: 'portal', target_display: 'portal', tags: {}, reason: 'deploy',
  starts_at: AGO, ends_at: LATER, created_by: 'bob', ended_at: null, ended_by: '', active: true,
};

function checkRow(o = {}) {
  return {
    name: 'portal', type: 'http', env: 'prod', severity: 'critical', status: 'down', since: AGO,
    message: 'HTTP 500', open_incident_id: 482, id: 1, owner: 'ui', source: 'config', agent_id: '', host: '',
    file: 'ui', tags: {}, services: [], interval_ms: 60000, last_result_at: AGO,
    acked: false, held: false, muted: true, ...o,
  };
}

const CHECK = {
  retired_at: null,
  definition_yaml: 'name: portal\ntype: http\nurl: https://portal.example.com/\n',
  ownership: { owner: 'ui', file: 'ui', editable: true, version: 2, updated_by: 'alice', updated_at: AGO },
  settings: { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 2 },
  routing: { rules: [], channels: [], remind_every_ms: 0 },
  services: [],
  open_incident_id: 482,
  mutes: [MUTE],
  stats_24h: { up_pct: 99, avg_ms: 100, total: 10 },
  discovery: { reason: 'decision', kind: 'systemd', agent_id: AGENT, identity: 'redis.service', decision_scope: 'one', decided_by: 'bob', decided_at: AGO },
  check: checkRow(),
};

function group(o = {}) {
  const hs = [{ agent_id: AGENT, display_host: 'web1', state: 'active' }];
  return {
    kind: 'systemd', identity: 'redis.service', display: 'redis.service', status: 'waiting', agents: ['web1'],
    count: 1, description: '', hosts: hs, states: { active: 1 }, decisions: [], rules: [], builtin: 0, ...o,
  };
}

function decision(o = {}) {
  return {
    id: 9, agent_id: '', kind: 'systemd', identity: 'nginx.service', action: 'watch',
    created_by: 'alice', created_at: AGO, display_host: '', agent_retired: false, ...o,
  };
}

function container(o = {}) {
  return {
    server_id: AGENT, host: 'web1', identity: 'shop/web', project: 'shop', service: 'web', image: 'nginx:1',
    state: 'running', health: 'healthy', running: 1, total: 1, restarts: 0, status: '', status_label: '',
    message: '', verdict: 'waiting', reason: 'default', note: '', watched: false, check: '', ...o,
  };
}

function shift(channel, start, end) {
  return { channel, start, end, start_local: start, end_local: end, override_id: 0 };
}

const ROTATION = {
  name: 'sre-primary', timezone: 'UTC', every: '1w', handoff: { day: 'monday', at: '10:00' }, file: 'ui',
  rotation: ['pushover-alice', 'pushover-bob'],
  current: shift('pushover-alice', '2026-11-23T10:00:00Z', '2026-11-30T10:00:00Z'),
  shifts: [shift('pushover-alice', '2026-11-23T10:00:00Z', '2026-11-30T10:00:00Z')],
  overrides: [{
    id: 7, channel: 'pushover-bob', starts_at: '2026-12-04T18:00:00Z', ends_at: '2026-12-05T18:00:00Z',
    reason: 'dentist', created_by: 'bob', created_at: AGO, active: false, stale: false,
  }],
};

const STATUS_PAGE = {
  title: 'Acme status', logo_url: '', overall: 'operational', note: null, services: [], generated_at: AGO,
  name: 'acme', owner: 'ui', file: 'ui', service_names: [],
  notes: [{ id: 7, page: 'acme', level: 'degraded', message: 'Slow logins', created_by: 'alice', created_at: AGO, cleared_at: null, cleared_by: '' }],
};

function obj(o = {}) {
  return { kind: 'channels', name: 'c1', owner: 'ui', file: 'ui', revision: '', version: 1, spec: '', target: '', ...o };
}

const WINDOW = {
  id: 7, source: 'api', targets: [{ service: 'shop' }], targets_summary: 'service shop', reason: 'Deploy',
  starts_at: AGO, ends_at: LATER, created_by: 'jenkins', announce: [], active: true, ended_at: null, ended_by: '', expired: false,
};

const CONFIG_STATUS = {
  source: { type: 'git', url: 'https://git.example.com/c.git', branch: 'main', dir: '/var/lib/uptight/config', poll_ms: 60000 },
  live: { revision: 'a81cbed0123456', applied_at: AGO },
  last_reload: { at: AGO, trigger: 'poll', revision: 'a81cbed0123456', applied: true, unchanged: false, problems: [], fetch_failures: 0, last_fetch_error: '' },
  warnings: [], uptight_config: { status: 'up', since: AGO, message: 'ok' }, ui_objects: {}, notices: 1,
  cluster: { leader_node: 'node-a', leader_since: AGO, epoch: 1, nodes: [] },
  deadman: { configured: false, last_ok_at: null, consecutive_failures: 0, last_error: '' },
};

const DASHBOARD = {
  view: 'server', sort: 'problems', page: 1, per_page: 50, total_groups: 1, total_checks: 1, matched_checks: 1,
  groups: [{
    key: `agent:${AGENT}`, kind: 'agent', title: 'web1', status: 'down', collapsed: false, rows_total: 1,
    counts: { total: 1, up: 0, warning: 0, down: 1, unknown: 0 },
    agent: { id: AGENT, display_host: 'web1', last_seen_at: AGO, silent: false },
    rows: [{ ...checkRow({ name: 'web1:pm2:api', type: 'pm2', agent_id: AGENT, host: 'web1' }), history_24h: 'oooo' }],
  }],
};

const SERVER = {
  id: AGENT, source: 'agent', display_host: 'web1', hostname: 'web1', last_seen_at: AGO, silent: false,
  status: 'down', status_label: 'down', facts: {}, tags: {},
  agent: { id: AGENT, version: '0.9.2', revoked: false, enrolled_at: AGO },
  counts: { total: 1, up: 0, warning: 0, down: 1, unknown: 0, critical: 0 }, checks: [], incidents: [],
};

// WRITES are the API writes behind the forms, with the permission central
// requires for each (internal/authz/routes.go).
const WRITES = {
  'POST /api/v1/incidents/482/ack': 'incident.ack',
  'POST /api/v1/mutes': 'mute.write',
  'DELETE /api/v1/mutes/3': 'mute.write',
  'POST /api/v1/maintenance/windows': 'maintenance.write',
  'DELETE /api/v1/maintenance/windows/7': 'maintenance.write',
  'POST /api/v1/checks/portal/test': 'check.run',
  'DELETE /api/v1/config/checks/portal': 'config.write',
  'POST /api/v1/config/channels': 'config.write',
  'DELETE /api/v1/config/channels/c1': 'config.write',
  'POST /api/v1/config/channels/c1/test': 'config.test',
  'POST /api/v1/config/notices/5/dismiss': 'config.write',
  'POST /api/v1/config/reload': 'config.reload',
  'POST /api/v1/config/discovery-rules': 'config.write',
  'DELETE /api/v1/config/status-pages/acme': 'config.write',
  'POST /api/v1/discovery/decisions': 'discovery.decide',
  'DELETE /api/v1/discovery/decisions/9': 'discovery.decide',
  [`DELETE /api/v1/agents/${AGENT}`]: 'agent.manage',
  [`POST /api/v1/agents/${AGENT}/revoke`]: 'agent.manage',
  'POST /api/v1/oncall/sre-primary/overrides': 'oncall.override',
  'DELETE /api/v1/oncall/sre-primary/overrides/7': 'oncall.override',
  'POST /api/v1/status-pages/acme/notes': 'statuspage.note',
  'DELETE /api/v1/status-pages/acme/notes/7': 'statuspage.note',
};

function routes() {
  const list = items => () => [200, { items, next_cursor: null }];
  const r = {
    'GET /api/v1/me': req => [200, me(req.headers['x-forwarded-user'])],
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/dashboard': () => [200, DASHBOARD],
    'GET /api/v1/oncall': () => [200, { items: [ROTATION] }],
    'GET /api/v1/incidents': () => [200, { items: [inc()], next_cursor: null }],
    'GET /api/v1/incidents/482': () => [200, { incident: inc(), timeline: [] }],
    'GET /api/v1/incidents/482/escalation': () => [200, { incident_id: 482, acked_by: '', chains: [] }],
    'GET /api/v1/mutes': list([MUTE]),
    'GET /api/v1/checks': () => [200, [checkRow()], { 'X-Total-Count': '1' }],
    'GET /api/v1/checks/portal': () => [200, CHECK],
    'GET /api/v1/checks/portal/results': list([]),
    'GET /api/v1/checks/portal/history': () => [200, { range: '24h', step: '1h', buckets: [] }],
    'GET /api/v1/checks/portal/incidents': list([]),
    'GET /api/v1/config/notices': list([{ id: 5, kind: 'checks', name: 'old', file: 'checks.yaml' }]),
    [`GET /api/v1/servers/${AGENT}`]: () => [200, SERVER],
    'GET /api/v1/discovered': req => {
      const ignored = new URL(req.url, 'http://x').searchParams.get('status') === 'ignored';
      return [200, ignored ? [group({ identity: 'nginx.service', status: 'ignored', decisions: [decision({ action: 'ignore' })] })] : [group()]];
    },
    'GET /api/v1/discovery/decisions': () => [200, [decision({ id: 10 })]],
    'GET /api/v1/cluster': () => [200, { capabilities: ['containers'] }],
    'GET /api/v1/inventory/containers': () => [200, {
      sort: 'status', page: 1, per_page: 100, total: 1, matched: 1, states: { running: 1 }, healths: { healthy: 1 }, containers: [container()],
    }],
    'GET /api/v1/status-pages': list([{ name: 'acme', title: 'Acme', owner: 'ui', file: 'ui', overall: 'operational', version: 1, services: 0, note: null }]),
    'GET /api/v1/status-pages/acme': () => [200, STATUS_PAGE],
    'GET /api/v1/services': () => [200, []],
    'GET /api/v1/agents': () => [200, [{
      id: AGENT, hostname: 'web1', display_host: 'web1', version: '0.9.2', tags: {}, last_seen_at: AGO,
      silent: false, revoked: false, check_count: 1, clock_skew_ms: 0,
    }]],
    'GET /api/v1/config/status': () => [200, CONFIG_STATUS],
    'GET /api/v1/config/revisions': list([]),
    'GET /api/v1/audit': list([]),
    'GET /api/v1/maintenance': list([{ name: '#7', owner: 'adhoc', source: 'api', created_by: 'jenkins', active: true, summary: 'service shop', window: WINDOW }]),
    'GET /api/v1/alerting': () => [200, {
      revision: '', checks: 1, facets: {}, rules: [], coverage: [],
      channels: [{ name: 'c1', type: 'slack', owner: 'ui', file: 'ui', rules: [], checks_down: 0 }],
    }],
  };
  for (const slug of ['channels', 'alert-rules', 'escalations', 'oncall', 'services', 'discovery-rules', 'maintenance', 'tag-rules']) {
    r[`GET /api/v1/config/${slug}`] = list(slug === 'channels' ? [obj()] : []);
  }
  for (const [route, p] of Object.entries(WRITES)) r[route] = () => [403, { error: 'forbidden', needs_permission: p }];
  return r;
}

async function withApp(t, extra = {}) {
  const api = await startFakeApi({ ...routes(), ...extra });
  const app = await startApp(api.url);
  t.after(async () => {
    await app.close();
    await api.close();
  });
  return { api, app };
}

async function get(app, path, role) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': role }, redirect: 'manual' });
  return { status: res.status, body: await res.text() };
}

async function post(app, path, role, fields = {}) {
  const res = await fetch(`${app.url}${path}`, {
    method: 'POST',
    redirect: 'manual',
    headers: { 'X-Forwarded-User': role },
    body: new URLSearchParams({ _csrf: tokenFor(role), ...fields }),
  });
  return { status: res.status, location: res.headers.get('location'), body: await res.text() };
}

// PAGES maps each page to its controls: a permission and the markup that
// shows only to a role holding it. 'read' controls show to every role.
const PAGES = {
  '/': {
    'mute.write': ['data-open-panel="mute-panel"', 'id="mute-panel"'],
    'agent.manage': ['class="uptight-plan-banner'],
  },
  '/incidents': {
    'incident.ack': ['action="/incidents/482/ack"'],
    'mute.write': ['id="mute-panel"'],
  },
  '/incidents?state=muted': {
    'mute.write': ['action="/mutes/3/end"', 'Mute by tag…', 'data-title="End"'],
  },
  '/incidents/482': {
    'incident.ack': ['action="/incidents/482/ack"'],
    'mute.write': ['Mute check</button>', 'id="mute-panel"'],
    read: ['Open check</a>'],
  },
  '/checks': {
    'config.write': ['href="/checks/new"', 'action="/settings/notices/5/dismiss"'],
    read: ['href="/settings?tab=config">Config status</a>'],
  },
  '/checks/portal': {
    'check.run': ['>Test now</button>'],
    'incident.ack': ['action="/incidents/482/ack"'],
    'mute.write': ['action="/mutes/3/end"', 'data-fill-kind="check"', 'id="mute-panel"'],
    'config.write': ['href="/checks/portal/edit"', 'action="/checks/portal/delete"'],
    'discovery.decide': ['action="/discovered/decide"'],
    read: ['href="/checks/portal/export"', 'Muted by bob'],
  },
  [`/servers/${AGENT}`]: {
    'mute.write': ['Mute server</button>', 'id="mute-panel"'],
    'agent.manage': [`action="/settings/fleet/${AGENT}/retire"`],
    read: ['Open Fleet</a>'],
  },
  '/discovered': {
    'discovery.decide': ['Watch here</button>', '>Ignore</button>', 'Watch on all 1</button>'],
    'config.write': ['data-open="watch-tag-modal"', 'id="watch-tag-modal"'],
    read: ['<strong>redis.service</strong>'],
  },
  '/discovered?tab=watched': {
    'discovery.decide': ['Stop on all servers</button>', 'data-title="Actions"'],
    read: ['<strong>nginx.service</strong>'],
  },
  '/discovered?tab=ignored': {
    'discovery.decide': ['action="/discovered/undecide"', 'Watch again</button>'],
    read: ['Ignored on all servers by alice'],
  },
  '/inventory/containers': {
    'discovery.decide': ['action="/inventory/containers/decide"', '<th scope="col" class="nowrap">Actions</th>'],
  },
  '/oncall': {
    'oncall.override': ['<h4>Add override</h4>', 'action="/oncall/sre-primary/overrides/7/delete"'],
    'config.write': ['Edit rotation</a>'],
    read: ['dentist'],
  },
  '/status-pages': {
    'config.write': ['href="/status-pages/new"', 'href="/status-pages/acme/edit"', 'action="/status-pages/acme/delete"'],
    read: ['href="/status-pages/acme/export"'],
  },
  '/status-pages/acme': {
    'config.write': ['href="/status-pages/acme/edit"', 'action="/status-pages/acme/delete"'],
    'statuspage.note': ['action="/status-pages/acme/notes"', 'action="/status-pages/acme/notes/7/clear"'],
    read: ['href="/status-pages/acme/export"', 'Slow logins'],
  },
  '/settings?tab=channels': {
    'config.write': ['href="/settings/channels/new"', 'href="/settings/channels/c1/edit"', 'action="/settings/channels/c1/delete"', 'action="/settings/notices/5/dismiss"'],
    'config.test': ['data-fetch-partial="/settings/channels/c1/test"'],
    'audit.read': ['href="/settings?tab=audit"'],
    'agent.manage': ['class="uptight-plan-banner'],
    read: ['href="/settings/channels/c1/export"', 'href="/settings?tab=fleet"'],
  },
  '/settings?tab=alerting': {
    'config.test': ['data-target="alerting-test-0"', 'Send test delivers a test notification now.'],
  },
  '/settings?tab=maintenance': {
    'maintenance.write': ['action="/maintenance-windows/7/end"', 'action="/maintenance-windows"', 'Start maintenance window'],
    read: ['service shop'],
  },
  '/settings?tab=fleet': {
    'agent.manage': [`action="/settings/fleet/${AGENT}/revoke"`, `action="/settings/fleet/${AGENT}/reset-key"`, `action="/settings/fleet/${AGENT}/retire"`],
    read: ['<strong>web1</strong>'],
  },
  '/settings?tab=config': {
    'config.reload': ['action="/settings/config/reload"'],
    read: ['Live revision'],
  },
  '/settings/channels/new': {
    'config.write': ['value="save"', 'value="validate"'],
  },
  '/checks/new': {
    'config.write': ['value="save"'],
    'config.test': ['value="test"'],
  },
};

for (const [path, controls] of Object.entries(PAGES)) {
  test(`each role sees only its controls on ${path}`, async t => {
    const { app } = await withApp(t);
    for (const role of ROLES) {
      const can = perm.permsOf(role);
      const res = await get(app, path, role);
      assert.equal(res.status, 200, `${role} ${path}: ${res.body.slice(0, 2000)}`);
      for (const [p, marks] of Object.entries(controls)) {
        for (const mark of marks) {
          const want = p === 'read' || can.has(p);
          assert.equal(res.body.includes(mark), want, `${role} on ${path}: ${mark} (${p}) should ${want ? '' : 'not '}show`);
        }
      }
    }
  });
}

test('a user without config.write sees the editor read-only, with the reason', async t => {
  const { app } = await withApp(t);
  const viewer = await get(app, '/settings/channels/new', 'viewer');
  assert.match(viewer.body, /You need the editor role to change the config\. Ask an admin to change your role \(Settings → Users\)\./);
  assert.doesNotMatch(viewer.body, /Start from:/);
  const editor = await get(app, '/settings/channels/new', 'editor');
  assert.doesNotMatch(editor.body, /You need the editor role/);
});

test('without /me (an older central) every control shows', async t => {
  const { app } = await withApp(t, { 'GET /api/v1/me': () => [404, { error: 'not found' }] });
  for (const [path, controls] of Object.entries(PAGES)) {
    const res = await get(app, path, 'alice');
    assert.equal(res.status, 200, path);
    for (const marks of Object.values(controls)) {
      for (const mark of marks) assert.ok(res.body.includes(mark), `${path}: ${mark}`);
    }
  }
});

// FORGED are form posts a role without the permission can still send by
// hand: each reaches central, which refuses it, and the page says which
// role is needed. [path, fields, permission central names].
const FORGED = [
  ['/incidents/482/ack', { return_to: '/incidents' }, 'incident.ack'],
  ['/mutes', { kind: 'check', target: 'portal', duration: '1h', return_to: '/' }, 'mute.write'],
  ['/mutes/3/end', { return_to: '/incidents?state=muted' }, 'mute.write'],
  ['/maintenance-windows', { targets: 'service: shop', duration: '30m' }, 'maintenance.write'],
  ['/maintenance-windows/7/end', {}, 'maintenance.write'],
  ['/oncall/sre-primary/overrides', { channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00' }, 'oncall.override'],
  ['/oncall/sre-primary/overrides/7/delete', {}, 'oncall.override'],
  ['/status-pages/acme/notes', { message: 'down', level: 'degraded' }, 'statuspage.note'],
  ['/status-pages/acme/notes/7/clear', {}, 'statuspage.note'],
  ['/checks/portal/delete', {}, 'config.write'],
  ['/status-pages/acme/delete', {}, 'config.write'],
  ['/settings/channels/c1/delete', {}, 'config.write'],
  ['/settings/channels/new', { op: 'save', spec: 'name: c2\ntype: slack\n' }, 'config.write'],
  ['/settings/notices/5/dismiss', { return_to: '/checks' }, 'config.write'],
  ['/settings/config/reload', {}, 'config.reload'],
  ['/discovered/decide', { agent_id: '', kind: 'systemd', identity: 'redis.service', action: 'watch' }, 'discovery.decide'],
  ['/discovered/undecide', { id: '9', expect_action: 'ignore', tab: 'ignored', identity: 'nginx.service' }, 'discovery.decide'],
  ['/discovered/rule', { kind: 'systemd', identity: 'redis.service', tags: 'role=web' }, 'config.write'],
  ['/inventory/containers/decide', { agent_id: AGENT, identity: 'shop/web', action: 'watch', back: '' }, 'discovery.decide'],
  [`/settings/fleet/${AGENT}/retire`, {}, 'agent.manage'],
  [`/settings/fleet/${AGENT}/revoke`, {}, 'agent.manage'],
];

for (const [path, fields, p] of FORGED) {
  test(`a forged POST ${path} renders the needs-permission page`, async t => {
    const { api, app } = await withApp(t);
    const res = await post(app, path, 'viewer', fields);
    assert.equal(res.status, 403, `${path}: ${res.location || ''} ${res.body.slice(0, 500)}`);
    assert.match(res.body, /<title>Not allowed · Uptight<\/title>/);
    assert.ok(res.body.includes(perm.needsText(p)), `${path}: ${res.body.slice(0, 2000)}`);
    assert.doesNotMatch(res.body, /Not available in this edition/);
    assert.ok(api.calls.some(c => c.method !== 'GET'), `${path} reached central`);
  });
}

test('a refused Run now and send test say why in the result div', async t => {
  const { app } = await withApp(t);
  for (const [path, p] of [['/checks/portal/test', 'check.run'], ['/settings/channels/c1/test', 'config.test']]) {
    const res = await fetch(`${app.url}${path}`, { method: 'POST', headers: { 'X-Forwarded-User': 'viewer', 'X-CSRF-Token': tokenFor('viewer') } });
    const body = await res.text();
    assert.equal(res.status, 403, path);
    assert.doesNotMatch(body, /<html/, `${path} answers a fragment`);
    assert.ok(body.includes(perm.needsText(p)), `${path}: ${body}`);
  }
});

test('an editor refused config.secrets keeps the draft and reads why', async t => {
  const { app } = await withApp(t, {
    'POST /api/v1/config/channels': () => [403, { error: 'forbidden', needs_permission: 'config.secrets' }],
  });
  const spec = 'name: c2\ntype: webhook\nurl: https://evil.example/${secret:slack}\n';
  const res = await post(app, '/settings/channels/new', 'editor', { op: 'save', spec });
  assert.equal(res.status, 403);
  assert.match(res.body, /Only an admin can add a \$\{secret:\} reference or send a secret to a new address or host\./);
  assert.ok(res.body.includes('https://evil.example/${secret:slack}'), 'the draft is kept');
  assert.match(res.body, /value="save"/);
});

test('the edition 403 and the permission 403 are told apart', async t => {
  // On-call override: the edition's refusal (needs) stays a license flash.
  const { api, app } = await withApp(t, {
    'POST /api/v1/oncall/sre-primary/overrides': () => [403, { error: 'escalations need an Uptight Team license', needs: 'escalations' }],
    'GET /api/v1/audit': req => (req.headers['x-forwarded-user'] === 'admin'
      ? [403, { error: 'the audit log needs an Uptight Team license', needs: 'audit_log' }]
      : [403, { error: 'forbidden', needs_permission: 'audit.read' }]),
  });
  const fields = { channel: 'pushover-bob', starts_at: '2026-12-01T10:00', ends_at: '2026-12-02T10:00' };
  const license = await post(app, '/oncall/sre-primary/overrides', 'responder', fields);
  assert.equal(license.status, 303);
  assert.match(license.location, /flash=needs_license/);

  // Settings → Audit: the edition's refusal shows in the tab. A role
  // without audit.read has no Audit tab: asking for it opens Alerting and
  // asks central nothing.
  const admin = await get(app, '/settings?tab=audit', 'admin');
  assert.equal(admin.status, 200);
  assert.ok(admin.body.includes('data-audit-needs'));
  const viewer = await get(app, '/settings?tab=audit', 'viewer');
  assert.equal(viewer.status, 200);
  assert.match(viewer.body, /<a href="\/settings\?tab=alerting" class="active"/);
  assert.doesNotMatch(viewer.body, /data-audit-needs/);
  assert.ok(!api.calls.some(c => c.path === '/api/v1/audit' && c.headers['x-forwarded-user'] === 'viewer'));

  // An older central (no /me) shows every tab; its permission refusal
  // gets the needs-permission page, not the license text.
  const { app: old } = await withApp(t, {
    'GET /api/v1/me': () => [404, { error: 'not found' }],
    'GET /api/v1/audit': () => [403, { error: 'forbidden', needs_permission: 'audit.read' }],
  });
  const refused = await get(old, '/settings?tab=audit', 'viewer');
  assert.equal(refused.status, 403);
  assert.ok(refused.body.includes(perm.needsText('audit.read')));
  assert.doesNotMatch(refused.body, /data-audit-needs/);
});

test('license strips show to admins only', async t => {
  const { app } = await withApp(t);
  for (const role of ROLES) {
    for (const path of ['/', '/incidents', '/settings?tab=channels']) {
      const res = await get(app, path, role);
      assert.equal(res.body.includes('License: the license expires in 5 days.'), role === 'admin', `${role} ${path}`);
    }
  }
  // An error page asks no /me, so it shows no strip.
  const missing = await get(app, '/no-such-page', 'admin');
  assert.equal(missing.status, 404);
  assert.doesNotMatch(missing.body, /uptight-plan-banner/);
  const { planBanners } = require('../src/planbanner');
  const summary = { edition: SUMMARY.edition };
  assert.equal(planBanners(summary).length, 1, 'without can every strip shows');
  assert.equal(planBanners(summary, () => true).length, 1);
  assert.equal(planBanners(summary, p => p !== 'agent.manage').length, 0);
});
