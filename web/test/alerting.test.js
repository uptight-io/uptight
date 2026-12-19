'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const { ruleYAML, draftRule } = require('../src/routes/alerting');

const MIN_AGO = new Date(Date.now() - 12 * 60000).toISOString();

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

function alerting(o = {}) {
  return {
    revision: 'b22da29deadbeef',
    checks: 143,
    facets: { envs: ['prod', 'staging'], types: ['http', 'pm2'], services: ['cse', 'load-balancer-endpoints'] },
    channels: [
      { name: 'slack-uptight', type: 'slack', owner: 'git', file: 'uptight.yaml', rules: ['everything'], checks_down: 143 },
      { name: 'pushover-oncall', type: 'pushover', owner: 'git', file: 'uptight.yaml', rules: ['page'], checks_down: 46 },
    ],
    rules: [
      { name: 'everything', owner: 'git', file: 'uptight.yaml', match: {}, channels: ['slack-uptight'], replace: false, remind_every_ms: 0, checks_down: 143, checks_warning: 143 },
      {
        name: 'page', owner: 'git', file: 'uptight.yaml',
        match: { env: ['prod'], severity: ['critical'], level: ['down'], tags: { role: ['lb', '<b>x</b>'] } },
        channels: ['pushover-oncall'], replace: false, remind_every_ms: 1800000, checks_down: 46, checks_warning: 0,
      },
      { name: 'silence-dev', owner: 'git', file: 'uptight.yaml', match: { env: ['dev'] }, channels: [], replace: true, remind_every_ms: 0, checks_down: 3, checks_warning: 2 },
    ],
    coverage: [
      { kind: 'critical_not_paged', count: 2, items: ['app.stage', 'aws-lb<script>'] },
      { kind: 'single_failure', count: 1, items: ['widget-render'] },
    ],
    ...o,
  };
}

const CHANNEL_OBJECTS = [
  { kind: 'channels', name: 'slack-uptight', owner: 'git', file: 'uptight.yaml', version: 0, type: 'slack', target: '${secret:slack_uptight_url}',
    health: { last_at: MIN_AGO, last_status: 'sent', last_error: '', failed_24h: 0, retrying: 0 } },
  { kind: 'channels', name: 'pushover-oncall', owner: 'git', file: 'uptight.yaml', version: 0, type: 'pushover', target: '${secret:pushover_user}',
    health: { last_at: MIN_AGO, last_status: 'failed', last_error: 'HTTP 503', failed_24h: 6, retrying: 0 } },
];

async function withApp(t, extra = {}) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/config/notices': () => [200, { items: [], next_cursor: null }],
    'GET /api/v1/config/channels': () => [200, { items: CHANNEL_OBJECTS, next_cursor: null }],
    'GET /api/v1/alerting': () => [200, alerting()],
    ...extra,
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  return { api, app };
}

async function get(app, path) {
  const res = await fetch(`${app.url}${path}`, { headers: { 'X-Forwarded-User': 'alice' }, redirect: 'manual' });
  return { status: res.status, body: await res.text() };
}

function lastCall(api, method, path) {
  return api.calls.filter(c => c.method === method && c.path === path).at(-1);
}

const SECTIONS = ['alerting-coverage', 'alerting-channels', 'alerting-rules', 'alerting-digest', 'alerting-explain', 'alerting-rule-panel'];

// section returns the part of body from the page section with id up to the
// next page section.
function section(body, id) {
  const start = body.indexOf(`id="${id}"`);
  assert.ok(start >= 0, `#${id} present`);
  const ends = SECTIONS.map(s => body.indexOf(`id="${s}"`, start + 1)).filter(i => i > start);
  return body.slice(start, ends.length ? Math.min(...ends) : undefined);
}

test('alerting is the first settings tab and the default', async t => {
  const { app } = await withApp(t);
  const res = await get(app, '/settings');
  assert.equal(res.status, 200);
  const tabs = /<div class="tabs vertical[^"]*"[^>]*>([\s\S]*?)<\/div>/.exec(res.body);
  const first = /<a href="([^"]*)"([^>]*)>([^<]*)<\/a>/.exec(tabs[1]);
  assert.equal(first[1], '/settings?tab=alerting');
  assert.equal(first[3], 'Alerting');
  assert.match(first[2], /active/);
  assert.match(res.body, /b22da29/);
});

test('rules are listed in order with their match, channels and reach', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/settings?tab=alerting');
  const rules = section(body, 'alerting-rules');
  assert.ok(rules.indexOf('everything') < rules.indexOf('>page<'), 'config order');
  assert.match(rules, /every check/, 'an empty match says so');
  assert.ok(rules.includes('env: prod'));
  assert.ok(rules.includes('severity: critical'));
  assert.ok(rules.includes('level: down'));
  assert.ok(rules.includes('role: lb, &lt;b&gt;x&lt;/b&gt;'), 'tag values are escaped');
  assert.ok(!body.includes('<b>x</b>'));
  assert.ok(rules.includes('every 30m'));
  assert.match(rules, /46 down/);
  assert.match(rules, /git · uptight\.yaml/);
  assert.match(rules, /silence-dev[\s\S]*badge designation">replace<\/span>[\s\S]*<span class="badge">silenced<\/span>/);
});

test('channels show type, target, reach, delivery health and send test', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/settings?tab=alerting');
  const ch = section(body, 'alerting-channels');
  assert.ok(ch.includes('${secret:pushover_user}'));
  assert.match(ch, /badge negative">failed/);
  assert.match(ch, /6 failed in 24h/);
  assert.match(ch, /data-fetch-partial="\/settings\/channels\/pushover-oncall\/test"/);
  assert.match(ch, /46 checks/);
});

test('coverage names what to look at, escaped, and is absent when clean', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/settings?tab=alerting');
  const cov = section(body, 'alerting-coverage');
  assert.match(cov, /2 critical checks never page/);
  assert.match(cov, /href="\/checks\/app\.stage"/);
  assert.ok(cov.includes('aws-lb&lt;script&gt;'));
  assert.ok(!body.includes('aws-lb<script>'));
  assert.match(cov, /1 check alerts on a single failed result/);

  const clean = await withApp(t, { 'GET /api/v1/alerting': () => [200, alerting({ coverage: [] })] });
  const res = await get(clean.app, '/settings?tab=alerting');
  assert.ok(!res.body.includes('id="alerting-coverage"'));
});

test('who gets told explains one check at a level', async t => {
  const { api, app } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'shop.example.com', type: 'http', env: 'prod', severity: 'critical', owner: 'git', services: ['shop'], level: 'down',
      rules: ['everything', 'prod', 'page'], channels: ['pushover-oncall', 'slack-uptight'], remind_every_ms: 1800000,
      interval_ms: 20000, fail_threshold: 3, alert_after_ms: 60000,
    }],
  });
  const { body } = await get(app, '/settings?tab=alerting&check=shop.example.com&level=down');
  const call = lastCall(api, 'GET', '/api/v1/alerting/explain');
  assert.equal(call.query.get('check'), 'shop.example.com');
  assert.equal(call.query.get('level'), 'down');
  const ex = section(body, 'alerting-explain');
  assert.match(ex, /value="shop\.example\.com"/, 'the form keeps the check');
  assert.match(ex, /everything → prod → page/);
  assert.match(ex, /pushover-oncall/);
  assert.match(ex, /about 1m/);
  assert.match(ex, /every 20s, 3 failures in a row/);
  assert.match(ex, /every 30m/);

  const retryApp = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'shop.example.com', type: 'http', env: 'prod', severity: 'critical', owner: 'git', services: ['shop'], level: 'down',
      rules: ['prod'], channels: ['pushover-oncall'], remind_every_ms: 0,
      interval_ms: 300000, retry_interval_ms: 30000, fail_threshold: 2, alert_after_ms: 330000,
    }],
  });
  const retryRes = await get(retryApp.app, '/settings?tab=alerting&check=shop.example.com&level=down');
  const retryEx = section(retryRes.body, 'alerting-explain');
  assert.match(retryEx, /about 5m/);
  assert.match(retryEx, /every 5m \(30s retry while down\), 2 failures in a row/);
});

test('who gets told reports an unknown check without failing the page', async t => {
  const { app } = await withApp(t, { 'GET /api/v1/alerting/explain': () => [404, { error: 'check not found' }] });
  const res = await get(app, '/settings?tab=alerting&check=nope');
  assert.equal(res.status, 200);
  assert.match(section(res.body, 'alerting-explain'), /No check named/);
  assert.match(section(res.body, 'alerting-rules'), /everything/, 'the rest of the page still renders');
});

test('a draft rule is previewed and shown as YAML to commit; nothing is saved', async t => {
  const { api, app } = await withApp(t, {
    'POST /api/v1/alerting/preview': () => [200, { problems: [], matches: 8, sample: ['lb-00', 'lb-01'], changed: 8 }],
  });
  const q = new URLSearchParams([
    ['tab', 'alerting'], ['draft', '1'], ['d_name', 'page-lb'], ['d_env', 'prod'], ['d_level', 'down'],
    ['d_service', 'load-balancer-endpoints'], ['d_tags', 'role=lb\nteam=sre,ops'], ['d_check', 'lb-*, *.lb.*'],
    ['d_channels', 'pushover-oncall'], ['d_remind', '15m'],
  ]);
  const { status, body } = await get(app, `/settings?${q}`);
  assert.equal(status, 200);
  const sent = JSON.parse(lastCall(api, 'POST', '/api/v1/alerting/preview').body.spec);
  assert.deepEqual(sent, {
    name: 'page-lb',
    match: {
      env: ['prod'], level: ['down'], check: ['lb-*', '*.lb.*'], service: ['load-balancer-endpoints'],
      tags: { role: ['lb'], team: ['sre', 'ops'] },
    },
    channels: ['pushover-oncall'],
    remind_every: '15m',
  });
  const panel = section(body, 'alerting-rule-panel');
  assert.match(body, /data-open-panel="alerting-rule-panel" data-auto-open/, 'the panel opens itself on a draft');
  assert.match(panel, /Matches 8 checks/);
  assert.match(panel, /changes the alerts of 8/);
  assert.ok(panel.includes('alert_rules:\n  - name: page-lb'));
  assert.ok(panel.includes('remind_every: 15m'));
  assert.match(panel, /value="page-lb"/, 'the form keeps the draft');
  assert.ok(!api.calls.some(c => c.method !== 'GET' && c.path !== '/api/v1/alerting/preview'), 'only the preview is called');
});

test('a draft with problems lists them and shows no YAML', async t => {
  const { app } = await withApp(t, {
    'POST /api/v1/alerting/preview': () => [200, { problems: ['channels: unknown channel "x<y"'], matches: 0, sample: [], changed: 0 }],
  });
  const { body } = await get(app, '/settings?tab=alerting&draft=1&d_name=bad&d_channels=x%3Cy');
  const panel = section(body, 'alerting-rule-panel');
  assert.ok(panel.includes('unknown channel &#34;x&lt;y&#34;'));
  assert.ok(!panel.includes('alert_rules:'));
});

test('without a draft the panel is closed and the preview is not called', async t => {
  const { api, app } = await withApp(t);
  const { body } = await get(app, '/settings?tab=alerting');
  assert.match(body, /id="alerting-rule-panel" class="frame hide"/);
  assert.ok(!body.includes('data-auto-open'));
  assert.ok(!api.calls.some(c => c.path === '/api/v1/alerting/preview'));
});

test('draftRule keeps only what was set', () => {
  assert.deepEqual(draftRule({ d_name: ' all ', d_channels: ['a', 'b'] }), { name: 'all', channels: ['a', 'b'] });
  assert.deepEqual(draftRule({ d_name: 'r', d_env: ['prod', ''], d_replace: '1', d_remind: 'never', d_tags: 'bad line\nk=v' }),
    { name: 'r', match: { env: ['prod'], tags: { k: ['v'] } }, channels: [], replace: true });
});

test('ruleYAML writes plain scalars bare and quotes the rest', () => {
  assert.equal(ruleYAML({ name: 'page', match: { env: ['prod'], level: ['down'] }, channels: ['pushover-oncall'], remind_every: '30m' }),
    'alert_rules:\n  - name: page\n    match:\n      env: [prod]\n      level: [down]\n    channels: [pushover-oncall]\n    remind_every: 30m\n');
  assert.equal(ruleYAML({ name: 'x: y', match: { check: ['*.lb.*', 'true'], tags: { 'a b': ['#1'] } }, channels: [], replace: true }),
    'alert_rules:\n  - name: "x: y"\n    match:\n      check: ["*.lb.*", "true"]\n      tags:\n        "a b": ["#1"]\n    channels: []\n    replace: true\n');
  assert.equal(ruleYAML({ name: 'all', channels: ['a'] }), 'alert_rules:\n  - name: all\n    match: {}\n    channels: [a]\n');
});

test('who gets told shows escalation steps and who is on call now', async t => {
  const { app } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'site', type: 'http', env: 'prod', severity: 'critical', owner: 'git', services: [], level: 'down',
      rules: ['page'], channels: ['slack-prod'], remind_every_ms: 0, interval_ms: 60000, fail_threshold: 2, alert_after_ms: 120000,
      escalations: [
        {
          name: 'prod-critical', levels: ['down'], applies: true, repeat_last_every_ms: 3600000,
          steps: [
            { after_ms: 0, notify: ['slack-prod', 'oncall:sre-primary'], now_goes_to: ['slack-prod', 'pushover-bob'], already_told: ['slack-prod'] },
            { after_ms: 900000, notify: ['oncall:<img src=x onerror=1>'], now_goes_to: [] },
          ],
        },
        { name: 'warn-chain', levels: ['warning'], starts_at: 'warning', applies: true, repeat_last_every_ms: 0,
          steps: [{ after_ms: 600000, notify: ['email-ops'], now_goes_to: ['email-ops'], already_told: [] }] },
      ],
    }],
  });
  const ex = section((await get(app, '/settings?tab=alerting&check=site&level=down')).body, 'alerting-explain');
  assert.match(ex, /Escalation/);
  assert.match(ex, /prod-critical/);
  assert.match(ex, /at once/, 'a 0s step');
  assert.match(ex, /after 15m/);
  assert.match(ex, /pushover-bob/, 'the on-call channel now');
  assert.match(ex, /oncall:sre-primary/, 'the configured target');
  assert.match(ex, /nobody on call/);
  assert.match(ex, /repeats every 1h until acknowledged or resolved/);
  assert.match(ex, /warn-chain/);
  assert.ok(!ex.includes('does not run'), 'a [warning] chain runs at down too');
  assert.match(ex, /slack-prod<\/span> <span class="help-text">\(already told when it opened\)/);
  assert.ok(!ex.includes('pushover-bob</span> <span class="help-text">(already told'), 'only channels the open reached');
  assert.ok(ex.includes('&lt;img src=x onerror=1&gt;'));
  assert.ok(!ex.includes('<img src=x'));
});

test('who gets told without escalations says so', async t => {
  const { app } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'site', type: 'http', env: 'prod', severity: 'critical', owner: 'git', services: [], level: 'down',
      rules: ['page'], channels: ['slack-prod'], remind_every_ms: 0, interval_ms: 60000, fail_threshold: 2, alert_after_ms: 120000,
      escalations: [],
    }],
  });
  const ex = section((await get(app, '/settings?tab=alerting&check=site')).body, 'alerting-explain');
  assert.match(ex, /Escalation<\/dt>\s*<dd><span class="help-text">none<\/span>/);
});

test('who gets told says when a chain does not run at the explained level', async t => {
  const { app } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'site', type: 'http', env: 'prod', severity: 'critical', owner: 'git', services: [], level: 'warning',
      rules: ['page'], channels: ['slack-prod'], remind_every_ms: 0, interval_ms: 60000, fail_threshold: 2, alert_after_ms: 120000,
      escalations: [{ name: 'down-only', levels: ['down'], starts_at: 'down', applies: false, repeat_last_every_ms: 0,
        steps: [{ after_ms: 900000, notify: ['email-ops'], now_goes_to: ['email-ops'], already_told: [] }] }],
    }],
  });
  const ex = section((await get(app, '/settings?tab=alerting&check=site&level=warning')).body, 'alerting-explain');
  assert.match(ex, /does not run at warning \(runs at down or worse\)/);
});

test('who gets told marks chains that are not running instead of nobody on call', async t => {
  const { app } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'site', type: 'http', env: 'prod', severity: 'critical', owner: 'git', services: [], level: 'down',
      rules: ['page'], channels: ['slack-prod'], remind_every_ms: 0, interval_ms: 60000, fail_threshold: 2, alert_after_ms: 120000,
      escalations: [{
        name: 'prod-critical', levels: ['down'], starts_at: 'down', applies: true, repeat_last_every_ms: 1800000,
        not_running: 'escalation and on-call need an <Uptight> Team license',
        steps: [
          { after_ms: 0, notify: ['oncall:sre-primary'], now_goes_to: [], already_told: [] },
          { after_ms: 900000, notify: ['email-ops'], now_goes_to: [], already_told: [] },
        ],
      }],
    }],
  });
  const ex = section((await get(app, '/settings?tab=alerting&check=site&level=down')).body, 'alerting-explain');
  assert.match(ex, /prod-critical<\/strong> <span class="badge designation" title="escalation and on-call need an &lt;Uptight&gt; Team license">not running<\/span>/);
  assert.equal((ex.match(/not running: needs Uptight Team/g) || []).length, 2, 'each step says so');
  assert.ok(!ex.includes('nobody on call'));
  assert.match(ex, /oncall:sre-primary/, 'the configured steps still show');
  assert.match(ex, /slack-prod/, 'the rule channel is still notified');
  assert.ok(!ex.includes('<Uptight>'));
  assert.ok(!ex.includes('The last step repeats'), 'nothing repeats when the chain is not running');
});

test('who gets told says the last step repeats when the chain runs', async t => {
  const { app } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'site', type: 'http', env: 'prod', severity: 'critical', owner: 'git', services: [], level: 'down',
      rules: ['page'], channels: ['slack-prod'], remind_every_ms: 0, interval_ms: 60000, fail_threshold: 2, alert_after_ms: 120000,
      escalations: [{
        name: 'prod-critical', levels: ['down'], starts_at: 'down', applies: true, repeat_last_every_ms: 1800000,
        steps: [{ after_ms: 0, notify: ['email-ops'], now_goes_to: ['email-ops'], already_told: [] }],
      }],
    }],
  });
  const ex = section((await get(app, '/settings?tab=alerting&check=site&level=down')).body, 'alerting-explain');
  assert.match(ex, /The last step repeats every 30m until acknowledged or resolved\./);
});

test('who gets told distinguishes a silenced check from an unrouted check', async t => {
  const { app: silencedApp } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'dev-api', type: 'http', env: 'dev', severity: 'info', owner: 'git', services: [], level: 'down',
      rules: ['silence-dev'], channels: [], remind_every_ms: 0, interval_ms: 60000, fail_threshold: 3, alert_after_ms: 180000,
      escalations: [],
    }],
  });
  const exSilenced = section((await get(silencedApp, '/settings?tab=alerting&check=dev-api')).body, 'alerting-explain');
  assert.match(exSilenced, /Notifies<\/dt>\s*<dd><span class="badge">silenced<\/span>/);
  assert.ok(!exSilenced.includes('nobody'));

  const { app: unroutedApp } = await withApp(t, {
    'GET /api/v1/alerting/explain': () => [200, {
      check: 'orphan', type: 'http', env: 'qa', severity: 'info', owner: 'git', services: [], level: 'down',
      rules: [], channels: [], remind_every_ms: 0, interval_ms: 60000, fail_threshold: 3, alert_after_ms: 180000,
      escalations: [],
    }],
  });
  const exUnrouted = section((await get(unroutedApp, '/settings?tab=alerting&check=orphan')).body, 'alerting-explain');
  assert.match(exUnrouted, /<strong class="uptight-failed">nobody<\/strong>/);
});

test('daily digest shows off, disabled, and configured schedule with last run escaped', async t => {
  const { app: offApp } = await withApp(t);
  const offSec = section((await get(offApp, '/settings?tab=alerting')).body, 'alerting-digest');
  assert.match(offSec, /Off\. Add <code>daily_digest:<\/code>/);

  const { app: disabledApp } = await withApp(t, {
    'GET /api/v1/alerting': () => [200, alerting({
      daily_digest: { enabled: false, at: '09:00', timezone: 'UTC', channels: [], file: 'alerting.yaml' },
    })],
  });
  const disSec = section((await get(disabledApp, '/settings?tab=alerting')).body, 'alerting-digest');
  assert.match(disSec, /badge designation">disabled<\/span>/);
  assert.ok(disSec.includes('git · alerting.yaml'));

  const { app: onApp } = await withApp(t, {
    'GET /api/v1/alerting': () => [200, alerting({
      daily_digest: {
        enabled: true,
        at: '09:00',
        timezone: 'America/Los_Angeles',
        channels: ['slack-uptight', '<bad>'],
        file: 'alerting.yaml',
        next_at: '2026-12-20T17:00:00Z',
        last: { date: '2026-12-19', sent_at: MIN_AGO, incidents: 2, source_errors: 1, channels: ['slack-uptight'] },
      },
    })],
  });
  const onSec = section((await get(onApp, '/settings?tab=alerting')).body, 'alerting-digest');
  assert.ok(onSec.includes('09:00 America/Los_Angeles'));
  assert.ok(onSec.includes('2026-12-20 17:00:00 UTC'));
  assert.ok(onSec.includes('2026-12-19'));
  assert.ok(onSec.includes('2 down, 1 source error'));
  assert.ok(onSec.includes('&lt;bad&gt;'));
  assert.ok(!onSec.includes('<bad>'));
});
