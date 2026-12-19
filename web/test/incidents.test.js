'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp, tokenFor } = require('./helpers');

const SUMMARY = { up: 1, down: 1, warning: 0, unknown: 0, muted: 0, waiting: 0, open_incidents: 2, config_ok: true };
const AGO = new Date(Date.now() - 5 * 60000).toISOString();

function inc(o = {}) {
  return {
    id: 482, check: 'web1:pm2:api', type: 'pm2', env: 'prod', severity: 'critical', agent_id: 'a1', host: 'web1.example',
    level: 'down', opened_at: AGO, resolved_at: null, duration_ms: 300000, message: 'stopped', channels: ['hook'],
    acked_at: null, acked_by: '', held: false, muted: false, ...o,
  };
}

async function withApp(t, state = {}) {
  const s = {
    items: [inc()], next: null, list: {}, summary: SUMMARY, mutes: [], detail: { incident: inc(), timeline: [] },
    escalation: { incident_id: 482, acked_by: '', chains: [] }, escalationStatus: 200, ...state,
  };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, s.summary],
    'GET /api/v1/incidents': () => [200, { items: s.items, next_cursor: s.next, ...s.list }],
    'GET /api/v1/incidents/482': () => [200, s.detail],
    'GET /api/v1/incidents/482/escalation': () => (s.escalationStatus === 200
      ? [200, s.escalation] : [s.escalationStatus, { error: 'not found' }]),
    'GET /api/v1/mutes': () => [200, { items: s.mutes, next_cursor: null }],
    'POST /api/v1/mutes': () => [201, { id: 1 }],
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

const olderHref = body => {
  const m = />\s*Older\s*<\/a>/.exec(body);
  assert.ok(m, 'Older link');
  const a = body.slice(0, m.index).lastIndexOf('<a ');
  return /href="([^"]*)"/.exec(body.slice(a, m.index))[1];
};

test('incidents list and ack form', async t => {
  const { app } = await withApp(t, {
    items: [inc(), inc({ id: 470, acked_by: 'brandon', acked_at: AGO }), inc({ id: 460, held: true, muted: true })],
  });
  const { status, body } = await get(app, '/incidents');
  assert.equal(status, 200);
  assert.match(body, /action="\/incidents\/482\/ack"/);
  assert.ok(!body.includes('action="/incidents/470/ack"'));
  assert.ok(body.includes('brandon'));
  assert.match(body, /<span class="badge designation">held<\/span>/);
  assert.match(body, /<span class="badge designation">muted<\/span>/);
  assert.match(body, /Open \(2\)/);
  assert.match(body, /href="\/checks\/web1%3Apm2%3Aapi"/);
});

test('recent shows resolved without ack', async t => {
  const { app } = await withApp(t, {
    items: [inc({ id: 482 }), inc({ id: 481, resolved_at: AGO })],
  });
  const { body } = await get(app, '/incidents?state=recent');
  assert.match(body, /Resolved/);
  assert.ok(!body.includes('action="/incidents/481/ack"'));
  assert.match(body, /action="\/incidents\/482\/ack"[\s\S]*?name="return_to" value="\/incidents\?state=recent"/);
});

test('incidents filters', async t => {
  const { api, app } = await withApp(t, { next: '480' });
  const { body } = await get(app, '/incidents?state=open&env=prod&severity=critical');
  const call = api.calls.find(c => c.path === '/api/v1/incidents');
  assert.equal(call.query.get('state'), 'open');
  assert.equal(call.query.get('env'), 'prod');
  assert.equal(call.query.get('severity'), 'critical');
  const href = olderHref(body);
  for (const part of ['env=prod', 'severity=critical', 'before_id=480']) assert.ok(href.includes(part), href);
  assert.match(body, /<form method="get" action="\/incidents"[\s\S]*name="state" value="open"[\s\S]*name="env"[\s\S]*name="severity"/);

  // env is free-form in check config, and info is a severity.
  await get(app, '/incidents?state=open&env=qa-2&severity=info');
  let last = api.calls.filter(c => c.path === '/api/v1/incidents').pop();
  assert.equal(last.query.get('env'), 'qa-2');
  assert.equal(last.query.get('severity'), 'info');
  const shown = (await get(app, '/incidents?state=open&env=qa-2')).body;
  assert.match(shown, /name="env" value="qa-2"/);
  assert.match(shown, /<option value="info"/);
  await get(app, '/incidents?state=open&env=%3Cx%3E&severity=bogus');
  last = api.calls.filter(c => c.path === '/api/v1/incidents').pop();
  assert.equal(last.query.get('env'), null);
  assert.equal(last.query.get('severity'), null);
});

test('incidents older link', async t => {
  const { app } = await withApp(t, { next: '480' });
  const href = olderHref((await get(app, '/incidents?state=open&before_id=500')).body);
  assert.ok(href.includes('state=open') && href.includes('before_id=480'));
  assert.ok(!href.includes('before_id=500'));
  const polled = olderHref((await get(app, '/incidents?state=open&partial=1')).body);
  assert.ok(polled.includes('before_id=480'));
  assert.ok(!polled.includes('partial='));
});

test('incident list escapes text', async t => {
  const { app } = await withApp(t, { items: [inc({ message: '<script>m</script>', host: 'h<img src=x onerror=1>', check: 'c<b>x' })] });
  const { body } = await get(app, '/incidents');
  assert.ok(!body.includes('<script>m'));
  assert.ok(!body.includes('<img src=x'));
  assert.ok(body.includes('&lt;script&gt;m'));
  assert.ok(body.includes('h&lt;img src=x'));
});

test('incident detail actions', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/incidents/482');
  assert.match(body, /action="\/incidents\/482\/ack"[\s\S]*?name="return_to" value="\/incidents\/482"/);
  assert.match(body, /data-open-panel="mute-panel" data-fill-kind="check" data-fill-target="web1:pm2:api"/);
  assert.match(body, /href="\/checks\/web1%3Apm2%3Aapi"/);
  assert.equal(body.split('id="mute-panel"').length - 1, 1);

  const resolved = await withApp(t, { detail: { incident: inc({ resolved_at: AGO }), timeline: [] } });
  const r = (await get(resolved.app, '/incidents/482')).body;
  assert.ok(!r.includes('action="/incidents/482/ack"'));
  assert.ok(!r.includes('data-open-panel="mute-panel" data-fill-kind="check"'));
  assert.match(r, /href="\/checks\/web1%3Apm2%3Aapi"/);

  const acked = await withApp(t, { detail: { incident: inc({ acked_by: 'bob' }), timeline: [] } });
  const a = (await get(acked.app, '/incidents/482')).body;
  assert.ok(!a.includes('action="/incidents/482/ack"'));
  assert.ok(a.includes('bob'));
});

test('incident detail rejects non-numeric ids', async t => {
  const { app } = await withApp(t);
  assert.equal((await get(app, '/incidents/abc')).status, 404);
  assert.equal((await get(app, '/incidents/999')).status, 404);
});

test('incident timeline escapes', async t => {
  const { app } = await withApp(t, {
    detail: {
      incident: inc(),
      timeline: [
        { at: '2026-01-02T03:04:05Z', kind: 'opened', level: 'down', message: '<b>m' },
        { at: '2026-01-02T03:04:06Z', kind: 'notification', channel: 'hook', event: 'opened', status: 'failed', attempts: 2, last_error: '<script>e</script>' },
        { at: '2026-01-02T03:04:07Z', kind: 'acked', actor: 'alice' },
        { at: '2026-01-02T03:04:08Z', kind: 'held' },
        { at: '2026-01-02T03:04:09Z', kind: 'released' },
        { at: '2026-01-02T03:04:10Z', kind: 'notification', channel: 'mail', event: 'reminder', status: 'sent', attempts: 1 },
        { at: '2026-01-02T03:04:10Z', kind: 'notification', channel: 'mail', event: 'resolved', status: 'pending', attempts: 0 },
        { at: '2026-01-02T03:04:11Z', kind: 'resolved', message: 'back up' },
        { at: '2026-01-02T03:04:12Z', kind: 'escalation', message: 'step 2 of prod-critical: <i>x</i>' },
        { at: '2026-01-02T03:04:13Z', kind: 'notification', channel: 'pager', event: 'escalation', status: 'cancelled', attempts: 0, last_error: 'acknowledged by alice' },
      ],
    },
  });
  const { body } = await get(app, '/incidents/482');
  assert.ok(body.includes('escalation: step 2 of prod-critical: &lt;i&gt;x&lt;/i&gt;'));
  assert.ok(!body.includes('<i>x</i>'));
  assert.ok(body.includes('Cancelled escalation notification for pager (acknowledged by alice)'));
  assert.ok(!body.includes('<script>e'));
  assert.ok(!body.includes('<b>m'));
  assert.ok(body.includes('&lt;script&gt;e'));
  const at = s => { const i = body.indexOf(s); assert.ok(i >= 0, s); return i; };
  assert.ok(at('opened at Down: &lt;b&gt;m') < at('Sent opened notification to hook') && at('Sent opened notification to hook') < at('acknowledged by alice'));
  assert.match(body, /<time[^>]*>03:04:05 UTC<\/time>/);
  assert.match(body, /Sent opened notification to hook ✗ &lt;script&gt;e&lt;\/script&gt; \(attempt 2\)/);
  // Each delivery says which notification it was.
  assert.match(body, /Sent reminder notification to mail ✓/);
  assert.match(body, /Queued resolved notification for mail/);
  assert.ok(body.includes('held (muted)') && body.includes('released') && body.includes('resolved: back up'));
});

test('muted tab and tag mute', async t => {
  const mute = {
    id: 3, kind: 'server', target: 'a1', target_display: 'h<img src=x onerror=1>', tags: {}, reason: '<script>r</script>',
    starts_at: AGO, ends_at: new Date(Date.now() + 3600000).toISOString(), created_by: 'bob', ended_at: null, ended_by: '', active: true,
  };
  const { api, app } = await withApp(t, { mutes: [mute, { ...mute, id: 4, kind: 'tag', target: '', target_display: '', tags: { env: ['prod', 'qa'] }, reason: '' }] });
  const { body } = await get(app, '/incidents?state=muted');
  assert.equal(api.calls.find(c => c.path === '/api/v1/mutes').query.get('active'), '1');
  assert.equal(api.calls.find(c => c.path === '/api/v1/mutes').query.get('limit'), null);
  assert.ok(body.includes('h&lt;img src=x'));
  assert.ok(body.includes('&lt;script&gt;r'));
  assert.ok(!body.includes('<img src=x'));
  assert.ok(!body.includes('<script>r'));
  assert.match(body, /action="\/mutes\/3\/end"[\s\S]*?name="return_to" value="\/incidents\?state=muted"/);
  assert.ok(body.includes('env=prod|qa'));
  assert.match(body, /data-open-panel="mute-panel" data-fill-kind="tag" data-fill-target="" data-fill-label="tag selector"/);
  assert.equal(body.split('id="mute-panel"').length - 1, 1);
  assert.ok(body.indexOf('id="mute-panel"') > body.indexOf('id="live"'));

  const res = await post(app, '/mutes', { kind: 'tag', tags: 'env=prod\nrole=web', duration: '1h', reason: 'x', return_to: '/incidents?state=muted' });
  assert.equal(res.status, 303);
  const sent = api.calls.filter(c => c.method === 'POST' && c.path === '/api/v1/mutes')[0].body;
  assert.deepEqual(sent.tags, { env: ['prod'], role: ['web'] });
  assert.equal(sent.target, '');
  assert.equal(sent.kind, 'tag');

  const bad = await post(app, '/mutes', { kind: 'tag', tags: 'nonsense', duration: '1h', return_to: '/incidents?state=muted' });
  assert.match(decodeURIComponent(bad.headers.get('location')), /flash=error&subject=tags required/);
  assert.equal(api.calls.filter(c => c.method === 'POST' && c.path === '/api/v1/mutes').length, 1);
});

test('partials poll', async t => {
  const { app } = await withApp(t);
  const { body } = await get(app, '/incidents?partial=1');
  assert.ok(body.includes('id="live"'));
  assert.ok(!body.includes('id="header"'));
  assert.match(body, /data-csrf="\d+\.[A-Za-z0-9_-]+"/);
});

test('timeline group kinds', async t => {
  const { app } = await withApp(t, {
    detail: {
      incident: inc({ group: { id: 9, kind: 'storm', key: 'dc', value: '<x>' } }),
      timeline: [
        { at: '2026-01-02T03:04:05Z', kind: 'opened', level: 'down', message: 'm' },
        { at: '2026-01-02T03:04:06Z', kind: 'grouped' },
        { at: '2026-01-02T03:04:07Z', kind: 'flapping' },
        { at: '2026-01-02T03:04:08Z', kind: 'stable' },
      ],
    },
  });
  const { body } = await get(app, '/incidents/482');
  assert.ok(body.includes('grouped into a storm'));
  assert.ok(body.includes('flapping: notifications paused'));
  assert.ok(body.includes('stable again'));
  assert.ok(body.includes('Part of a storm: dc=&lt;x&gt;'));
  assert.ok(!body.includes('<x>'));

  const flap = await withApp(t, {
    detail: { incident: inc({ group: { id: 10, kind: 'flapping', key: '', value: '' } }), timeline: [] },
  });
  const f = await get(flap.app, '/incidents/482');
  assert.ok(f.body.includes('Part of a flapping group'));
  assert.ok(!f.body.includes('Part of a storm'));

  const svc = await withApp(t, {
    detail: {
      incident: inc({ group: { id: 11, kind: 'service', key: '', value: '', service: 'dsa', display: 'DSA <x>' } }),
      timeline: [{ at: '2026-01-02T03:04:06Z', kind: 'grouped' }],
    },
    escalation: {
      incident_id: 482,
      acked_by: '',
      chains: [chain({ escalation: 'g', owner: 'group', group_id: 11, sends: [] })],
    },
  });
  const s = await get(svc.app, '/incidents/482');
  assert.ok(s.body.includes('Grouped under service alert: DSA &lt;x&gt;'));
  assert.ok(s.body.includes('grouped under service DSA &lt;x&gt;'));
  assert.ok(s.body.includes('g (service group)'));
  assert.ok(!s.body.includes('<x>'));

  const none = await withApp(t);
  const n = await get(none.app, '/incidents/482');
  assert.ok(!n.body.includes('Part of a'));
  assert.ok(!n.body.includes('Grouped under service alert'));
});

function chain(o = {}) {
  return {
    escalation: 'prod-critical', owner: 'incident', group_id: 0, state: 'running', pause_reason: '', stop_reason: '',
    stopped_by: '', stopped_at: null, started_at: '2026-01-02T03:04:05Z', steps: 3, next_step: 2,
    next_due_at: '2026-01-02T03:19:05Z', next_notify: ['oncall:sre-secondary'],
    sends: [{ step: 1, repeat: false, at: '2026-01-02T03:04:15Z', channels: ['slack-prod', 'pushover-alice'] }],
    ...o,
  };
}

test('incident escalation panel', async t => {
  const { api, app } = await withApp(t, {
    escalation: {
      incident_id: 482,
      acked_by: '',
      chains: [
        chain(),
        chain({
          escalation: 'managers', state: 'stopped', stop_reason: 'acked', stopped_by: 'alice', stopped_at: '2026-01-02T03:10:00Z',
          next_step: 0, next_due_at: null, next_notify: [],
          sends: [{ step: 1, repeat: true, at: '2026-01-02T03:05:00Z', channels: ['email-managers'] }],
        }),
      ],
    },
  });
  const { status, body } = await get(app, '/incidents/482');
  assert.equal(status, 200);
  assert.ok(api.calls.find(c => c.path === '/api/v1/incidents/482/escalation'));
  assert.ok(body.includes('<h3>Escalation</h3>'));
  assert.ok(body.indexOf('<h3>Escalation</h3>') < body.indexOf('<h3>Timeline</h3>'), 'panel before the timeline');
  assert.ok(body.includes('step 2 of 3 due 2026-01-02 03:19:05 UTC → oncall:sre-secondary'));
  assert.match(body, /<time datetime="2026-01-02T03:04:15Z">03:04:15 UTC<\/time> step 1 → slack-prod, pushover-alice/);
  assert.ok(body.includes('step 1 (repeat) → email-managers'));
  assert.ok(body.includes('stopped: acknowledged by alice'));
  assert.ok(body.includes('prod-critical') && body.includes('managers'));
});

test('escalation panel states', async t => {
  const { app } = await withApp(t, {
    escalation: {
      incident_id: 482,
      acked_by: '',
      chains: [
        chain({ escalation: 'a', state: 'paused', pause_reason: 'level', next_due_at: null }),
        chain({ escalation: 'b', state: 'paused', pause_reason: 'hold', next_due_at: null }),
        chain({ escalation: 'c', state: 'paused', pause_reason: 'group', next_due_at: null }),
        chain({ escalation: 'd', state: 'stopped', stop_reason: 'resolved', next_step: 0, next_due_at: null }),
        chain({ escalation: 'e', state: 'stopped', stop_reason: 'finished', next_step: 0, next_due_at: null }),
        chain({ escalation: 'f', state: 'stopped', stop_reason: 'removed', next_step: 0, next_due_at: null }),
        chain({ escalation: 'g', owner: 'group', group_id: 9, sends: [] }),
      ],
    },
  });
  const { body } = await get(app, '/incidents/482');
  for (const text of [
    "paused: below the escalation&#39;s levels", 'paused: muted or in maintenance', 'paused: part of an alert group',
    'stopped: resolved', 'finished: every step sent', 'stopped: escalation removed from config', 'g (storm group)',
  ]) assert.ok(body.includes(text), text);
});

test('escalation panel hidden without chains', async t => {
  const { app } = await withApp(t);
  const { status, body } = await get(app, '/incidents/482');
  assert.equal(status, 200);
  assert.ok(!body.includes('<h3>Escalation</h3>'));
  assert.ok(body.includes('<h3>Timeline</h3>'));

  const old = await withApp(t, { escalationStatus: 404 });
  const r = await get(old.app, '/incidents/482');
  assert.equal(r.status, 200);
  assert.ok(!r.body.includes('<h3>Escalation</h3>'));
  assert.ok(r.body.includes('<h3>Timeline</h3>'));
});

test('escalation panel escapes', async t => {
  const { app } = await withApp(t, {
    escalation: {
      incident_id: 482,
      acked_by: '',
      chains: [
        chain({ escalation: '<b>e', next_notify: ['oncall:<u>x'], sends: [{ step: 1, repeat: false, at: '2026-01-02T03:04:15Z', channels: ['<img src=x onerror=1>'] }] }),
        chain({ escalation: 'z', state: 'stopped', stop_reason: 'acked', stopped_by: '<script>s</script>', next_step: 0, next_due_at: null, next_notify: [] }),
      ],
    },
  });
  const { body } = await get(app, '/incidents/482');
  for (const raw of ['<b>e', '<img src=x', '<script>s', '<u>x']) assert.ok(!body.includes(raw), raw);
  for (const safe of ['&lt;b&gt;e', '&lt;img src=x onerror=1&gt;', 'stopped: acknowledged by &lt;script&gt;s&lt;/script&gt;', 'oncall:&lt;u&gt;x']) {
    assert.ok(body.includes(safe), safe);
  }
});

const tabsOf = body => [...body.matchAll(/<a href="(\/incidents\?[^"]*)"( class="active" aria-current="page")?>([^<]*)<\/a>/g)]
  .map(m => ({ href: m[1], active: !!m[2], text: m[3] }));

test('incidents page filters by check', async t => {
  const { api, app } = await withApp(t);
  let { status, body } = await get(app, '/incidents?state=all&check=web1:http');
  assert.equal(status, 200);
  let call = api.calls.filter(c => c.path === '/api/v1/incidents').pop();
  assert.equal(call.query.get('state'), 'all');
  assert.equal(call.query.get('check'), 'web1:http');
  const tabs = tabsOf(body);
  assert.deepEqual(tabs.map(x => x.text), ['Open', 'Recent', 'All', 'Muted']);
  assert.deepEqual(tabs.filter(x => x.active).map(x => x.text), ['All']);
  for (const tab of tabs) {
    if (tab.text === 'Muted') assert.ok(!tab.href.includes('check='), tab.href);
    else assert.ok(tab.href.includes('check=web1%3Ahttp'), tab.href);
  }
  assert.ok(body.includes('<input type="hidden" name="check" value="web1:http">'), body);
  assert.match(body, /<p class="help-text" data-check-filter>Check: <a href="\/checks\/web1%3Ahttp">web1:http<\/a><\/p>/);
  assert.ok(body.includes('<a class="button link" href="/incidents?state=all">Clear</a>'), body);

  // The Open tab with a check filter has no global count.
  ({ body } = await get(app, '/incidents?state=open&check=web1:http'));
  assert.equal(tabsOf(body)[0].text, 'Open');

  // Without a check: no filter, and the Open count as before.
  ({ body } = await get(app, '/incidents'));
  call = api.calls.filter(c => c.path === '/api/v1/incidents').pop();
  assert.equal(call.query.get('check'), null);
  assert.ok(!body.includes('name="check"'), body);
  assert.ok(!body.includes('data-check-filter'), body);
  assert.equal(tabsOf(body)[0].text, 'Open (2)');
  assert.deepEqual(tabsOf(body).map(x => x.href), ['/incidents?state=open', '/incidents?state=recent', '/incidents?state=all', '/incidents?state=muted']);

  // Too long: not sent.
  await get(app, `/incidents?state=all&check=${'a'.repeat(513)}`);
  call = api.calls.filter(c => c.path === '/api/v1/incidents').pop();
  assert.equal(call.query.get('check'), null);
  await get(app, `/incidents?state=all&check=${'a'.repeat(512)}`);
  call = api.calls.filter(c => c.path === '/api/v1/incidents').pop();
  assert.equal(call.query.get('check'), 'a'.repeat(512));
});

test('incidents page escapes the check filter', async t => {
  const { app } = await withApp(t);
  const { status, body } = await get(app, `/incidents?state=all&check=${encodeURIComponent('<script>x</script>')}`);
  assert.equal(status, 200);
  assert.ok(body.includes('&lt;script&gt;x&lt;/script&gt;'), body);
  assert.ok(!body.includes('<script>x'));
  assert.ok(body.includes('check=%3Cscript%3Ex%3C%2Fscript%3E'), body);
});

// incidentRow is the <tr> of the incidents list that links to incident id.
function incidentRow(body, id) {
  const m = new RegExp(`<tr[^>]*>(?:(?!</tr>)[\\s\\S])*href="/incidents/${id}"(?:(?!</tr>)[\\s\\S])*</tr>`).exec(body);
  assert.ok(m, `row for #${id}`);
  return m[0];
}

test('incidents read critical for resource checks', async t => {
  const disk = { id: 483, check: 'app-01:disk:var', type: 'disk', level: 'down', message: '/var 96% used' };
  for (const label of [{ level_label: 'critical' }, {}]) {
    const { app } = await withApp(t, { items: [inc({ ...disk, ...label }), inc(label.level_label ? { level_label: 'down' } : {})] });
    const { body } = await get(app, '/incidents');
    assert.ok(incidentRow(body, 483).includes('<span class="badge negative">Critical</span>'), JSON.stringify(label));
    const pm2 = incidentRow(body, 482);
    assert.ok(pm2.includes('<span class="badge negative">Down</span>'), pm2);
    assert.ok(!pm2.includes('Critical'), pm2);
  }
});

test('incident page and timeline read critical', async t => {
  const timeline = labels => [
    { at: '2026-01-02T03:04:05Z', kind: 'opened', level: 'warning', message: 'm1', ...(labels ? { level_label: 'warning' } : {}) },
    { at: '2026-01-02T03:04:06Z', kind: 'escalated', level: 'down', message: 'm2', ...(labels ? { level_label: labels } : {}) },
    { at: '2026-01-02T03:04:07Z', kind: 'deescalated', level: 'warning', message: 'm3', ...(labels ? { level_label: 'warning' } : {}) },
  ];
  for (const labels of ['critical', null]) {
    const incident = inc({ type: 'disk', check: 'app-01:disk:var', ...(labels ? { level_label: 'critical' } : {}) });
    const { app } = await withApp(t, { detail: { incident, timeline: timeline(labels) } });
    const { body } = await get(app, '/incidents/482');
    assert.ok(body.includes('<h1 class="no-margin word-break"><span class="badge negative">Critical</span>'), String(labels));
    for (const s of ['opened at Warning: m1', 'escalated to Critical: m2', 'de-escalated to Warning: m3']) {
      assert.ok(body.includes(s), `${s} (${labels})`);
    }
  }

  const pm2 = await withApp(t, { detail: { incident: inc({ level_label: 'down' }), timeline: timeline('down') } });
  const pm2Body = (await get(pm2.app, '/incidents/482')).body;
  assert.ok(pm2Body.includes('escalated to Down: m2'));
  assert.ok(pm2Body.includes('<h1 class="no-margin word-break"><span class="badge negative">Down</span>'));
  assert.ok(!pm2Body.includes('Critical'));

  const hostile = await withApp(t, {
    detail: { incident: inc({ type: 'disk', level_label: '<b>x</b>' }), timeline: timeline('<b>x</b>') },
  });
  const hostileBody = (await get(hostile.app, '/incidents/482')).body;
  assert.ok(hostileBody.includes('escalated to Critical: m2'));
  assert.ok(hostileBody.includes('<h1 class="no-margin word-break"><span class="badge negative">Critical</span>'));
  assert.ok(!hostileBody.includes('<b>x'));
  assert.ok(!hostileBody.includes('&lt;b&gt;x'));
});

test('incidents list labels intermittent incidents and escapes their fields', async t => {
  const { app } = await withApp(t, {
    items: [
      inc({ id: 3, kind: 'intermittent', check: '<b>c', env: '<i>e', level: 'warning', level_label: 'warning', message: 'INTERMITTENT: <b>c [<i>e] 3 of the last 10 runs failed (<script>x</script>)' }),
      inc({ kind: 'status' }),
    ],
  });
  const { status, body } = await get(app, '/incidents');
  assert.equal(status, 200);
  assert.equal((body.match(/INTERMITTENT<\/span>/g) || []).length, 1);
  assert.ok(body.includes('INTERMITTENT: &lt;b&gt;c [&lt;i&gt;e] 3 of the last 10 runs failed (&lt;script&gt;x&lt;/script&gt;)'));
  for (const s of ['<script>x', '<b>c', '<i>e']) assert.ok(!body.includes(s), s);
});

test('incident page notes an intermittent incident', async t => {
  // The fake API serves the incident page at /incidents/482 only.
  const { app } = await withApp(t, {
    detail: { incident: inc({ kind: 'intermittent', check: '<b>c', env: '<i>e', level: 'warning', level_label: 'warning', message: 'INTERMITTENT: <b>c [<i>e] 3 of the last 10 runs failed (<script>x</script>)' }), timeline: [] },
  });
  const { status, body } = await get(app, '/incidents/482');
  assert.equal(status, 200);
  assert.ok(body.includes('data-intermittent'));
  assert.ok(body.includes('INTERMITTENT</span>'));
  for (const s of ['<script>x', '<b>c', '<i>e']) assert.ok(!body.includes(s), s);

  const { app: plain } = await withApp(t, { detail: { incident: inc({ kind: 'status' }), timeline: [] } });
  const pb = (await get(plain, '/incidents/482')).body;
  assert.ok(!pb.includes('data-intermittent'));
  assert.ok(!pb.includes('INTERMITTENT</span>'));
});

const lastCall = api => api.calls.filter(c => c.path === '/api/v1/incidents').pop();

// pagerOf maps the paging links of body (data-page first, prev, next) to
// their unescaped hrefs.
function pagerOf(body) {
  const out = {};
  for (const m of body.matchAll(/<a href="([^"]*)" data-page="(first|prev|next)">([^<]*)<\/a>/g)) {
    out[m[2]] = { href: m[1].replace(/&amp;/g, '&'), text: m[3] };
  }
  return out;
}

test('incidents type, host and sort filters', async t => {
  const { api, app } = await withApp(t);
  const { body } = await get(app, '/incidents?state=all&type=disk&host=%20web-0%20&sort=level');
  let call = lastCall(api);
  assert.equal(call.query.get('type'), 'disk');
  assert.equal(call.query.get('host'), 'web-0', 'trimmed');
  assert.equal(call.query.get('sort'), 'level');
  assert.equal(call.query.get('before_id'), null);
  assert.equal(call.query.get('offset'), null);
  assert.match(body, /<input id="f-type" type="text" name="type" value="disk"/);
  assert.match(body, /<input id="f-host" type="text" name="host" value="web-0"/);
  assert.match(body, /<option value="level" selected>Level<\/option>/);
  for (const text of ['Newest', 'Oldest', 'Level', 'Duration', 'Value']) assert.ok(body.includes(`>${text}</option>`), text);
  assert.match(body, /<option value="">Newest<\/option>/, 'newest stays out of the URL');

  // The default view sends none of them.
  await get(app, '/incidents');
  call = lastCall(api);
  for (const k of ['type', 'host', 'sort', 'offset', 'before_id']) assert.equal(call.query.get(k), null, k);
  assert.match((await get(app, '/incidents')).body, /<option value="" selected>Newest<\/option>/);

  // Bad values are dropped, not sent.
  await get(app, `/incidents?type=${encodeURIComponent('a b<')}&host=${'h'.repeat(254)}&sort=bogus&offset=-3`);
  call = lastCall(api);
  for (const k of ['type', 'host', 'sort', 'offset']) assert.equal(call.query.get(k), null, k);
  await get(app, `/incidents?type=http-flow&host=${encodeURIComponent('db.example:5432')}&sort=newest`);
  call = lastCall(api);
  assert.equal(call.query.get('type'), 'http-flow');
  assert.equal(call.query.get('host'), 'db.example:5432');
  assert.equal(call.query.get('sort'), null, 'newest is the default');

  // The filters are escaped.
  const hostile = (await get(app, `/incidents?host=${encodeURIComponent('"><script>x</script>')}`)).body;
  assert.ok(!hostile.includes('<script>x'));
  assert.ok(hostile.includes('value="&#34;&gt;&lt;script&gt;x&lt;/script&gt;"'));
});

test('incidents offset paging for the other sorts', async t => {
  const { api, app, } = await withApp(t, { next: null, list: { sort: 'duration', offset: 100, next_offset: 150, prev_offset: 50 } });
  const { body } = await get(app, '/incidents?state=all&sort=duration&offset=100&before_id=9&type=disk');
  const call = lastCall(api);
  assert.equal(call.query.get('offset'), '100');
  assert.equal(call.query.get('before_id'), null, 'a cursor only pages newest');
  const p = pagerOf(body);
  assert.deepEqual(p.first, { href: '/incidents?state=all&sort=duration&type=disk', text: 'First' });
  assert.deepEqual(p.prev, { href: '/incidents?state=all&sort=duration&type=disk&offset=50', text: 'Previous' });
  assert.deepEqual(p.next, { href: '/incidents?state=all&sort=duration&type=disk&offset=150', text: 'Next' });
  assert.ok(!/>\s*Older\s*<\/a>/.test(body));

  // The previous page of the second is the first: no offset in the URL.
  const { app: second } = await withApp(t, { list: { sort: 'level', offset: 50, next_offset: null, prev_offset: 0 } });
  const p2 = pagerOf((await get(second, '/incidents?sort=level&offset=50')).body);
  assert.equal(p2.prev.href, '/incidents?sort=level');
  assert.equal(p2.first.href, '/incidents?sort=level');
  assert.equal(p2.next, undefined);

  // The first page offers only Next; a single page has no links.
  const { app: firstPage } = await withApp(t, { list: { sort: 'oldest', offset: 0, next_offset: 50, prev_offset: null } });
  assert.deepEqual(Object.keys(pagerOf((await get(firstPage, '/incidents?sort=oldest')).body)), ['next']);
  const { app: single } = await withApp(t, { list: { sort: 'oldest', offset: 0, next_offset: null, prev_offset: null } });
  assert.ok(!(await get(single, '/incidents?sort=oldest')).body.includes('data-pager'));
});

test('incidents newest keeps Older and offers Newest once paged', async t => {
  const { api, app } = await withApp(t, { next: '480' });
  const first = (await get(app, '/incidents?state=open&offset=20')).body;
  assert.equal(lastCall(api).query.get('offset'), null, 'newest pages with the cursor');
  assert.deepEqual(pagerOf(first), {});
  assert.ok(olderHref(first).includes('before_id=480'));
  const paged = (await get(app, '/incidents?state=open&before_id=500')).body;
  assert.deepEqual(pagerOf(paged), { first: { href: '/incidents?state=open', text: 'Newest' } });
});

test('incidents value sort shows the live value', async t => {
  const { app } = await withApp(t, {
    items: [
      inc({ id: 3, check: 'web1:disk:/', type: 'disk', value: 93 }),
      inc({ id: 2, check: 'web1:cpu', type: 'cpu', value: 88 }),
      inc({ id: 1, check: 'site', type: 'http', value: null }),
    ],
  });
  const body = (await get(app, '/incidents?sort=value')).body;
  assert.match(body, /<th[^>]*>Now<\/th>/);
  assert.ok(body.includes('93% used'));
  assert.ok(body.includes('88% busy'));
  // Other sorts have no Now column.
  assert.ok(!/<th[^>]*>Now<\/th>/.test((await get(app, '/incidents?sort=level')).body));
});

test('incidents problems by type chips', async t => {
  const byType = [{ type: 'disk', title: 'Disk', down: 2, warning: 1 }, { type: 'memory', title: 'Memory', down: 0, warning: 1 },
    { type: '<x>', title: '<b>', down: 1, warning: 0 }];
  const { app, state } = await withApp(t, { summary: { ...SUMMARY, by_type: byType } });
  const { body } = await get(app, '/incidents?state=recent&env=prod&host=web&sort=level&offset=50');
  const from = body.indexOf('<nav class="uptight-type-chips');
  assert.ok(from > 0);
  const chips = body.slice(from, body.indexOf('</nav>', from));
  assert.ok(from < body.indexOf('<table'), 'above the table');
  assert.match(chips, /<a class="badge danger" href="\/incidents\?state=recent&amp;env=prod&amp;type=disk&amp;host=web&amp;sort=level" data-type="disk" title="Show only Disk">Disk 2 down · 1 warning<\/a>/);
  assert.match(chips, /<a class="badge warning" [^>]*>Memory 1 warning<\/a>/);
  assert.ok(!chips.includes('<b>') && chips.includes('&lt;b&gt; 1 down'));
  assert.ok(!chips.includes('data-clear-type'));

  const active = (await get(app, '/incidents?state=recent&type=disk')).body;
  assert.match(active, /<a class="badge danger active" href="\/incidents\?state=recent" data-type="disk" aria-current="true"/);
  assert.match(active, /<a class="help-text" href="\/incidents\?state=recent" data-clear-type>× all types<\/a>/);

  // In the polled partial too, but not on the Muted tab.
  assert.ok((await get(app, '/incidents?partial=1')).body.includes('data-type-chips'));
  assert.ok(!(await get(app, '/incidents?state=muted')).body.includes('data-type-chips'));
  // No problems, or an older central: no chips.
  state.summary = { ...SUMMARY, by_type: [] };
  assert.ok(!(await get(app, '/incidents')).body.includes('data-type-chips'));
  state.summary = SUMMARY;
  assert.ok(!(await get(app, '/incidents')).body.includes('data-type-chips'));
});

test('escalation panel says when escalation is not running', async t => {
  const needs = 'escalation and on-call need an <Uptight> Team license';
  // A chain started before the license lapsed still reads running.
  const lapsed = await withApp(t, { escalation: { incident_id: 482, acked_by: '', chains: [chain()], not_running: needs } });
  const { status, body } = await get(lapsed.app, '/incidents/482');
  assert.equal(status, 200);
  const note = body.slice(body.indexOf('<h3>Escalation</h3>'), body.indexOf('<ul class="list margin-bottom">'));
  assert.ok(note.includes('data-escalation-not-running'), note);
  assert.ok(note.includes('Escalation is not running: escalation and on-call need an &lt;Uptight&gt; Team license.'), note);
  assert.ok(note.includes("The alert rule's own channels are still notified; no escalation step is sent."), note);
  assert.ok(body.indexOf('data-escalation-not-running') < body.indexOf('step 2 of 3'), 'the note sits above the chains');
  assert.ok(!body.includes('<Uptight>'));

  // No chain ever started: the panel still shows the note.
  const never = await withApp(t, { escalation: { incident_id: 482, acked_by: '', chains: [], not_running: needs } });
  const r = await get(never.app, '/incidents/482');
  assert.ok(r.body.includes('<h3>Escalation</h3>'));
  assert.ok(r.body.includes('data-escalation-not-running'));
  assert.ok(r.body.indexOf('<h3>Escalation</h3>') < r.body.indexOf('<h3>Timeline</h3>'));
});
