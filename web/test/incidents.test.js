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
    items: [inc()], next: null, mutes: [], detail: { incident: inc(), timeline: [] },
    escalation: { incident_id: 482, acked_by: '', chains: [] }, escalationStatus: 200, ...state,
  };
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/incidents': () => [200, { items: s.items, next_cursor: s.next }],
    'GET /api/v1/incidents/482': () => [200, s.detail],
    'GET /api/v1/incidents/482/escalation': () => (s.escalationStatus === 200
      ? [200, s.escalation] : [s.escalationStatus, { error: 'not found' }]),
    'GET /api/v1/mutes': () => [200, { items: s.mutes, next_cursor: null }],
    'POST /api/v1/mutes': () => [201, { id: 1 }],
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

  const none = await withApp(t);
  const n = await get(none.app, '/incidents/482');
  assert.ok(!n.body.includes('Part of a'));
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
