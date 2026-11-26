'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { startFakeApi, startApp } = require('./helpers');
const { planBanners } = require('../src/planbanner');

const SUMMARY = { up: 3, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true };

const OVER = {
  edition: 'team', plan: 'team', features: ['escalations'], max_hosts: 50,
  hosts: { hosts: 63, max_hosts: 50, state: 'over', over_since: '2026-11-01T10:00:00Z', grace_ends: '2026-12-01T10:00:00Z',
    checked_at: '2026-11-20T10:00:00Z' },
};

async function page(t, summary) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, summary],
    'GET /api/v1/incidents': () => [200, { items: [], next_cursor: null }],
  });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const res = await fetch(`${app.url}/incidents`, { headers: { 'X-Forwarded-User': 'alice' } });
  assert.equal(res.status, 200);
  return res.text();
}

function strips(body) {
  return [...body.matchAll(/<div class="uptight-plan-banner [^"]*"[\s\S]*?<\/div>/g)].map(m => m[0]);
}

test('over the host limit: a warning that monitoring continues, with the grace date', async t => {
  const body = await page(t, { ...SUMMARY, edition: OVER });
  const [strip, ...rest] = strips(body);
  assert.equal(rest.length, 0);
  assert.match(strip, /class="uptight-plan-banner warning" role="status" data-dismiss-key="hosts-over:2026-11-01"/);
  assert.match(strip, /This installation monitors 63 hosts; your Team plan covers 50\. Monitoring and alerting continue\./);
  assert.match(strip, /Retire unused agents on <a href="\/servers">Servers<\/a>, or upgrade before 2026-12-01\./);
  assert.match(strip, /data-dismiss-banner/);
});

test('after the grace period: a danger strip that cannot be dismissed', async t => {
  const ended = { ...OVER, edition: 'business', plan: 'business', hosts: { ...OVER.hosts, state: 'grace_ended', max_hosts: 250, hosts: 251 } };
  const [strip] = strips(await page(t, { ...SUMMARY, edition: ended }));
  assert.match(strip, /class="uptight-plan-banner danger" role="alert">/);
  assert.match(strip, /monitors 251 hosts; your Business plan covers 250\. Monitoring and alerting continue\. The grace period ended on 2026-12-01: retire unused agents on <a href="\/servers">Servers<\/a> or upgrade your plan\./);
  assert.ok(!strip.includes('data-dismiss'));
});

test('within the limit, unlimited, Community or an older central: no strip', async t => {
  const cases = [
    { ...SUMMARY, edition: { ...OVER, hosts: { ...OVER.hosts, state: 'ok', hosts: 20 } } },
    { ...SUMMARY, edition: { edition: 'team', plan: 'pro', features: [] } },
    { ...SUMMARY, edition: { edition: 'community', features: [] } },
    SUMMARY,
  ];
  for (const summary of cases) {
    assert.deepEqual(strips(await page(t, summary)), [], JSON.stringify(summary.edition));
  }
});

test('a licence notice is shown, escaped', async t => {
  const body = await page(t, { ...SUMMARY, edition: { edition: 'team', plan: 'team', features: [],
    notice: 'the licence expired on 2027-01-01; paid features stop on <b>2027-01-15</b>' } });
  const [strip] = strips(body);
  assert.match(strip, /class="uptight-plan-banner warning"/);
  assert.match(strip, /Licence: the licence expired on 2027-01-01; paid features stop on &lt;b&gt;2027-01-15&lt;\/b&gt;\./);

  const [info] = strips(await page(t, { ...SUMMARY, edition: { edition: 'community', features: [],
    notice: 'no licence key found; running as the Community edition' } }));
  assert.match(info, /class="uptight-plan-banner info"/);
  assert.match(info, /Licence: no licence key found; running as the Community edition\./);
});

test('planBanners reads only well-formed fields', () => {
  assert.deepEqual(planBanners(null), []);
  assert.deepEqual(planBanners({ edition: 'team' }), []);
  assert.deepEqual(planBanners({ edition: { hosts: { state: 'over', hosts: '63', max_hosts: 50 } } }), []);
  const [b] = planBanners({ edition: { edition: 'team', plan: 'pro', hosts: { state: 'over', hosts: 1, max_hosts: 0 } } });
  assert.equal(b.text, 'This installation monitors 1 host; your Team (legacy Pro) plan covers 0. Monitoring and alerting continue.');
  assert.deepEqual(b.servers, ['Retire unused agents on ', ', or upgrade your plan.']);
});
