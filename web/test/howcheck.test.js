'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { howCheckWorks } = require('../src/howcheck');

const SETTINGS = { interval_ms: 60000, timeout_ms: 10000, fail_threshold: 2, recovery_threshold: 3 };

function d(check, o = {}) {
  return { settings: SETTINGS, check: { name: 'x', type: 'http', owner: 'git', source: 'config', agent_id: '', host: '', tags: {}, ...check }, ...o };
}

test('central config check', () => {
  const h = howCheckWorks(d({ file: 'checks/portal.yaml' }));
  assert.equal(h.summary, 'Run by central every 1m: an HTTP request, defined in checks/portal.yaml.');
  assert.deepEqual(h.lines, [
    'A run that takes longer than 10s fails.',
    'An incident opens after 2 failed results in a row and resolves after 3 good results in a row.',
  ]);
  assert.match(howCheckWorks(d({ owner: 'ui', file: '(ui)' })).summary, /created in the UI/);
});

test('data source check', () => {
  const h = howCheckWorks(d({ type: 'disk', owner: 'source', source: 'data_source', host: 'db-01', tags: { source: 'telegraf', host: 'db-01' } },
    { settings: { ...SETTINGS, fail_threshold: 1, recovery_threshold: 1 } }));
  assert.equal(h.summary, 'Reported by the data source telegraf for db-01.');
  assert.match(h.lines[0], /does not run this check itself: the source sends the disk usage/);
  assert.match(h.lines[1], /stale_after/);
  assert.match(h.lines[2], /forget_after/);
  assert.equal(h.lines[3], 'An incident opens after 1 failed result and resolves after 1 good result.');
  assert.match(h.lines[4], /critical threshold it is down/);
});

test('agent checks, heartbeat and run_from', () => {
  const disc = howCheckWorks(d({ type: 'pm2', agent_id: 'a1', source: 'discovered', host: 'web1' },
    { discovery: { reason: 'rule', rule: 'node-apps', rule_file: 'discovery.yaml' } }));
  assert.equal(disc.summary, 'Run by the Uptight agent on web1 every 1m: it watches a pm2 process the agent discovered there.');
  assert.equal(disc.lines[0], 'It is watched by the discovery rule node-apps in discovery.yaml.');
  assert.match(howCheckWorks(d({ type: 'pm2', agent_id: 'a1', source: 'discovered' }, { discovery: { reason: 'decision', decided_by: 'alice', decision_scope: 'all' } })).lines[0],
    /alice approved it on every server/);

  assert.match(howCheckWorks(d({ type: 'agent', agent_id: 'a1', source: 'heartbeat', host: 'web1' })).summary, /heartbeat of the agent on web1/);
  assert.match(howCheckWorks(d({ type: 'agent-http', agent_id: 'a1', source: 'agent_check', host: 'web1', file: 'a.yaml' })).summary,
    /Run by the Uptight agent on web1 every 1m: an HTTP request, defined in a.yaml/);

  const rf = howCheckWorks(d({}, { locations: [{}, {}, {}], quorum: 2 }));
  assert.equal(rf.summary, 'Run every 1m from 3 locations: an HTTP request.');
  assert.equal(rf.lines[0], 'A failure counts only when 2 locations agree.');
});

test('internal, vulnerability and thin details', () => {
  const internal = howCheckWorks(d({ type: 'internal', source: 'internal' }));
  assert.match(internal.summary, /own check/);
  assert.deepEqual(internal.lines, []);
  assert.match(howCheckWorks(d({ type: 'vulnerability', owner: 'central', source: 'vulnerability' })).summary, /vulnerability matches/);
  assert.equal(howCheckWorks({}), null);
  assert.equal(howCheckWorks(null), null);
  assert.match(howCheckWorks({ check: { type: 'weird' } }).summary, /a weird check/);
});

test('howCheckWorks describes retry_interval on scheduled checks only', () => {
  const h = howCheckWorks(d({ file: 'checks/portal.yaml' }, { settings: { ...SETTINGS, retry_interval_ms: 15000 } }));
  assert.ok(h.lines.includes('While down, it retries every 15s instead of waiting 1m (warnings keep 1m).'));

  const sub = howCheckWorks(d({ file: 'checks/portal.yaml' }, { settings: { ...SETTINGS, retry_interval_ms: 500 } }));
  assert.ok(sub.lines.includes('While down, it retries every 500ms instead of waiting 1m (warnings keep 1m).'));

  const ds = howCheckWorks(d({ type: 'disk', owner: 'source', source: 'data_source', host: 'db-01', tags: { source: 'telegraf' } },
    { settings: { ...SETTINGS, retry_interval_ms: 15000 } }));
  assert.ok(!ds.lines.some(l => l.includes('retries every')));
});
