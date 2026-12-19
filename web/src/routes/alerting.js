'use strict';

// Settings → Alerting: the live routing explained. It lists channels and
// rules with their reach, names what looks wrong, answers "who gets told?"
// for one check, and previews a draft rule as YAML to commit. Everything is
// a GET and nothing is saved: the config stays in git.

const { ApiError, apiPath } = require('../api');
const view = require('../view');

const LEVELS = ['down', 'warning'];
const SEVERITIES = ['critical', 'warning', 'info'];
const REMINDERS = ['never', '15m', '30m', '1h', '4h'];
const DURATION = /^\d{1,6}(s|m|h)$/;

// MATCH_KEYS are a rule's list-valued match keys, in the order they are
// written, with the query field each one is drafted from.
const MATCH_KEYS = [
  ['env', 'd_env'], ['severity', 'd_sev'], ['type', 'd_type'], ['level', 'd_level'], ['check', 'd_check'], ['service', 'd_service'],
];

// COVERAGE is the wording of each coverage kind: [one, many, note, items are checks].
const COVERAGE = {
  unrouted: ['check reaches no channel', 'checks reach no channel', 'Nobody hears about them.', true],
  critical_not_paged: ['critical check never pages', 'critical checks never page', 'They reach no pushover or ntfy channel.', true],
  single_failure: ['check alerts on a single failed result', 'checks alert on a single failed result', 'fail_threshold is 1.', true],
  rule_no_match: ['rule matches no check', 'rules match no check', '', false],
  unused_channel: ['channel is used by no rule', 'channels are used by no rule', '', false],
};

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

// list is the non-empty trimmed strings of a repeated query field.
function list(v) {
  return [].concat(v === undefined ? [] : v)
    .filter(s => typeof s === 'string').map(s => s.trim()).filter(Boolean);
}

// draftRule builds an alert rule from the draft form's fields (d_*),
// keeping only what was set. Tags are one key=value[,value] per line; lines
// without a key or a value are dropped.
function draftRule(q) {
  const rule = { name: (first(q.d_name) || '').trim() };
  const match = {};
  for (const [key, field] of MATCH_KEYS) {
    const values = key === 'check' ? list((first(q[field]) || '').split(',')) : list(q[field]);
    if (values.length) match[key] = values;
  }
  const tags = {};
  for (const line of (first(q.d_tags) || '').split('\n')) {
    const eq = line.indexOf('=');
    const key = eq < 0 ? '' : line.slice(0, eq).trim();
    const values = eq < 0 ? [] : list(line.slice(eq + 1).split(','));
    if (key && values.length) tags[key] = values;
  }
  if (Object.keys(tags).length) match.tags = tags;
  if (Object.keys(match).length) rule.match = match;
  rule.channels = list(q.d_channels);
  if (first(q.d_replace)) rule.replace = true;
  const remind = first(q.d_remind) || '';
  if (DURATION.test(remind)) rule.remind_every = remind;
  return rule;
}

const RESERVED = new Set(['true', 'false', 'null', 'yes', 'no', 'on', 'off', 'y', 'n']);

// scalar writes s as a YAML scalar: bare when that cannot be read as
// anything but the same string, else double-quoted (JSON's escapes are
// valid YAML).
function scalar(s) {
  const str = String(s);
  const plain = /^[A-Za-z0-9_][A-Za-z0-9_./-]*$/.test(str)
    && !RESERVED.has(str.toLowerCase())
    && !/^[-+.]?\d[\d_.]*$/.test(str) && !/^0[xob]/i.test(str);
  return plain ? str : JSON.stringify(str);
}

function flow(values) {
  return `[${values.map(scalar).join(', ')}]`;
}

// ruleYAML is the rule as it is written in the config directory, under its
// alert_rules key.
function ruleYAML(rule) {
  const out = ['alert_rules:', `  - name: ${scalar(rule.name)}`];
  const match = rule.match || {};
  if (Object.keys(match).length === 0) {
    out.push('    match: {}');
  } else {
    out.push('    match:');
    for (const [key] of MATCH_KEYS) {
      if (match[key]) out.push(`      ${key}: ${flow(match[key])}`);
    }
    if (match.tags) {
      out.push('      tags:');
      for (const [key, values] of Object.entries(match.tags)) out.push(`        ${scalar(key)}: ${flow(values)}`);
    }
  }
  out.push(`    channels: ${flow(rule.channels || [])}`);
  if (rule.replace) out.push('    replace: true');
  if (rule.remind_every) out.push(`    remind_every: ${rule.remind_every}`);
  return `${out.join('\n')}\n`;
}

function badge(text, cls = '') {
  return `<span class="badge${cls ? ` ${cls}` : ''}">${view.esc(text)}</span>`;
}

// matchCell shows a rule's match as one badge per key.
function matchCell(match) {
  const parts = [];
  for (const [key] of MATCH_KEYS) {
    if (Array.isArray(match[key]) && match[key].length) parts.push(badge(`${key}: ${match[key].join(', ')}`));
  }
  for (const [key, values] of Object.entries(match.tags || {})) {
    parts.push(badge(`${key}: ${[].concat(values).join(', ')}`));
  }
  return parts.length ? parts.join(' ') : '<span class="help-text">every check</span>';
}

function ownerCell(item) {
  return badge(item.owner === 'ui' ? 'UI' : `git · ${item.file}`, 'designation');
}

function plural(n, one, many) {
  return `${n} ${Number(n) === 1 ? one : many}`;
}

function rulesTable(rules) {
  return {
    headers: [
      { title: '#' },
      { title: 'Rule', modifiers: { cellValueSafe: true } },
      { title: 'Matches', nowrap: false, modifiers: { cellValueSafe: true } },
      { title: 'Sends to', nowrap: false, modifiers: { cellValueSafe: true } },
      { title: 'Reminder' },
      { title: 'Checks' },
      { title: 'Owner', modifiers: { cellValueSafe: true } },
    ],
    data: rules.map((r, i) => {
      const chans = [].concat(r.channels || []);
      const sendsTo = chans.length ? chans.map(c => badge(c, 'actionable')).join(' ') : (r.replace ? badge('silenced') : '');
      return [
        String(i),
        String(i + 1),
        `<strong>${view.esc(r.name)}</strong>${r.replace ? ` ${badge('replace', 'designation')}` : ''}`,
        matchCell(r.match || {}),
        sendsTo,
        Number(r.remind_every_ms) > 0 ? `every ${view.duration(r.remind_every_ms)}` : '–',
        `${Number(r.checks_down) || 0} down · ${Number(r.checks_warning) || 0} warning`,
        ownerCell(r),
      ];
    }),
    settings: { currentUrl: '/settings?tab=alerting', emptyMessage: 'No alert rules: nothing is sent anywhere' },
  };
}

// channelsTable lists the channels; the Test column (Send test) shows only
// to users who may send a test (config.test). can is res.locals.can.
function channelsTable(channels, objects, deliveryCell, nowMs, can = () => true) {
  const test = can('config.test');
  return {
    headers: [
      { title: 'Channel', modifiers: { cellValueSafe: true } },
      { title: 'Type' },
      { title: 'Target' },
      { title: 'Used by', nowrap: false },
      { title: 'Reach' },
      { title: 'Last delivery', nowrap: false, modifiers: { cellValueSafe: true } },
      ...(test ? [{ title: 'Test', modifiers: { cellValueSafe: true } }] : []),
    ],
    data: channels.map((c, i) => {
      const obj = objects.get(c.name) || {};
      return [
        String(i),
        `<strong>${view.esc(c.name)}</strong>`,
        c.type || '',
        obj.target || '',
        [].concat(c.rules || []).join(', ') || 'no rule',
        plural(Number(c.checks_down) || 0, 'check', 'checks'),
        deliveryCell(obj.health, nowMs),
        ...(test ? [`<button type="button" class="button small" data-fetch-partial="${view.esc(`/settings/channels/${encodeURIComponent(c.name)}/test`)}"`
          + ` data-target="alerting-test-${i}">Send test</button><div id="alerting-test-${i}"></div>`] : []),
      ];
    }),
    settings: { currentUrl: '/settings?tab=alerting', emptyMessage: 'No channels' },
  };
}

// coverageLines turns the API's coverage entries into what the page says.
function coverageLines(coverage) {
  return coverage.filter(c => c && COVERAGE[c.kind] && Number(c.count) > 0).map(c => {
    const [one, many, note, checks] = COVERAGE[c.kind];
    const items = [].concat(c.items || []).filter(s => typeof s === 'string');
    return { title: plural(c.count, one, many), note, checks, items, more: Math.max(0, Number(c.count) - items.length) };
  });
}

async function alertingTab(req, res, api, { deliveryCell }) {
  const actor = res.locals.actor;
  const check = (first(req.query.check) || '').trim();
  const level = first(req.query.level) === 'warning' ? 'warning' : 'down';
  const draft = first(req.query.draft) === '1' ? draftRule(req.query) : null;

  const explain = async () => {
    if (!check) return null;
    try {
      return (await api.request('GET', '/api/v1/alerting/explain', { actor, query: { check, level } })).data;
    } catch (err) {
      // An unknown check is an answer for the form, not a failed page.
      if (err instanceof ApiError && err.status === 404) return { missing: true };
      throw err;
    }
  };
  const [overview, chans, explained, preview] = await Promise.all([
    api.request('GET', '/api/v1/alerting', { actor }),
    api.request('GET', apiPath('config', 'channels'), { actor }),
    explain(),
    draft ? api.request('POST', '/api/v1/alerting/preview', { actor, json: { spec: JSON.stringify(draft) } }) : null,
  ]);

  const a = overview.data || {};
  const channels = (Array.isArray(a.channels) ? a.channels : []).filter(c => c && typeof c.name === 'string');
  const rules = (Array.isArray(a.rules) ? a.rules : []).filter(r => r && typeof r.name === 'string');
  const objects = new Map(((chans.data && chans.data.items) || [])
    .filter(o => o && typeof o.name === 'string').map(o => [o.name, o]));
  const facets = a.facets || {};
  const p = (preview && preview.data) || null;
  const problems = p && Array.isArray(p.problems) ? p.problems : [];

  return {
    partial: 'settings-alerting',
    alerting: {
      revision: a.revision || '',
      checks: Number(a.checks) || 0,
      coverage: coverageLines(Array.isArray(a.coverage) ? a.coverage : []),
      dailyDigest: a.daily_digest && typeof a.daily_digest === 'object' ? a.daily_digest : null,
      channelNames: channels.map(c => c.name),
      facets: {
        envs: [].concat(facets.envs || []), types: [].concat(facets.types || []), services: [].concat(facets.services || []),
      },
      levels: LEVELS,
      severities: SEVERITIES,
      reminders: REMINDERS,
      check,
      level,
      explained,
      draft,
      // The form's raw text fields, so a draft comes back as it was typed.
      draftText: { check: first(req.query.d_check) || '', tags: first(req.query.d_tags) || '' },
      preview: p && { problems, matches: Number(p.matches) || 0, changed: Number(p.changed) || 0, sample: [].concat(p.sample || []) },
      yaml: draft && p && problems.length === 0 ? ruleYAML(draft) : '',
    },
    rulesTable: () => rulesTable(rules),
    channelsTable: () => channelsTable(channels, objects, deliveryCell, res.locals.now, res.locals.can),
  };
}

module.exports = { alertingTab, draftRule, ruleYAML };
