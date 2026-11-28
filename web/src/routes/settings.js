'use strict';

const { ApiError, apiPath } = require('../api');
const { flashURL, safeReturn } = require('../flash');
const { kindBySlug } = require('../kinds');
const { renderEditor, handleEditorPost, rejection } = require('../configforms');
const view = require('../view');
const { alertingTab } = require('./alerting');
const { DURATIONS, windowState } = require('../windows');
const upgrades = require('../upgrades');
const users = require('./users');
const tokens = require('./tokens');

// TABS are the Settings tabs, in display order. TAB_PERMS are the tabs
// shown only to a user with that permission (central refuses the rest
// anyway); asking for a hidden tab opens Alerting.
const TABS = [
  ['alerting', 'Alerting'],
  ['channels', 'Channels'],
  ['alert-rules', 'Alert rules'],
  ['escalations', 'Escalations'],
  ['oncall', 'On-call rotations'],
  ['services', 'Services'],
  ['discovery-rules', 'Discovery rules'],
  ['maintenance', 'Maintenance'],
  ['tag-rules', 'Tag rules'],
  ['fleet', 'Fleet'],
  ['sources', 'Data sources'],
  ['config', 'Config'],
  ['users', 'Users'],
  ['tokens', 'Tokens'],
  ['audit', 'Audit'],
];
const TAB_PERMS = { users: 'user.manage', tokens: 'token.manage', audit: 'audit.read' };

// visibleTabs are the tabs res's user may open.
function visibleTabs(res) {
  return TABS.filter(([key]) => !TAB_PERMS[key] || res.locals.can(TAB_PERMS[key]));
}

// SUMMARY_TITLE is the header of each kind's summary column.
const SUMMARY_TITLE = {
  'alert-rules': 'Routing', escalations: 'Steps', oncall: 'Rotation', services: 'Status', 'discovery-rules': 'Rule', maintenance: 'Window', 'tag-rules': 'Tags',
};

const TARGET_KINDS = ['incident', 'mute', 'check', 'channel', 'alert_rule', 'service', 'discovery_rule', 'tag_rule',
  'agent', 'decision', 'config', 'notice', 'maintenance', 'status_page',
  'escalation', 'oncall', 'maintenance_window', 'remediation', 'vulnerability'];
const REVISIONS = 20;
const ID = /^\d{1,18}$/;
const FLEET = '/settings?tab=fleet';
const CONFIG = '/settings?tab=config';

// FLEET_ACTIONS maps a fleet action to its API method, path suffix and flash.
const FLEET_ACTIONS = {
  revoke: ['POST', ['revoke'], 'revoked'],
  retire: ['DELETE', [], 'retired'],
  'reset-key': ['POST', ['reset-key'], 'key_reset'],
  upgrade: ['POST', ['upgrade'], 'upgrade_requested'],
};

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

// settingsKind is the kind edited from Settings for slug, or undefined.
// Checks and status pages have their own pages.
function settingsKind(slug) {
  return slug === 'checks' || slug === 'status-pages' ? undefined : kindBySlug(slug);
}

// usableName rejects names the API client's URL parser would collapse.
function usableName(name) {
  return name !== '' && name !== '.' && name !== '..';
}

function hidden(name, value) {
  return `<input type="hidden" name="${name}" value="${view.esc(value)}">`;
}

function ownerBadge(item) {
  const text = item.owner === 'ui' ? `UI · v${item.version}` : `git · ${item.file}`;
  return `<span class="badge designation">${view.esc(text)}</span>`;
}

// objectActions: Edit, Export and Delete for UI objects; git objects are
// read-only here. Edit and Delete show only to users who may change config
// (config.write; can is res.locals.can).
function objectActions(kind, item, csrf, can = () => true) {
  if (item.owner !== 'ui') return '<span class="help-text">managed in git</span>';
  const base = kind.editPath(item.name).replace(/\/edit$/, '');
  const exportLink = `<a class="button small" href="${view.esc(`${base}/export`)}">Export</a>`;
  if (!can('config.write')) return exportLink;
  return `<a class="button small" href="${view.esc(`${base}/edit`)}">Edit</a>`
    + ` ${exportLink}`
    + ` <form method="post" action="${view.esc(`${base}/delete`)}" class="inline-block"`
    + ` data-confirm="${view.esc(`Delete ${kind.singular} ${item.name}?`)}">${hidden('_csrf', csrf)}`
    + '<button type="submit" class="button small">Delete</button></form>';
}

// deliveryCell is a channel's last delivery: its outcome, the error and, in
// red, the failures of the last 24 hours.
function deliveryCell(h, nowMs) {
  if (!h || !h.last_status) return '<span class="help-text">never</span>';
  let out;
  if (h.last_status === 'sent') {
    out = '<span class="badge positive">sent</span>';
  } else if (h.last_status === 'failed') {
    out = `<span class="badge negative">failed</span>${h.last_error ? ` ${view.esc(h.last_error)}` : ''}`;
  } else if (h.last_status === 'pending' && h.last_error) {
    out = `<span class="badge actionable">retrying</span> ${view.esc(h.last_error)}`;
  } else {
    out = `<span class="badge designation">${view.esc(h.last_status)}</span>`;
  }
  out += ` <span class="help-text">${view.esc(view.ago(h.last_at, nowMs))}</span>`;
  if (Number(h.failed_24h) > 0) {
    out += `<div><strong class="uptight-failed">${view.esc(h.failed_24h)} failed in 24h</strong></div>`;
  }
  return out;
}

function nameCell(item) {
  return `<strong>${view.esc(item.name)}</strong>`;
}

function channelTable(kind, items, csrf, nowMs, can = () => true) {
  return {
    headers: [
      { title: 'Name', modifiers: { cellValueSafe: true } },
      { title: 'Owner', modifiers: { cellValueSafe: true } },
      { title: 'Type' },
      { title: 'Target' },
      { title: 'Last delivery', nowrap: false, modifiers: { cellValueSafe: true } },
      { title: 'Actions', modifiers: { cellValueSafe: true } },
    ],
    data: items.map((item, i) => [
      String(i),
      nameCell(item),
      ownerBadge(item),
      item.type || '',
      item.target || '',
      deliveryCell(item.health, nowMs),
      // Send test needs config.test.
      (can('config.test') ? `<button type="button" class="button small" data-fetch-partial="${view.esc(`/settings/channels/${encodeURIComponent(item.name)}/test`)}"`
        + ` data-target="channel-test-${i}">Send test</button> ` : '') + objectActions(kind, item, csrf, can)
        + `<div id="channel-test-${i}"></div>`,
    ]),
    settings: { currentUrl: kind.listPath, emptyMessage: 'No channels' },
  };
}

// windowCell is a maintenance window's state for the summary cell: active
// until its end, or its next start.
function windowCell(w) {
  if (!w) return '';
  if (w.active === true) return `<span class="badge actionable">Active until ${view.esc(view.fmtTime(w.current_end))}</span> `;
  if (w.next_start) return `<span class="help-text">Next: ${view.esc(view.fmtTime(w.next_start))}</span> `;
  return '';
}

function kindTable(kind, items, services, csrf, windows = new Map(), can = () => true) {
  const numbered = kind.slug === 'discovery-rules';
  const headers = [
    { title: 'Name', modifiers: { cellValueSafe: true } },
    { title: 'Owner', modifiers: { cellValueSafe: true } },
    { title: SUMMARY_TITLE[kind.slug] || 'Summary', nowrap: false, modifiers: { cellValueSafe: true } },
    { title: 'Actions', modifiers: { cellValueSafe: true } },
  ];
  if (numbered) headers.unshift({ title: '#' });
  return {
    headers,
    data: items.map((item, i) => {
      let summary = view.esc(item.summary || '');
      if (kind.slug === 'services' && services.has(item.name)) {
        summary = `${view.statusBadge(services.get(item.name))} ${summary}`;
      }
      if (kind.slug === 'maintenance') summary = windowCell(windows.get(item.name)) + summary;
      const row = [String(i), nameCell(item), ownerBadge(item), summary, objectActions(kind, item, csrf, can)];
      if (numbered) row.splice(1, 0, String(i + 1));
      return row;
    }),
    settings: { currentUrl: kind.listPath, emptyMessage: `No ${kind.label.toLowerCase()}` },
  };
}

async function kindTab(req, res, api, slug) {
  const kind = settingsKind(slug);
  const actor = res.locals.actor;
  const [list, svc, maint, chans] = await Promise.all([
    api.request('GET', apiPath('config', slug), { actor }),
    slug === 'services' ? api.request('GET', '/api/v1/services', { actor }) : null,
    slug === 'maintenance' ? api.request('GET', '/api/v1/maintenance', { actor }) : null,
    slug === 'maintenance' ? api.request('GET', '/api/v1/config/channels', { actor }) : null,
  ]);
  const items = ((list.data && list.data.items) || []).filter(item => item && typeof item.name === 'string');
  const services = new Map((svc && Array.isArray(svc.data) ? svc.data : []).map(s => [s.name, s.status]));
  const maintItems = ((maint && maint.data && maint.data.items) || []).filter(w => w && typeof w === 'object');
  // windows are the config windows by name, for windowCell; deployWindows
  // are the hub's ad-hoc (database) windows.
  const windows = new Map(maintItems
    .filter(w => typeof w.name === 'string' && w.source !== 'api' && w.source !== 'ui').map(w => [w.name, w]));
  const csrf = res.locals.csrfToken;
  const now = res.locals.now;
  const deployWindows = maintItems
    .filter(w => w.window && typeof w.window === 'object' && Number.isSafeInteger(w.window.id))
    .map(w => ({ ...w.window, state: windowState(w.window, now) }));
  const channelNames = ((chans && chans.data && chans.data.items) || [])
    .map(c => c && c.name).filter(n => typeof n === 'string').sort();
  return {
    partial: slug === 'channels' ? 'settings-channels' : 'settings-kind',
    kind,
    deployWindows,
    channelNames,
    durations: DURATIONS,
    tableOptions: () => (slug === 'channels'
      ? channelTable(kind, items, csrf, now, res.locals.can)
      : kindTable(kind, items, services, csrf, windows, res.locals.can)),
  };
}

function agentStatus(a) {
  if (a.revoked) return 'revoked';
  if (a.silent) return 'silent';
  return 'reporting';
}

const STATUS_ORDER = { silent: 0, revoked: 1, reporting: 2 };

// rolloutsOf is the agent-upgrades answer, or null from a central older
// than 0.8.0 (no such endpoint).
async function rolloutsOf(api, actor) {
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/agent-upgrades', { actor }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return null;
    throw err;
  }
  if (!data || typeof data !== 'object' || !Array.isArray(data.rings)) return null;
  return {
    central_version: typeof data.central_version === 'string' ? data.central_version : '',
    unmatched: Number.isSafeInteger(data.unmatched) ? data.unmatched : 0,
    rings: data.rings.filter(r => r && typeof r === 'object' && typeof r.name === 'string'),
  };
}

async function fleetTab(req, res, api) {
  const actor = res.locals.actor;
  const [{ data }, rollouts] = await Promise.all([
    api.request('GET', '/api/v1/agents', { actor }),
    rolloutsOf(api, actor),
  ]);
  const agents = (Array.isArray(data) ? data : [])
    .filter(a => a && typeof a.id === 'string')
    .map(a => ({ ...a, status: agentStatus(a) }))
    .sort((a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status]
      || String(a.display_host).localeCompare(String(b.display_host)));
  return { partial: 'settings-fleet', agents, rollouts, upgrades };
}

// SOURCE_TYPES are the data source types the page knows how to describe.
const SOURCE_TYPES = ['push', 'prometheus', 'influxdb'];

// sourcesTab lists the host data sources (config key sources). A central
// without the API (older than this page) answers 404: the tab says so.
async function sourcesTab(req, res, api) {
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/sources', { actor: res.locals.actor }));
  } catch (err) {
    if (err && err.status === 404) return { partial: 'settings-sources', sources: [], unsupported: true };
    throw err;
  }
  const sources = (data && Array.isArray(data.sources) ? data.sources : [])
    .filter(s => s && typeof s.name === 'string' && SOURCE_TYPES.includes(s.type));
  return { partial: 'settings-sources', sources, unsupported: false };
}

async function configTab(req, res, api) {
  const actor = res.locals.actor;
  const [status, revisions] = await Promise.all([
    api.request('GET', '/api/v1/config/status', { actor }),
    api.request('GET', '/api/v1/config/revisions', { actor, query: { limit: REVISIONS } }),
  ]);
  const st = status.data || {};
  const lr = st.last_reload || {};
  let outcome = 'rejected';
  if (lr.unchanged) outcome = 'unchanged';
  else if (lr.applied) outcome = 'applied';
  return {
    partial: 'settings-config',
    st,
    lr,
    outcome,
    revisions: (revisions.data && revisions.data.items) || [],
  };
}

function auditTable(items, req) {
  return {
    headers: [
      { title: 'When' },
      { title: 'Who' },
      { title: 'Action' },
      { title: 'Target', modifiers: { cellValueSafe: true } },
      { title: 'Detail', nowrap: false, modifiers: { cellValueSafe: true } },
    ],
    data: items.map((e, i) => [
      String(i),
      view.fmtTime(e.at),
      e.actor,
      e.action,
      `<span class="badge designation">${view.esc(e.target_kind)}</span> ${view.esc(e.target)}`,
      `<code>${view.esc(JSON.stringify(e.detail === undefined ? {} : e.detail))}</code>`,
    ]),
    settings: { currentUrl: view.selfURL(req), emptyMessage: 'No audit entries' },
  };
}

async function auditTab(req, res, api) {
  const kind = first(req.query.target_kind);
  const target = first(req.query.target) || '';
  const before = first(req.query.before_id);
  const filters = { target_kind: TARGET_KINDS.includes(kind) ? kind : '', target };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/audit', {
      actor: res.locals.actor,
      query: { ...filters, before_id: before && ID.test(before) ? before : undefined },
    }));
  } catch (err) {
    // Central's edition does not show the audit log (403 with needs); the
    // entries are still recorded. A refused permission (needs_permission)
    // goes on to the needs-permission page.
    if (err instanceof ApiError && err.needsLicence) {
      const needs = err.message.charAt(0).toUpperCase() + err.message.slice(1);
      return { partial: 'settings-audit', needs, filters, targetKinds: TARGET_KINDS, older: '', tableOptions: null };
    }
    throw err;
  }
  const items = (data && data.items) || [];
  const next = data && data.next_cursor;
  let older = '';
  if (next) {
    const base = view.selfURL(req, ['before_id']);
    older = `${base}${base.includes('?') ? '&' : '?'}${view.qs({ before_id: next })}`;
  }
  return {
    partial: 'settings-audit',
    filters,
    targetKinds: TARGET_KINDS,
    older,
    tableOptions: () => auditTable(items, req),
  };
}

// page renders Settings with tab (?tab=, or the one given) open. load, when
// given, replaces the tab's own loader (a user's page, a token just
// created).
async function page(req, res, api, tabOverride, load) {
  // The tabs depend on the user's permissions: ask /me before choosing.
  await res.loadMe();
  const tabs = visibleTabs(res);
  const asked = tabOverride || first(req.query.tab);
  const tab = tabs.some(([key]) => key === asked) ? asked : 'alerting';
  let loading;
  if (load) loading = load();
  else if (tab === 'alerting') loading = alertingTab(req, res, api, { deliveryCell });
  else if (tab === 'fleet') loading = fleetTab(req, res, api);
  else if (tab === 'sources') loading = sourcesTab(req, res, api);
  else if (tab === 'config') loading = configTab(req, res, api);
  else if (tab === 'audit') loading = auditTab(req, res, api);
  else if (tab === 'users') loading = users.usersTab(req, res, api);
  else if (tab === 'tokens') loading = tokens.tokensTab(req, res, api);
  else loading = kindTab(req, res, api, tab);
  // The Users tab's pending badge, for admins of a central that has users.
  const badge = res.locals.me && res.locals.can('user.manage') && !(tab === 'users' && !load);
  const [notices, locals, counted] = await Promise.all([
    api.request('GET', '/api/v1/config/notices', { actor: res.locals.actor }),
    loading,
    badge ? users.pendingCount(res, api) : null,
  ]);
  const pending = counted === null ? (locals.pending || 0) : counted;
  res.render('settings', {
    view,
    active: 'settings',
    title: 'Settings',
    tab,
    tabs: tabs.map(([key, text]) => ({
      key,
      text: key === 'users' && pending > 0 ? `${text} (${pending} pending)` : text,
      href: `/settings?tab=${key}`,
    })),
    notices: (notices.data && notices.data.items) || [],
    returnTo: view.selfURL(req),
    ...locals,
  });
}

async function channelTest(req, res, api, name) {
  try {
    const { data } = await api.request('POST', apiPath('config', 'channels', name, 'test'), { actor: res.locals.actor });
    const ok = !!(data && data.ok === true);
    return res.render('partials/channel-test', { ok, error: ok ? '' : String((data && data.error) || 'send failed') });
  } catch (err) {
    // The answer goes into the page's result div, never a full error page.
    if (err instanceof ApiError) {
      return res.status(err.status).render('partials/channel-test', { ok: false, error: err.message });
    }
    throw err;
  }
}

async function remove(req, res, api, kind, name) {
  try {
    await api.request('DELETE', apiPath('config', kind.slug, name), { actor: res.locals.actor, expect: [204] });
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    const data = err.data || {};
    if (err.status === 422) return res.redirect(303, flashURL(kind.listPath, 'error', rejection(data)));
    if ([404, 409, 500].includes(err.status)) return res.redirect(303, flashURL(kind.listPath, 'error', data.error));
    throw err;
  }
  return res.redirect(303, flashURL(kind.listPath, 'deleted', name));
}

async function exportYAML(req, res, api, kind, name) {
  let text;
  try {
    ({ text } = await api.request('GET', apiPath('config', kind.slug, name, 'export'), {
      actor: res.locals.actor, accept: 'text/yaml',
    }));
  } catch (err) {
    // Only UI objects export; git owns this one now.
    if (err instanceof ApiError && err.status === 409) return res.redirect(303, flashURL(kind.listPath, 'error', err.message));
    throw err;
  }
  // Anything outside a safe set is replaced, so the name can never break
  // out of the header's quotes.
  const file = name.replace(/[^A-Za-z0-9._-]/g, '_');
  res.set('Content-Type', 'text/yaml; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="${file}.yaml"`);
  res.send(text);
}

async function editForm(req, res, api, kind, name) {
  const { data } = await api.request('GET', apiPath('config', kind.slug, name), { actor: res.locals.actor });
  if (!data || data.owner !== 'ui') return res.redirect(303, flashURL(kind.listPath, 'git_managed', data && data.file));
  return renderEditor(res, { kind, mode: 'edit', name, spec: data.spec, version: data.version });
}

function newForm(req, res, kind) {
  const type = first(req.query.type);
  const types = Object.keys(kind.templates);
  const spec = kind.templates[types.includes(type) ? type : types[0]];
  return renderEditor(res, { kind, mode: 'create', spec, version: '' });
}

function register(app, { api }) {
  app.get('/settings', (req, res) => page(req, res, api));

  const renderPage = (req, res, tab, load) => page(req, res, api, tab, load);
  users.register(app, { api, renderPage });
  tokens.register(app, { api, renderPage });

  app.post('/settings/channels/:name/test', (req, res, next) => {
    if (!usableName(req.params.name)) return next();
    return channelTest(req, res, api, req.params.name);
  });

  app.post('/settings/fleet/:id/:action', async (req, res, next) => {
    const { id, action } = req.params;
    if (!Object.prototype.hasOwnProperty.call(FLEET_ACTIONS, action) || !usableName(id)) return next();
    const [method, suffix, code] = FLEET_ACTIONS[action];
    let answer;
    try {
      answer = await api.request(method, apiPath('agents', id, ...suffix), { actor: res.locals.actor, expect: [204, 200] });
    } catch (err) {
      if (err instanceof ApiError && [404, 409].includes(err.status)) return res.redirect(303, flashURL(FLEET, 'error', err.message));
      throw err;
    }
    let subject = id;
    const data = answer.status === 200 && answer.data && typeof answer.data === 'object' ? answer.data : null;
    if (action === 'upgrade' && data && typeof data.version === 'string') {
      subject = `${id} → ${data.version}`;
      if (typeof data.note === 'string' && data.note) subject += ` (${data.note})`;
    }
    return res.redirect(303, flashURL(FLEET, code, subject));
  });

  app.post('/settings/config/reload', async (req, res) => {
    // The API always forces a reload, so it never answers unchanged.
    const { data } = await api.request('POST', '/api/v1/config/reload', { actor: res.locals.actor });
    if (data && data.applied === true) return res.redirect(303, flashURL(CONFIG, 'reloaded', String(data.revision || '').slice(0, 7)));
    const problems = data && Array.isArray(data.problems) ? data.problems : [];
    return res.redirect(303, flashURL(CONFIG, 'reload_rejected', problems[0]));
  });

  app.post('/settings/notices/:id/dismiss', async (req, res, next) => {
    if (!ID.test(req.params.id)) return next();
    const raw = field(req.body, 'return_to');
    const back = safeReturn(raw === '' ? CONFIG : raw);
    try {
      await api.request('POST', apiPath('config', 'notices', req.params.id, 'dismiss'), {
        actor: res.locals.actor, expect: [204],
      });
    } catch (err) {
      if (err instanceof ApiError && [400, 404].includes(err.status)) {
        return res.redirect(303, flashURL(back, 'error', 'notice already dismissed'));
      }
      throw err;
    }
    return res.redirect(303, flashURL(back, 'dismissed'));
  });

  app.get('/settings/:kind/new', (req, res, next) => {
    const kind = settingsKind(req.params.kind);
    return kind ? newForm(req, res, kind) : next();
  });
  app.post('/settings/:kind/new', (req, res, next) => {
    const kind = settingsKind(req.params.kind);
    return kind ? handleEditorPost(req, res, { api, kind }) : next();
  });

  // kindRoute runs fn for a known kind and a usable name, else falls through
  // to the 404.
  const kindRoute = fn => (req, res, next) => {
    const kind = settingsKind(req.params.kind);
    if (!kind || !usableName(req.params.name)) return next();
    return fn(req, res, kind, req.params.name);
  };
  app.get('/settings/:kind/:name/edit', kindRoute((req, res, kind, name) => editForm(req, res, api, kind, name)));
  app.post('/settings/:kind/:name/edit', kindRoute((req, res, kind, name) => handleEditorPost(req, res, { api, kind, name })));
  app.post('/settings/:kind/:name/delete', kindRoute((req, res, kind, name) => remove(req, res, api, kind, name)));
  app.get('/settings/:kind/:name/export', kindRoute((req, res, kind, name) => exportYAML(req, res, api, kind, name)));
}

module.exports = { register, newForm, editForm, remove, exportYAML, objectActions, ownerBadge, usableName };
