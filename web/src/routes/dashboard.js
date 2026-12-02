'use strict';

const view = require('../view');
const { rowSuffix } = require('../forecast');
const hidden = require('../hiddengroups');
const { safeReturn } = require('../flash');
const { loadOncallNow } = require('../oncallnow');
const { typeSummary } = require('../typesummary');
const { typeChips } = require('../typechips');

// TABS are the dashboard tabs, each the API view of the same name.
const TABS = ['server', 'service', 'type', 'all'];
// SORTS: problems, name, type and change order groups and rows; issues,
// critical, warning and hosts order groups by their counts.
const SORTS = ['problems', 'name', 'type', 'change', 'issues', 'critical', 'warning', 'hosts'];
const TAG = /^[^:]+:.+$/;

function list(v) {
  return (v === undefined ? [] : [].concat(v)).filter(s => typeof s === 'string');
}

function first(v) {
  return list(v)[0];
}

// filters reads the dashboard query: tab (server|service|type|all, else server),
// sort, type, status, tag (k:v, repeatable; others dropped), q, page and
// expand.
function filters(query) {
  const tab = first(query.tab);
  const sort = first(query.sort);
  return {
    tab: TABS.includes(tab) ? tab : 'server',
    sort: SORTS.includes(sort) ? sort : undefined,
    type: first(query.type),
    status: first(query.status),
    tag: list(query.tag).filter(t => TAG.test(t)),
    q: first(query.q),
    page: first(query.page),
    expand: list(query.expand),
  };
}

// fromText is the dashboard hint of a run_from check: where it runs.
function fromText(locs) {
  const names = Array.isArray(locs) ? locs : [];
  if (names.length === 0) return 'from no location';
  if (names.length === 1) return `from ${names[0]}`;
  return `from ${names.length} locations`;
}

// runFromHint is the escaped hint HTML for row r, '' for a check without
// run_from. The check stays in its own group (outside checks have no
// agent_id), not under a probing agent's server.
function runFromHint(r) {
  if (!r.run_from || typeof r.run_from !== 'object') return '';
  return ` <span class="help-text" data-run-from>${view.esc(fromText(r.run_from.locations))}</span>`;
}

function isGroup(rowObject) {
  return String(rowObject.__ID__).startsWith('g:');
}

// table returns fresh table options (src/ui.js) for the dashboard view. can
// is res.locals.can: the groups' Mute triggers need mute.write.
function table(req, dash, nowMs, csrf, can = () => true) {
  const canMute = can('mute.write');
  // By service and By issue type mix servers in a group: say where each
  // check runs.
  const where = dash.view === 'service' || dash.view === 'type';
  const headers = [
    { title: 'Status', modifiers: { cellValueSafe: true, cellAttributes: (cell, r) => (isGroup(r) ? { colspan: headers.length } : {}) } },
    { title: 'Check', modifiers: { cellValueSafe: true } },
    { title: 'Type' },
    ...(where ? [{ title: 'Where' }] : []),
    { title: 'Detail', nowrap: false },
    { title: 'Last change' },
    { title: 'Last 24h', modifiers: { cellValueSafe: true } },
  ];
  // Every column but Status is hidden on a group row, whose Status cell
  // spans the table.
  for (const h of headers.slice(1)) {
    h.modifiers = { ...h.modifiers, cellClasses: (cell, r) => (isGroup(r) ? 'hide' : '') };
  }

  const data = dash.groups.map(g => {
    const head = [`g:${g.key}`, view.groupHeader(g, req, nowMs, csrf, canMute), ...Array(headers.length - 1).fill('')];
    const rows = g.rows.map(r => [
      String(r.id),
      view.statusBadge(view.statusLabel(r.status_label, r.type, r.status)) + view.stateBadges(r),
      `<a href="${view.esc(view.checkHref(r.name))}">${view.esc(r.name)}</a>${runFromHint(r)}`,
      r.type,
      ...(where ? [r.host || 'central'] : []),
      `${r.message || ''}${rowSuffix(r.disk_forecast)}`,
      view.ago(r.since, nowMs),
      view.historyBar(r.history_24h),
    ]);
    return [head, ...rows];
  });

  const total = dash.view === 'all' ? (dash.groups[0]?.rows_total ?? 0) : dash.total_groups;
  return {
    headers,
    data,
    rows: { grouped: true, modifiers: { classes: r => (isGroup(r) ? 'group-header' : '') } },
    settings: {
      currentUrl: view.selfURL(req),
      emptyMessage: 'No checks match',
      results: { total, perPage: dash.per_page, text: `${dash.matched_checks} of ${dash.total_checks} checks` },
    },
  };
}

// deliveryBanner is the alert for failed or retrying deliveries in the
// summary, { level, html } with RAW html, or null when there are none.
// Failures are danger; deliveries that are only retrying are a warning.
function deliveryBanner(summary) {
  if (!summary) return null;
  const failed = Number(summary.failed_deliveries) || 0;
  const retrying = Number(summary.retrying_deliveries) || 0;
  if (failed + retrying <= 0) return null;
  const n = (count, one, many) => `${count} notification ${count === 1 ? one : many}`;
  let text;
  if (failed > 0) {
    text = `${n(failed, 'delivery', 'deliveries')} failed in the last 24 hours`
      + `${retrying > 0 ? ` (${retrying} retrying now)` : ''}.`;
  } else {
    text = `${n(retrying, 'delivery is', 'deliveries are')} retrying.`;
  }
  const channels = Array.isArray(summary.delivery_channels)
    ? summary.delivery_channels.filter(c => typeof c === 'string') : [];
  if (channels.length) text += ` Channels: ${channels.join(', ')}.`;
  return {
    level: failed > 0 ? 'danger' : 'warning',
    html: `${view.esc(text)} <a href="/settings?tab=channels">Check channels</a>`,
  };
}

function systemdBanner(waiting) {
  if (!waiting || !(waiting.count > 0)) return null;
  const sample = Array.isArray(waiting.sample) ? waiting.sample : [];
  return view.esc(`${waiting.count} systemd units waiting for approval: ${sample.join(', ')}.`)
    + ' <a href="/discovered">Review</a>';
}

function tabHref(f, tab) {
  return `/?${view.qs({ tab, sort: f.sort, type: f.type, status: f.status, tag: f.tag, q: f.q })}`;
}

// chipHref is the current tab with its filters and the type filter type
// (none when undefined), back on the first page.
function chipHref(f, type) {
  return `/?${view.qs({ tab: f.tab, sort: f.sort, type, status: f.status, tag: f.tag, q: f.q })}`;
}

function register(app, { api, config }) {
  // The hidden-groups cookie is Secure when people use https (central's
  // transport), as the sign-in cookies are.
  const secure = !!config && config.transport === 'https';

  app.get('/', async (req, res) => {
    const f = filters(req.query);
    // Groups the viewer hid stay collapsed, even with problems, on every
    // request including the polled partial.
    const collapse = hidden.read(req);
    const partial = req.query.partial === '1';
    // The polled partial has no On call now line, so it skips the fetch.
    const [{ data: dash }, oncall] = await Promise.all([
      api.request('GET', '/api/v1/dashboard', {
        actor: res.locals.actor,
        query: { view: f.tab, sort: f.sort, type: f.type, status: f.status, tag: f.tag, q: f.q, page: f.page, expand: f.expand, collapse },
      }),
      partial ? null : loadOncallNow(api, res.locals.actor),
    ]);
    const locals = {
      active: 'dashboard',
      title: 'Dashboard',
      filters: f,
      dash,
      oncall,
      tableOptions: () => table(req, dash, res.locals.now, res.locals.csrfToken, res.locals.can),
      // The By issue type tab shows the per-type summary above its groups;
      // it is in the live partial, so the poll refreshes it too.
      typeSummary: f.tab === 'type' ? typeSummary(dash.type_counts, f) : null,
      // The problems by type chips on every tab, from every check: a chip
      // sets (or, when active, clears) the type filter and keeps the rest.
      typeChips: typeChips(dash.by_type, f.type, t => chipHref(f, t)),
      deliveryBanner: deliveryBanner(res.locals.summary),
      systemdBanner: systemdBanner(dash.waiting_systemd),
      tabs: [['server', 'By server'], ['service', 'By service'], ['type', 'By issue type'], ['all', 'All checks']]
        .map(([key, text]) => ({ key, text, href: tabHref(f, key) })),
      returnTo: view.selfURL(req),
    };
    res.render(partial ? 'partials/dashboard-live' : 'dashboard', locals);
  });

  // Hide checks / Show checks: add the group key to, or remove it from, the
  // hidden groups cookie, then go back to the page (CSRF-checked POSTs).
  for (const [action, on] of [['hide', true], ['show', false]]) {
    app.post(`/dashboard/groups/:key/${action}`, (req, res, next) => {
      const key = req.params.key;
      if (!hidden.validKey(key)) return next();
      const back = safeReturn(typeof req.body?.return_to === 'string' ? req.body.return_to : '/');
      const keys = hidden.read(req).filter(k => k !== key);
      hidden.write(res, on ? [...keys, key] : keys, secure);
      return res.redirect(303, back);
    });
  }
}

module.exports = { register };
