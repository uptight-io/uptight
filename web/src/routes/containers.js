'use strict';

// Inventory → Containers: every container item the agents discovered (one
// compose service with its replicas grouped, or one standalone container),
// from GET /api/v1/inventory/containers, with its state, health, replicas,
// image, restarts and whether a check watches it. Two chip strips (state and
// health, with counts) filter; the form filters by host prefix, text,
// compose project, image and verdict, and ?server= (the server page's link)
// keeps one server exactly; the rows group by server or by compose project.
// The Watch and Ignore buttons make a per-server discovery decision through
// POST /api/v1/discovery/decisions, the route the Discovered page uses, and
// come back here; a row an agent check of the config watches has none (a
// decision does not change it). Servers whose agent is too old to watch
// containers are listed above the table (needs_agent).
//
// The tab shows only when central advertises the containers capability
// (src/inventorytabs.js); an older central answers this page's API with 404
// and the page says so.
//
// Everything central sends is text to escape: names, labels, images and
// messages come from containers on the agents' hosts. Every helper here
// that returns markup escapes what it prints.

const { ApiError } = require('../api');
const { flashURL } = require('../flash');
const view = require('../view');
const { serverHref } = require('./servers');

const PATH = '/inventory/containers';
// SORTS are the API's sorts; the first is its default (problems first).
const SORTS = ['status', 'host', 'name', 'image', 'restarts'];
const SORT_TEXT = { status: 'Status', host: 'Server', name: 'Name', image: 'Image', restarts: 'Restarts' };
// GROUPS are the Group by choices; the first is the default.
const GROUPS = ['server', 'project'];
const GROUP_TEXT = { server: 'Server', project: 'Project' };
const VERDICTS = ['watch', 'waiting', 'ignore'];
// CHECK_SOURCES are where a row's watching check comes from.
const CHECK_SOURCES = ['discovered', 'agent_check'];
const VERDICT_TEXT = { watch: 'Watched', waiting: 'Waiting for approval', ignore: 'Ignored' };
const ACTIONS = ['watch', 'ignore'];
// NO_HEALTH is the health of the containers without a health check (an
// older shape's "" reads as it too); UNKNOWN_HEALTH that of a row with no
// latest result (not watched, or no result since central started).
const NO_HEALTH = 'none';
const UNKNOWN_HEALTH = 'unknown';
// STATES and HEALTHS order the chip strips; a value central adds later
// follows them.
const STATES = ['running', 'stopped', 'removed'];
const HEALTHS = ['healthy', 'unhealthy', 'starting', NO_HEALTH, UNKNOWN_HEALTH];
const STATE_LABEL = { running: 'Running', stopped: 'Stopped', removed: 'Removed' };
const STATE_CLASS = { running: 'positive', stopped: 'negative', removed: 'negative' };
const HEALTH_LABEL = {
  healthy: 'Healthy', unhealthy: 'Unhealthy', starting: 'Starting', [NO_HEALTH]: 'No health check', [UNKNOWN_HEALTH]: 'Unknown',
};
const HEALTH_CLASS = { healthy: 'positive', unhealthy: 'negative', starting: 'actionable' };
const PAGE = /^\d{1,7}$/;
// AGENT_ID is an agent id as central issues them (32 hex digits).
const AGENT_ID = /^[0-9a-f]{32}$/;
// MAX_FILTER bounds each text filter, as central does; MAX_IDENTITY an
// identity a decision form may name (agentproto.MaxContainerField).
const MAX_FILTER = 256;
const MAX_IDENTITY = 256;
// FACET is a state or health value central may send: a lower-case word.
const FACET = /^[a-z][a-z0-9-]{0,31}$/;
const OLD_CENTRAL = 'This central does not provide the container inventory yet. Upgrade central to see it here.';

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

function count(v) {
  return Number.isSafeInteger(v) && v >= 0 ? v : null;
}

// own is map[k] when k is map's own key, else undefined (never a property
// of Object.prototype, whatever central sends).
function own(map, k) {
  return typeof k === 'string' && Object.hasOwn(map, k) ? map[k] : undefined;
}

function oneOf(v, allowed) {
  return allowed.includes(v) ? v : '';
}

function text(v) {
  const s = (str(v) || '').trim();
  return s.length <= MAX_FILTER ? s : '';
}

function facet(v) {
  const s = text(v).toLowerCase();
  return FACET.test(s) ? s : '';
}

// readFilters is the page's filters from a query object (req.query, or a
// decision form's back parameters): unknown or oversized values are dropped,
// so a filter only ever holds a value this page can print and send.
function readFilters(q) {
  const get = name => first(q[name]);
  const rawPage = get('page');
  const server = str(get('server'));
  return {
    server: AGENT_ID.test(server) ? server : '',
    host: text(get('host')),
    q: text(get('q')),
    project: text(get('project')),
    image: text(get('image')),
    state: facet(get('state')),
    health: facet(get('health')),
    verdict: oneOf(get('verdict'), VERDICTS),
    sort: oneOf(get('sort'), SORTS) || SORTS[0],
    group: oneOf(get('group'), GROUPS) || GROUPS[0],
    page: rawPage && PAGE.test(rawPage) && Number(rawPage) > 0 ? Number(rawPage) : 1,
  };
}

// queryOf is filters as this page's query string parameters: defaults and
// empty values dropped, the page only when past the first.
function queryOf(f) {
  return {
    server: f.server, host: f.host, q: f.q, project: f.project, image: f.image, state: f.state, health: f.health, verdict: f.verdict,
    sort: f.sort === SORTS[0] ? '' : f.sort,
    group: f.group === GROUPS[0] ? '' : f.group,
    page: f.page > 1 ? String(f.page) : '',
  };
}

// pageHref is this page with filters f.
function pageHref(f) {
  const q = view.qs(queryOf(f));
  return q ? `${PATH}?${q}` : PATH;
}

// facetList reads a facet central sent as {value: count} (every value, in
// key order) or as [{<key>, count}]; "" (or null) becomes empty, which the
// health strip shows as NO_HEALTH. It keeps entries with a well-formed value
// and a count, the values of order first in that order.
function facetList(v, key, order = []) {
  let entries = [];
  if (Array.isArray(v)) {
    entries = v.filter(e => e && typeof e === 'object').map(e => [e[key] ?? e.value ?? '', e.count]);
  } else if (v && typeof v === 'object') {
    entries = Object.entries(v);
  }
  const seen = new Set();
  const out = [];
  for (const [value, n] of entries) {
    if (typeof value !== 'string' || count(n) === null) continue;
    const name = value === '' ? '' : value.toLowerCase();
    if ((name !== '' && !FACET.test(name)) || seen.has(name)) continue;
    seen.add(name);
    out.push({ value: name, count: n });
  }
  const rank = e => {
    const i = order.indexOf(e.value === '' && order.includes(NO_HEALTH) ? NO_HEALTH : e.value);
    return i < 0 ? order.length : i;
  };
  return out.map((e, i) => [e, i]).sort(([a, i], [b, j]) => rank(a) - rank(b) || i - j).map(([e]) => e);
}

function stateLabel(s) {
  return own(STATE_LABEL, s) || s;
}

function healthLabel(h) {
  return own(HEALTH_LABEL, h || NO_HEALTH) || h;
}

// chips is one chip strip (key 'state' or 'health'): All first, then each
// value with a row, in STATES or HEALTHS order. The active chip is marked;
// choosing it again clears its filter. Every other filter is kept and the
// page goes back to the first.
function chips(list, key, filters, label) {
  const active = filters[key];
  const total = list.reduce((n, e) => n + e.count, 0);
  const base = { ...filters, page: 1 };
  const out = [{ text: 'All', count: total, href: pageHref({ ...base, [key]: '' }), active: active === '' }];
  for (const e of list) {
    const value = key === 'health' && e.value === '' ? NO_HEALTH : e.value;
    const on = active === value;
    // Central sends every value, most with no row: show a value only when
    // a row has it or it is the active filter.
    if (e.count === 0 && !on) continue;
    out.push({ text: label(value), count: e.count, active: on, href: pageHref({ ...base, [key]: on ? '' : value }) });
  }
  return out;
}

// whyText says what decided a row's verdict: central's note ("restart
// policy always or unless-stopped"), else its reason (decision, rule, kept;
// default without a note says nothing).
function whyText(r) {
  const note = str(r.note);
  if (note) return note;
  switch (r.reason) {
    case 'decision': return 'decision';
    case 'rule': return str(r.rule) ? `rule ${r.rule}` : 'discovery rule';
    case 'kept': return 'watched before';
    default: return '';
  }
}

// cleanRow keeps a row central sent when it names a server and an identity,
// with every field it uses typed.
function cleanRow(r) {
  if (!r || typeof r !== 'object' || !str(r.server_id) || !str(r.identity)) return null;
  return {
    server_id: r.server_id,
    host: str(r.host) || r.server_id,
    identity: r.identity,
    project: str(r.project),
    service: str(r.service),
    image: str(r.image),
    state: str(r.state),
    health: str(r.health),
    running: count(r.running),
    total: count(r.total),
    restarts: count(r.restarts),
    status: str(r.status),
    status_label: str(r.status_label),
    message: str(r.message),
    verdict: oneOf(r.verdict, VERDICTS) || 'waiting',
    reason: whyText(r),
    watched: r.watched === true,
    check: str(r.check),
    check_source: oneOf(r.check_source, CHECK_SOURCES),
  };
}

// cleanNeedsAgent keeps the needs_agent entries central sent that name a
// server: {server_id, host, version, needs}.
function cleanNeedsAgent(list) {
  return (Array.isArray(list) ? list : [])
    .filter(n => n && typeof n === 'object' && str(n.server_id))
    .map(n => ({ server_id: n.server_id, host: str(n.host) || n.server_id, version: str(n.version), needs: str(n.needs) }));
}

// needsAgentText is the markup of the servers whose agent is too old to
// watch containers, each linked to its server page.
function needsAgentText(list) {
  return list.map(n => {
    const ver = [n.version && `agent ${n.version}`, n.needs && `needs ${n.needs} or later`].filter(Boolean).join(', ');
    return `<a href="${view.esc(serverHref(n.server_id))}">${view.esc(n.host)}</a>${ver ? ` <span class="help-text">(${view.esc(ver)})</span>` : ''}`;
  }).join(', ');
}

function cleanRows(list) {
  return (Array.isArray(list) ? list : []).map(cleanRow).filter(Boolean);
}

// groups splits rows by server or by compose project, each group in the
// order its first row came (so central's sort orders the groups too).
function groups(rows, by) {
  const map = new Map();
  for (const r of rows) {
    const key = by === 'project' ? r.project : r.server_id;
    if (!map.has(key)) {
      map.set(key, {
        key,
        title: by === 'project' ? r.project : r.host,
        href: by === 'project' ? '' : serverHref(r.server_id),
        rows: [],
      });
    }
    map.get(key).rows.push(r);
  }
  return [...map.values()];
}

// groupTitle is a group's header markup.
function groupTitle(g, by, filters) {
  if (by === 'project') {
    if (!g.key) return '<strong>No compose project</strong> <span class="help-text">standalone containers</span>';
    const only = pageHref({ ...filters, project: g.key, page: 1 });
    return `<strong>${view.esc(g.title)}</strong> <a class="help-text" href="${view.esc(only)}">only this project</a>`;
  }
  return `<a href="${view.esc(g.href)}"><strong>${view.esc(g.title)}</strong></a>`;
}

// statusCell is a row's status: its check's status with the check's
// message, or, for a row no check watches, why not.
function statusCell(r) {
  if (!r.watched) {
    const badge = r.verdict === 'ignore' ? '<span class="badge designation">Ignored</span>' : '<span class="badge actionable">Waiting</span>';
    return badge;
  }
  const label = view.statusLabel(r.status_label, 'container', r.status) || 'unknown';
  return view.statusBadge(label);
}

// nameCell is the identity, its compose project and service, the check's
// message and a link to the check.
function nameCell(r, by) {
  const out = [`<strong>${view.esc(r.identity)}</strong>`];
  const where = [];
  if (by === 'project' || !r.project) where.push(r.host);
  if (r.project && by !== 'project') where.push(`project ${r.project}`);
  if (r.service && r.project && `${r.project}/${r.service}` !== r.identity) where.push(`service ${r.service}`);
  if (where.length) out.push(`<div class="help-text">${view.esc(where.join(' · '))}</div>`);
  if (r.message) out.push(`<div class="help-text word-break">${view.esc(r.message)}</div>`);
  if (r.check) out.push(`<div class="help-text"><a href="${view.esc(view.checkHref(r.check))}">${view.esc(r.check)}</a></div>`);
  return out.join('');
}

function stateCell(r) {
  if (!r.state) return '<span class="help-text">–</span>';
  return `<span class="badge ${own(STATE_CLASS, r.state) || 'designation'}">${view.esc(stateLabel(r.state))}</span>`;
}

function replicasCell(r) {
  if (r.running === null || r.total === null) return '<span class="help-text">–</span>';
  return `${view.esc(r.running)}/${view.esc(r.total)}`;
}

function healthCell(r) {
  if (!r.health || r.health === NO_HEALTH) return '<span class="help-text">None</span>';
  if (r.health === UNKNOWN_HEALTH) return '<span class="help-text">–</span>';
  return `<span class="badge ${own(HEALTH_CLASS, r.health) || 'designation'}">${view.esc(healthLabel(r.health))}</span>`;
}

function imageCell(r) {
  return r.image ? `<code class="word-break">${view.esc(r.image)}</code>` : '<span class="help-text">–</span>';
}

function restartsCell(r) {
  return r.restarts === null ? '<span class="help-text">–</span>' : view.esc(r.restarts);
}

// watchedCell says whether a check watches the row and why: an agent check
// of the config says so, whatever the item's own verdict.
function watchedCell(r) {
  if (r.watched && r.check_source === 'agent_check') {
    return 'Yes<div class="help-text">by an agent check in the config (agent_checks)</div>';
  }
  const why = r.reason ? `<div class="help-text">${view.esc(r.reason)}</div>` : '';
  if (r.watched) return `Yes${why}`;
  const no = r.verdict === 'ignore' ? 'No: ignored' : 'No: waiting for approval';
  return `<span class="help-text">${no}</span>${why}`;
}

function hidden(name, value) {
  return `<input type="hidden" name="${view.esc(name)}" value="${view.esc(value)}">`;
}

// decideForm is one Watch or Ignore button: a per-server decision for the
// row's identity. back carries the page's filters, so the redirect comes
// back to the same view.
function decideForm(csrf, r, action, back, confirm) {
  const label = action === 'watch' ? 'Watch' : 'Ignore';
  const title = action === 'watch' ? `Watch ${r.identity} on ${r.host}` : `Ignore ${r.identity} on ${r.host}`;
  return `<form method="post" action="${PATH}/decide" class="inline-block margin-right"`
    + `${confirm ? ` data-confirm="${view.esc(confirm)}"` : ''}>`
    + hidden('_csrf', csrf) + hidden('agent_id', r.server_id) + hidden('identity', r.identity) + hidden('action', action)
    + hidden('back', back)
    + `<button type="submit" class="button small" title="${view.esc(title)}">${label}</button></form>`;
}

// actionsCell are the row's Watch and Ignore buttons: Watch unless it is
// watched, Ignore unless it is ignored. Ignoring a watched container asks
// first, as it removes the check. A row an agent check of the config
// watches has none: a decision would not change it. Neither has any row for
// a user who may not decide (can is res.locals.can).
function actionsCell(csrf, r, back, can = () => true) {
  if (!AGENT_ID.test(r.server_id) || r.identity.length > MAX_IDENTITY) return '';
  if (!can('discovery.decide')) return '';
  if (r.watched && r.check_source === 'agent_check') return '<span class="help-text">Set in the config</span>';
  const out = [];
  if (!r.watched) out.push(decideForm(csrf, r, 'watch', back, ''));
  if (r.verdict !== 'ignore' || r.watched) {
    const confirm = r.watched
      ? `Stop monitoring ${r.identity} on ${r.host}? Its check is removed and any open incident resolves (a resolve notification is sent). Discovered > Ignored can watch it again.`
      : '';
    out.push(decideForm(csrf, r, 'ignore', back, confirm));
  }
  return out.join('');
}

// groupHref is the page grouped by.
function groupHref(filters, by) {
  return pageHref({ ...filters, group: by, page: 1 });
}

// sortHeader is a <th> whose title sorts by sort (back on the first page);
// the active one is marked.
function sortHeader(filters, sort) {
  const active = filters.sort === sort;
  const href = pageHref({ ...filters, sort, page: 1 });
  return `<th scope="col" class="nowrap"${active ? ' aria-sort="ascending"' : ''}>`
    + `<a href="${view.esc(href)}"${active ? ' class="active"' : ''}>${view.esc(SORT_TEXT[sort])}${active ? ' ▾' : ''}</a></th>`;
}

// apiQuery is the GET /api/v1/inventory/containers query of filters.
function apiQuery(f) {
  return {
    server: f.server || undefined, host: f.host || undefined, q: f.q || undefined, project: f.project || undefined, image: f.image || undefined,
    state: f.state || undefined, health: f.health || undefined, verdict: f.verdict || undefined,
    sort: f.sort, page: f.page,
  };
}

async function page(req, res, api) {
  const filters = readFilters(req.query);
  const back = view.qs(queryOf(filters));
  const csrf = res.locals.csrfToken;
  const locals = {
    view, active: 'servers', title: 'Containers · Inventory', filters, note: '', rows: [], groups: [], total: 0, matched: 0,
    stateChips: [], healthChips: [], pager: '', clearHref: PATH,
    verdicts: VERDICTS, verdictText: VERDICT_TEXT, groupChoices: GROUPS, groupText: GROUP_TEXT,
    needsAgent: '', serverHost: '', allServersHref: pageHref({ ...filters, server: '', page: 1 }),
    groupHref: by => groupHref(filters, by),
    groupTitle: g => groupTitle(g, filters.group, filters),
    sortHeader: sort => sortHeader(filters, sort),
    statusCell, nameCell: r => nameCell(r, filters.group), stateCell, replicasCell, healthCell, imageCell, restartsCell,
    watchedCell, actionsCell: r => actionsCell(csrf, r, back, res.locals.can),
    showActions: () => res.locals.can('discovery.decide'),
  };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/inventory/containers', { actor: res.locals.actor, query: apiQuery(filters) }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      locals.note = OLD_CENTRAL;
      return res.render('inventory-containers', locals);
    }
    throw err;
  }
  const d = data && typeof data === 'object' ? data : {};
  locals.rows = cleanRows(d.containers);
  locals.needsAgent = needsAgentText(cleanNeedsAgent(d.needs_agent));
  if (filters.server) {
    const one = locals.rows.find(r => r.server_id === filters.server);
    locals.serverHost = one ? one.host : filters.server;
  }
  locals.groups = groups(locals.rows, filters.group);
  locals.total = count(d.total) ?? locals.rows.length;
  locals.matched = count(d.matched) ?? locals.rows.length;
  locals.stateChips = chips(facetList(d.states, 'state', STATES), 'state', filters, stateLabel);
  locals.healthChips = chips(facetList(d.healths, 'health', HEALTHS), 'health', filters, healthLabel);
  const perPage = Number.isSafeInteger(d.per_page) && d.per_page > 0 ? d.per_page : 100;
  if (locals.matched > perPage) {
    locals.pager = res.locals.ui.pagination({ total: locals.matched, perPage, link: view.selfURL(req) });
  }
  return res.render('inventory-containers', locals);
}

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

// decide makes a per-server decision for one container item and comes back
// to the page the form was on. Only the kind container is ever decided here,
// whatever the form says.
async function decide(req, res, api) {
  const agentID = field(req.body, 'agent_id');
  const identity = field(req.body, 'identity');
  const action = field(req.body, 'action');
  const back = pageHref(readFilters(Object.fromEntries(new URLSearchParams(field(req.body, 'back')))));
  if (!AGENT_ID.test(agentID) || identity === '' || identity.length > MAX_IDENTITY || !ACTIONS.includes(action)) {
    return res.redirect(303, flashURL(back, 'error', 'invalid decision'));
  }
  try {
    await api.request('POST', '/api/v1/discovery/decisions', {
      actor: res.locals.actor, json: { agent_id: agentID, kind: 'container', identity, action }, expect: [201],
    });
  } catch (err) {
    if (!(err instanceof ApiError) || ![400, 404].includes(err.status)) throw err;
    return res.redirect(303, flashURL(back, 'error', err.message));
  }
  return res.redirect(303, flashURL(back, action === 'watch' ? 'approved' : 'ignored', identity));
}

function register(app, { api }) {
  app.get(PATH, (req, res, next) => page(req, res, api).catch(next));
  app.post(`${PATH}/decide`, (req, res, next) => decide(req, res, api).catch(next));
}

module.exports = {
  register, readFilters, pageHref, chips, facetList, cleanRows, groups, actionsCell, nameCell, statusCell, watchedCell,
  cleanNeedsAgent, needsAgentText,
  SORTS, GROUPS, NO_HEALTH,
};
