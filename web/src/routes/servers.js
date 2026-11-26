'use strict';

// Servers: every server central knows, from GET /api/v1/servers, and a page
// per server (GET /api/v1/servers/{id}) with its facts, tags, checks, open
// incidents and installed packages (GET /api/v1/servers/{id}/packages,
// see packages.js). Today every server is an enrolled agent (source "agent");
// a server another source reports has no agent: it renders without the
// Mute, Fleet and Retire actions and with whatever facts it has. Retire
// reuses the Fleet action (POST /settings/fleet/:id/retire) and Mute the
// shared mute panel; this page adds no write of its own.

const { ApiError, apiPath } = require('../api');
const view = require('../view');
const { serverSection, formatLabel, emptyText } = require('./packages');

const SORTS = ['problems', 'name', 'last_seen'];
const STATUSES = ['down', 'warning', 'unknown', 'up'];
const STATUS_TEXT = { down: 'Down / Critical', warning: 'Warning', unknown: 'Unknown', up: 'Up' };
const PAGE = /^\d{1,7}$/;
const MAX_Q = 256;
// MAX_ID bounds a server id in the URL; an agent id is 32 hex digits.
const MAX_ID = 256;
const OLD_CENTRAL = 'This central does not provide servers yet. Upgrade central to see them here; Settings → Fleet lists the agents meanwhile.';

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

function oneOf(v, allowed) {
  return allowed.includes(v) ? v : undefined;
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

function obj(v) {
  return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
}

// usableId reports whether id can name a server in a URL path.
function usableId(id) {
  return typeof id === 'string' && id !== '' && id !== '.' && id !== '..' && id.length <= MAX_ID && !id.includes('/');
}

function serverHref(id) {
  return `/servers/${view.enc(id)}`;
}

// isAgent reports whether row is a server known through its enrolled agent:
// only those have the agent actions (mute by server, Fleet, Retire).
function isAgent(row) {
  return row.source === 'agent' && !!row.agent && typeof row.agent === 'object';
}

// sourceBadge is the badge of a server another source reports (such as
// push:node); '' for an agent's server.
function sourceBadge(row) {
  if (isAgent(row)) return '';
  const source = str(row.source) || 'unknown source';
  return ` <span class="badge designation" title="Reported by ${view.esc(source)}, not by an uptight-agent">${view.esc(source)}</span>`;
}

// serverBadges are the status badge (critical when down only through
// resource checks) and the silent and revoked badges.
function serverBadges(row) {
  const label = view.LABELS.includes(row.status_label) ? row.status_label : str(row.status) || 'unknown';
  let out = view.statusBadge(label);
  if (row.silent === true) out += ' <span class="badge negative" title="Stopped reporting: its checks read unknown">silent</span>';
  if (isAgent(row) && row.agent.revoked === true) out += ' <span class="badge designation">revoked</span>';
  return out;
}

// factsLine is the short facts of a list row: OS · platform, as text.
function factsLine(facts) {
  return [view.osLabel(facts), view.platformLabel(facts)].filter(Boolean).join(' · ');
}

// vulnsCell is the Vulns cell of a server: '–' without counts, else the
// actionable count (red when above 0) linking the server's Security view
// when the edition has the Security page.
function vulnsCell(row, hasSecurity) {
  const v = row.vulnerabilities && typeof row.vulnerabilities === 'object' ? row.vulnerabilities : null;
  if (!v) return '–';
  const n = Number.isSafeInteger(v.actionable) && v.actionable > 0 ? v.actionable : 0;
  const total = Number.isSafeInteger(v.total) && v.total > 0 ? v.total : 0;
  const text = n > 0 ? `<span class="badge danger">${n}</span>` : '0';
  const title = view.esc(`${n} to act on now, ${total} open matches`);
  if (!hasSecurity || !isAgent(row)) return `<span title="${title}">${text}</span>`;
  return `<a href="/security?${view.esc(view.qs({ agent: row.agent.id }))}" title="${title}">${text}</a>`;
}

// sortHref is the current list sorted by sort, back on its first page.
function sortHref(req, sort) {
  const base = view.selfURL(req, ['sort', 'page']);
  const q = view.qs({ sort: sort === SORTS[0] ? undefined : sort });
  if (!q) return base;
  return `${base}${base.includes('?') ? '&' : '?'}${q}`;
}

// sortHeader is a <th> whose title links the sort; the active one is marked.
function sortHeader(req, current, sort, title) {
  const active = current === sort;
  return `<th scope="col" class="nowrap"${active ? ' aria-sort="ascending"' : ''}>`
    + `<a href="${view.esc(sortHref(req, sort))}"${active ? ' class="active"' : ''}>${view.esc(title)}${active ? ' ▾' : ''}</a></th>`;
}

// cleanRows keeps the rows that have an id and a source, with object
// facts, tags and counts.
function cleanRows(list) {
  return (Array.isArray(list) ? list : [])
    .filter(r => r && typeof r === 'object' && usableId(r.id))
    .map(r => ({ ...r, facts: obj(r.facts), tags: obj(r.tags), counts: obj(r.counts) }));
}

// otherTags are the tags that are not host facts, sorted by key.
function otherTags(tags) {
  return Object.keys(obj(tags)).filter(k => !view.FACT_KEYS.includes(k)).sort().map(k => [k, String(tags[k])]);
}

async function list(req, res, api) {
  const actor = res.locals.actor;
  const sort = oneOf(first(req.query.sort), SORTS) || SORTS[0];
  const status = oneOf(first(req.query.status), STATUSES) || '';
  const rawQ = (first(req.query.q) || '').trim();
  const q = rawQ.length <= MAX_Q ? rawQ : '';
  const rawPage = first(req.query.page);
  const page = rawPage && PAGE.test(rawPage) && Number(rawPage) > 0 ? Number(rawPage) : 1;
  const locals = {
    view, active: 'servers', title: 'Servers · Inventory', filters: { q, status, sort }, statusText: STATUS_TEXT,
    statuses: STATUSES, rows: [], note: '', total: 0, matched: 0, perPage: 50, counts: {},
    showVulns: false, hasSecurity: !!req.app.locals.hasSecurity,
    sortHeader: (key, title) => sortHeader(req, sort, key, title),
    serverHref, serverBadges, sourceBadge, factsLine, vulnsCell, isAgent,
    pager: '',
  };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/servers', {
      actor, query: { sort, status: status || undefined, q: q || undefined, page },
    }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      locals.note = OLD_CENTRAL;
      return res.render('servers', locals);
    }
    throw err;
  }
  const d = obj(data);
  locals.rows = cleanRows(d.servers);
  locals.total = Number.isSafeInteger(d.total) ? d.total : locals.rows.length;
  locals.matched = Number.isSafeInteger(d.matched) ? d.matched : locals.rows.length;
  locals.perPage = Number.isSafeInteger(d.per_page) && d.per_page > 0 ? d.per_page : 50;
  locals.counts = obj(d.statuses);
  locals.showVulns = locals.rows.some(r => r.vulnerabilities && typeof r.vulnerabilities === 'object');
  if (locals.matched > locals.perPage) {
    locals.pager = res.locals.ui.pagination({ total: locals.matched, perPage: locals.perPage, link: view.selfURL(req) });
  }
  return res.render('servers', locals);
}

async function detail(req, res, api) {
  const id = req.params.id;
  let data;
  // The Packages section loads alongside; it never throws.
  const packages = serverSection(req, res, api, id);
  try {
    ({ data } = await api.request('GET', apiPath('servers', id), { actor: res.locals.actor }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return res.status(404).render('error', { title: 'Server not found', message: 'There is no such server. It may have been retired.' });
    }
    throw err;
  }
  const s = obj(data);
  const [row] = cleanRows([s]);
  if (!row) return res.status(404).render('error', { title: 'Server not found', message: 'There is no such server.' });
  const checks = (Array.isArray(s.checks) ? s.checks : []).filter(c => c && typeof c === 'object' && typeof c.name === 'string');
  const incidents = (Array.isArray(s.incidents) ? s.incidents : []).filter(i => i && Number.isSafeInteger(i.id));
  const facts = row.facts;
  return res.render('server', {
    view,
    active: 'servers',
    title: row.display_host || row.id,
    s: row,
    agent: isAgent(row) ? row.agent : null,
    checks,
    incidents,
    hasSecurity: !!req.app.locals.hasSecurity,
    serverBadges,
    sourceBadge,
    tags: otherTags(row.tags),
    facts: [
      ['OS', view.osLabel(facts)],
      ['Kernel', [str(facts.kernel), str(facts.arch)].filter(Boolean).join(' · ')],
      ['Platform', view.platformLabel(facts)],
      ['IP', view.ipLabel(facts)],
      ['Public IP', view.publicIPLabel(facts)],
      ['Other IPs', view.otherIPsLabel(facts)],
    ].filter(([, v]) => v),
    returnTo: serverHref(row.id),
    packages: await packages,
    formatLabel,
    packagesEmpty: emptyText,
  });
}

function register(app, { api }) {
  app.get('/servers', (req, res, next) => list(req, res, api).catch(next));
  app.get('/servers/:id', (req, res, next) => {
    if (!usableId(req.params.id)) return next();
    return detail(req, res, api).catch(next);
  });
}

module.exports = { register, serverHref, sortHref, vulnsCell, sourceBadge, serverBadges, otherTags, usableId };
