'use strict';

// Inventory → Disks: every disk check across the fleet, from GET
// /api/v1/inventory/disks, with its latest usage and the thresholds it is
// held to and where they come from. It is a tab of the Servers area (an
// Inventory tab row on each page, listed in src/inventorytabs.js),
// not a top-level nav item, so the nav keeps Servers marked. Read-only.
//
// Every helper here that returns markup escapes what it prints; the
// numbers it puts in inline styles are integers it checked itself.

const { ApiError } = require('../api');
const view = require('../view');
const { serverHref, usableId } = require('./servers');
const { forecastCell } = require('../forecast');

// SORTS are the API's sorts; the first is its default (most used first).
const SORTS = ['used', 'fill', 'free', 'host', 'mount'];
const STATUSES = ['down', 'warning', 'unknown', 'up'];
const STATUS_TEXT = { down: 'Down / Critical', warning: 'Warning', unknown: 'Unknown', up: 'Up' };
const PAGE = /^\d{1,7}$/;
const MAX_Q = 256;
const OLD_CENTRAL = 'This central does not provide the disk inventory yet. Upgrade central to see it here; each disk check is still on the Servers and Checks pages.';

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

// pctOf is v when it is an integer percentage (0..100), else null.
function pctOf(v) {
  return Number.isInteger(v) && v >= 0 && v <= 100 ? v : null;
}

// bytesOf is v when it is a usable byte count, else null.
function bytesOf(v) {
  return Number.isSafeInteger(v) && v >= 0 ? v : null;
}

// thresholdsOf is the row's thresholds with every value a usable
// percentage (1..100), or null when central sent none or a bad one.
function thresholdsOf(t) {
  const o = obj(t);
  const keys = ['warn_pct', 'crit_pct', 'inode_warn_pct', 'inode_crit_pct'];
  if (!keys.every(k => Number.isInteger(o[k]) && o[k] >= 1 && o[k] <= 100)) return null;
  return Object.fromEntries(keys.map(k => [k, o[k]]));
}

// cleanRows keeps the rows that name a check, with their numbers checked.
function cleanRows(list) {
  return (Array.isArray(list) ? list : [])
    .filter(r => r && typeof r === 'object' && typeof r.check === 'string' && r.check !== '')
    .map(r => ({
      ...r,
      used_pct: pctOf(r.used_pct),
      inodes_used_pct: pctOf(r.inodes_used_pct),
      size_bytes: bytesOf(r.size_bytes),
      avail_bytes: bytesOf(r.avail_bytes),
      thresholds: thresholdsOf(r.thresholds),
    }));
}

// thresholdNote is where a row's thresholds come from, as plain text:
// "discovery rule big-disks", "agent check data-disk", "data source
// telegraf", "discovery.disk default" or "built-in default".
function thresholdNote(row) {
  const name = str(row.threshold_name);
  switch (row.threshold_source) {
    case 'default':
      return name === 'discovery.disk' ? 'discovery.disk default' : 'built-in default';
    case 'discovery_rule':
      return name ? `discovery rule ${name}` : 'discovery rule';
    case 'agent_check':
      return name ? `agent check ${name}` : 'agent check';
    case 'data_source':
      return name ? `data source ${name}` : 'data source';
  }
  return str(row.threshold_source) || 'unknown origin';
}

// thresholdsCell is the Thresholds cell: warn/crit %, the inode pair when
// it differs, and the origin as a small note (its file in the title).
function thresholdsCell(row) {
  const t = row.thresholds;
  if (!t) return '<span class="help-text">not known yet</span>';
  let text = `${t.warn_pct}/${t.crit_pct}%`;
  if (t.inode_warn_pct !== t.warn_pct || t.inode_crit_pct !== t.crit_pct) {
    text += ` · inodes ${t.inode_warn_pct}/${t.inode_crit_pct}%`;
  }
  const file = str(row.threshold_file);
  const title = `Warning at ${t.warn_pct}%, critical at ${t.crit_pct}% used; inodes ${t.inode_warn_pct}% and ${t.inode_crit_pct}%`
    + (file ? `. Set in ${file === 'ui' ? 'the web UI' : file}` : '');
  return `<span class="nowrap" title="${view.esc(title)}">${view.esc(text)}</span>`
    + `<div class="help-text" data-threshold-source="${view.esc(str(row.threshold_source))}">${view.esc(thresholdNote(row))}</div>`;
}

// barColor is the colour of a used % against the row's thresholds (or the
// built-in 85/95 when they are not known).
function barColor(pct, t) {
  const warn = t ? t.warn_pct : 85;
  const crit = t ? t.crit_pct : 95;
  if (pct >= crit) return 'var(--down)';
  if (pct >= warn) return 'var(--warn)';
  return 'var(--up)';
}

// usageCell is the Used cell: a small bar and the used %, '–' without a
// measurement.
function usageCell(row) {
  const p = row.used_pct;
  if (p === null) return '<span class="help-text" title="No measurement yet">–</span>';
  return `<span class="nowrap" title="${p}% used">`
    + '<span style="display:inline-block;width:72px;height:8px;border-radius:4px;background:var(--border);vertical-align:middle;overflow:hidden">'
    + `<span style="display:block;height:100%;width:${p}%;background:${barColor(p, row.thresholds)}"></span></span>`
    + ` <strong>${p}%</strong></span>`;
}

// inodesCell is the Inodes cell: the inode used %, or '–' when not
// reported.
function inodesCell(row) {
  const p = row.inodes_used_pct;
  if (p === null) return '<span class="help-text" title="Not reported for this disk">–</span>';
  return `${p}%`;
}

// freeCell is the Free cell: available bytes and the size, '–' when the
// measurement has no sizes.
function freeCell(row) {
  if (row.avail_bytes === null) return '<span class="help-text" title="No sizes reported">–</span>';
  let out = view.esc(view.bytes(row.avail_bytes));
  if (row.size_bytes !== null) out += `<div class="help-text">of ${view.esc(view.bytes(row.size_bytes))}</div>`;
  return out;
}

// hostCell links the disk's server page when its id is usable, with the
// source as a badge for a host a data source reports.
function hostCell(row) {
  const host = str(row.host) || str(row.server_id) || 'unknown host';
  const id = str(row.server_id);
  let out = usableId(id) ? `<a href="${view.esc(serverHref(id))}">${view.esc(host)}</a>` : view.esc(host);
  if (row.source !== 'agent') {
    const source = str(row.source) || 'unknown source';
    out += ` <span class="badge designation" title="Reported by ${view.esc(source)}, not by an uptight-agent">${view.esc(source)}</span>`;
  }
  return out;
}

// mountCell is the mount linking the disk's check page, with the
// filesystem and device below when reported.
function mountCell(row) {
  const mount = str(row.mount) || row.check;
  const detail = [str(row.fstype), str(row.device)].filter(Boolean).join(' · ');
  return `<a href="${view.esc(view.checkHref(row.check))}" title="${view.esc(row.check)}">${view.esc(mount)}</a>`
    + (detail ? `<div class="help-text">${view.esc(detail)}</div>` : '');
}

function statusCell(row) {
  return view.statusBadge(view.statusLabel(row.status_label, 'disk', row.status) || 'unknown');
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

async function disks(req, res, api) {
  const sort = oneOf(first(req.query.sort), SORTS) || SORTS[0];
  const status = oneOf(first(req.query.status), STATUSES) || '';
  const rawQ = (first(req.query.q) || '').trim();
  const q = rawQ.length <= MAX_Q ? rawQ : '';
  const rawPage = first(req.query.page);
  const page = rawPage && PAGE.test(rawPage) && Number(rawPage) > 0 ? Number(rawPage) : 1;
  const locals = {
    view, active: 'servers', title: 'Disks · Inventory', filters: { q, status, sort }, statusText: STATUS_TEXT,
    statuses: STATUSES, rows: [], note: '', total: 0, matched: 0, counts: {}, pager: '',
    sortHeader: (key, title) => sortHeader(req, sort, key, title),
    statusCell, hostCell, mountCell, usageCell, inodesCell, freeCell, thresholdsCell,
    forecastCell: row => forecastCell(row.forecast),
  };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/inventory/disks', {
      actor: res.locals.actor, query: { sort, status: status || undefined, q: q || undefined, page },
    }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      locals.note = OLD_CENTRAL;
      return res.render('inventory-disks', locals);
    }
    throw err;
  }
  const d = obj(data);
  locals.rows = cleanRows(d.disks);
  locals.total = Number.isSafeInteger(d.total) ? d.total : locals.rows.length;
  locals.matched = Number.isSafeInteger(d.matched) ? d.matched : locals.rows.length;
  const perPage = Number.isSafeInteger(d.per_page) && d.per_page > 0 ? d.per_page : 50;
  locals.counts = obj(d.statuses);
  if (locals.matched > perPage) {
    locals.pager = res.locals.ui.pagination({ total: locals.matched, perPage, link: view.selfURL(req) });
  }
  return res.render('inventory-disks', locals);
}

function register(app, { api }) {
  app.get('/inventory/disks', (req, res, next) => disks(req, res, api).catch(next));
}

module.exports = { register, thresholdNote, thresholdsCell, usageCell, freeCell, hostCell, mountCell, inodesCell, cleanRows, sortHref };
