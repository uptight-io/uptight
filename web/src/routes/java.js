'use strict';

// Inventory → Java: every java process the agents discovered, one row per
// server and identity, from GET /api/v1/java, with the Java runtime each
// agent detected (vendor, version and how it knows) and whether a check
// watches it. A strip of vendor chips (with counts) filters by vendor; the
// form filters by host prefix and text. The page only reads.

const { ApiError } = require('../api');
const view = require('../view');
const java = require('../javaruntime');

const PAGE = /^\d{1,7}$/;
// MAX_FILTER bounds each filter, as central does.
const MAX_FILTER = 256;
// UNKNOWN is the vendor filter of the rows whose vendor is unknown.
const UNKNOWN = 'unknown';
const OLD_CENTRAL = 'This central does not provide the Java inventory yet. Upgrade central to see it here.';

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

// filterValue is query parameter name, trimmed, or '' when missing or too long.
function filterValue(req, name) {
  const v = (first(req.query[name]) || '').trim();
  return v.length <= MAX_FILTER ? v : '';
}

// pageHref is the Java page with filters f (empty values dropped).
function pageHref(f) {
  const q = view.qs({ vendor: f.vendor, host: f.host, q: f.q });
  return q ? `/inventory/java?${q}` : '/inventory/java';
}

// chips is the vendor strip: All first, then each vendor with its count, in
// central's order (most first). The active chip is marked; choosing it
// again clears the vendor filter.
function chips(vendors, filters) {
  const active = filters.vendor.toLowerCase();
  const total = vendors.reduce((n, v) => n + v.count, 0);
  const out = [{ text: 'All', count: total, href: pageHref({ ...filters, vendor: '' }), active: active === '' }];
  for (const v of vendors) {
    const value = v.vendor === '' ? UNKNOWN : v.vendor;
    const on = active === value.toLowerCase();
    out.push({
      text: java.vendorLabel(v.vendor), count: v.count, active: on,
      href: pageHref({ ...filters, vendor: on ? '' : value }),
    });
  }
  return out;
}

// cleanVendors keeps the {vendor, count} entries with a string vendor and a
// count.
function cleanVendors(list) {
  return (Array.isArray(list) ? list : [])
    .filter(v => v && typeof v === 'object' && typeof v.vendor === 'string' && Number.isSafeInteger(v.count) && v.count >= 0);
}

// cleanRows keeps the rows with a server id, a host and an identity.
function cleanRows(list) {
  return (Array.isArray(list) ? list : [])
    .filter(r => r && typeof r === 'object' && str(r.server_id) && str(r.identity))
    .map(r => ({ ...r, host: str(r.host) || r.server_id }));
}

// verdictText says why an unwatched row is not watched.
function verdictText(r) {
  if (r.state === 'ignored-builtin') return 'No: a build-tool daemon, never watched';
  if (r.verdict === 'ignore') return 'No: ignored';
  return 'No: waiting for approval';
}

function serverHref(id) {
  return `/servers/${view.enc(id)}`;
}

async function page(req, res, api) {
  const filters = { vendor: filterValue(req, 'vendor'), host: filterValue(req, 'host'), q: filterValue(req, 'q') };
  const rawPage = first(req.query.page);
  const pageNo = rawPage && PAGE.test(rawPage) && Number(rawPage) > 0 ? Number(rawPage) : 1;
  const locals = {
    view, java, active: 'servers', title: 'Java · Inventory', filters, note: '', rows: [], chips: [], total: 0, matched: 0,
    pager: '', serverHref, verdictText,
    clearHref: '/inventory/java',
  };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/java', {
      actor: res.locals.actor,
      query: { vendor: filters.vendor || undefined, host: filters.host || undefined, q: filters.q || undefined, page: pageNo },
    }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      locals.note = OLD_CENTRAL;
      return res.render('java', locals);
    }
    throw err;
  }
  const d = data && typeof data === 'object' ? data : {};
  locals.rows = cleanRows(d.rows);
  locals.total = Number.isSafeInteger(d.total) ? d.total : locals.rows.length;
  locals.matched = Number.isSafeInteger(d.matched) ? d.matched : locals.rows.length;
  locals.chips = chips(cleanVendors(d.vendors), filters);
  const perPage = Number.isSafeInteger(d.per_page) && d.per_page > 0 ? d.per_page : 100;
  if (locals.matched > perPage) {
    locals.pager = res.locals.ui.pagination({ total: locals.matched, perPage, link: view.selfURL(req) });
  }
  return res.render('java', locals);
}

function register(app, { api }) {
  app.get('/inventory/java', (req, res, next) => page(req, res, api).catch(next));
}

module.exports = { register, chips, pageHref, verdictText };
