'use strict';

// Inventory → Packages: the installed OS packages the agents report, from
// GET /api/v1/packages. A search by package name lists each name with the
// servers that have it and its version spread; choosing a name (or
// searching for it exactly) lists its servers, one row per server,
// version and arch. It is a tab of the Servers area, like Disks and Java.
// Each server's page has a Packages section of its own, from GET
// /api/v1/servers/{id}/packages (serverSection below). Read-only.
//
// Templates print every value with <%= %>; the helpers here that return
// markup escape what they print.

const { ApiError, apiPath } = require('../api');
const view = require('../view');

const PAGE = /^\d{1,7}$/;
// MAX_PAGE is central's highest page number.
const MAX_PAGE = 1000000;
// MAX_FILTER bounds each filter in UTF-8 bytes, as central does.
const MAX_FILTER = 256;
// SERVER_PER_PAGE is how many packages a server's page shows at once.
const SERVER_PER_PAGE = 100;
const OLD_CENTRAL = 'This central does not provide the package inventory yet. Upgrade central to see it here.';
// PLATFORMS says which agents report packages; the empty states repeat it.
const PLATFORMS = 'uptight-agent 0.9.0 and later report the installed OS packages on Ubuntu, Debian and their derivatives (dpkg) and on NixOS; macOS, Windows and FreeBSD do not report packages yet.';
const SWITCH = 'An agent with report_packages: false in agent.yaml sends no list.';

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

function obj(v) {
  return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
}

function count(v) {
  return Number.isSafeInteger(v) && v >= 0 ? v : 0;
}

// filterValue is query parameter name, trimmed, or '' when missing or
// longer than central takes (MAX_FILTER bytes of UTF-8).
function filterValue(req, name) {
  const v = (first(req.query[name]) || '').trim();
  return Buffer.byteLength(v, 'utf8') <= MAX_FILTER ? v : '';
}

// pageValue is query parameter name as a page number: 1 when missing or
// invalid, at most MAX_PAGE.
function pageValue(req, name) {
  const raw = first(req.query[name]);
  return raw && PAGE.test(raw) && Number(raw) > 0 ? Math.min(Number(raw), MAX_PAGE) : 1;
}

// pageHref is the Packages page with filters f (empty values dropped).
function pageHref(f) {
  const q = view.qs({ q: f.q, name: f.name, host: f.host, version: f.version });
  return q ? `/inventory/packages?${q}` : '/inventory/packages';
}

function serverHref(id) {
  return `/servers/${view.enc(id)}`;
}

// cleanVersions keeps the {version, servers} entries with a version.
function cleanVersions(list) {
  return (Array.isArray(list) ? list : [])
    .filter(v => v && typeof v === 'object' && str(v.version))
    .map(v => ({ version: v.version, servers: count(v.servers) }));
}

// cleanPackages keeps the rows with a name.
function cleanPackages(list) {
  return (Array.isArray(list) ? list : [])
    .filter(p => p && typeof p === 'object' && str(p.name))
    .map(p => {
      const versions = cleanVersions(p.versions);
      return { name: p.name, servers: count(p.servers), versionCount: Math.max(count(p.version_count), versions.length), versions };
    });
}

// cleanExact is the exact package with its rows, or null.
function cleanExact(e) {
  if (!e || typeof e !== 'object' || !str(e.name)) return null;
  const rows = (Array.isArray(e.rows) ? e.rows : [])
    .filter(r => r && typeof r === 'object' && str(r.server_id) && str(r.version))
    .map(r => ({
      serverId: r.server_id, host: str(r.host) || r.server_id, version: r.version, arch: str(r.arch),
      source: str(r.source), sourceVersion: str(r.source_version), format: str(r.format), reportedAt: str(r.reported_at),
    }));
  return {
    name: e.name, servers: count(e.servers), versions: cleanVersions(e.versions), rows,
    rowsTotal: Math.max(count(e.rows_total), rows.length), truncated: e.truncated === true,
  };
}

// cleanCoverage is the coverage block with its counts checked.
function cleanCoverage(c) {
  const o = obj(c);
  return {
    servers: count(o.servers), reporting: count(o.reporting), noReport: count(o.no_report), truncated: count(o.truncated),
    building: count(o.building),
    unsupported: (Array.isArray(o.unsupported) ? o.unsupported : [])
      .filter(u => u && typeof u === 'object' && str(u.reason))
      .map(u => ({ reason: u.reason, servers: count(u.servers) })),
  };
}

// plural is "n thing" or "n things".
function plural(n, one, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

// coverageText is the line above the list: how many of the servers searched
// report packages and why the others do not; host is the host filter.
// Plain text for <%= %>.
function coverageText(c, host = '') {
  if (c.servers === 0) return host ? `No server matches host “${host}”` : 'No agent is enrolled';
  const parts = [`${c.reporting} of ${plural(c.servers, 'server')} ${c.servers === 1 ? 'reports' : 'report'} packages`];
  for (const u of c.unsupported) parts.push(`${plural(u.servers, 'server')} without a list: ${u.reason}`);
  if (c.noReport) parts.push(`${c.noReport} sent no package report yet (agents before 0.9.0, or a first report on its way)`);
  if (c.truncated) parts.push(`${plural(c.truncated, 'list')} cut at 20,000 packages`);
  if (c.building) parts.push(`${plural(c.building, 'list')} still being indexed after an upgrade, not in the results yet`);
  return parts.join(' · ');
}

// spreadCell is the Versions cell: each listed version with its server
// count, newest first, a note when more versions are installed, each
// version linking the exact view of name narrowed to it.
function spreadCell(p, filters) {
  const items = p.versions.map(v => {
    const href = pageHref({ ...filters, q: p.name, name: '', version: v.version });
    return `<a class="badge designation" href="${view.esc(href)}" title="${view.esc(`${plural(v.servers, 'server')} on ${v.version}`)}">`
      + `${view.esc(v.version)} <strong>×${v.servers}</strong></a>`;
  });
  const more = p.versionCount - p.versions.length;
  if (more > 0) items.push(`<span class="help-text">+${more} more</span>`);
  return items.join(' ');
}

// spreadBar is a bar of the exact package's versions by server share,
// newest first (darkest); '' with fewer than two versions. The widths and
// opacities are numbers it computed itself.
function spreadBar(versions) {
  const total = versions.reduce((n, v) => n + v.servers, 0);
  if (versions.length < 2 || total === 0) return '';
  const parts = versions.map((v, i) => {
    const w = Math.max(1, Math.round((v.servers / total) * 100));
    const o = Math.max(0.25, 1 - i * 0.2).toFixed(2);
    return `<span style="display:block;flex:0 0 ${w}%;background:var(--muted);opacity:${o}" title="${view.esc(`${v.version}: ${plural(v.servers, 'server')}`)}"></span>`;
  });
  return '<span aria-hidden="true" style="display:flex;gap:1px;width:100%;max-width:480px;height:8px;margin:6px 0 10px;border-radius:4px;overflow:hidden;background:var(--border)" data-version-bar>'
    + `${parts.join('')}</span>`;
}

async function page(req, res, api) {
  const filters = {
    q: filterValue(req, 'q'), name: filterValue(req, 'name'), host: filterValue(req, 'host'), version: filterValue(req, 'version'),
  };
  const pageNo = pageValue(req, 'page');
  const locals = {
    view, active: 'servers', title: 'Packages · Inventory', filters, note: '', invalid: '', packages: [], exact: null, matched: 0, pager: '',
    coverage: cleanCoverage({}), coverageText: c => coverageText(c, filters.host), spreadCell: p => spreadCell(p, filters),
    spreadBar, serverHref, pageHref,
    plural, platforms: PLATFORMS, switchNote: SWITCH, clearHref: '/inventory/packages',
  };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/packages', {
      actor: res.locals.actor,
      query: {
        q: filters.q || undefined, name: filters.name || undefined, host: filters.host || undefined,
        version: filters.version || undefined, page: pageNo,
      },
    }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      locals.note = OLD_CENTRAL;
      return res.render('packages', locals);
    }
    if (err instanceof ApiError && err.status === 400) {
      // A search central refuses (too long a filter, too far a page): the
      // form stays, to change it.
      locals.invalid = `Central could not run this search: ${err.message}.`;
      return res.render('packages', locals);
    }
    throw err;
  }
  const d = obj(data);
  locals.packages = cleanPackages(d.packages);
  locals.exact = cleanExact(d.exact);
  locals.coverage = cleanCoverage(d.coverage);
  locals.matched = Number.isSafeInteger(d.matched) ? d.matched : locals.packages.length;
  const perPage = Number.isSafeInteger(d.per_page) && d.per_page > 0 ? d.per_page : 50;
  if (locals.matched > perPage) {
    locals.pager = res.locals.ui.pagination({ total: locals.matched, perPage, link: view.selfURL(req) });
  }
  return res.render('packages', locals);
}

// olderThan090 reports whether an agent version is a release before 0.9.0
// (the first that reports packages); a dev build or an unknown version is
// not.
function olderThan090(version) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(str(version));
  if (!m) return false;
  const [major, minor] = [Number(m[1]), Number(m[2])];
  return major === 0 && minor < 9;
}

// sectionHref is the server's page with the package filter q and page p,
// at its Packages section.
function sectionHref(id, q, p) {
  const query = view.qs({ pkg: q, pkg_page: p > 1 ? p : undefined });
  return `${serverHref(id)}${query ? `?${query}` : ''}#packages`;
}

// emptyText says why a server's section lists no package. Plain text.
function emptyText(s, isAgent) {
  if (!isAgent) return 'Only uptight-agent reports installed packages; this server is reported by another source.';
  if (s.revoked) {
    return 'This agent is revoked: central no longer takes its pushes and lists none of its packages. Reset its key in Settings → Fleet so it can enroll again.';
  }
  if (!s.reported) {
    if (olderThan090(s.agentVersion)) return `This agent runs ${s.agentVersion}. ${PLATFORMS} Upgrade it to see its packages.`;
    return `No package list from this server yet. ${PLATFORMS} ${SWITCH}`;
  }
  if (!s.format) {
    if (s.unsupported.includes('report_packages')) {
      return `This server sends no package list: ${s.unsupported}. Remove the setting (it defaults to true) and restart the agent to report packages.`;
    }
    return `This server sends no package list${s.unsupported ? `: ${s.unsupported}` : ''}. ${PLATFORMS} ${SWITCH}`;
  }
  if (s.matched > 0) return 'No packages on this page.';
  if (s.q && s.count > 0) return `No package matches “${s.q}”.`;
  return 'The package list is empty.';
}

// serverSection loads server id's packages for its page: the filter is
// ?pkg= and the page ?pkg_page=. It never rejects: a central without the
// route, or a failed call, gives a section with a note. The page calls
// emptyText when it lists no package.
async function serverSection(req, res, api, id) {
  const q = filterValue(req, 'pkg');
  const p = pageValue(req, 'pkg_page');
  const s = {
    q, page: p, perPage: SERVER_PER_PAGE, note: '', revoked: false, reported: false, format: '', os: '', release: '', codename: '',
    kernel: '', unsupported: '', truncated: false, count: 0, reportedAt: '', agentVersion: '', matched: 0, rows: [],
    prevHref: '', nextHref: '', clearHref: sectionHref(id, '', 1), action: `${serverHref(id)}#packages`,
  };
  let data;
  try {
    ({ data } = await api.request('GET', apiPath('servers', id, 'packages'), {
      actor: res.locals.actor, query: { q: q || undefined, page: p, per_page: SERVER_PER_PAGE },
    }));
  } catch (err) {
    s.note = err instanceof ApiError && err.status === 404
      ? OLD_CENTRAL : 'The package list could not be loaded. Reload the page to try again.';
    return s;
  }
  const d = obj(data);
  Object.assign(s, {
    revoked: d.revoked === true, reported: d.reported === true, format: str(d.format), os: str(d.os), release: str(d.release), codename: str(d.codename),
    kernel: str(d.kernel), unsupported: str(d.unsupported), truncated: d.truncated === true, count: count(d.count),
    reportedAt: str(d.reported_at), agentVersion: str(d.agent_version), matched: count(d.matched),
  });
  s.rows = (Array.isArray(d.packages) ? d.packages : [])
    .filter(r => r && typeof r === 'object' && str(r.name))
    .map(r => ({ name: r.name, version: str(r.version), arch: str(r.arch), source: str(r.source), sourceVersion: str(r.source_version) }));
  if (p > 1) s.prevHref = sectionHref(id, q, p - 1);
  if (p * SERVER_PER_PAGE < s.matched) s.nextHref = sectionHref(id, q, p + 1);
  return s;
}

// formatLabel names how a server reports packages.
function formatLabel(format) {
  if (format === 'dpkg') return 'dpkg';
  if (format === 'nix') return 'Nix (system closure)';
  return format;
}

function register(app, { api }) {
  app.get('/inventory/packages', (req, res, next) => page(req, res, api).catch(next));
}

module.exports = {
  register, serverSection, formatLabel, coverageText, spreadCell, spreadBar, emptyText, olderThan090, pageHref, sectionHref,
  cleanPackages, cleanExact, cleanCoverage, PLATFORMS, SWITCH,
};
