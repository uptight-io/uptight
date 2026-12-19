'use strict';

const { ApiError, apiPath } = require('../api');
const { flashURL } = require('../flash');
const { KINDS } = require('../kinds');
const { renderEditor, handleEditorPost, rejection } = require('../configforms');
const view = require('../view');
const { diskUsage } = require('../diskusage');
const { forecastOf, checkLines } = require('../forecast');
const { LATENCY_TYPES, slotBuckets, statusBar, summaryLine, resultWindow, incidentMarkers } = require('../history');
const { latencyChart } = require('../latency');
const { httpTimingCharts } = require('../httptiming');
const { howCheckWorks } = require('../howcheck');
const javaRuntime = require('../javaruntime');
const checkKinds = require('../checkkinds');

const KIND = KINDS.checks;
const PER_PAGE = 50;
const RESULTS = 20;
const INCIDENTS = 20;
const RANGES = ['24h', '7d', '30d', '90d'];
// The check page's tabs, in order; ?tab= picks one.
const TABS = ['latest', 'history', 'results', 'incidents', 'config'];
const OWNERS = ['git', 'ui', 'agent', 'internal', 'central'];
const STATUSES = ['up', 'warning', 'down', 'unknown'];
// central owns the vulnerability alert checks (vuln:<env>:<CVE>).
const OWNER_LABEL = { git: 'git', ui: 'UI', agent: 'agent', internal: 'internal', central: 'security' };
// Agent check types central can ask the agent to run now, with those of the
// check type modules marked runNow (src/checkkinds.js). The heartbeat
// (type 'agent') is updated by every push and has nothing to run.
const RUN_NOW_TYPES = ['pm2', 'java', 'node', 'systemd', 'disk', 'cpu', 'memory', 'io', 'agent-tcp', 'agent-http'];
// The agent's host resource check types; their detail carries host and
// host_spec.
const HOST_TYPES = ['cpu', 'memory', 'io'];
// latest-result looks for the first result since Run now among this many
// of the newest results.
const LATEST_LIMIT = 20;
// Without expected_within_ms from central, Run now waits this long.
const RUN_NOW_DEFAULT_MS = 60000;
// The poller shows the timeout text this long after expected_within_ms,
// then keeps polling slowly for RUN_NOW_GIVE_UP_MS more.
const RUN_NOW_GRACE_MS = 30000;
const RUN_NOW_GIVE_UP_MS = 600000;

// exactMs is ms as exact text: whole seconds as '16 s', anything else
// as '15999 ms'; '' unless ms is an integer 1..3600000. Not fmtMs, which
// rounds 15999 to '16 s' and would look like a limit equal to the timeout.
function exactMs(ms) {
  if (!Number.isInteger(ms) || ms < 1 || ms > 3600000) return '';
  return ms % 1000 === 0 ? `${ms / 1000} s` : `${ms} ms`;
}

function cveOK(s) {
  return typeof s === 'string' && s.length <= 32 && /^CVE-\d{4}-\d{4,}$/.test(s);
}

// vulnCVE is the CVE of a vulnerability check name vuln:<env>:<CVE>, or ''.
function vulnCVE(name) {
  const s = String(name || '');
  const cve = s.slice(s.lastIndexOf(':') + 1);
  return cveOK(cve) ? cve : '';
}

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

function badRequest(message) {
  const err = new Error(message);
  err.status = 400;
  return err;
}

// decodeSegment decodes one raw path segment once. A malformed escape is a
// 400.
function decodeSegment(seg) {
  try {
    return decodeURIComponent(seg);
  } catch {
    throw badRequest('malformed path escape');
  }
}

// parsePath splits a raw /checks path into [name, action], decoding each
// segment once; [] is the list. It returns null for paths that are not
// checks routes. Check names may hold ':' (agent checks) or an encoded '/',
// so the raw path is split before decoding.
function parsePath(path) {
  if (path === '/checks' || path === '/checks/') return [];
  if (!path.startsWith('/checks/')) return null;
  const segs = path.slice('/checks/'.length).split('/');
  if (segs.length > 2) return null;
  return segs.map(decodeSegment);
}

const { fmtTime } = view;

// withQuery appends key=value to url with ? or &.
function withQuery(url, key, value) {
  return `${url}${url.includes('?') ? '&' : '?'}${key}=${encodeURIComponent(value)}`;
}

function listTable(req, rows, total, nowMs) {
  return {
    headers: [
      { title: 'Status', modifiers: { cellValueSafe: true } },
      { title: 'Check', modifiers: { cellValueSafe: true } },
      { title: 'Owner', modifiers: { cellValueSafe: true } },
      { title: 'Type' },
      { title: 'Env' },
      { title: 'Severity' },
      { title: 'Interval' },
      { title: 'Last change' },
    ],
    data: rows.map(r => [
      String(r.id),
      view.statusBadge(view.statusLabel(r.status_label, r.type, r.status)) + view.stateBadges(r),
      `<a href="${view.esc(view.checkHref(r.name))}">${view.esc(r.name)}</a>`,
      `<span class="badge designation">${view.esc(OWNER_LABEL[r.owner] || r.owner)}</span>`,
      checkKinds.typeLabel(r.type),
      r.env,
      r.severity,
      r.interval_ms > 0 ? view.duration(r.interval_ms) : '–',
      view.ago(r.since, nowMs),
    ]),
    settings: {
      currentUrl: view.selfURL(req),
      emptyMessage: 'No checks match',
      results: { total, perPage: PER_PAGE, text: `${total} ${total === 1 ? 'check' : 'checks'}` },
    },
  };
}

async function list(req, res, api) {
  const owner = first(req.query.owner);
  const status = first(req.query.status);
  const filters = {
    owner: OWNERS.includes(owner) ? owner : undefined,
    type: first(req.query.type),
    status: STATUSES.includes(status) ? status : undefined,
    q: first(req.query.q),
  };
  const page = Math.max(1, Number.parseInt(first(req.query.page) || '1', 10) || 1);
  const actor = res.locals.actor;
  const [checks, notices] = await Promise.all([
    api.request('GET', '/api/v1/checks', { actor, query: { ...filters, limit: PER_PAGE, offset: (page - 1) * PER_PAGE } }),
    api.request('GET', '/api/v1/config/notices', { actor }),
  ]);
  const rows = Array.isArray(checks.data) ? checks.data : [];
  const total = Number.parseInt(checks.headers.get('x-total-count'), 10) || rows.length;
  res.render('checks', {
    active: 'checks',
    title: 'Checks',
    filters,
    notices: (notices.data && notices.data.items) || [],
    returnTo: view.selfURL(req),
    tableOptions: () => listTable(req, rows, total, res.locals.now),
  });
}

// usageOf is the usage panel model of a disk, cpu, memory or io check, or
// null: for any other type, and for a detail without the type's spec key.
function usageOf(c, d, buckets, range, now) {
  const has = k => Object.prototype.hasOwnProperty.call(d, k);
  if (c.type === 'disk' && has('disk_spec')) {
    return diskUsage({ buckets, range, nowMs: now, spec: d.disk_spec || null, nowPct: d.disk ? d.disk.used_pct : null });
  }
  if (HOST_TYPES.includes(c.type) && has('host_spec')) {
    const host = d.host && typeof d.host === 'object' ? d.host : null;
    return diskUsage({ buckets, range, nowMs: now, spec: d.host_spec || null, nowPct: host ? host.pct : null, kind: c.type });
  }
  return null;
}

async function detail(req, res, api, name) {
  const actor = res.locals.actor;
  let d;
  try {
    ({ data: d } = await api.request('GET', apiPath('checks', name), { actor }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return res.status(404).render('error', { title: 'Check not found', message: 'Check not found' });
    }
    throw err;
  }

  const range = RANGES.includes(first(req.query.range)) ? first(req.query.range) : '24h';
  const before = first(req.query.before);
  const cursor = before && !Number.isNaN(Date.parse(before)) ? before : undefined;
  // A valid ?from=&to= window (a status bar cell's link) filters Recent
  // results; an invalid or reversed one is ignored.
  const win = resultWindow(first(req.query.from), first(req.query.to));
  const [results, latestRes, history, incidents] = await Promise.all([
    api.request('GET', apiPath('checks', name, 'results'), {
      actor, query: { limit: RESULTS, before: cursor, from: win ? win.from : undefined, to: win ? win.to : undefined },
    }),
    cursor || win ? api.request('GET', apiPath('checks', name, 'results'), { actor, query: { limit: 1 } }) : null,
    api.request('GET', apiPath('checks', name, 'history'), { actor, query: { range } }),
    api.request('GET', apiPath('checks', name, 'incidents'), { actor, query: { limit: INCIDENTS } }),
  ]);
  const recent = (results.data && results.data.items) || [];
  const latest = ((latestRes ? latestRes.data && latestRes.data.items : recent) || [])[0] || null;
  const h = (history.data && typeof history.data === 'object') ? history.data : {};
  const buckets = Array.isArray(h.buckets) ? h.buckets : [];
  const next = results.data && results.data.next_cursor;
  // An older central ignores from and to and answers the newest results:
  // then say so instead of labelling them with the window.
  const windowUnsupported = !!win && recent.some(r => {
    const t = Date.parse(r && r.time);
    return !Number.isNaN(t) && (t < win.fromMs || t >= win.toMs);
  });

  const c = d.check;
  const has = k => Object.prototype.hasOwnProperty.call(req.query, k);
  let activeTab = 'latest';
  if (TABS.includes(first(req.query.tab))) activeTab = first(req.query.tab);
  else if (has('before') || win) activeTab = 'results';
  else if (has('range')) activeTab = 'history';

  const now = res.locals.now;
  // Slots follow central's clock (the response's to) so web/central skew
  // cannot shift them.
  const nowMs = typeof h.to === 'string' && !Number.isNaN(Date.parse(h.to)) ? Date.parse(h.to) : now;
  // An older central sends no latency flag: fall back to the type list.
  const latency = typeof h.latency === 'boolean' ? h.latency : LATENCY_TYPES.includes(c.type);
  const sb = slotBuckets(buckets, range, nowMs);
  const summary = h.summary && typeof h.summary === 'object' ? h.summary : {};
  const sinceMs = Date.parse(c.since);
  // A disk, cpu, memory or io check reads critical where others read down.
  const downWord = view.levelLabel(c.type, 'down');
  const statusLabel = view.statusLabel(c.status_label, c.type, c.status);
  // Incidents overlapping the range, on the status bar and the chart. An
  // older central sends none.
  const markers = incidentMarkers({
    incidents: Array.isArray(h.incidents) ? h.incidents : [],
    overlapping: h.incidents_overlapping,
    sb,
    nowMs,
    checkName: c.name,
    downWord,
  });
  res.render('check', {
    view,
    javaRuntime,
    fmtTime,
    active: 'checks',
    title: c.name,
    d,
    c,
    own: d.ownership || {},
    how: howCheckWorks(d),
    statusLabel,
    statusFor: Number.isNaN(sinceMs) ? '' : `${statusLabel} for ${view.duration(now - sinceMs)}`,
    incidentId: [c.open_incident_id, d.open_incident_id].find(id => Number.isSafeInteger(id)) ?? null,
    canAck: Number.isSafeInteger(c.open_incident_id) && c.acked !== true,
    // Outside checks test on central; agent checks of the RUN_NOW_TYPES
    // run now on their agent. The heartbeat, uptight's internal checks and
    // the checks a data source reports offer neither.
    testable: !c.agent_id && c.type !== 'internal' && c.type !== 'vulnerability' && c.source !== 'data_source',
    // A vulnerability alert links to its CVE: the part of the name after
    // the last ':', when it is a valid CVE id.
    vulnCVE: c.type === 'vulnerability' ? vulnCVE(c.name) : '',
    runNow: !!c.agent_id && (RUN_NOW_TYPES.includes(c.type) || checkKinds.runNow(c.type)),
    interval: (ms => (Number.isFinite(ms) && ms > 0 ? view.duration(ms) : ''))(d.settings ? d.settings.interval_ms : c.interval_ms),
    // degradedAfter is the effective max_ms as text ('16 s'), or '' when
    // none or not an integer 1..3600000.
    degradedAfter: exactMs(d.settings ? d.settings.max_ms : undefined),
    mutes: (d.mutes || []).filter(m => m.active && Number.isSafeInteger(m.id)),
    maintenance: (Array.isArray(d.maintenance) ? d.maintenance : []).filter(m => m && typeof m === 'object'),
    latest,
    // A run_from check's locations (null for other checks); check.ejs
    // reads them from d.
    locations: d.locations,
    recent,
    olderHref: next ? withQuery(view.selfURL(req, ['before']), 'before', next) : '',
    range,
    // A range link drops the results window and the tab: it opens that
    // range's History.
    rangeLinks: RANGES.map(r => ({ range: r, href: withQuery(view.selfURL(req, ['range', 'before', 'from', 'to', 'tab']), 'range', r) })),
    bar: statusBar({
      sb,
      latency,
      monitoredSince: h.monitored_since,
      retiredAt: h.retired_at,
      rawSince: h.raw_since,
      checkHref: view.checkHref(c.name),
      // Only a central that sends latency filters /results by time.
      filterable: typeof h.latency === 'boolean',
      downWord,
    }),
    markers,
    // The Response time chart, for checks whose latency is a response time.
    latencyChart: latency ? latencyChart({ sb, markers, checkName: c.name, range }) : null,
    // Stacked HTTP phase timings and download size charts, when buckets carry them.
    httpTimingChart: httpTimingCharts({ sb, buckets, markers, checkName: c.name, range }),
    // historySummary, not summary: res.locals.summary feeds the nav badges.
    historySummary: summaryLine({ sb, latency, p95Ms: summary.p95_ms, incidentsOpened: summary.incidents_opened, downWord }),
    resultsWindow: win && !windowUnsupported ? win : null,
    windowUnsupported,
    clearWindowHref: withQuery(view.selfURL(req, ['from', 'to', 'before', 'tab']), 'tab', 'results'),
    // A disk, cpu, memory or io check's usage panel, from the same
    // buckets. A detail without disk_spec (host_spec) comes from a central
    // older than that usage history, so there is no panel rather than a
    // misleading empty one.
    usage: usageOf(c, d, buckets, range, nowMs),
    usageSubject: c.type === 'disk'
      ? (d.disk && d.disk.mount) || (d.discovery && d.discovery.identity) || c.name
      : c.host || c.name,
    // A disk check's fill-time forecast (null: none, or an older central)
    // and its lines, one per series.
    forecast: c.type === 'disk' ? forecastOf(d.disk_forecast) : null,
    forecastLines: c.type === 'disk' ? checkLines(d.disk_forecast) : [],
    hostTypes: HOST_TYPES,
    incidents: (incidents.data && incidents.data.items) || [],
    activeTab,
    returnTo: view.checkHref(c.name),
  });
}

async function editForm(req, res, api, name) {
  const { data } = await api.request('GET', apiPath('config', 'checks', name), { actor: res.locals.actor });
  if (data.owner !== 'ui') return res.redirect(303, flashURL(view.checkHref(name), 'git_managed', data.file));
  return renderEditor(res, { kind: KIND, mode: 'edit', name, spec: data.spec, version: data.version });
}

function newForm(req, res) {
  const type = first(req.query.type);
  const spec = Object.prototype.hasOwnProperty.call(KIND.templates, type) ? KIND.templates[type] : KIND.templates.http;
  return renderEditor(res, { kind: KIND, mode: 'create', spec, version: '' });
}

async function remove(req, res, api, name) {
  try {
    await api.request('DELETE', apiPath('config', 'checks', name), { actor: res.locals.actor, expect: [204] });
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    const data = err.data || {};
    if (err.status === 422) return res.redirect(303, flashURL('/checks', 'error', rejection(data)));
    if ([404, 409, 500].includes(err.status)) return res.redirect(303, flashURL('/checks', 'error', data.error));
    throw err;
  }
  return res.redirect(303, flashURL('/checks', 'deleted', name));
}

async function exportYAML(req, res, api, name) {
  let text;
  try {
    ({ text } = await api.request('GET', apiPath('config', 'checks', name, 'export'), {
      actor: res.locals.actor, accept: 'text/yaml',
    }));
  } catch (err) {
    // Only UI checks export; git owns this one now.
    if (err instanceof ApiError && err.status === 409) return res.redirect(303, flashURL(view.checkHref(name), 'error', err.message));
    throw err;
  }
  // The file name is the check name with anything outside a safe set
  // replaced, so it can never break out of the header's quotes.
  const file = name.replace(/[^A-Za-z0-9._-]/g, '_');
  res.set('Content-Type', 'text/yaml; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="${file}.yaml"`);
  res.send(text);
}

// runNowQueued renders central's 202 for an agent check: the queued text,
// and the data attributes main.js polls latest-result with. type is the
// check's type from the Run now button, passed on to the poll so the result
// badge reads Critical for a down resource check from an older central.
function runNowQueued(res, name, data, type) {
  const host = String(data.host || data.agent_id || '');
  const expected = Number(data.expected_within_ms) > 0 ? Number(data.expected_within_ms) : RUN_NOW_DEFAULT_MS;
  const timeoutMs = expected + RUN_NOW_GRACE_MS;
  // queued_at is central's clock, the clock result times are in.
  const after = typeof data.queued_at === 'string' && !Number.isNaN(Date.parse(data.queued_at))
    ? data.queued_at
    : new Date().toISOString();
  return res.render('partials/run-now', {
    view,
    host,
    seconds: Math.ceil(expected / 1000),
    pollUrl: `${view.checkHref(name)}/latest-result?after=${encodeURIComponent(after)}${type ? `&type=${encodeURIComponent(type)}` : ''}`,
    timeoutMs,
    giveUpMs: timeoutMs + RUN_NOW_GIVE_UP_MS,
    since: String(data.run_now_since || ''),
  });
}

async function testNow(req, res, api, name) {
  try {
    const { status, data } = await api.request('POST', apiPath('checks', name, 'test'), { actor: res.locals.actor, expect: [200, 202] });
    // A run_from check queues Run now on each agent location (and runs
    // central inline); its results arrive per location, so nothing polls.
    if (status === 202 && data && data.probe === true) return res.render('partials/probe-run', { view, fmtTime, run: data });
    if (status === 202) return runNowQueued(res, name, data || {}, queryType(req));
    return res.render('partials/test-result', { view, result: data, error: '' });
  } catch (err) {
    if (err instanceof ApiError && err.status === 409) {
      return res.status(409).render('partials/test-result', { view, result: null, error: (err.data && err.data.error) || err.message });
    }
    // A refused permission goes into the page's result div, as the channel
    // send test does: the button's page may predate a role change.
    if (err instanceof ApiError && err.needsPermission) {
      return res.status(403).render('partials/test-result', { view, result: null, error: err.message });
    }
    throw err;
  }
}

// queryType is ?type= (the check's type, from the Run now button and its
// poll), or ''.
function queryType(req) {
  const t = first(req.query.type);
  return typeof t === 'string' ? t : '';
}

// latestResult answers the Run now poll: the oldest result at or after
// ?after= (central's queued_at), or a waiting marker. ?type= is the check's
// type, for the badge when central sends no status_label.
async function latestResult(req, res, api, name) {
  const after = first(req.query.after);
  const afterMs = after === undefined ? Number.NaN : Date.parse(after);
  if (Number.isNaN(afterMs)) {
    return res.status(400).render('partials/test-result', { view, result: null, error: 'invalid after' });
  }
  let data;
  try {
    ({ data } = await api.request('GET', apiPath('checks', name, 'results'), { actor: res.locals.actor, query: { limit: LATEST_LIMIT } }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return res.status(404).render('partials/test-result', { view, result: null, error: 'Check not found' });
    }
    throw err;
  }
  // Newest first, so the last match is the first result since the click.
  // >= because JS times have millisecond precision.
  const items = (data && Array.isArray(data.items)) ? data.items : [];
  const r = items.filter(item => item && Date.parse(item.time) >= afterMs).at(-1);
  if (!r) return res.render('partials/run-now-waiting');
  return res.render('partials/run-now-result', { view, fmtTime, r, name, type: queryType(req) });
}

function register(app, { api }) {
  // The checks routes match the raw path: a check name may contain ':' and
  // an encoded '/', which Express's own params would mishandle.
  app.use(async (req, res, next) => {
    const segs = parsePath(req.path);
    if (segs === null) return next();
    const get = req.method === 'GET' || req.method === 'HEAD';
    const post = req.method === 'POST';
    const [name, action] = segs;

    if (name === undefined) return get ? list(req, res, api) : next();
    if (name === 'new' && action === undefined) {
      if (get) return newForm(req, res);
      if (post) return handleEditorPost(req, res, { api, kind: KIND });
      return next();
    }
    // An empty or dot segment would be collapsed by the API client's URL
    // parser and reach another API route.
    if (name === '' || name === '.' || name === '..') return next();

    if (action === undefined && get) return detail(req, res, api, name);
    if (action === 'edit' && get) return editForm(req, res, api, name);
    if (action === 'edit' && post) return handleEditorPost(req, res, { api, kind: KIND, name });
    if (action === 'delete' && post) return remove(req, res, api, name);
    if (action === 'export' && get) return exportYAML(req, res, api, name);
    if (action === 'test' && post) return testNow(req, res, api, name);
    if (action === 'latest-result' && get) return latestResult(req, res, api, name);
    return next();
  });
}

module.exports = { register };
