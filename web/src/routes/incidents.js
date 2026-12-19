'use strict';

const { ApiError } = require('../api');
const { loadOncallNow } = require('../oncallnow');
const { typeChips } = require('../typechips');
const view = require('../view');

const STATES = ['open', 'recent', 'all', 'muted'];
// env is free-form in check config; these are only suggestions.
const ENV_SUGGESTIONS = ['prod', 'staging', 'dev'];
const ENV = /^[A-Za-z0-9._-]{1,64}$/;
const SEVERITIES = ['critical', 'warning', 'info'];
const ID = /^\d{1,18}$/;
// SORTS are the API's incident sorts; newest is the default and pages with
// the before_id cursor (Older), the others with offset (First, Previous,
// Next).
const SORTS = ['newest', 'oldest', 'level', 'duration', 'value'];
// A check type, such as disk, http-flow or agent-http.
const TYPE = /^[A-Za-z0-9._-]{1,64}$/;
// A host prefix: printable, at most a DNS name long.
const HOST = /^[^\x00-\x1f\x7f]{1,253}$/u;
const OFFSET = /^\d{1,7}$/;
// VALUE_WORD says what a live value measures: used for disks and memory,
// busy for cpu and io.
const VALUE_WORD = { disk: 'used', memory: 'used', cpu: 'busy', io: 'busy' };

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

function oneOf(v, allowed) {
  return allowed.includes(v) ? v : undefined;
}

// ALL is can() when the caller passes none: every control shows.
const ALL = () => true;

function hidden(name, value) {
  return `<input type="hidden" name="${name}" value="${view.esc(value)}">`;
}

function ackForm(csrf, id, back) {
  return `<form method="post" action="/incidents/${view.esc(id)}/ack">${hidden('_csrf', csrf)}${hidden('return_to', back)}`
    + '<button type="submit" class="button small">Acknowledge</button></form>';
}

// ackCell: resolved shows when, else who acked, else the Acknowledge form
// for a user who may acknowledge (incident.ack).
function ackCell(i, csrf, back, nowMs, can) {
  if (i.resolved_at) return `<span class="badge positive">Resolved ${view.esc(view.ago(i.resolved_at, nowMs))}</span>`;
  if (i.acked_by) return view.esc(i.acked_by);
  return can('incident.ack') ? ackForm(csrf, i.id, back) : '';
}

// valueText is the plain text of an incident's live value, such as
// "93% used" or "88% busy"; '' without one (not an open disk, cpu, memory or
// io incident, or no measurement yet).
function valueText(i) {
  if (!Number.isSafeInteger(i.value) || i.value < 0) return '';
  const word = Object.hasOwn(VALUE_WORD, i.type) ? VALUE_WORD[i.type] : '';
  return `${i.value}%${word ? ` ${word}` : ''}`;
}

// incidentTable is the incident list's table. withValue adds a Now column
// with each incident's live value (the Value sort). can is res.locals.can:
// the Acknowledge form shows only to users who may acknowledge.
function incidentTable(req, items, csrf, nowMs, withValue = false, can = ALL) {
  const back = view.selfURL(req);
  return {
    headers: [
      { title: 'Level', modifiers: { cellValueSafe: true } },
      { title: 'What', modifiers: { cellValueSafe: true } },
      ...(withValue ? [{ title: 'Now' }] : []),
      { title: 'Message', nowrap: false },
      { title: 'Opened' },
      { title: 'Duration' },
      { title: 'Ack', modifiers: { cellValueSafe: true } },
    ],
    data: items.filter(i => Number.isSafeInteger(i.id)).map(i => [
      String(i.id),
      view.statusBadge(view.statusLabel(i.level_label, i.type, i.level)) + view.stateBadges(i),
      `<a href="${view.esc(view.checkHref(i.check))}">${view.esc(i.check)}</a>`
        + `${i.host ? ` <span class="help-text">on ${view.esc(i.host)}</span>` : ''}`
        + ` <span class="badge designation">${view.esc(i.env)}</span> <span class="badge designation">${view.esc(i.severity)}</span>`
        + ` <a href="/incidents/${view.esc(i.id)}" class="help-text">#${view.esc(i.id)}</a>`,
      ...(withValue ? [valueText(i)] : []),
      i.message,
      view.ago(i.opened_at, nowMs),
      view.duration(i.duration_ms),
      ackCell(i, csrf, back, nowMs, can),
    ]),
    settings: { currentUrl: back, emptyMessage: 'No incidents' },
  };
}

// muteTarget shows what a mute covers; a tag mute shows its selector.
function muteTarget(m) {
  if (m.kind !== 'tag') return view.esc(m.target_display || m.target);
  return Object.keys(m.tags || {}).sort().map(k => `<span class="badge designation">${view.esc(`${k}=${[].concat(m.tags[k]).join('|')}`)}</span>`).join(' ');
}

// muteTable lists the active mutes. The End column shows only to users who
// may end a mute (mute.write).
function muteTable(mutes, csrf, can = ALL) {
  const end = can('mute.write');
  return {
    headers: [
      { title: 'Kind' },
      { title: 'Target', modifiers: { cellValueSafe: true } },
      { title: 'Reason', nowrap: false },
      { title: 'Ends' },
      { title: 'By' },
      ...(end ? [{ title: 'End', modifiers: { cellValueSafe: true } }] : []),
    ],
    data: mutes.filter(m => Number.isSafeInteger(m.id)).map(m => [
      String(m.id),
      m.kind,
      muteTarget(m),
      m.reason,
      view.fmtTime(m.ends_at),
      m.created_by,
      ...(end ? [`<form method="post" action="/mutes/${view.esc(m.id)}/end">${hidden('_csrf', csrf)}${hidden('return_to', '/incidents?state=muted')}`
        + '<button type="submit" class="button small">End</button></form>'] : []),
    ]),
    settings: { currentUrl: '/incidents?state=muted', emptyMessage: 'No active mutes' },
  };
}

function olderHref(req, cursor) {
  const base = view.selfURL(req, ['before_id', 'offset']);
  return `${base}${base.includes('?') ? '&' : '?'}${view.qs({ before_id: cursor })}`;
}

// offsetHref is the current page at offset (the first page for 0), without
// a cursor.
function offsetHref(req, offset) {
  const base = view.selfURL(req, ['before_id', 'offset']);
  if (!(offset > 0)) return base;
  return `${base}${base.includes('?') ? '&' : '?'}${view.qs({ offset })}`;
}

// pager is the paging links of an incident list page, raw hrefs or ''.
// Newest pages with the cursor: Older, and Newest once paged. The other
// sorts page with offsets: First and Previous once paged, and Next.
function pager(req, sort, data, before) {
  if (sort === 'newest') {
    return {
      older: data && data.next_cursor ? olderHref(req, data.next_cursor) : '',
      first: before ? offsetHref(req, 0) : '',
      firstText: 'Newest',
      prev: '',
      next: '',
    };
  }
  const offset = data && Number.isSafeInteger(data.offset) ? data.offset : 0;
  const next = data && Number.isSafeInteger(data.next_offset) ? data.next_offset : null;
  const prev = data && Number.isSafeInteger(data.prev_offset) ? data.prev_offset : null;
  return {
    older: '',
    first: offset > 0 ? offsetHref(req, 0) : '',
    firstText: 'First',
    prev: prev !== null ? offsetHref(req, prev) : '',
    next: next !== null ? offsetHref(req, next) : '',
  };
}

// listHref is the incident list of state with the filters f and the type
// filter type (none when undefined), on its first page.
function listHref(state, f, type) {
  return `/incidents?${view.qs({ state, check: f.check, env: f.env, severity: f.severity, type, host: f.host, sort: f.sort })}`;
}

async function list(req, res, api) {
  const actor = res.locals.actor;
  const state = oneOf(first(req.query.state), STATES) || 'open';
  const rawEnv = first(req.query.env);
  const env = rawEnv !== undefined && ENV.test(rawEnv) ? rawEnv : undefined;
  const severity = oneOf(first(req.query.severity), SEVERITIES);
  // check filters the list to one check (the check page's "+N more
  // incidents" link); the API matches it exactly.
  const rawCheck = first(req.query.check);
  const check = rawCheck !== undefined && rawCheck.length >= 1 && rawCheck.length <= 512 ? rawCheck : '';
  // type is one check type; host a prefix of the incident's host, any case.
  const rawType = first(req.query.type);
  const type = rawType !== undefined && TYPE.test(rawType) ? rawType : '';
  const rawHost = (first(req.query.host) || '').trim();
  const host = HOST.test(rawHost) ? rawHost : '';
  const sort = oneOf(first(req.query.sort), SORTS) || 'newest';
  // f are the filters links keep; newest stays out of the URL.
  const f = { check: check || undefined, env, severity, host: host || undefined, sort: sort === 'newest' ? undefined : sort };
  const locals = {
    view,
    active: 'incidents',
    title: 'Incidents',
    state,
    env: env || '',
    severity: severity || '',
    check,
    type,
    host,
    sort,
    sorts: [['newest', 'Newest'], ['oldest', 'Oldest'], ['level', 'Level'], ['duration', 'Duration'], ['value', 'Value']],
    envSuggestions: ENV_SUGGESTIONS,
    returnTo: view.selfURL(req),
    tabs: [],
    items: [],
    mutesTable: null,
    older: '',
    pager: null,
    typeChips: null,
    tableOptions: null,
  };

  let openCount = res.locals.summary ? res.locals.summary.open_incidents : null;
  if (state === 'muted') {
    const { data } = await api.request('GET', '/api/v1/mutes', { actor, query: { active: 1 } });
    const mutes = (data && data.items) || [];
    locals.tableOptions = () => muteTable(mutes, res.locals.csrfToken, res.locals.can);
  } else {
    // Newest pages with the before_id cursor, the other sorts with offset.
    const rawBefore = first(req.query.before_id);
    const before = sort === 'newest' && rawBefore && ID.test(rawBefore) ? rawBefore : undefined;
    const rawOffset = first(req.query.offset);
    const offset = sort !== 'newest' && rawOffset && OFFSET.test(rawOffset) && Number(rawOffset) > 0 ? rawOffset : undefined;
    const { data } = await api.request('GET', '/api/v1/incidents', {
      actor,
      query: {
        state, env, severity, check: check || undefined, type: type || undefined, host: host || undefined,
        sort: f.sort, before_id: before, offset,
      },
    });
    const items = (data && data.items) || [];
    const filtered = check || type || host || env || severity;
    if (state === 'open' && openCount === null && !data.next_cursor && !before && !offset && !filtered) openCount = items.length;
    locals.pager = pager(req, sort, data, before);
    locals.older = locals.pager.older;
    locals.tableOptions = () => incidentTable(req, items, res.locals.csrfToken, res.locals.now, sort === 'value', res.locals.can);
    // The problems by type chips, from the summary's by_type (every check);
    // a chip sets, or when active clears, the type filter.
    locals.typeChips = typeChips(res.locals.summary && res.locals.summary.by_type, type, t => listHref(state, f, t));
  }
  // With a check filter the global open count would mislead: no count.
  locals.tabs = [
    ['open', check || openCount === null ? 'Open' : `Open (${openCount})`],
    ['recent', 'Recent'],
    ['all', 'All'],
    ['muted', 'Muted'],
  ].map(([key, text]) => ({ key, text, href: `/incidents?${view.qs({ state: key, check: key === 'muted' ? undefined : check })}` }));
  const partial = req.query.partial === '1';
  // The polled partial has no On call now line, so it skips the fetch.
  locals.oncall = partial ? null : await loadOncallNow(api, actor);
  res.render(partial ? 'partials/incidents-live' : 'incidents', locals);
}

const LEVEL = { critical: 'Critical', down: 'Down', warning: 'Warning', up: 'Up', unknown: 'Unknown' };
const level = l => LEVEL[l] || String(l || '');

// timelineText is the plain text of one timeline entry (escaped by the
// view). type is the incident's check type: a level reads Critical for a
// disk, cpu, memory or io check when the entry carries no label (an older
// central) or an unexpected one.
function timelineText(e, type, group) {
  const label = () => level(view.statusLabel(e.level_label, type, e.level));
  switch (e.kind) {
    case 'opened': return `opened at ${label()}: ${e.message || ''}`;
    case 'escalated': return `escalated to ${label()}: ${e.message || ''}`;
    case 'deescalated': return `de-escalated to ${label()}: ${e.message || ''}`;
    case 'held': return 'held (muted)';
    case 'released': return 'released';
    case 'acked': return `acknowledged by ${e.actor || 'unknown'}`;
    case 'resolved': return `resolved: ${e.message || ''}`;
    case 'grouped':
      if (group && group.kind === 'service') {
        const name = group.display || group.service;
        return name ? `grouped under service ${name}` : 'grouped under service alert';
      }
      return 'grouped into a storm';
    case 'flapping': return 'flapping: notifications paused';
    case 'stable': return 'stable again';
    case 'escalation': return `escalation: ${e.message || ''}`;
    case 'notification': {
      const attempt = e.attempts > 0 ? ` (attempt ${e.attempts})` : '';
      const what = `${e.event || ''} notification`.trim();
      if (e.status === 'cancelled') return `Cancelled ${what} for ${e.channel}${e.last_error ? ` (${e.last_error})` : ''}`;
      if (e.status === 'sent') return `Sent ${what} to ${e.channel} ✓${attempt}`;
      if (e.status === 'failed') return `Sent ${what} to ${e.channel} ✗${e.last_error ? ` ${e.last_error}` : ''}${attempt}`;
      return `Queued ${what} for ${e.channel}${attempt}`;
    }
    default: return String(e.kind);
  }
}

const PAUSE_TEXT = {
  level: "below the escalation's levels",
  hold: 'muted or in maintenance',
  group: 'part of an alert group',
};

// escalationText is the plain-text state of one escalation chain (escaped
// by the view).
function escalationText(c) {
  if (c.state === 'paused') {
    const why = Object.prototype.hasOwnProperty.call(PAUSE_TEXT, c.pause_reason) ? PAUSE_TEXT[c.pause_reason] : String(c.pause_reason || '');
    return `paused: ${why}`;
  }
  if (c.state === 'stopped') {
    switch (c.stop_reason) {
      case 'acked': return `stopped: acknowledged by ${c.stopped_by || 'unknown'}`;
      case 'resolved': return 'stopped: resolved';
      case 'finished': return 'finished: every step sent';
      case 'removed': return 'stopped: escalation removed from config';
      default: return `stopped: ${c.stop_reason || ''}`.trim();
    }
  }
  const notify = Array.isArray(c.next_notify) ? c.next_notify.join(', ') : '';
  const due = view.fmtTime(c.next_due_at);
  return `step ${c.next_step} of ${c.steps}${due ? ` due ${due}` : ''}${notify ? ` → ${notify}` : ''}`;
}

// escalationChains loads the incident's escalation chains, and notRunning:
// the API's not_running, set when central's edition does not run the
// incident's escalations. A central without the route (0.4) or an
// unreachable API shows no panel rather than failing the incident page.
async function escalationChains(api, id, actor) {
  try {
    const { data } = await api.request('GET', `/api/v1/incidents/${id}/escalation`, { actor });
    const chains = data && Array.isArray(data.chains) ? data.chains : [];
    return {
      chains: chains.filter(c => c && typeof c === 'object' && typeof c.escalation === 'string')
        .map(c => ({ ...c, sends: (Array.isArray(c.sends) ? c.sends : []).filter(x => x && typeof x === 'object') })),
      notRunning: data && typeof data.not_running === 'string' ? data.not_running : '',
    };
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || err.transport)) return { chains: [], notRunning: '' };
    throw err;
  }
}

function clock(iso) {
  const t = view.fmtTime(iso);
  return t ? t.slice(11) : '';
}

async function detail(req, res, api) {
  let data;
  let escalation;
  const actor = res.locals.actor;
  try {
    [{ data }, escalation] = await Promise.all([
      api.request('GET', `/api/v1/incidents/${req.params.id}`, { actor }),
      escalationChains(api, req.params.id, actor),
    ]);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return res.status(404).render('error', { title: 'Incident not found', message: 'There is no such incident.' });
    }
    throw err;
  }
  const i = data.incident;
  res.render('incident', {
    view,
    clock,
    timelineText,
    escalationText,
    escalation,
    active: 'incidents',
    title: `Incident #${i.id}`,
    i,
    timeline: Array.isArray(data.timeline) ? data.timeline : [],
    open: !i.resolved_at,
    returnTo: `/incidents/${i.id}`,
  });
}

function register(app, { api }) {
  app.get('/incidents', (req, res, next) => list(req, res, api).catch(next));
  app.get('/incidents/:id', (req, res, next) => {
    if (!ID.test(req.params.id)) return next();
    return detail(req, res, api).catch(next);
  });
}

module.exports = { register };
