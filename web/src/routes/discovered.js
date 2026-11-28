'use strict';

const { ApiError, apiPath } = require('../api');
const { flashURL } = require('../flash');
const javaRuntime = require('../javaruntime');
const { parseTags } = require('../tags');
const view = require('../view');

const PER_PAGE = 50;
const HOSTS_LIMIT = 200;
const SHOWN_HOSTS = 5;
const TABS = ['waiting', 'watched', 'ignored'];
// TAB_TARGETS are the tabs a decision form may return to.
const TAB_TARGETS = TABS;
// SHOWN_DECISIONS is how many per-server decisions an ignored group lists
// before linking to its one-item view.
const SHOWN_DECISIONS = 10;
const MAX_QUERY = 512;
const EXPECT_ACTIONS = ['watch', 'ignore'];
const OLD_CENTRAL = 'central is older than uptight-web: per-server approvals were not removed; upgrade central';
const TAGS_REQUIRED = 'tags required (one k=v per line)';

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

// validTab is the form's tab when it is one of TAB_TARGETS, otherwise ''.
function validTab(body) {
  const tab = field(body, 'tab');
  return TAB_TARGETS.includes(tab) ? tab : '';
}

// tabBase is the redirect target of a decision form: its tab when valid,
// otherwise the Discovered page as before.
function tabBase(body) {
  const tab = validTab(body);
  return tab ? `/discovered?tab=${tab}` : '/discovered';
}

// slug makes s usable in a rule name: lowercase, runs of other characters
// become one "-", cut to 57 characters so "watch-<slug>" fits the name rule.
function slug(s) {
  const trim = x => x.replace(/^[-._]+|[-._]+$/g, '');
  const out = trim(trim(String(s).toLowerCase().replace(/[^a-z0-9._-]+/g, '-')).slice(0, 57));
  return out === '' ? 'unit' : out;
}

const STATE_CLASS = { active: 'positive', failed: 'negative' };

// stateCell renders the group's per-state counts, never derived from the
// (truncated) hosts.
function stateCell(states) {
  return Object.keys(states || {}).sort()
    .map(k => `<span class="badge ${STATE_CLASS[k] || 'designation'}">${view.esc(k)}</span> ${view.esc(states[k])}`)
    .join(' · ');
}

// ALL is can() when the caller passes none: every control shows.
const ALL = () => true;

function hidden(name, value) {
  return `<input type="hidden" name="${name}" value="${view.esc(value)}">`;
}

function decideForm(csrf, g, agentID, action, label, inner = '') {
  return `<form method="post" action="/discovered/decide" class="margin-bottom">`
    + hidden('_csrf', csrf) + hidden('kind', g.kind) + hidden('identity', g.identity)
    + (agentID === null ? '' : hidden('agent_id', agentID)) + hidden('action', action)
    + `${inner}<button type="submit" class="button small">${view.esc(label)}</button></form>`;
}

function watchHere(csrf, g) {
  const hosts = g.hosts || [];
  const options = hosts
    .map((h, i) => `<option value="${view.esc(h.agent_id)}"${i === 0 ? ' selected' : ''}>${view.esc(h.display_host)}</option>`)
    .join('');
  const more = g.count > hosts.length
    ? `<div class="help-text">Showing the first ${view.esc(hosts.length)} of ${view.esc(g.count)} servers</div>` : '';
  return `<form method="post" action="/discovered/decide" class="margin-bottom">`
    + hidden('_csrf', csrf) + hidden('kind', g.kind) + hidden('identity', g.identity) + hidden('action', 'watch')
    + `<select name="agent_id">${options}</select> <button type="submit" class="button small">Watch here</button>${more}</form>`;
}

// waitingActions are a waiting group's Watch and Ignore forms (they need
// discovery.decide) and its Watch by tag trigger (a discovery rule, so
// config.write). can is res.locals.can.
function waitingActions(csrf, g, can) {
  const n = view.esc(g.count);
  const decide = can('discovery.decide');
  return (decide ? watchHere(csrf, g)
    + decideForm(csrf, g, '', 'watch', `Watch on all ${g.count}`,
      `<div class="help-text">Covers every server that reports this item now and any server that reports it later, not just the current ${n}.</div>`) : '')
    + (can('config.write') ? `<p class="margin-bottom"><button type="button" class="button small" data-open="watch-tag-modal"`
    + ` data-fill-kind="${view.esc(g.kind)}" data-fill-identity="${view.esc(g.identity)}" data-fill-label="${view.esc(g.identity)}">Watch by tag…</button></p>` : '')
    + (decide ? decideForm(csrf, g, '', 'ignore', 'Ignore',
      '<div class="help-text">Ignores it on every server, now and later.</div>') : '');
}

// scopeText names a decision's scope: all servers, or its host (or agent id
// when the agent row is gone), marked when the agent is retired.
function scopeText(d) {
  if (d.agent_id === '') return 'all servers';
  return `${d.display_host || d.agent_id}${d.agent_retired ? ' (retired)' : ''}`;
}

// scopeOrder sorts decisions of one item: global first, then live before
// retired, then by host.
function scopeOrder(a, b) {
  const rank = d => (d.agent_id === '' ? 0 : d.agent_retired ? 2 : 1);
  const host = d => d.display_host || d.agent_id;
  return rank(a) - rank(b) || (host(a) < host(b) ? -1 : host(a) > host(b) ? 1 : 0);
}

function cmp(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

// watchedList is the watch decisions, by kind, identity, then scope.
function watchedList(decisions) {
  return decisions.filter(d => d.action === 'watch')
    .sort((a, b) => cmp(a.kind, b.kind) || cmp(a.identity, b.identity) || scopeOrder(a, b));
}

// actionForm is a decision form with a confirm dialog. fields are the hidden
// inputs after _csrf, in order.
function actionForm(action, csrf, fields, label, confirm) {
  return `<form method="post" action="/discovered/${action}" data-confirm="${view.esc(confirm)}" class="inline-block margin-right">`
    + hidden('_csrf', csrf) + fields.map(([k, v]) => hidden(k, v)).join('')
    + `<button type="submit" class="button small">${view.esc(label)}</button></form>`;
}

// allServersText is "all <N> servers" for a global decision, N being the
// servers that report its item now (d.reporting); "all servers" when an
// older central sends no count or no server reports it.
function allServersText(d) {
  const n = d.reporting;
  if (!Number.isSafeInteger(n) || n < 1) return 'all servers';
  return n === 1 ? 'all 1 server' : `all ${n} servers`;
}

// stopForm ignores a watched item at its decision's scope.
function stopForm(csrf, d) {
  const fields = [['agent_id', d.agent_id], ['kind', d.kind], ['identity', d.identity], ['action', 'ignore'], ['tab', 'ignored']];
  if (d.agent_id === '') {
    const all = allServersText(d);
    return actionForm('decide', csrf, fields, `Stop on ${all}`,
      `Stop monitoring ${d.identity} on ${all}? It moves to Discovered > Ignored, where Watch again brings it back.`);
  }
  return actionForm('decide', csrf, fields, 'Stop monitoring',
    `Stop monitoring ${d.identity} on ${scopeText(d)}? Its check is removed and any open incident resolves`
      + ' (a resolve notification is sent). It moves to Ignored, where you can watch it again.');
}

// watchedTable lists the watch decisions; the Actions column (Stop) shows
// only to users who may decide (discovery.decide).
function watchedTable(req, list, csrf, nowMs, can = ALL) {
  const page = Math.max(1, Number.parseInt([].concat(req.query.page || '1')[0], 10) || 1);
  const rows = list.slice((page - 1) * PER_PAGE, page * PER_PAGE);
  const decide = can('discovery.decide');
  return {
    headers: [
      { title: 'Item', modifiers: { cellValueSafe: true } },
      { title: 'Kind' },
      { title: 'Scope', modifiers: { cellValueSafe: true } },
      { title: 'Approved', modifiers: { cellValueSafe: true } },
      ...(decide ? [{ title: 'Actions', modifiers: { cellValueSafe: true } }] : []),
    ],
    data: rows.map(d => [
      `${d.kind}:${d.identity}:${d.agent_id}`,
      `<strong>${view.esc(d.identity)}</strong>`,
      d.kind,
      d.agent_id === '' ? 'All servers' : view.esc(scopeText(d)),
      `by ${view.esc(d.created_by)} ${view.esc(view.ago(d.created_at, nowMs))}`,
      ...(decide ? [stopForm(csrf, d)] : []),
    ]),
    settings: {
      currentUrl: pageURL(req, 'watched'),
      emptyMessage: 'No item is watched by a decision',
      results: { total: list.length, perPage: PER_PAGE, text: `${list.length} ${list.length === 1 ? 'decision' : 'decisions'}` },
    },
  };
}

// decisionBlock is one ignore decision: who made it and, for users who may
// decide (decide), its Watch again and Un-ignore forms.
function decisionBlock(csrf, g, d, nowMs, decide) {
  const global = d.agent_id === '';
  const scope = scopeText(d);
  const watchConfirm = global
    ? `Watch ${g.identity} again on all servers? A watch on all servers overrides discovery rules that ignore it.`
      + ' To go back to the rules and defaults, use Un-ignore instead.'
    : `Watch ${g.identity} again on ${scope}? Its check comes back on the server's next push.`;
  const unConfirm = g.kind === 'systemd'
    ? `Remove the ignore of ${g.identity} on ${scope}? It goes back to Waiting, unless a rule or another decision decides it.`
    : `Remove the ignore of ${g.identity} on ${scope}? It is watched again by default, unless a rule or another decision ignores it.`;
  return '<div class="margin-bottom">'
    + `<div class="help-text">Ignored on ${view.esc(scope)} by ${view.esc(d.created_by)} ${view.esc(view.ago(d.created_at, nowMs))}</div>`
    + (decide ? actionForm('decide', csrf, [['agent_id', d.agent_id], ['kind', g.kind], ['identity', g.identity],
      ['action', 'watch'], ['tab', 'watched']], global ? 'Watch again' : `Watch again on ${scope}`, watchConfirm)
    + actionForm('undecide', csrf, [['id', d.id], ['expect_action', 'ignore'], ['tab', 'ignored'], ['identity', g.identity]],
      global ? 'Un-ignore' : `Un-ignore on ${scope}`, unConfirm) : '')
    + '</div>';
}

function oneItemHref(g) {
  return `/discovered?tab=ignored&kind=${encodeURIComponent(g.kind)}&identity=${encodeURIComponent(g.identity)}`;
}

// ignoredActions explains why an ignored group is ignored: its ignore
// decisions (each with Watch again and Un-ignore), the rules that ignore it
// and the builtin ignores. more lists every decision instead of the first
// SHOWN_DECISIONS per-server ones. decide is false for a user who may not
// decide: the explanation stays, the forms go.
function ignoredActions(csrf, g, nowMs, more, decide) {
  const ds = (Array.isArray(g.decisions) ? g.decisions : []).filter(d => d.action === 'ignore').sort(scopeOrder);
  const rules = Array.isArray(g.rules) ? g.rules : [];
  const builtin = Number(g.builtin) || 0;
  const globals = ds.filter(d => d.agent_id === '');
  const servers = ds.filter(d => d.agent_id !== '');
  const shown = more ? servers : servers.slice(0, SHOWN_DECISIONS);
  const rest = servers.length - shown.length;
  const serverCount = n => `${view.esc(n)} ${Number(n) === 1 ? 'server' : 'servers'}`;
  let out = [...globals, ...shown].map(d => decisionBlock(csrf, g, d, nowMs, decide)).join('');
  if (rest > 0) {
    out += `<div class="help-text">and ${view.esc(rest)} more servers: <a href="${view.esc(oneItemHref(g))}">show all</a></div>`;
  }
  for (const r of rules) {
    const name = r.file === 'ui'
      ? `<a href="${view.esc(`/settings/discovery-rules/${encodeURIComponent(r.name)}/edit`)}">${view.esc(r.name)}</a>`
      : `${view.esc(r.name)} (${view.esc(r.file)})`;
    out += `<div class="help-text">Ignored by rule ${name} on ${serverCount(r.count)}</div>`;
  }
  if (builtin > 0) out += `<div class="help-text">Never watched by the agent on ${serverCount(builtin)} (a build-tool daemon or the agent's own upgrade unit)</div>`;
  return out || '<span class="help-text">No ignore decision or rule is listed for this item (central may be older than uptight-web; upgrade central).</span>';
}

// pageURL is the current page with the tab always explicit, so page links
// keep it.
function pageURL(req, tab) {
  const base = view.selfURL(req, ['tab']);
  return `${base}${base.includes('?') ? '&' : '?'}tab=${tab}`;
}

// javaVendors is a java group's runtime line, "Java: Eclipse Temurin (2),
// Azul Zulu (1)", linking the Inventory → Java page for the item; '' for
// other kinds and when no host's vendor is known (an older agent or
// central).
function javaVendors(g) {
  if (g.kind !== 'java') return '';
  const text = javaRuntime.vendorSummary(g.vendors);
  if (!text) return '';
  return `<div class="help-text" data-java-vendors>Java: <a href="/inventory/java?${view.esc(view.qs({ q: g.identity }))}">${view.esc(text)}</a></div>`;
}

// table is the Waiting or Ignored tab. can is res.locals.can: a Waiting tab
// with nothing the user may do has no Actions column; the Ignored tab keeps
// it for the explanation.
function table(req, groups, tab, csrf, nowMs, more, can = ALL) {
  const page = Math.max(1, Number.parseInt([].concat(req.query.page || '1')[0], 10) || 1);
  const rows = groups.slice((page - 1) * PER_PAGE, page * PER_PAGE);
  const decide = can('discovery.decide');
  const actions = tab === 'ignored' || decide || can('config.write');
  return {
    headers: [
      { title: 'Item', modifiers: { cellValueSafe: true } },
      { title: 'Kind' },
      { title: 'Found on', modifiers: { cellValueSafe: true } },
      { title: 'State', modifiers: { cellValueSafe: true } },
      ...(actions ? [{ title: 'Actions', modifiers: { cellValueSafe: true } }] : []),
    ],
    data: rows.map(g => {
      const hs = (g.hosts || []).slice(0, SHOWN_HOSTS).map(h => view.esc(h.display_host)).join(', ');
      const extra = g.count > SHOWN_HOSTS ? ` and ${view.esc(g.count - SHOWN_HOSTS)} more` : '';
      return [
        `${g.kind}:${g.identity}`,
        `<strong>${view.esc(g.identity)}</strong>`
          + (g.description ? `<div class="help-text">${view.esc(g.description)}</div>` : '')
          + javaVendors(g),
        g.kind,
        `${view.esc(g.count)} ${g.count === 1 ? 'server' : 'servers'}<div class="help-text">`
          + `${g.count === 0 ? 'No server ignores it now' : `${hs}${extra}`}</div>`,
        stateCell(g.states),
        ...(actions ? [tab === 'ignored' ? ignoredActions(csrf, g, nowMs, more, decide) : waitingActions(csrf, g, can)] : []),
      ];
    }),
    settings: {
      currentUrl: pageURL(req, tab),
      emptyMessage: tab === 'ignored' ? 'Nothing is ignored' : 'Nothing is waiting for approval',
      results: { total: groups.length, perPage: PER_PAGE, text: `${groups.length} ${groups.length === 1 ? 'group' : 'groups'}` },
    },
  };
}

function register(app, { api }) {
  app.get('/discovered', async (req, res) => {
    const first = [].concat(req.query.tab || [])[0];
    const tab = TABS.includes(first) ? first : 'waiting';
    const actor = res.locals.actor;
    const listQuery = status => ({ status, hosts_limit: HOSTS_LIMIT });
    const [waiting, ignored, decisions] = await Promise.all([
      api.request('GET', '/api/v1/discovered', { actor, query: listQuery('waiting') }),
      api.request('GET', '/api/v1/discovered', { actor, query: listQuery('ignored') }),
      api.request('GET', '/api/v1/discovery/decisions', { actor }),
    ]);
    const lists = { waiting: Array.isArray(waiting.data) ? waiting.data : [], ignored: Array.isArray(ignored.data) ? ignored.data : [] };
    const watched = watchedList(Array.isArray(decisions.data) ? decisions.data : []);
    const watchedCount = watched.filter(d => !d.agent_retired).length;
    // The one-item view of the Ignored tab: only the group with exactly this
    // kind and identity, with all of its decisions.
    const q = name => {
      const v = [].concat(req.query[name] || [])[0];
      return typeof v === 'string' && v !== '' && v.length <= MAX_QUERY ? v : '';
    };
    const only = tab === 'ignored' && q('kind') && q('identity') ? { kind: q('kind'), identity: q('identity') } : null;
    const shownIgnored = only ? lists.ignored.filter(g => g.kind === only.kind && g.identity === only.identity) : lists.ignored;
    const csrf = res.locals.csrfToken;
    const now = res.locals.now;
    res.render(req.query.partial === '1' ? 'partials/discovered-live' : 'discovered', {
      active: 'discovered',
      title: 'Discovered',
      tabs: [
        { key: 'waiting', text: `Waiting (${lists.waiting.length})`, href: '/discovered?tab=waiting' },
        { key: 'watched', text: `Watched (${watchedCount})`, href: '/discovered?tab=watched' },
        { key: 'ignored', text: `Ignored (${lists.ignored.length})`, href: '/discovered?tab=ignored' },
      ],
      tab,
      only: only ? only.identity : '',
      tableOptions: () => {
        const can = res.locals.can;
        if (tab === 'watched') return watchedTable(req, watched, csrf, now, can);
        if (tab === 'ignored') return table(req, shownIgnored, tab, csrf, now, Boolean(only), can);
        return table(req, lists.waiting, tab, csrf, now, false, can);
      },
    });
  });

  app.post('/discovered/decide', async (req, res) => {
    const json = {
      agent_id: field(req.body, 'agent_id'),
      kind: field(req.body, 'kind'),
      identity: field(req.body, 'identity'),
      action: field(req.body, 'action'),
    };
    const clear = field(req.body, 'clear_server_watches') === '1';
    if (clear) json.clear_server_watches = true;
    const base = tabBase(req.body);
    let resp;
    try {
      resp = await api.request('POST', '/api/v1/discovery/decisions', { actor: res.locals.actor, json, expect: [201] });
    } catch (err) {
      if (!(err instanceof ApiError) || ![400, 404].includes(err.status)) throw err;
      return res.redirect(303, flashURL(base, 'error', err.message));
    }
    // An older central ignores clear_server_watches and answers without
    // `cleared`: the per-server approvals still watch the item, so this must
    // not say "Stopped monitoring".
    if (clear && !Array.isArray(resp.data && resp.data.cleared)) {
      return res.redirect(303, flashURL(base, 'error', OLD_CENTRAL));
    }
    const ignore = json.action === 'ignore';
    const code = validTab(req.body) ? (ignore ? 'stopped' : 'rewatched') : (ignore ? 'ignored' : 'approved');
    return res.redirect(303, flashURL(base, code, json.identity));
  });

  app.post('/discovered/undecide', async (req, res) => {
    const id = field(req.body, 'id');
    if (!/^\d{1,18}$/.test(id)) return res.redirect(303, flashURL('/discovered?tab=ignored', 'error', 'invalid decision'));
    const expectAction = field(req.body, 'expect_action');
    const query = EXPECT_ACTIONS.includes(expectAction) ? { action: expectAction } : undefined;
    const errorBase = validTab(req.body) ? tabBase(req.body) : '/discovered?tab=ignored';
    try {
      await api.request('DELETE', apiPath('discovery', 'decisions', id), { actor: res.locals.actor, query, expect: [204] });
    } catch (err) {
      if (!(err instanceof ApiError) || ![404, 409].includes(err.status)) throw err;
      const text = err.status === 404 ? 'decision already removed' : 'decision changed since the page loaded; reload and try again';
      return res.redirect(303, flashURL(errorBase, 'error', text));
    }
    return res.redirect(303, flashURL(tabBase(req.body), 'unignored', field(req.body, 'identity')));
  });

  app.post('/discovered/rule', async (req, res) => {
    const kind = field(req.body, 'kind');
    const identity = field(req.body, 'identity');
    const tags = parseTags(field(req.body, 'tags'));
    if (!tags) return res.redirect(303, flashURL('/discovered', 'error', TAGS_REQUIRED));
    const name = field(req.body, 'name').trim() || `watch-${slug(identity)}`;
    const spec = JSON.stringify({ name, action: 'watch', kind, identity: [identity], on: { tags } });
    try {
      await api.request('POST', '/api/v1/config/discovery-rules', { actor: res.locals.actor, json: { spec }, expect: [201] });
    } catch (err) {
      if (!(err instanceof ApiError) || ![409, 422].includes(err.status)) throw err;
      const problems = err.data && err.data.problems;
      const first = Array.isArray(problems) && typeof problems[0] === 'string' ? problems[0] : err.message;
      return res.redirect(303, flashURL('/discovered', 'error', first));
    }
    return res.redirect(303, flashURL('/discovered', 'rule_created', name));
  });
}

module.exports = { register, slug, javaVendors };
