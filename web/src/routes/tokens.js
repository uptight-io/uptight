'use strict';

// Settings → Tokens (token.manage): every user's API and MCP tokens, the
// read-only list of server.yaml credentials, and the form that creates a
// token for a service account (or for yourself). A new token is shown once,
// in the answer to the create POST, never in a URL. settings.js shows the
// tab and calls register.

const { ApiError, apiPath } = require('../api');
const { flashURL, safeReturn } = require('../flash');
const acc = require('../accounts');

const TOKENS = '/settings?tab=tokens';

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

// configTokens keeps central's list of server.yaml credentials (names and
// what they open; never their values).
function configTokens(data) {
  return (data && Array.isArray(data.config) ? data.config : [])
    .filter(c => c && typeof c.name === 'string')
    .map(c => ({ name: c.name, kind: String(c.kind || ''), access: String(c.access || '') }));
}

// tokensTab loads the Tokens tab; created is the token just made, shown
// once. A central without the tokens API (older than 0.11) answers 404: the
// tab says so.
async function tokensTab(req, res, api, { created = null } = {}) {
  const actor = res.locals.actor;
  const showAll = first(req.query.all) === '1';
  let list;
  let services;
  try {
    [list, services] = await Promise.all([
      api.request('GET', '/api/v1/tokens', { actor, query: { all: showAll ? '1' : undefined } }),
      api.request('GET', '/api/v1/users', { actor, query: { kind: 'service', status: 'active' } }),
    ]);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { partial: 'settings-tokens', unsupported: true };
    throw err;
  }
  const me = res.locals.me;
  // Owners a token can be created for: service accounts, and you.
  const owners = acc.items(services.data, acc.cleanUser).filter(u => u.kind === 'service')
    .map(u => ({ id: u.id, text: `${u.username} (service account, ${u.role})`, role: u.role }));
  if (me && me.user && me.user.id) owners.push({ id: me.user.id, text: `${me.user.username} (you)`, role: me.role });
  const asked = Number(first(req.query.owner));
  return {
    partial: 'settings-tokens',
    unsupported: false,
    tokens: acc.items(list.data, acc.cleanToken),
    configTokens: configTokens(list.data),
    mcpEnabled: !!(list.data && list.data.mcp_enabled === true),
    owners,
    owner: owners.some(o => o.id === asked) ? asked : 0,
    roles: acc.rolesUpTo(acc.ceilingOf(res), acc.TOKEN_ROLES),
    roleText: acc.ROLE_TEXT,
    showAll,
    created,
    // The page of a new token answers POST /settings/tokens; its revoke
    // and dismiss forms go back to the tab, which has a GET.
    ...(created ? { returnTo: TOKENS } : {}),
  };
}

// created keeps central's 201 answer: { token, item }, or null.
function createdToken(data) {
  const item = data && acc.cleanToken(data.item);
  if (!item || typeof data.token !== 'string' || !/^upt_(api|mcp)_[A-Za-z0-9_-]{16,128}$/.test(data.token)) return null;
  return { token: data.token, item };
}

// createAndShow creates a token with central (method and path) from the
// form and renders show(created), the one page that shows the token. A
// refused token goes back to back with the reason.
async function createAndShow(req, res, api, { path, back, owner, show }) {
  const { body, error } = acc.tokenRequest(req.body);
  if (error) return res.redirect(303, flashURL(back, 'error', error));
  if (!owner) delete body.owner_id;
  let data;
  try {
    ({ data } = await api.request('POST', path, { actor: res.locals.actor, json: body, expect: [201] }));
  } catch (err) {
    const why = acc.refusal(err);
    if (why) return res.redirect(303, flashURL(back, 'error', why));
    throw err;
  }
  const created = createdToken(data);
  if (!created) throw new ApiError(502, { error: 'unexpected answer from the Uptight API' });
  // The token is in this page only: no cache may keep it.
  res.set('Cache-Control', 'no-store');
  return show(created);
}

// revoke revokes a token with central and goes back with the outcome.
async function revoke(req, res, api, path, fallback) {
  const raw = acc.field(req.body, 'return_to');
  const back = raw === '' ? fallback : safeReturn(raw);
  const name = acc.field(req.body, 'name').slice(0, 64);
  try {
    await api.request('DELETE', path, { actor: res.locals.actor, expect: [204] });
  } catch (err) {
    const why = acc.refusal(err);
    if (why) return res.redirect(303, flashURL(back, 'error', why));
    throw err;
  }
  return res.redirect(303, flashURL(back, 'saved', name ? `token ${name} revoked` : 'token revoked'));
}

function register(app, { api, renderPage }) {
  app.post('/settings/tokens', (req, res) => createAndShow(req, res, api, {
    path: '/api/v1/tokens',
    back: TOKENS,
    owner: true,
    show: created => renderPage(req, res, 'tokens', () => tokensTab(req, res, api, { created })),
  }));

  app.post('/settings/tokens/:id/revoke', (req, res, next) => {
    if (!acc.ID.test(req.params.id)) return next();
    return revoke(req, res, api, apiPath('tokens', req.params.id), TOKENS);
  });
}

module.exports = { register, tokensTab, createAndShow, revoke, createdToken, TOKENS };
