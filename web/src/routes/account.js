'use strict';

// /account (self): who you are, your own API and MCP tokens, and your
// sign-in sessions. Every user has it, whatever their role. A new token is
// shown once, in the answer to the create POST.

const { ApiError, apiPath } = require('../api');
const { flashURL, safeReturn } = require('../flash');
const acc = require('../accounts');
const view = require('../view');
const { createAndShow, revoke } = require('./tokens');

const ACCOUNT = '/account';

// mine runs GET path (/me/tokens or /me/sessions) and returns its data, or
// null when central cannot answer for this credential: an older central
// (404) or a credential without a user (400 no_user).
async function mine(api, res, path) {
  try {
    const { data } = await api.request('GET', path, { actor: res.locals.actor });
    return data || {};
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || (err.status === 400 && err.reason === 'no_user'))) return null;
    throw err;
  }
}

async function page(req, res, api, { created = null } = {}) {
  const me = await res.loadMe();
  const user = me && me.user;
  let tokens = null;
  let sessions = null;
  if (user) {
    [tokens, sessions] = await Promise.all([mine(api, res, '/api/v1/me/tokens'), mine(api, res, '/api/v1/me/sessions')]);
  }
  res.render('account', {
    title: 'Your account',
    active: 'account',
    view,
    me,
    user,
    // No /me (an older central): there are no accounts to show.
    unsupported: !me,
    mode: me ? me.mode : 'header',
    tokens: tokens ? acc.items(tokens, acc.cleanToken) : [],
    tokensSupported: tokens !== null,
    mcpEnabled: !!(tokens && tokens.mcp_enabled === true),
    sessions: sessions ? acc.items(sessions, acc.cleanSession) : [],
    sessionsSupported: sessions !== null,
    roles: user ? acc.rolesUpTo(me.role, acc.TOKEN_ROLES) : [],
    roleText: acc.ROLE_TEXT,
    created,
    returnTo: ACCOUNT,
  });
}

// sessionChange runs a DELETE on your sessions and comes back with the
// outcome.
async function sessionChange(req, res, api, path, query, ok) {
  const raw = acc.field(req.body, 'return_to');
  const back = raw === '' ? ACCOUNT : safeReturn(raw);
  let answer;
  try {
    answer = await api.request('DELETE', path, { actor: res.locals.actor, query, expect: [200, 204] });
  } catch (err) {
    const why = acc.refusal(err);
    if (why) return res.redirect(303, flashURL(back, 'error', why));
    throw err;
  }
  return res.redirect(303, flashURL(back, 'saved', ok(answer)));
}

function register(app, { api }) {
  app.get('/account', (req, res) => page(req, res, api));

  app.post('/account/tokens', (req, res) => createAndShow(req, res, api, {
    path: '/api/v1/me/tokens',
    back: ACCOUNT,
    owner: false,
    show: created => page(req, res, api, { created }),
  }));

  app.post('/account/tokens/:id/revoke', (req, res, next) => {
    if (!acc.ID.test(req.params.id)) return next();
    return revoke(req, res, api, apiPath('me', 'tokens', req.params.id), ACCOUNT);
  });

  app.post('/account/sessions/:id/revoke', (req, res, next) => {
    if (!acc.ID.test(req.params.id)) return next();
    return sessionChange(req, res, api, apiPath('me', 'sessions', req.params.id), undefined, () => 'session signed out');
  });

  // Every other session; this one stays (sign out ends it).
  app.post('/account/sessions/revoke-others', (req, res) => sessionChange(req, res, api, '/api/v1/me/sessions', { keep_current: '1' },
    a => {
      const n = a && a.data && Number.isSafeInteger(a.data.revoked) ? a.data.revoked : 0;
      return `signed out of ${n} other ${n === 1 ? 'session' : 'sessions'}`;
    }));
}

module.exports = { register };
