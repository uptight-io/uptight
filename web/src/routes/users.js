'use strict';

// Settings → Users (user.manage): the list with the pending badge, one
// user's page, and the forms that create users, set (and so pin) a role,
// unpin it, disable, enable and sign a user out everywhere. Central checks
// every change; this page only offers what the admin may do. settings.js
// shows the tab and calls register.
//
// For a person who signs in to Uptight itself (native sign-in) the admin
// can also create a setup or password reset link (shown once), remove
// their two-factor or a passkey, and unlock a locked password.

const { ApiError, apiPath } = require('../api');
const { flashURL, safeReturn } = require('../flash');
const { ROLES } = require('../perm');
const acc = require('../accounts');

const USERS = '/settings?tab=users';
const STATUSES = ['active', 'invited', 'disabled'];
const MAX_QUERY = 100;

function first(v) {
  return [].concat(v === undefined ? [] : v).find(s => typeof s === 'string');
}

// filtersOf reads the list filters from the query: view=pending, or status,
// role and q.
function filtersOf(query) {
  const pending = first(query.view) === 'pending';
  const status = first(query.status);
  const role = first(query.role);
  const q = (first(query.q) || '').trim().slice(0, MAX_QUERY);
  return {
    pending,
    status: !pending && STATUSES.includes(status) ? status : '',
    role: !pending && ROLES.includes(role) ? role : '',
    q,
  };
}

// isPending is a user waiting for access: active with role none.
function isPending(u) {
  return u.status === 'active' && u.role === 'none';
}

function myUserId(res) {
  const me = res.locals.me;
  return me && me.user && me.user.id ? me.user.id : 0;
}

// usersTab loads the Users tab. A central without the users API (older
// than 0.11) answers 404: the tab says so.
async function usersTab(req, res, api) {
  const filters = filtersOf(req.query);
  const query = filters.pending ? { status: 'active', role: 'none' } : { status: filters.status, role: filters.role };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/users', { actor: res.locals.actor, query: { ...query, q: filters.q } }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) return { partial: 'settings-users', unsupported: true, users: [], pending: 0, filters };
    throw err;
  }
  // Pending users first, so they are not missed; then central's order.
  const users = acc.items(data, acc.cleanUser);
  users.sort((a, b) => Number(isPending(b)) - Number(isPending(a)));
  const ceiling = acc.ceilingOf(res);
  return {
    partial: 'settings-users',
    unsupported: false,
    users,
    pending: data && Number.isSafeInteger(data.pending) ? data.pending : 0,
    filters,
    roles: acc.rolesUpTo(ceiling),
    ceiling,
    roleText: acc.ROLE_TEXT,
    meId: myUserId(res),
    mode: res.locals.me ? res.locals.me.mode : 'header',
    isPending,
  };
}

// LINK_PATH_RE and LINK_CODE_RE check a setup link central created
// before it is shown.
const LINK_PATH_RE = /^\/auth\/[a-z-]{1,32}$/;
const LINK_CODE_RE = /^[A-Za-z0-9_-]{16,256}$/;

// setupLinkOf turns central's setup-link answer into what the page shows:
// the link (central's public_url, the path, # and the code; the code is in
// the fragment, so it reaches no server log), its purpose and expiry.
// origin is '' when public_url is unset in central's server.yaml: the link
// then starts with the path and the page says to add this site's address.
function setupLinkOf(data, origin) {
  const d = data && typeof data === 'object' ? data : {};
  if (typeof d.path !== 'string' || !LINK_PATH_RE.test(d.path) || typeof d.code !== 'string' || !LINK_CODE_RE.test(d.code)) return null;
  return {
    url: `${origin || ''}${d.path}#${d.code}`,
    relative: !origin,
    purpose: d.purpose === 'reset' ? 'reset' : 'setup',
    expiresAt: typeof d.expires_at === 'string' && !Number.isNaN(Date.parse(d.expires_at)) ? d.expires_at : null,
  };
}

// userPage loads one user: the profile, identities, tokens and sessions.
// setupLink is a link just created, shown once.
async function userPage(req, res, api, id, { setupLink = null } = {}) {
  const actor = res.locals.actor;
  const [detail, sessions] = await Promise.all([
    api.request('GET', apiPath('users', id), { actor }),
    api.request('GET', apiPath('users', id, 'sessions'), { actor }),
  ]);
  const d = detail.data || {};
  const user = acc.cleanUser(d.user);
  if (!user) throw new ApiError(404, { error: 'user not found' });
  // Central answers whether they have a password and two-factor next to
  // the user, not inside it (the list's users never carry them).
  if (typeof d.has_password === 'boolean') user.hasPassword = d.has_password;
  if (typeof d.totp === 'boolean') user.totp = d.totp;
  // Their passkeys come next to the user too (an older central has none).
  const passkeys = acc.items({ items: d.passkeys }, acc.cleanPasskey);
  if (Array.isArray(d.passkeys)) user.passkeys = passkeys.length;
  const ceiling = acc.ceilingOf(res);
  return {
    partial: 'settings-users-detail',
    user,
    identities: (Array.isArray(d.identities) ? d.identities : [])
      .filter(i => i && typeof i === 'object')
      .map(i => ({ provider: String(i.provider || ''), subject: String(i.subject || ''), email: String(i.email || ''), lastLoginAt: i.last_login_at || null })),
    tokens: acc.items({ items: d.tokens }, acc.cleanToken),
    passkeys,
    sessions: acc.items(sessions.data, acc.cleanSession),
    roles: acc.rolesUpTo(ceiling),
    ceiling,
    roleText: acc.ROLE_TEXT,
    self: user.id === myUserId(res),
    isPending,
    setupLink,
    // The page of a new link answers a POST; its forms go back to the
    // user's page, which has a GET.
    returnTo: userURL(user.id),
  };
}

// pendingCount is the number of users waiting for access, for the Users
// tab's badge; 0 when central cannot say.
async function pendingCount(res, api) {
  try {
    const { data } = await api.request('GET', '/api/v1/users', { actor: res.locals.actor, query: { status: 'active', role: 'none' } });
    return data && Number.isSafeInteger(data.pending) ? data.pending : 0;
  } catch {
    return 0;
  }
}

// backTo is the page a user form returns to: its return_to, or the list.
function backTo(req) {
  const raw = acc.field(req.body, 'return_to');
  return raw === '' ? USERS : safeReturn(raw);
}

function userURL(id) {
  return `/settings/users/${id}`;
}

// change runs one users API call and redirects back with the outcome. A
// refused change (the last admin, your own account, a role above yours…)
// comes back as the page's error message; anything else goes to the
// error page.
async function change(req, res, call, ok) {
  const back = backTo(req);
  let answer;
  try {
    answer = await call();
  } catch (err) {
    const why = acc.refusal(err);
    if (why) return res.redirect(303, flashURL(back, 'error', why));
    throw err;
  }
  return res.redirect(303, flashURL(back, 'saved', ok(answer)));
}

// SIGN_IN_REFUSALS words the refusals of the sign-in admin actions.
const SIGN_IN_REFUSALS = Object.freeze({
  no_totp: 'This user has no two-factor to remove',
  no_passkey: 'That passkey is no longer there',
});

// signInRefusal is the sentence for a refused sign-in admin action, or ''
// (the caller rethrows err).
// Central names it in "error" or, users-API style, in "reason".
function signInRefusal(err) {
  if (!(err instanceof ApiError)) return '';
  const code = err.data && typeof err.data.error === 'string' ? err.data.error : '';
  const known = [code, err.reason].find(c => Object.prototype.hasOwnProperty.call(SIGN_IN_REFUSALS, c));
  if (known) return SIGN_IN_REFUSALS[known];
  return acc.refusal(err);
}

function nameOf(answer, fallback) {
  const u = answer && answer.data && acc.cleanUser(answer.data.user);
  return u ? u.username : fallback;
}

function register(app, { api, renderPage }) {
  const idRoute = fn => (req, res, next) => (acc.ID.test(req.params.id) ? fn(req, res, req.params.id) : next());

  app.get('/settings/users/:id', idRoute((req, res, id) => renderPage(req, res, 'users', () => userPage(req, res, api, id))));

  app.post('/settings/users', async (req, res) => {
    const body = {
      username: acc.field(req.body, 'username').trim(),
      display_name: acc.field(req.body, 'display_name').trim(),
      email: acc.field(req.body, 'email').trim(),
      kind: acc.field(req.body, 'kind') === 'service' ? 'service' : 'person',
      role: acc.field(req.body, 'role'),
    };
    if (!body.username) return res.redirect(303, flashURL(USERS, 'error', 'Give the user a username'));
    if (!ROLES.includes(body.role)) return res.redirect(303, flashURL(USERS, 'error', 'Choose a role'));
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/users', { actor: res.locals.actor, json: body, expect: [201] }));
    } catch (err) {
      const why = acc.refusal(err);
      if (why) return res.redirect(303, flashURL(USERS, 'error', why));
      throw err;
    }
    const u = acc.cleanUser(data && data.user);
    const what = body.kind === 'service' ? 'service account' : 'user';
    if (!u) return res.redirect(303, flashURL(USERS, 'saved', `${what} ${body.username} created`));
    return res.redirect(303, flashURL(userURL(u.id), 'saved', `${what} ${u.username} created`));
  });

  app.post('/settings/users/:id/role', idRoute((req, res, id) => {
    const role = acc.field(req.body, 'role');
    if (!ROLES.includes(role)) return res.redirect(303, flashURL(backTo(req), 'error', 'Choose a role'));
    return change(req, res,
      () => api.request('PUT', apiPath('users', id, 'role'), { actor: res.locals.actor, json: { role } }),
      a => `${nameOf(a, `user ${id}`)} now has the ${role} role`);
  }));

  app.post('/settings/users/:id/unpin', idRoute((req, res, id) => change(req, res,
    () => api.request('POST', apiPath('users', id, 'unpin'), { actor: res.locals.actor }),
    a => `${nameOf(a, `user ${id}`)}'s role is no longer pinned`)));

  app.post('/settings/users/:id/disable', idRoute((req, res, id) => change(req, res,
    () => api.request('POST', apiPath('users', id, 'disable'), { actor: res.locals.actor }),
    a => `${nameOf(a, `user ${id}`)} is disabled`)));

  app.post('/settings/users/:id/enable', idRoute((req, res, id) => change(req, res,
    () => api.request('POST', apiPath('users', id, 'enable'), { actor: res.locals.actor }),
    a => `${nameOf(a, `user ${id}`)} is enabled`)));

  // A setup link (no password yet) or a password reset link. It is shown
  // once, in the answer to this POST, never in a URL; central keeps only
  // its hash.
  app.post('/settings/users/:id/setup-link', idRoute(async (req, res, id) => {
    // The link opens /auth/setup, which only native sign-in serves.
    if (req.app.locals.nativeAuth !== true) return res.redirect(303, flashURL(userURL(id), 'error', 'Setup links need native sign-in (auth.mode: native in central\'s server.yaml)'));
    let data;
    try {
      ({ data } = await api.request('POST', apiPath('users', id, 'setup-link'), { actor: res.locals.actor }));
    } catch (err) {
      const why = signInRefusal(err);
      if (why) return res.redirect(303, flashURL(userURL(id), 'error', why));
      throw err;
    }
    const setupLink = setupLinkOf(data, req.app.locals.publicOrigin);
    if (!setupLink) throw new ApiError(502, { error: 'unexpected answer from the Uptight API' });
    res.set('Cache-Control', 'no-store');
    return renderPage(req, res, 'users', () => userPage(req, res, api, id, { setupLink }));
  }));

  app.post('/settings/users/:id/totp/remove', idRoute(async (req, res, id) => {
    const back = backTo(req);
    try {
      await api.request('DELETE', apiPath('users', id, 'totp'), { actor: res.locals.actor, expect: [200, 204] });
    } catch (err) {
      const why = signInRefusal(err);
      if (why) return res.redirect(303, flashURL(back, 'error', why));
      throw err;
    }
    return res.redirect(303, flashURL(back, 'saved', 'two-factor removed'));
  }));

  // Removing a passkey ends the sessions that signed in with it (never the
  // admin's own). Central asks to confirm who you are first.
  app.post('/settings/users/:id/passkeys/:pid/remove', idRoute(async (req, res, id) => {
    const back = backTo(req);
    const pid = req.params.pid;
    if (!acc.ID.test(pid)) return res.redirect(303, flashURL(back, 'error', SIGN_IN_REFUSALS.no_passkey));
    let answer;
    try {
      answer = await api.request('DELETE', apiPath('users', id, 'passkeys', pid), { actor: res.locals.actor, expect: [200, 204] });
    } catch (err) {
      const why = signInRefusal(err);
      if (why) return res.redirect(303, flashURL(back, 'error', why));
      throw err;
    }
    return res.redirect(303, flashURL(back, 'saved', acc.passkeyRemoved(answer)));
  }));

  app.post('/settings/users/:id/unlock', idRoute((req, res, id) => change(req, res,
    () => api.request('POST', apiPath('users', id, 'unlock'), { actor: res.locals.actor }),
    a => `${nameOf(a, `user ${id}`)} is unlocked`)));

  app.post('/settings/users/:id/sessions/revoke', idRoute((req, res, id) => change(req, res,
    () => api.request('DELETE', apiPath('users', id, 'sessions'), { actor: res.locals.actor }),
    a => {
      const n = a && a.data && Number.isSafeInteger(a.data.revoked) ? a.data.revoked : 0;
      return `signed out of ${n} ${n === 1 ? 'session' : 'sessions'}`;
    })));
}

module.exports = { register, usersTab, pendingCount, filtersOf, setupLinkOf, USERS };
