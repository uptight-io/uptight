'use strict';

// Settings → Users (user.manage): the list with the pending badge, one
// user's page, and the forms that create users, set (and so pin) a role,
// unpin it, disable, enable and sign a user out everywhere. Central checks
// every change; this page only offers what the admin may do. settings.js
// shows the tab and calls register.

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

// userPage loads one user: the profile, identities, tokens and sessions.
async function userPage(req, res, api, id) {
  const actor = res.locals.actor;
  const [detail, sessions] = await Promise.all([
    api.request('GET', apiPath('users', id), { actor }),
    api.request('GET', apiPath('users', id, 'sessions'), { actor }),
  ]);
  const d = detail.data || {};
  const user = acc.cleanUser(d.user);
  if (!user) throw new ApiError(404, { error: 'user not found' });
  const ceiling = acc.ceilingOf(res);
  return {
    partial: 'settings-users-detail',
    user,
    identities: (Array.isArray(d.identities) ? d.identities : [])
      .filter(i => i && typeof i === 'object')
      .map(i => ({ provider: String(i.provider || ''), subject: String(i.subject || ''), email: String(i.email || ''), lastLoginAt: i.last_login_at || null })),
    tokens: acc.items({ items: d.tokens }, acc.cleanToken),
    sessions: acc.items(sessions.data, acc.cleanSession),
    roles: acc.rolesUpTo(ceiling),
    ceiling,
    roleText: acc.ROLE_TEXT,
    self: user.id === myUserId(res),
    isPending,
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

  app.post('/settings/users/:id/sessions/revoke', idRoute((req, res, id) => change(req, res,
    () => api.request('DELETE', apiPath('users', id, 'sessions'), { actor: res.locals.actor }),
    a => {
      const n = a && a.data && Number.isSafeInteger(a.data.revoked) ? a.data.revoked : 0;
      return `signed out of ${n} ${n === 1 ? 'session' : 'sessions'}`;
    })));
}

module.exports = { register, usersTab, pendingCount, filtersOf, USERS };
