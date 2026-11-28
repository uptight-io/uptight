'use strict';

// Shared by the admin pages (Settings → Users and Tokens) and the Account
// page: the users and tokens central returns, cleaned for the views, the
// roles a form may offer, the token create body, and which refusals of
// central's users and tokens API go back to the page as a message.

const { ApiError } = require('./api');
const { ROLES } = require('./perm');

const ID = /^\d{1,18}$/;
const MAX_TEXT = 256;

// Roles a token can have: a token with role none could do nothing.
const TOKEN_ROLES = ROLES.filter(r => r !== 'none');

// ROLE_TEXT says what each role may do, for the role pickers.
const ROLE_TEXT = Object.freeze({
  none: 'none (waiting for access)',
  viewer: 'viewer (read only)',
  responder: 'responder (ack, mute, maintenance, Run now)',
  editor: 'editor (change the config)',
  admin: 'admin (users, tokens, fleet, secrets)',
});

// The 403 reasons of the users and tokens API that refuse one change; the
// page says why. Other 403s (a missing permission, step-up) go to the error
// handler in app.js.
const REFUSED_403 = new Set(['role_above_own', 'personal_token_of_another_user', 'token_cannot_create_tokens']);

// The 400 reasons about uptight-web's own credential, not about the form.
const GLOBAL_400 = new Set(['relay_header_without_relay', 'api_token_cannot_name_user', 'header_not_accepted']);

// refusal is the sentence to show for a refused change, or '' when err is
// not a refusal of this one change (the caller rethrows it).
function refusal(err) {
  if (!(err instanceof ApiError)) return '';
  if (err.status === 400 && !GLOBAL_400.has(err.reason)) return err.message;
  if (err.status === 403 && REFUSED_403.has(err.reason)) return err.message;
  if (err.status === 404 || err.status === 409) return err.message;
  return '';
}

function str(v) {
  return typeof v === 'string' ? v.slice(0, MAX_TEXT) : '';
}

function time(v) {
  return typeof v === 'string' && !Number.isNaN(Date.parse(v)) ? v : null;
}

function role(v) {
  return ROLES.includes(v) ? v : '';
}

function count(v) {
  return Number.isSafeInteger(v) && v >= 0 ? v : 0;
}

// cleanUser keeps a user of the users API with known fields only, or null.
function cleanUser(u) {
  if (!u || typeof u !== 'object' || !Number.isSafeInteger(u.id) || typeof u.username !== 'string') return null;
  return {
    id: u.id,
    username: str(u.username),
    displayName: str(u.display_name),
    email: str(u.email),
    kind: u.kind === 'service' ? 'service' : 'person',
    origin: u.origin === 'native' ? 'native' : 'header',
    role: role(u.role),
    roleSource: str(u.role_source),
    pinned: u.pinned === true,
    status: ['active', 'invited', 'disabled'].includes(u.status) ? u.status : 'active',
    locked: u.locked === true,
    lastLoginAt: time(u.last_login_at),
    lastSeenAt: time(u.last_seen_at),
    createdAt: time(u.created_at),
    createdBy: str(u.created_by),
    disabledAt: time(u.disabled_at),
    disabledBy: str(u.disabled_by),
    hasPassword: u.has_password === true,
    totp: u.totp === true,
    identities: count(u.identities),
    liveTokens: count(u.live_tokens),
    lastTokenUse: time(u.last_token_use),
  };
}

// cleanToken keeps a token of the tokens API with known fields only, or null.
function cleanToken(t) {
  if (!t || typeof t !== 'object' || !Number.isSafeInteger(t.id) || typeof t.name !== 'string') return null;
  return {
    id: t.id,
    name: str(t.name),
    kind: t.kind === 'mcp' ? 'mcp' : 'api',
    display: str(t.display),
    ownerId: Number.isSafeInteger(t.owner_id) ? t.owner_id : 0,
    owner: str(t.owner),
    ownerKind: t.owner_kind === 'service' ? 'service' : 'person',
    ownerStatus: str(t.owner_status),
    role: role(t.role),
    effectiveRole: role(t.effective_role),
    createdAt: time(t.created_at),
    createdBy: str(t.created_by),
    expiresAt: time(t.expires_at),
    expired: t.expired === true,
    lastUsedAt: time(t.last_used_at),
    lastUsedIP: str(t.last_used_ip),
    revokedAt: time(t.revoked_at),
  };
}

// cleanSession keeps a session of the sessions API with known fields only,
// or null.
function cleanSession(s) {
  if (!s || typeof s !== 'object' || !Number.isSafeInteger(s.id)) return null;
  return {
    id: s.id,
    current: s.current === true,
    method: str(s.method),
    device: s.device === true,
    provider: str(s.provider),
    createdAt: time(s.created_at),
    lastSeenAt: time(s.last_seen_at),
    expiresAt: time(s.expires_at),
    ip: str(s.ip),
    userAgent: str(s.user_agent),
  };
}

// items is the cleaned items list of a list answer.
function items(data, clean) {
  const list = data && Array.isArray(data.items) ? data.items : [];
  return list.map(clean).filter(Boolean);
}

// rolesUpTo is ROLES (or from) up to and including top; empty for an
// unknown top.
function rolesUpTo(top, from = ROLES) {
  const n = ROLES.indexOf(top);
  return n < 0 ? [] : from.filter(r => ROLES.indexOf(r) <= n);
}

// ceilingOf is the highest role res's user may grant: their own role.
// Without a role from /me (an older central, or the api_token) it is admin
// when the user may manage users: central refuses the rest.
function ceilingOf(res) {
  const me = res.locals.me;
  if (me && ROLES.includes(me.role)) return me.role;
  return res.locals.can('user.manage') ? 'admin' : '';
}

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

// MAX_TOKEN_DAYS is the longest lifetime central ever allows a token
// (auth.tokens.max_lifetime is at most 8760h). A central with a lower
// max_lifetime still refuses less, with its own reason.
const MAX_TOKEN_DAYS = 365;

// tokenRequest turns the token form into central's create body:
// { body } or { error } for a value central would refuse anyway.
function tokenRequest(form) {
  const body = { name: field(form, 'name').trim(), kind: field(form, 'kind') === 'mcp' ? 'mcp' : 'api' };
  if (!body.name) return { error: 'Give the token a name' };
  const r = field(form, 'role');
  if (r) {
    if (!TOKEN_ROLES.includes(r)) return { error: 'Choose a role of viewer or above' };
    body.role = r;
  }
  const days = field(form, 'expires_in_days').trim();
  if (days) {
    if (!/^\d{1,4}$/.test(days) || Number(days) < 1) return { error: 'The expiry is a whole number of days, 1 or more' };
    if (Number(days) > MAX_TOKEN_DAYS) return { error: `A token expires after ${MAX_TOKEN_DAYS} days at most` };
    body.expires_in_days = Number(days);
  }
  const owner = field(form, 'owner_id');
  if (owner) {
    if (!ID.test(owner)) return { error: 'Choose an owner' };
    body.owner_id = Number(owner);
  }
  return { body };
}

module.exports = {
  ID, ROLE_TEXT, TOKEN_ROLES, MAX_TOKEN_DAYS, refusal, cleanUser, cleanToken, cleanSession, items, rolesUpTo, ceilingOf, field, tokenRequest,
};
