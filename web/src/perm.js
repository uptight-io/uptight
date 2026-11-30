'use strict';

// Roles and permissions as central defines them (internal/authz). Central
// decides every request; uptight-web uses these only to hide the controls a
// user may not use and to word the "you need the editor role" page.

// PERMS is every permission, in the order of central's authz.Perms().
const PERMS = Object.freeze([
  'self', 'read', 'maintenance.read',
  'incident.ack', 'mute.write', 'maintenance.write', 'oncall.override', 'check.run', 'statuspage.note',
  'config.write', 'config.test', 'config.reload', 'discovery.decide', 'vuln.accept', 'vuln.feeds',
  'config.secrets', 'agent.manage', 'vuln.remediate', 'audit.read', 'user.manage', 'token.manage',
  'public', 'auth.flow',
]);

// ROLES from lowest to highest. Each role holds the permissions of the
// roles below it plus those ADDED lists for it.
const ROLES = Object.freeze(['none', 'viewer', 'responder', 'editor', 'admin']);

const ADDED = Object.freeze({
  none: ['self', 'public'],
  viewer: ['read', 'maintenance.read'],
  responder: ['incident.ack', 'mute.write', 'maintenance.write', 'oncall.override', 'check.run', 'statuspage.note'],
  editor: ['config.write', 'config.test', 'config.reload', 'discovery.decide', 'vuln.accept', 'vuln.feeds'],
  admin: ['config.secrets', 'agent.manage', 'vuln.remediate', 'audit.read', 'user.manage', 'token.manage'],
});

// permsOf is the Set of permissions role holds; empty for an unknown role.
function permsOf(role) {
  const out = new Set();
  const n = ROLES.indexOf(role);
  if (n < 0) return out;
  for (const r of ROLES.slice(0, n + 1)) for (const p of ADDED[r]) out.add(p);
  return out;
}

// roleFor is the lowest role that holds perm, or '' when no role does
// (auth.flow belongs to uptight-web's own token, not to a person).
function roleFor(perm) {
  return ROLES.find(r => ADDED[r].includes(perm)) || '';
}

// needsText is the sentence shown when central refused a request for want
// of perm.
function needsText(perm) {
  const role = roleFor(perm);
  if (role && role !== 'none') return `You need the ${role} role to do this. Ask an admin to change your role (Settings → Users).`;
  return 'You do not have permission to do this. Ask an admin (Settings → Users).';
}

const PERM_RE = /^[a-z][a-z.]{0,63}$/;
const ROLE_RE = /^[a-z]{1,32}$/;
const MAX_TEXT = 256;

function str(v) {
  return typeof v === 'string' ? v.slice(0, MAX_TEXT) : '';
}

// BREAK_GLASS_MAX caps the break-glass sign-ins kept from /me.
const BREAK_GLASS_MAX = 10;

// breakGlassOf keeps /me's break_glass list (recent sign-ins with a
// break-glass link; central sends it only to user managers in native
// mode): [{ username, at }] with a valid time, newest as central ordered.
function breakGlassOf(list) {
  return (Array.isArray(list) ? list : [])
    .filter(b => b && typeof b === 'object' && typeof b.username === 'string' && b.username
      && typeof b.at === 'string' && !Number.isNaN(Date.parse(b.at)))
    .slice(0, BREAK_GLASS_MAX)
    .map(b => ({ username: str(b.username), at: b.at }));
}

// parseMe turns central's GET /api/v1/me answer into what the views use:
// { user, role, perms (a Set), kind, mode, breakGlass }. user is null for a principal
// with no user (the api_token alone). Anything malformed is dropped, so a
// bad answer hides controls instead of throwing.
function parseMe(data) {
  const d = data && typeof data === 'object' ? data : {};
  const u = d.user && typeof d.user === 'object' ? d.user : null;
  const user = u ? {
    id: Number.isSafeInteger(u.id) ? u.id : 0,
    username: str(u.username),
    displayName: str(u.display_name),
    role: ROLE_RE.test(u.role || '') ? u.role : '',
    origin: str(u.origin),
    kind: str(u.kind),
    roleSource: str(u.role_source),
  } : null;
  const perms = new Set((Array.isArray(d.permissions) ? d.permissions : []).filter(p => typeof p === 'string' && PERM_RE.test(p)));
  const principal = d.principal && typeof d.principal === 'object' ? d.principal : {};
  return {
    user,
    role: user ? user.role : '',
    perms,
    kind: str(principal.kind),
    mode: d.mode === 'native' ? 'native' : 'header',
    breakGlass: breakGlassOf(d.break_glass),
  };
}

// canFor returns can(perm) for a parsed /me answer. Without one (an older
// central that has no /me, or /me failed) every control is shown, as before
// roles existed: central still refuses what the user may not do.
function canFor(me) {
  if (!me) return () => true;
  return perm => me.perms.has(perm);
}

module.exports = { PERMS, ROLES, permsOf, roleFor, needsText, parseMe, canFor };
