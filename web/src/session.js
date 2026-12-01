'use strict';

// Native sign-in's cookies and pre-login CSRF (sso-rbac-plan 3.7, 3.8).
//
// uptight-web keeps no state of its own: the session token lives in the
// session cookie, a pending second step (TOTP or enrolment) in the mfa
// cookie, a pending passkey ceremony in the webauthn cookie (passkeys.js),
// and the pre-login CSRF secret in the pre cookie. Central holds
// everything else.

const crypto = require('node:crypto');
const { SESSION_COOKIE, cookieValue } = require('./cookies');
const { requestContext } = require('./api');
const { sessionCsrf } = require('./csrf');

// The __Host- prefix makes the browser refuse a cookie unless it is Secure,
// host-only and Path=/; plain http (central's transport localhost, or
// plain_http with auth.allow_http) cannot set Secure cookies, so it uses the
// plain names. The names follow central's transport, not the socket: with
// UPTIGHT_WEB_TLS=on and an http public_url they stay plain.
const MFA_COOKIE = '__Host-uptight_mfa';
const PLAIN_MFA_COOKIE = 'uptight_mfa';
const PRE_COOKIE = '__Host-uptight_pre';
const PLAIN_PRE_COOKIE = 'uptight_pre';

// The pre-login cookie lives 10 minutes; each form render renews it.
const PRE_MAX_AGE = 600;

// TOKEN_RE is a session, pending or pre-login token: base64url of 32
// random bytes as central (or crypto.randomBytes here) makes them.
const TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;

// Longest cookie lifetime we pass on, whatever central says: 720h is the
// longest absolute session timeout central allows.
const MAX_AGE_CAP = 720 * 3600;

// The sign-in forms that bring their own pre-login CSRF token, so the
// session CSRF check (csrf.js) skips them; the two passkey sign-in posts
// (main.js, JSON) carry it too. Logout and reauth (passkey reauth too) are
// not here: they need a session and use its token.
const PRE_LOGIN_POSTS = new Set([
  '/auth/login', '/auth/totp', '/auth/enroll', '/auth/setup', '/auth/setup/open', '/auth/link',
  '/auth/passkey/options', '/auth/passkey',
]);

// cookieNames are the cookie names and the Secure flag for config: the
// __Host- names when central's transport is https, the plain names
// otherwise.
function cookieNames(config) {
  const secure = config.sessionCookie === SESSION_COOKIE;
  return {
    secure,
    session: config.sessionCookie,
    mfa: secure ? MFA_COOKIE : PLAIN_MFA_COOKIE,
    pre: secure ? PRE_COOKIE : PLAIN_PRE_COOKIE,
  };
}

// serialize is one Set-Cookie value. Every cookie of sign-in is HttpOnly
// (no script reads it), Path=/ and host-only (what __Host- requires), and
// SameSite=Lax so that alert links opened from Slack or email arrive
// signed in.
function serialize(name, value, maxAge, secure) {
  return `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
}

function setCookie(res, name, value, maxAge, secure) {
  res.append('Set-Cookie', serialize(name, value, maxAge, secure));
}

function clearCookie(res, name, secure) {
  res.append('Set-Cookie', serialize(name, '', 0, secure));
}

// maxAgeOf is central's max_age as a cookie Max-Age, or 0 when unusable.
function maxAgeOf(v) {
  return Number.isSafeInteger(v) && v > 0 ? Math.min(v, MAX_AGE_CAP) : 0;
}

// sessionOf is the { token, maxAge } of a session answer, or null.
function sessionOf(data) {
  const s = data && data.session;
  if (!s || typeof s.token !== 'string' || !TOKEN_RE.test(s.token)) return null;
  const maxAge = maxAgeOf(s.max_age);
  return maxAge ? { token: s.token, maxAge } : null;
}

// setSession stores the session of a session answer in the session cookie
// (replacing any other) and reports whether it could.
//
// The rest of this request uses the new session too: central rotates the
// token on a password or two-factor change and ends the old one, so a page
// rendered after it (its /me lookup, its forms' CSRF tokens) must not go
// out with the old token.
function setSession(res, config, data) {
  const s = sessionOf(data);
  if (!s) return false;
  const n = cookieNames(config);
  setCookie(res, n.session, s.token, s.maxAge, n.secure);
  const ctx = requestContext.getStore();
  if (ctx) {
    ctx.session = s.token;
    ctx.csrf = sessionCsrf(s.token);
  }
  if (res.locals) {
    res.locals.csrfToken = sessionCsrf(s.token);
    res.locals.signedIn = true;
    // A /me answer for the old session is stale.
    delete res.locals.me;
  }
  return true;
}

function clearSession(res, config) {
  const n = cookieNames(config);
  clearCookie(res, n.session, n.secure);
}

// setPending stores a pending answer's token in the mfa cookie.
function setPending(res, config, data) {
  if (!data || typeof data.pending !== 'string' || !TOKEN_RE.test(data.pending)) return false;
  const maxAge = maxAgeOf(data.max_age) || 300;
  const n = cookieNames(config);
  setCookie(res, n.mfa, data.pending, maxAge, n.secure);
  return true;
}

function clearPending(res, config) {
  const n = cookieNames(config);
  clearCookie(res, n.mfa, n.secure);
}

// pendingToken is the token in the mfa cookie, or ''.
function pendingToken(req, config) {
  const v = cookieValue(req.get('Cookie'), cookieNames(config).mfa);
  return TOKEN_RE.test(v) ? v : '';
}

// preCsrf is the form token of a pre-login cookie value:
// base64url(HMAC-SHA256(key, "uptight-pre-v1|" + pre)). key is
// uptight-web's CSRF key (csrf.js), so a page from one instance posts to
// another; the cookie makes it per browser, and a site that cannot read
// our cookies cannot compute it (login CSRF).
function preCsrf(key, pre) {
  return crypto.createHmac('sha256', key).update(`uptight-pre-v1|${pre}`).digest('base64url');
}

// preToken renews (or creates) the pre-login cookie and returns the form
// token for it. Every sign-in form calls it when it renders.
function preToken(req, res, config, key) {
  const n = cookieNames(config);
  let pre = cookieValue(req.get('Cookie'), n.pre);
  if (!TOKEN_RE.test(pre)) pre = crypto.randomBytes(32).toString('base64url');
  setCookie(res, n.pre, pre, PRE_MAX_AGE, n.secure);
  return preCsrf(key, pre);
}

// preOk checks a pre-login form: the cookie must be there and the form's
// _csrf must be its token.
function preOk(req, config, key) {
  const pre = cookieValue(req.get('Cookie'), cookieNames(config).pre);
  if (!TOKEN_RE.test(pre)) return false;
  const got = Buffer.from(req.body && typeof req.body._csrf === 'string' ? req.body._csrf : '');
  const want = Buffer.from(preCsrf(key, pre));
  // Compare byte lengths: a non-ASCII value can have the right number of
  // characters and more bytes, which timingSafeEqual refuses by throwing.
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

module.exports = {
  MFA_COOKIE, PLAIN_MFA_COOKIE, PRE_COOKIE, PLAIN_PRE_COOKIE, PRE_MAX_AGE, PRE_LOGIN_POSTS, TOKEN_RE,
  cookieNames, serialize, sessionOf, setSession, clearSession, setPending, clearPending, pendingToken,
  preCsrf, preToken, preOk,
};
