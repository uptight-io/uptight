'use strict';

const crypto = require('node:crypto');
const { identity } = require('./identity');
const { sessionToken } = require('./cookies');

const MAX_AGE_SEC = 43200; // 12h
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// csrfKey derives the stateless CSRF key of header mode from uptight-web's
// credential, the relay token (UPTIGHT_WEB_TOKEN). Every uptight-web
// instance shares that credential, so they share the key too.
function csrfKey(token) {
  return crypto.createHash('sha256').update('uptight-web csrf' + token).digest();
}

// sessionCsrf is the CSRF token of a native session:
// base64url(HMAC-SHA256(key = the session token as sent in
// X-Uptight-Session, "uptight-csrf-v1")). It needs no storage, every
// uptight-web instance computes the same value, and nobody can compute it
// without the session cookie. Central checks it again (X-Uptight-CSRF).
function sessionCsrf(session) {
  return crypto.createHmac('sha256', session).update('uptight-csrf-v1').digest('base64url');
}

function sameString(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function mac(key, actor, issued) {
  return crypto.createHmac('sha256', key).update(`${actor}|${issued}`).digest('base64url');
}

// issueToken returns "<issuedUnix>.<base64url HMAC(actor|issuedUnix)>".
function issueToken(key, actor, nowSec) {
  return `${nowSec}.${mac(key, actor, nowSec)}`;
}

function verifyToken(key, actor, token, nowSec) {
  if (typeof token !== 'string') return false;
  const m = /^(\d{1,12})\.([A-Za-z0-9_-]{1,100})$/.exec(token);
  if (!m) return false;
  const issued = Number(m[1]);
  const age = nowSec - issued;
  if (age < 0 || age > MAX_AGE_SEC) return false;
  // Compare the encoded strings: base64url decoding ignores the padding bits
  // of the last character, so comparing decoded bytes would accept edits.
  const want = Buffer.from(mac(key, actor, issued));
  const got = Buffer.from(m[2]);
  return want.length === got.length && crypto.timingSafeEqual(want, got);
}

function refuse(res, message) {
  res.status(403).render('error', { title: 'Forbidden', message });
}

// csrfProtect checks every unsafe request. The HMAC token (form field _csrf
// or header X-CSRF-Token) is the control. When publicOrigin is set
// (central's public_url, which header mode now passes on too), an Origin
// header from another origin is refused as well. Host is never consulted:
// behind the SSO console it is 127.0.0.1 while the browser sends the public
// origin. defaultUser is the actor of a request without the identity
// header, as the token was issued for it.
function csrfProtect(key, identityHeader, publicOrigin, defaultUser) {
  return (req, res, next) => {
    if (SAFE_METHODS.has(req.method)) return next();
    const origin = req.get('Origin');
    if (publicOrigin && origin !== undefined && origin !== publicOrigin) {
      return refuse(res, 'Cross-origin request refused');
    }
    const token = (req.body && typeof req.body._csrf === 'string' && req.body._csrf) || req.get('X-CSRF-Token');
    if (!verifyToken(key, identity(req, identityHeader, defaultUser), token, Math.floor(Date.now() / 1000))) {
      return refuse(res, 'This form expired. Reload the page and try again.');
    }
    return next();
  };
}

// originOf is the origin of a Referer URL, or ''.
function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
}

// sessionCsrfProtect checks every unsafe request in native mode. The
// request must come from the public origin (Origin, or the Referer when a
// browser sends no Origin) and carry the session's token. A request with no
// session is refused. The sign-in forms (preLogin, exact paths) are checked
// for their origin only here: they have no session yet and check their own
// pre-login token (session.js, routes/auth.js).
function sessionCsrfProtect(publicOrigin, cookieName, preLogin = new Set()) {
  return (req, res, next) => {
    if (SAFE_METHODS.has(req.method)) return next();
    const origin = req.get('Origin');
    const from = origin !== undefined ? origin : originOf(req.get('Referer') || '');
    if (from !== publicOrigin) return refuse(res, 'Cross-origin request refused');
    if (req.method === 'POST' && preLogin.has(req.path)) return next();
    const session = sessionToken(req, cookieName);
    const token = (req.body && typeof req.body._csrf === 'string' && req.body._csrf) || req.get('X-CSRF-Token');
    if (!session || !sameString(sessionCsrf(session), token)) {
      return refuse(res, 'This form expired. Reload the page and try again.');
    }
    return next();
  };
}

module.exports = { csrfKey, issueToken, verifyToken, csrfProtect, sessionCsrf, sessionCsrfProtect };
