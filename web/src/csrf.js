'use strict';

const crypto = require('node:crypto');
const { identity } = require('./identity');

const MAX_AGE_SEC = 43200; // 12h
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// csrfKey derives the stateless CSRF key from the API token.
function csrfKey(apiToken) {
  return crypto.createHash('sha256').update('uptight-web csrf' + apiToken).digest();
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
// or header X-CSRF-Token) is the control. When publicOrigin is set, an
// Origin header from another origin is refused too. Host is never consulted:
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

module.exports = { csrfKey, issueToken, verifyToken, csrfProtect };
