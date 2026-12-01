'use strict';

// Passkeys (WebAuthn) in uptight-web: shared by the sign-in and reauth
// routes (routes/auth.js) and Your account (routes/account.js).
//
// Central runs every ceremony (docs/drafts/auth-api.md, "Passkeys"). Its
// begin answers a pending token and the browser's options; the token goes
// into the webauthn cookie (HttpOnly, so no script reads it, and only this
// browser can finish the ceremony), the options go to main.js as JSON. The
// browser's credential comes back as JSON and goes on to central's finish
// with the token.
//
// The passkey routes answer main.js in JSON only (passkey.mjs readReply):
//   { publicKey }   the options for navigator.credentials
//   { redirect }    go to this path (signed in, added, or sign in again)
//   { reauth }      confirm it is you first, then come back
//   { error }       a sentence to show under the button
// with the HTTP status.

const { ApiError } = require('./api');
const { safeReturn } = require('./flash');
const { cookieNames, serialize, TOKEN_RE } = require('./session');
const { cookieValue } = require('./cookies');

// The pending ceremony's cookie: __Host- over https, the plain name over
// http (session.js cookieNames).
const WEBAUTHN_COOKIE = '__Host-uptight_webauthn';
const PLAIN_WEBAUTHN_COOKIE = 'uptight_webauthn';
// Central's ceremonies last 5 minutes; the cookie never outlives that by
// much, whatever max_age says.
const WEBAUTHN_MAX_AGE = 300;
const WEBAUTHN_MAX_AGE_CAP = 600;

// Central's options are bounded before they reach the browser: every id
// (the challenge, the user handle, each credential id) is base64url of at
// most ID_MAX characters, and the whole JSON is under OPTIONS_MAX bytes.
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const ID_MAX = 1400;
const OPTIONS_MAX = 64 * 1024;
// The credential the browser sends back: central reads at most 64 KiB
// (with pending and name around it).
const CREDENTIAL_MAX = 60 * 1024;

const LOGIN_REASONS = new Set(['login_required', 'session_expired']);

const MESSAGES = Object.freeze({
  failed: 'Something went wrong. Try again.',
  expired: 'This took too long. Try again.',
  pageExpired: 'This page expired. Reload and try again.',
  disabled: 'Your Uptight account is disabled. Ask an admin to enable it.',
});

// webAuthnCookie is the cookie's name for config.
function webAuthnCookie(config) {
  return cookieNames(config).secure ? WEBAUTHN_COOKIE : PLAIN_WEBAUTHN_COOKIE;
}

// setWebAuthnPending stores a begin answer's pending token in the webauthn
// cookie for max_age seconds (5 minutes when missing), and reports whether
// it could.
function setWebAuthnPending(res, config, data) {
  if (!data || typeof data.pending !== 'string' || !TOKEN_RE.test(data.pending)) return false;
  const age = Number.isSafeInteger(data.max_age) && data.max_age > 0 ? Math.min(data.max_age, WEBAUTHN_MAX_AGE_CAP) : WEBAUTHN_MAX_AGE;
  res.append('Set-Cookie', serialize(webAuthnCookie(config), data.pending, age, cookieNames(config).secure));
  return true;
}

// webAuthnPending is the token in the webauthn cookie, or ''.
function webAuthnPending(req, config) {
  const v = cookieValue(req.get('Cookie'), webAuthnCookie(config));
  return TOKEN_RE.test(v) ? v : '';
}

function clearWebAuthnPending(res, config) {
  res.append('Set-Cookie', serialize(webAuthnCookie(config), '', 0, cookieNames(config).secure));
}

function idOk(v) {
  return typeof v === 'string' && v.length <= ID_MAX && B64URL_RE.test(v);
}

function descriptorsOk(list) {
  if (list === undefined || list === null) return true;
  return Array.isArray(list) && list.length <= 64 && list.every(d => d && typeof d === 'object' && idOk(d.id));
}

// passkeyOptionsOf checks central's options before they go to the browser
// and returns { publicKey }, or null when they are not usable. data is
// central's begin answer ({ pending, max_age, options: { publicKey } }) or
// its options alone ({ publicKey }).
function passkeyOptionsOf(data) {
  if (!data || typeof data !== 'object') return null;
  const opts = data.options && typeof data.options === 'object' ? data.options : data;
  const pk = opts.publicKey;
  if (!pk || typeof pk !== 'object' || Array.isArray(pk)) return null;
  if (!idOk(pk.challenge)) return null;
  if (pk.user !== undefined && !(pk.user && typeof pk.user === 'object' && idOk(pk.user.id))) return null;
  if (!descriptorsOk(pk.allowCredentials) || !descriptorsOk(pk.excludeCredentials)) return null;
  let json;
  try {
    json = JSON.stringify(pk);
  } catch {
    return null;
  }
  if (Buffer.byteLength(json) >= OPTIONS_MAX) return null;
  return { publicKey: JSON.parse(json) };
}

// credentialOf is the browser's credential from a JSON post: an object of
// bounded size, or null.
function credentialOf(body) {
  const c = body && body.credential;
  if (!c || typeof c !== 'object' || Array.isArray(c)) return null;
  let json;
  try {
    json = JSON.stringify(c);
  } catch {
    return null;
  }
  return Buffer.byteLength(json) <= CREDENTIAL_MAX ? c : null;
}

// minutes words a retry_after in seconds.
function minutes(seconds) {
  const n = Math.max(1, Math.ceil((Number.isFinite(seconds) ? seconds : 60) / 60));
  return n === 1 ? '1 minute' : `${n} minutes`;
}

function tooMany(err) {
  return `Too many attempts, try again in ${minutes(err && err.data && err.data.retry_after)}.`;
}

// loginURL is the sign-in page that comes back to back afterwards.
function loginURL(back) {
  return `/auth/login?return_to=${encodeURIComponent(safeReturn(back))}`;
}

// reauthURL is the step-up page that comes back to back afterwards.
function reauthURL(back) {
  return `/auth/reauth?return_to=${encodeURIComponent(safeReturn(back))}`;
}

// jsonRefusal answers a passkey route's API error in JSON: sign in again
// (401 session), confirm it is you (403 reauth), too many attempts (429),
// or a generic error (502). back is the page to come back to. Errors that
// are not API errors are thrown on to the error handler.
function jsonRefusal(res, err, back) {
  if (!(err instanceof ApiError)) throw err;
  if (err.status === 401 && LOGIN_REASONS.has(err.reason)) return res.status(401).json({ redirect: loginURL(back) });
  if (err.status === 401 && err.reason === 'user_disabled') return res.status(403).json({ error: MESSAGES.disabled });
  if (err.reauth) return res.status(403).json({ reauth: reauthURL(back) });
  if (err.status === 429) return res.status(429).json({ error: tooMany(err) });
  return res.status(502).json({ error: MESSAGES.failed });
}

module.exports = {
  WEBAUTHN_COOKIE, PLAIN_WEBAUTHN_COOKIE, MESSAGES,
  webAuthnCookie, setWebAuthnPending, webAuthnPending, clearWebAuthnPending,
  passkeyOptionsOf, credentialOf, jsonRefusal, loginURL, reauthURL, minutes, tooMany,
};
