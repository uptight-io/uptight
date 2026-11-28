'use strict';

const MAX_BYTES = 256;
const DEFAULT_USER = 'web';

// clean removes control characters and anything above one byte from a latin1
// string (one character per byte), trims it and caps it at max bytes
// (default 256).
function clean(v, max = MAX_BYTES) {
  return String(v || '')
    .replace(/[\u0000-\u001f\u007f]|[^\u0000-ÿ]/g, '')
    .trim()
    .slice(0, max)
    .trim();
}

// defaultUser is the actor of a request with no identity header: the
// UPTIGHT_WEB_DEFAULT_USER value, cleaned like an identity, or 'web' when
// empty. The env value is a UTF-8 string; it is turned into its bytes (as
// latin1) first, so it is forwarded and displayed like a header value.
function defaultUser(value) {
  return clean(Buffer.from(String(value || ''), 'utf8').toString('latin1')) || DEFAULT_USER;
}

// identity returns the user named by the SSO header: control characters
// removed, trimmed, capped at 256 bytes, fallback (default 'web') when empty.
// Node decodes header values as latin1, one character per byte, so the value
// is forwarded to the API byte for byte; the API repairs any UTF-8 the cap
// cut.
function identity(req, headerName, fallback = DEFAULT_USER) {
  let v = req.get(headerName);
  if (Array.isArray(v)) v = v[0];
  return clean(v) || fallback;
}

// hasIdentity reports whether req carries a non-empty identity header, that
// is whether a proxy (or someone posing as one) named the user. Without it
// the request acts as the default user.
function hasIdentity(req, headerName) {
  let v = req.get(headerName);
  if (Array.isArray(v)) v = v[0];
  return clean(v) !== '';
}

// headerValue is one request header made safe to forward to central: the
// identity cleaning with a cap of max bytes, '' when absent.
function headerValue(req, headerName, max) {
  let v = req.get(headerName);
  if (Array.isArray(v)) v = v.join(',');
  return clean(v, max);
}

module.exports = { identity, hasIdentity, headerValue, clean, defaultUser, DEFAULT_USER };
