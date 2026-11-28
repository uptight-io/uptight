'use strict';

// Dashboard groups the viewer hid, remembered per browser in a cookie. The
// value is the comma list of group keys, each key URL-encoded, and the list
// URL-encoded again so the value holds only cookie-safe characters.

const { cookieValue } = require('./cookies');

const COOKIE = 'uptight_hidden_groups';
const MAX_KEYS = 50;
const MAX_BYTES = 3000;
const MAX_KEY_LEN = 200;
const MAX_AGE_MS = 365 * 24 * 60 * 60 * 1000;

// KEY matches the group keys a toggle can hide: agent:<id>, service:<name>,
// type:<check type>, external and ungrouped. The all view's single group is
// not hideable. A type group's key may name the empty type ("type:").
const KEY = /^(?:agent:.+|host:.+|service:.+|type:.*|external|ungrouped)$/su;

function validKey(k) {
  return typeof k === 'string' && k.length <= MAX_KEY_LEN && KEY.test(k) && !/[\u0000-\u001f\u007f]/.test(k);
}

function encodeList(keys) {
  return encodeURIComponent(keys.map(k => encodeURIComponent(k)).join(','));
}

// cap keeps unique valid keys, dropping the oldest (first) ones until at
// most MAX_KEYS remain and the encoded value fits MAX_BYTES.
function cap(keys) {
  const out = [];
  for (const k of keys) {
    if (!validKey(k)) continue;
    const i = out.indexOf(k);
    if (i >= 0) out.splice(i, 1);
    out.push(k);
  }
  while (out.length > MAX_KEYS || Buffer.byteLength(encodeList(out)) > MAX_BYTES) out.shift();
  return out;
}

function decode(s) {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

// read lists the hidden group keys in req's cookie; [] when absent or
// unreadable.
function read(req) {
  const raw = cookieValue(req.get('Cookie'), COOKIE);
  if (!raw) return [];
  const list = decode(raw);
  if (list === null || list === '') return [];
  return cap(list.split(',').map(decode));
}

// write stores keys in res's cookie, or clears the cookie when none remain.
function write(res, keys, secure) {
  const opts = { path: '/', sameSite: 'lax', httpOnly: true, secure: !!secure };
  const kept = cap(keys);
  if (!kept.length) {
    res.clearCookie(COOKIE, opts);
    return kept;
  }
  res.cookie(COOKIE, encodeList(kept), { ...opts, maxAge: MAX_AGE_MS, encode: String });
  return kept;
}

module.exports = { COOKIE, MAX_KEYS, MAX_BYTES, validKey, cap, encodeList, read, write };
