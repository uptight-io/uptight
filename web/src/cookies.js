'use strict';

// Reading request cookies. uptight-web has no cookie-parser dependency; the
// few cookies it reads go through cookieValue.

// The session cookie of native sign-in. The __Host- prefix makes the browser
// refuse it unless it is Secure, host-only and Path=/. Plain http (allowed
// only on localhost, or with auth.allow_http in central's server.yaml) uses
// the plain name.
const SESSION_COOKIE = '__Host-uptight_session';
const PLAIN_SESSION_COOKIE = 'uptight_session';

// cookieValue is the raw value of the first cookie named name in the Cookie
// header, without surrounding quotes, or '' when it is absent.
function cookieValue(header, name) {
  if (typeof header !== 'string') return '';
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0 || part.slice(0, i).trim() !== name) continue;
    return part.slice(i + 1).trim().replace(/^"(.*)"$/su, '$1');
  }
  return '';
}

// SESSION_RE is a session token as central issues it: base64url of 32
// random bytes. Anything else is not forwarded.
const SESSION_RE = /^[A-Za-z0-9_-]{32,128}$/;

// sessionToken is the session token in req's session cookie, or ''.
function sessionToken(req, name = SESSION_COOKIE) {
  const v = cookieValue(req.get('Cookie'), name);
  return SESSION_RE.test(v) ? v : '';
}

module.exports = { SESSION_COOKIE, PLAIN_SESSION_COOKIE, cookieValue, sessionToken };
