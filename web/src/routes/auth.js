'use strict';

// Native sign-in (auth.mode: native at central; sso-rbac-plan 3.4, 3.7, 3.8):
// the login, two-factor, enrolment, setup and reset link, break-glass link,
// reauth and sign-out pages. Central runs every check (docs/drafts/
// auth-api.md, "Local sign-in"); these pages carry forms to it and keep
// what it answers in cookies (session.js). In header mode the proxy signs
// people in and app.js answers 404 under /auth/.
//
// Every sign-in form before a session (login, TOTP, enrolment, setup,
// link, passkey sign-in) carries the pre-login CSRF token; reauth and
// sign-out carry the session's.
//
// Passkeys (passkeys.js): the login and reauth pages hold a hidden passkey
// button that main.js shows when the browser can use it; its two JSON
// posts each run one half of central's ceremony.

const { ApiError, requestContext } = require('../api');
const { safeReturn } = require('../flash');
const { csrfKey } = require('../csrf');
const { sessionToken } = require('../cookies');
const sess = require('../session');
const pk = require('../passkeys');

// LINK_CODE_RE is the code of a setup, reset or break-glass link: central
// makes it base64url. Anything else is not sent.
const LINK_CODE_RE = /^[A-Za-z0-9_-]{16,256}$/;
// OTP_RE is a 6-digit TOTP code or a recovery code ("abcd-efgh-…"), with
// spaces removed.
const OTP_RE = /^[A-Za-z0-9-]{6,64}$/;
// SECRET_RE and QR_RE check central's enrolment answer before it is shown
// (or carried in the form when a code was wrong).
const SECRET_RE = /^[A-Z2-7]{16,128}=*$/;
const QR_RE = /^data:image\/png;base64,[A-Za-z0-9+/]+={0,2}$/;
const URI_RE = /^otpauth:\/\/totp\/[\x21-\x7e]{1,1024}$/;
const QR_MAX = 64 * 1024;
// Central refuses longer passwords; this keeps the login body under its
// 4 KiB limit.
const PASSWORD_MAX = 1024;
const USERNAME_MAX = 256;
// LOW_CODES: at this many recovery codes left or fewer, signing in with
// one says so.
const LOW_CODES = 3;
// The auth config is read again at most this often (login page renders).
const CONFIG_TTL_MS = 60000;

// LOGIN_NOTICES are the fixed messages another page sends to the login
// page with ?m=<code>; the text never comes from the URL.
const LOGIN_NOTICES = Object.freeze({
  expired: 'Your sign-in took too long, or the code was wrong too often. Sign in again.',
});

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

function queryValue(query, name) {
  const v = query && query[name];
  return typeof v === 'string' ? v : '';
}

// returnTo is the page to land on after signing in: the form's return_to,
// else the query's, made safe (never another site, never /auth/…).
function returnTo(req) {
  return safeReturn(field(req.body, 'return_to') || queryValue(req.query, 'return_to'));
}

// withReturn adds return_to to an /auth/ page's URL, unless it is '/'.
function withReturn(page, back, extra = '') {
  const params = [];
  if (extra) params.push(extra);
  if (back && back !== '/') params.push(`return_to=${encodeURIComponent(back)}`);
  return params.length ? `${page}?${params.join('&')}` : page;
}

const { minutes, tooMany } = pk;

// PASSKEY_MESSAGES are the passkey routes' answers to main.js.
const PASSKEY_MESSAGES = Object.freeze({
  invalid: 'That passkey did not work. Try again, or sign in with your password.',
  invalidReauth: 'That passkey did not work. Try again, or enter your password.',
  expired: pk.MESSAGES.expired,
  pageExpired: pk.MESSAGES.pageExpired,
  localDisabled: 'Sign-in with a passkey is turned off on this Uptight.',
  unavailable: 'Passkeys are not available at this address of Uptight.',
  noPasskey: 'You have no passkey that works here. Enter your password.',
});

// errorCode is central's "error" of a refused sign-in step, or ''.
function errorCode(err) {
  return err instanceof ApiError && err.data && typeof err.data.error === 'string' ? err.data.error : '';
}

function unexpected() {
  return new ApiError(502, { error: 'unexpected answer from the Uptight API' });
}

// otp is the code field with spaces removed (authenticator apps show
// "123 456"), or ''.
function otp(body) {
  const code = field(body, 'code').replace(/\s+/g, '');
  return OTP_RE.test(code) ? code : '';
}

// enrolmentOf keeps central's enrolment answer ({secret, uri, qr}), or
// null when it is not one.
function enrolmentOf(d) {
  if (!d || typeof d !== 'object') return null;
  const secret = typeof d.secret === 'string' ? d.secret : '';
  const qr = typeof d.qr === 'string' ? d.qr : '';
  const uri = typeof d.uri === 'string' ? d.uri : '';
  if (!SECRET_RE.test(secret) || qr.length > QR_MAX || !QR_RE.test(qr)) return null;
  return { secret, qr, uri: URI_RE.test(uri) ? uri : '' };
}

// groupSecret splits a base32 secret into groups of four for typing.
function groupSecret(secret) {
  return secret.replace(/=+$/, '').match(/.{1,4}/g).join(' ');
}

// recoveryCodes keeps the recovery codes of a session answer.
function recoveryCodes(data) {
  const list = data && Array.isArray(data.recovery_codes) ? data.recovery_codes : [];
  return list.filter(c => typeof c === 'string' && c.length <= 64).slice(0, 32);
}

// parseAuthConfig keeps what the pages use of GET /api/v1/auth/config.
// Missing fields keep the defaults central documents.
function parseAuthConfig(d) {
  const c = d && typeof d === 'object' ? d : {};
  const local = c.local && typeof c.local === 'object' ? c.local : {};
  const min = Number.isSafeInteger(local.password_min_length) && local.password_min_length >= 8 ? local.password_min_length : 12;
  return {
    mode: typeof c.mode === 'string' ? c.mode : '',
    localEnabled: local.enabled !== false,
    passwordMinLength: min,
    deviceSessions: c.device_sessions === true,
    admins: c.admins !== false,
    // firstAdminLink: central logs a one-time setup link for the first
    // admin (auth.local.bootstrap), so the login page points at its log.
    firstAdminLink: c.first_admin_link === true,
    // Central offers passkeys only when it can (https or localhost, a host
    // name in public_url, auth.local.passkeys on).
    passkeys: local.passkeys === true,
  };
}

const CONFIG_DEFAULTS = Object.freeze(parseAuthConfig({}));

// flowContext is the request context of a call before sign-in: the
// browser's address and User-Agent, but no session, CSRF, user or groups.
// Central answers the sign-in routes for the relay token alone; a session
// cookie that arrives at login is ignored (and later overwritten).
function flowContext() {
  const ctx = requestContext.getStore() || {};
  return { ...ctx, session: '', csrf: '', groups: '', omitActor: true };
}

// createAuthConfig caches GET /api/v1/auth/config in memory. The login
// page asks at most once a minute; a failure keeps the last answer (or the
// defaults) and is logged.
function createAuthConfig(api, logger, { ttlMs = CONFIG_TTL_MS, now = Date.now } = {}) {
  let cached = null;
  let at = -Infinity;
  let inflight = null;
  return function get() {
    if (now() - at < ttlMs) return Promise.resolve(cached || CONFIG_DEFAULTS);
    if (inflight) return inflight;
    inflight = (async () => {
      try {
        const { data } = await api.request('GET', '/api/v1/auth/config', { context: flowContext() });
        cached = parseAuthConfig(data);
      } catch (err) {
        logger.error('auth config unavailable', { status: err.status || 0, error: err.message });
      } finally {
        at = now();
        inflight = null;
      }
      return cached || CONFIG_DEFAULTS;
    })();
    return inflight;
  };
}

function register(app, { api, config, logger }) {
  if (config.auth !== 'native') return;
  const key = csrfKey(config.token);
  const authConfig = createAuthConfig(api, logger);

  // flow POSTs a sign-in step to central with the relay token alone.
  function flow(path, json) {
    return api.request('POST', path, { json, context: flowContext() });
  }

  // render shows a sign-in page with a fresh pre-login token.
  function render(req, res, view, locals, status = 200) {
    const preCsrf = sess.preToken(req, res, config, key);
    res.status(status).render(view, { preCsrf, error: '', notice: '', ...locals });
  }

  // message is the sign-in card that only says something (a used link, an
  // expired form), with a link onwards.
  function message(req, res, status, title, text, link = { href: '/auth/login', text: 'Sign in' }) {
    res.status(status).render('auth-message', { title, text, link });
  }

  // checkPre refuses a sign-in form without its pre-login token (login
  // CSRF: another site posting its own credentials into your browser).
  // again shows the same form once more with a fresh token, and does
  // nothing else: a form left open past the pre-login cookie's 10 minutes
  // (a setup link's password form, whose code is no longer in the address
  // bar) can then simply be sent again.
  function checkPre(again) {
    return (req, res, next) => {
      if (sess.preOk(req, config, key)) return next();
      return again(req, res);
    };
  }


  // toLogin goes back to the login page with a fixed notice.
  function toLogin(res, back, notice) {
    sess.clearPending(res, config);
    return res.redirect(303, withReturn('/auth/login', back, notice ? `m=${notice}` : ''));
  }

  // finish handles an answer that may sign someone in: a session (set the
  // cookie and go on), or a second step to take (totp, enroll).
  function finish(req, res, data, back) {
    const result = data && data.result;
    if (result === 'session') {
      if (!sess.setSession(res, config, data)) throw unexpected();
      sess.clearPending(res, config);
      const codes = recoveryCodes(data);
      const left = data && Number.isSafeInteger(data.recovery_codes_left) ? data.recovery_codes_left : null;
      if (codes.length || (left !== null && left <= LOW_CODES)) {
        // The codes are in this answer only: never in a URL, never cached
        // (app.js sends no-store on every native page).
        return res.render('auth-signed-in', { title: codes.length ? 'Save your recovery codes' : 'Signed in', codes, left, back });
      }
      return res.redirect(303, back);
    }
    if (result === 'totp' || result === 'enroll') {
      if (!sess.setPending(res, config, data)) throw unexpected();
      return res.redirect(303, withReturn(result === 'totp' ? '/auth/totp' : '/auth/enroll', back));
    }
    throw unexpected();
  }

  // Login.

  async function loginPage(req, res, { status = 200, error = '', username = '', device = false } = {}) {
    const cfg = await authConfig();
    render(req, res, 'auth-login', {
      title: 'Sign in',
      cfg,
      back: returnTo(req),
      error,
      notice: LOGIN_NOTICES[queryValue(req.query, 'm')] || '',
      username,
      device,
    }, status);
  }

  app.get('/auth/login', (req, res) => loginPage(req, res));

  app.post('/auth/login', checkPre((req, res) => loginPage(req, res, {
    status: 403, error: 'This form expired. Sign in again.', username: field(req.body, 'username').trim().slice(0, USERNAME_MAX),
  })), async (req, res) => {
    const username = field(req.body, 'username').trim().slice(0, USERNAME_MAX);
    const password = field(req.body, 'password');
    const cfg = await authConfig();
    const device = cfg.deviceSessions && field(req.body, 'device') === '1';
    if (!username || !password) return loginPage(req, res, { status: 400, error: 'Enter your username and password.', username, device });
    if (Buffer.byteLength(password) > PASSWORD_MAX) return loginPage(req, res, { status: 401, error: 'Invalid username or password.', username, device });
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/password', { username, password, device }));
    } catch (err) {
      const code = errorCode(err);
      // One answer for an unknown user, a wrong password, a disabled or
      // locked account: nobody learns which usernames exist.
      if (err.status === 401 && code === 'invalid_credentials') return loginPage(req, res, { status: 401, error: 'Invalid username or password.', username, device });
      if (err.status === 429) return loginPage(req, res, { status: 429, error: tooMany(err), username, device });
      if (err.status === 400 && err.reason === 'local_disabled') return loginPage(req, res, { status: 400, error: 'Password sign-in is turned off on this Uptight.', username });
      throw err;
    }
    return finish(req, res, data, returnTo(req));
  });

  // Sign in with a passkey (main.js, JSON). options starts the ceremony at
  // central and keeps its pending token in the webauthn cookie; the
  // credential then finishes it. A passkey sign-in is never followed by a
  // second step.

  // passkeyAgain answers a passkey post whose pre-login token is missing or
  // stale: the page must be reloaded for a fresh one.
  const passkeyAgain = (req, res) => res.status(403).json({ error: PASSKEY_MESSAGES.pageExpired });

  // passkeyStart answers a begin of central: the cookie and the options,
  // or a 502 when central's answer is not one.
  function passkeyStart(res, data) {
    const options = pk.passkeyOptionsOf(data);
    if (!options || !pk.setWebAuthnPending(res, config, data)) {
      logger.error('unexpected passkey options from the Uptight API', {});
      return res.status(502).json({ error: pk.MESSAGES.failed });
    }
    return res.json(options);
  }

  // passkeyUnavailable answers central's 400 when local sign-in or
  // passkeys are off, or null for another error.
  function passkeyUnavailable(res, err) {
    if (err.status !== 400) return null;
    if (err.reason === 'local_disabled') return res.status(400).json({ error: PASSKEY_MESSAGES.localDisabled });
    if (err.reason === 'passkeys_unavailable') return res.status(400).json({ error: PASSKEY_MESSAGES.unavailable });
    return null;
  }

  app.post('/auth/passkey/options', checkPre(passkeyAgain), async (req, res) => {
    const cfg = await authConfig();
    const device = cfg.deviceSessions && req.body && req.body.device === true;
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/passkey/begin', { device }));
    } catch (err) {
      return passkeyUnavailable(res, err) || pk.jsonRefusal(res, err, returnTo(req));
    }
    return passkeyStart(res, data);
  });

  app.post('/auth/passkey', checkPre(passkeyAgain), async (req, res) => {
    const back = returnTo(req);
    const pending = pk.webAuthnPending(req, config);
    if (!pending) return res.status(401).json({ error: PASSKEY_MESSAGES.expired });
    const credential = pk.credentialOf(req.body);
    // Central takes the pending ceremony on any finish: the cookie goes.
    pk.clearWebAuthnPending(res, config);
    if (!credential) return res.status(400).json({ error: PASSKEY_MESSAGES.invalid });
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/passkey/finish', { pending, credential }));
    } catch (err) {
      const why = errorCode(err);
      if (err.status === 401 && why === 'expired') return res.status(401).json({ error: PASSKEY_MESSAGES.expired });
      if (err.status === 401 && why === 'invalid_credentials') return res.status(401).json({ error: PASSKEY_MESSAGES.invalid });
      return passkeyUnavailable(res, err) || pk.jsonRefusal(res, err, back);
    }
    if (!data || data.result !== 'session' || !sess.setSession(res, config, data)) {
      logger.error('unexpected passkey sign-in answer from the Uptight API', {});
      return res.status(502).json({ error: pk.MESSAGES.failed });
    }
    sess.clearPending(res, config);
    return res.json({ redirect: back });
  });

  // The second step: a TOTP or recovery code.

  function totpPage(req, res, { status = 200, error = '', attemptsLeft = null } = {}) {
    render(req, res, 'auth-totp', {
      title: 'Two-factor code',
      back: returnTo(req),
      recovery: queryValue(req.query, 'recovery') === '1' || field(req.body, 'recovery') === '1',
      error,
      attemptsLeft,
    }, status);
  }

  app.get('/auth/totp', (req, res) => {
    if (!sess.pendingToken(req, config)) return toLogin(res, returnTo(req), 'expired');
    return totpPage(req, res);
  });

  app.post('/auth/totp', checkPre((req, res) => {
    if (!sess.pendingToken(req, config)) return toLogin(res, returnTo(req), 'expired');
    return totpPage(req, res, { status: 403, error: 'This form expired. Enter the code again.' });
  }), async (req, res) => {
    const back = returnTo(req);
    const pending = sess.pendingToken(req, config);
    if (!pending) return toLogin(res, back, 'expired');
    const code = otp(req.body);
    if (!code) return totpPage(req, res, { status: 400, error: 'Enter the code from your authenticator app, or a recovery code.' });
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/totp', { pending, code }));
    } catch (err) {
      const why = errorCode(err);
      if (err.status === 401 && why === 'expired') return toLogin(res, back, 'expired');
      if (err.status === 401 && why === 'invalid_code') {
        const left = Number.isSafeInteger(err.data.attempts_left) ? err.data.attempts_left : null;
        return totpPage(req, res, { status: 401, error: 'That code is not right.', attemptsLeft: left });
      }
      if (err.status === 429) return totpPage(req, res, { status: 429, error: tooMany(err) });
      throw err;
    }
    return finish(req, res, data, back);
  });

  // Enrolment, when the policy needs TOTP and the user has none yet. The
  // GET asks central to start it (central shows an unconfirmed seed again
  // rather than minting a new one); a wrong code re-renders the same QR
  // code from the form without asking central again.

  function enrollPage(req, res, enrol, { status = 200, error = '' } = {}) {
    render(req, res, 'auth-enroll', {
      title: 'Set up two-factor',
      back: returnTo(req),
      enrol,
      grouped: groupSecret(enrol.secret),
      error,
    }, status);
  }

  app.get('/auth/enroll', async (req, res) => {
    const back = returnTo(req);
    const pending = sess.pendingToken(req, config);
    if (!pending) return toLogin(res, back, 'expired');
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/totp', { pending }));
    } catch (err) {
      if (err.status === 401) return toLogin(res, back, 'expired');
      throw err;
    }
    const enrol = enrolmentOf(data);
    if (!enrol) throw unexpected();
    return enrollPage(req, res, enrol);
  });

  app.post('/auth/enroll', checkPre((req, res) => {
    const back = returnTo(req);
    if (!sess.pendingToken(req, config)) return toLogin(res, back, 'expired');
    const enrol = enrolmentOf({ secret: field(req.body, 'secret'), qr: field(req.body, 'qr'), uri: field(req.body, 'uri') });
    if (!enrol) return res.redirect(303, withReturn('/auth/enroll', back));
    return enrollPage(req, res, enrol, { status: 403, error: 'This form expired. Enter the code again.' });
  }), async (req, res) => {
    const back = returnTo(req);
    const pending = sess.pendingToken(req, config);
    if (!pending) return toLogin(res, back, 'expired');
    const enrol = enrolmentOf({ secret: field(req.body, 'secret'), qr: field(req.body, 'qr'), uri: field(req.body, 'uri') });
    // Without the QR code to show again, start over.
    if (!enrol) return res.redirect(303, withReturn('/auth/enroll', back));
    const code = otp(req.body);
    if (!code) return enrollPage(req, res, enrol, { status: 400, error: 'Enter the 6-digit code your authenticator app shows.' });
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/totp', { pending, code }));
    } catch (err) {
      const why = errorCode(err);
      if (err.status === 401 && why === 'invalid_code') return enrollPage(req, res, enrol, { status: 401, error: 'That code is not right. Check that your device\'s clock is correct and try the next code.' });
      if (err.status === 401) return toLogin(res, back, 'expired');
      if (err.status === 429) return enrollPage(req, res, enrol, { status: 429, error: tooMany(err) });
      throw err;
    }
    return finish(req, res, data, back);
  });

  // Setup, reset and break-glass links: /auth/setup#<code>, /auth/link#<code>.
  // The code is in the fragment, which browsers never send; main.js moves
  // it into the page's form, clears it from the address bar and submits.

  function localDisabled(req, res) {
    return message(req, res, 400, 'Password sign-in is turned off',
      'Password sign-in is turned off on this Uptight, so this link cannot set a password. Ask an admin how to sign in.');
  }

  function linkInvalid(req, res) {
    return message(req, res, 404, 'This link does not work',
      'The link was already used, has expired, or was copied incompletely. Ask an admin for a new one.');
  }

  app.get('/auth/setup', (req, res) => render(req, res, 'auth-fragment', { title: 'Set your password', action: '/auth/setup/open' }));
  app.get('/auth/link', (req, res) => render(req, res, 'auth-fragment', { title: 'Sign in with a link', action: '/auth/link' }));

  // setupPage peeks at the link (without using it) and shows the password
  // form for its user.
  async function setupPage(req, res, code, { status = 200, error = '' } = {}) {
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/setup', { code, peek: true }));
    } catch (err) {
      if (err.status === 404) return linkInvalid(req, res);
      if (err.status === 429) return message(req, res, 429, 'Too many attempts', tooMany(err));
      if (err.status === 400 && err.reason === 'local_disabled') return localDisabled(req, res);
      throw err;
    }
    const d = data && typeof data === 'object' ? data : {};
    const cfg = await authConfig();
    return render(req, res, 'auth-setup', {
      title: d.purpose === 'reset' ? 'Reset your password' : 'Set your password',
      code,
      username: typeof d.username === 'string' ? d.username.slice(0, USERNAME_MAX) : '',
      purpose: d.purpose === 'reset' ? 'reset' : 'setup',
      expiresAt: typeof d.expires_at === 'string' ? d.expires_at : '',
      minLength: Number.isSafeInteger(d.password_min_length) && d.password_min_length >= 8 ? d.password_min_length : cfg.passwordMinLength,
      deviceSessions: cfg.deviceSessions,
      error,
    }, status);
  }

  // An expired setup form shows again for the code it carries: the link
  // stays valid until a password is set.
  const setupAgain = (req, res) => {
    const code = field(req.body, 'code');
    if (!LINK_CODE_RE.test(code)) return linkInvalid(req, res);
    return setupPage(req, res, code, { status: 403, error: 'This form expired. Enter your new password again.' });
  };

  app.post('/auth/setup/open', checkPre(setupAgain), (req, res) => {
    const code = field(req.body, 'code');
    if (!LINK_CODE_RE.test(code)) return linkInvalid(req, res);
    return setupPage(req, res, code);
  });

  app.post('/auth/setup', checkPre(setupAgain), async (req, res) => {
    const code = field(req.body, 'code');
    if (!LINK_CODE_RE.test(code)) return linkInvalid(req, res);
    const password = field(req.body, 'password');
    if (!password) return setupPage(req, res, code, { status: 400, error: 'Choose a password.' });
    if (password !== field(req.body, 'confirm')) return setupPage(req, res, code, { status: 400, error: 'The two passwords do not match.' });
    if (Buffer.byteLength(password) > PASSWORD_MAX) return setupPage(req, res, code, { status: 400, error: `Choose a password of at most ${PASSWORD_MAX} bytes.` });
    const cfg = await authConfig();
    const device = cfg.deviceSessions && field(req.body, 'device') === '1';
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/setup', { code, password, device }));
    } catch (err) {
      const why = errorCode(err);
      if (err.status === 400 && why === 'weak_password') {
        const text = err.data && typeof err.data.message === 'string' && err.data.message ? err.data.message.slice(0, 300) : 'Choose a stronger password.';
        return setupPage(req, res, code, { status: 400, error: text });
      }
      if (err.status === 404) return linkInvalid(req, res);
      if (err.status === 429) return setupPage(req, res, code, { status: 429, error: tooMany(err) });
      if (err.status === 400 && err.reason === 'local_disabled') return localDisabled(req, res);
      throw err;
    }
    return finish(req, res, data, '/');
  });

  app.post('/auth/link', checkPre((req, res) => message(req, res, 403, 'This page expired',
    'This page expired before it could open your link. Open the link again: it works until it is used.')), async (req, res) => {
    const code = field(req.body, 'code');
    if (!LINK_CODE_RE.test(code)) return linkInvalid(req, res);
    let data;
    try {
      ({ data } = await flow('/api/v1/auth/link', { code }));
    } catch (err) {
      if (err.status === 404) return linkInvalid(req, res);
      if (err.status === 429) return message(req, res, 429, 'Too many attempts', tooMany(err));
      throw err;
    }
    return finish(req, res, data, '/');
  });

  // Reauth (step-up): confirm who you are before changing users, tokens or
  // your own credentials. It needs the session; the form carries its CSRF
  // token like every signed-in form.

  async function credentials() {
    try {
      const { data } = await api.request('GET', '/api/v1/me/credentials');
      return data && typeof data === 'object' ? data : {};
    } catch (err) {
      // An older central has no credentials route: ask for the password.
      if (err instanceof ApiError && err.status === 404) return { password: true };
      throw err;
    }
  }

  // hasUsablePasskey reports whether the credentials list a passkey that
  // works at this address (not registered for another host name, not
  // flagged as cloned) while central offers passkeys.
  function hasUsablePasskey(creds) {
    return creds.passkeys_available === true && Array.isArray(creds.passkeys)
      && creds.passkeys.some(p => p && typeof p === 'object' && p.usable === true && p.clone_warning !== true);
  }

  function reauthPage(req, res, creds, { status = 200, error = '' } = {}) {
    res.status(status).render('auth-reauth', {
      title: 'Confirm it is you',
      back: returnTo(req),
      csrfToken: res.locals.csrfToken,
      password: creds.password !== false,
      totp: creds.totp === true,
      passkey: hasUsablePasskey(creds),
      error,
    });
  }

  app.get('/auth/reauth', async (req, res) => {
    if (!sessionToken(req, config.sessionCookie)) return res.redirect(303, withReturn('/auth/login', returnTo(req)));
    return reauthPage(req, res, await credentials());
  });

  app.post('/auth/reauth', async (req, res) => {
    const password = field(req.body, 'password');
    // The form says what the page offered, so a wrong password shows the
    // same choices again without asking central.
    const creds = { password: true, totp: field(req.body, 'totp') === '1' };
    if (field(req.body, 'passkey') === '1') Object.assign(creds, { passkeys_available: true, passkeys: [{ usable: true }] });
    if (!password) return reauthPage(req, res, creds, { status: 400, error: 'Enter your password.' });
    const json = { password };
    if (creds.totp) {
      const code = otp(req.body);
      if (!code) return reauthPage(req, res, creds, { status: 400, error: 'Enter the code from your authenticator app.' });
      json.code = code;
    }
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/auth/reauth', { json }));
    } catch (err) {
      if (err.status === 401 && errorCode(err) === 'invalid_credentials') return reauthPage(req, res, creds, { status: 401, error: 'Invalid password or code.' });
      if (err.status === 429) return reauthPage(req, res, creds, { status: 429, error: tooMany(err) });
      throw err;
    }
    if (!sess.setSession(res, config, data)) throw unexpected();
    return res.redirect(303, returnTo(req));
  });

  // Confirm it is you with a passkey (main.js, JSON; the session's CSRF
  // token). Central binds the ceremony to this session.

  app.post('/auth/reauth/passkey/options', async (req, res) => {
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/auth/reauth/passkey/begin', { json: {} }));
    } catch (err) {
      if (err.status === 409 && (errorCode(err) === 'no_passkey' || err.reason === 'no_passkey')) return res.status(409).json({ error: PASSKEY_MESSAGES.noPasskey });
      return passkeyUnavailable(res, err) || pk.jsonRefusal(res, err, returnTo(req));
    }
    return passkeyStart(res, data);
  });

  app.post('/auth/reauth/passkey', async (req, res) => {
    const back = returnTo(req);
    const pending = pk.webAuthnPending(req, config);
    if (!pending) return res.status(401).json({ error: PASSKEY_MESSAGES.expired });
    const credential = pk.credentialOf(req.body);
    pk.clearWebAuthnPending(res, config);
    if (!credential) return res.status(400).json({ error: PASSKEY_MESSAGES.invalidReauth });
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/auth/reauth/passkey/finish', { json: { pending, credential } }));
    } catch (err) {
      const why = errorCode(err);
      if (err.status === 401 && why === 'expired') return res.status(401).json({ error: PASSKEY_MESSAGES.expired });
      if (err.status === 401 && why === 'invalid_credentials') return res.status(401).json({ error: PASSKEY_MESSAGES.invalidReauth });
      return passkeyUnavailable(res, err) || pk.jsonRefusal(res, err, back);
    }
    if (!sess.setSession(res, config, data)) {
      logger.error('unexpected passkey reauth answer from the Uptight API', {});
      return res.status(502).json({ error: pk.MESSAGES.failed });
    }
    return res.json({ redirect: back });
  });

  // Sign out: end the session at central, then forget the cookie. A session
  // central no longer knows (401) is already ended; any other failure is
  // logged and the cookie still goes.
  app.post('/auth/logout', async (req, res) => {
    try {
      await api.request('POST', '/api/v1/auth/logout', { expect: [200, 204] });
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        logger.error('sign-out at central failed', { status: err.status || 0, error: err.message });
      }
    }
    sess.clearSession(res, config);
    sess.clearPending(res, config);
    pk.clearWebAuthnPending(res, config);
    return res.redirect(303, '/auth/logged-out');
  });

  app.get('/auth/logged-out', (req, res) => res.render('auth-logged-out', { title: 'Signed out' }));
}

module.exports = {
  register, createAuthConfig, parseAuthConfig, enrolmentOf, groupSecret, recoveryCodes, minutes, LOGIN_NOTICES,
};
