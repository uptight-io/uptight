'use strict';

// /account (self): who you are, your own API and MCP tokens, and your
// sign-in sessions. Every user has it, whatever their role. A new token is
// shown once, in the answer to the create POST.
//
// In native mode it also has "Password and two-factor" (GET
// /api/v1/me/credentials): change your password, set up or remove
// two-factor. Each change answers with a new session token (central ends
// your other sessions), which replaces the session cookie. Central asks to
// confirm who you are first (403 reauth): app.js sends the browser to
// /auth/reauth and back to the form's return_to, /account.

const { ApiError, apiPath } = require('../api');
const { flashURL, safeReturn } = require('../flash');
const acc = require('../accounts');
const view = require('../view');
const { createAndShow, revoke } = require('./tokens');
const sess = require('../session');
const { enrolmentOf, groupSecret, recoveryCodes, minutes } = require('./auth');

const ACCOUNT = '/account';

// mine runs GET path (/me/tokens or /me/sessions) and returns its data, or
// null when central cannot answer for this credential: an older central
// (404) or a credential without a user (400 no_user).
async function mine(api, res, path) {
  try {
    const { data } = await api.request('GET', path, { actor: res.locals.actor });
    return data || {};
  } catch (err) {
    if (err instanceof ApiError && (err.status === 404 || (err.status === 400 && err.reason === 'no_user'))) return null;
    throw err;
  }
}

// cleanCredentials keeps GET /api/v1/me/credentials, or null.
function cleanCredentials(d) {
  if (!d || typeof d !== 'object') return null;
  return {
    password: d.password === true,
    passwordChangedAt: typeof d.password_changed_at === 'string' && !Number.isNaN(Date.parse(d.password_changed_at)) ? d.password_changed_at : null,
    totp: d.totp === true,
    totpRequired: d.totp_required === true,
    recoveryCodesLeft: Number.isSafeInteger(d.recovery_codes_left) && d.recovery_codes_left >= 0 ? d.recovery_codes_left : null,
    local: d.local === true,
  };
}

async function page(req, res, api, { created = null, native = false } = {}) {
  const me = await res.loadMe();
  const user = me && me.user;
  let tokens = null;
  let sessions = null;
  let creds = null;
  if (user) {
    [tokens, sessions, creds] = await Promise.all([
      mine(api, res, '/api/v1/me/tokens'),
      mine(api, res, '/api/v1/me/sessions'),
      // Passwords and two-factor exist only with native sign-in.
      native ? mine(api, res, '/api/v1/me/credentials') : null,
    ]);
  }
  res.render('account', {
    title: 'Your account',
    active: 'account',
    view,
    me,
    user,
    // No /me (an older central): there are no accounts to show.
    unsupported: !me,
    mode: me ? me.mode : 'header',
    tokens: tokens ? acc.items(tokens, acc.cleanToken) : [],
    tokensSupported: tokens !== null,
    mcpEnabled: !!(tokens && tokens.mcp_enabled === true),
    sessions: sessions ? acc.items(sessions, acc.cleanSession) : [],
    sessionsSupported: sessions !== null,
    roles: user ? acc.rolesUpTo(me.role, acc.TOKEN_ROLES) : [],
    roleText: acc.ROLE_TEXT,
    created,
    // Shown for a local account of native sign-in (not a proxy's user,
    // and not when auth.local.enabled is off).
    creds: creds ? cleanCredentials(creds) : null,
    returnTo: ACCOUNT,
  });
}

// credentialRefusal is the sentence for a refused password or two-factor
// change, or '' when err is not one (the caller rethrows it: sign in
// again, reauth, central unavailable…).
function credentialRefusal(err) {
  if (!(err instanceof ApiError)) return '';
  // Central names the refusal in "error" ({"error":"invalid_code"}) or, for
  // the users-API style refusals, in "reason" with a sentence in "error"
  // ({"error":"two-factor is required…","reason":"totp_required"}).
  const code = err.data && typeof err.data.error === 'string' ? err.data.error : '';
  const is = c => code === c || err.reason === c;
  if (err.status === 401 && is('invalid_credentials')) return 'Your current password is not right';
  if (err.status === 400 && is('local_disabled')) return 'Password sign-in is turned off on this Uptight, so there is no password to change';
  if (err.status === 400 && is('weak_password')) {
    return err.data && typeof err.data.message === 'string' && err.data.message ? err.data.message : 'Choose a stronger password';
  }
  if (err.status === 400 && is('invalid_code')) return 'That code is not right. Check that your device\'s clock is correct and try the next code';
  if (err.status === 409 && is('totp_enrolled')) return 'Two-factor is already on. Remove it first to set it up again';
  if (err.status === 409 && is('totp_required')) return 'Your account must use two-factor, so it cannot be removed';
  if (err.status === 409 && is('no_totp')) return 'Two-factor is not on, so there are no recovery codes to replace';
  if (err.status === 429) return `Too many attempts, try again in ${minutes(err.data && err.data.retry_after)}`;
  return acc.refusal(err);
}

// totpPage shows the QR code of an enrolment you started on this page.
function totpPage(res, enrol, error = '') {
  res.render('account-totp', {
    title: 'Set up two-factor',
    active: 'account',
    enrol,
    grouped: groupSecret(enrol.secret),
    error,
  });
}

// sessionChange runs a DELETE on your sessions and comes back with the
// outcome.
async function sessionChange(req, res, api, path, query, ok) {
  const raw = acc.field(req.body, 'return_to');
  const back = raw === '' ? ACCOUNT : safeReturn(raw);
  let answer;
  try {
    answer = await api.request('DELETE', path, { actor: res.locals.actor, query, expect: [200, 204] });
  } catch (err) {
    const why = acc.refusal(err);
    if (why) return res.redirect(303, flashURL(back, 'error', why));
    throw err;
  }
  return res.redirect(303, flashURL(back, 'saved', ok(answer)));
}

function register(app, { api, config }) {
  const native = config.auth === 'native';
  app.get('/account', (req, res) => page(req, res, api, { native }));

  app.post('/account/tokens', (req, res) => createAndShow(req, res, api, {
    path: '/api/v1/me/tokens',
    back: ACCOUNT,
    owner: false,
    show: created => page(req, res, api, { created, native }),
  }));

  // Password and two-factor: native sign-in only.
  const nativeOnly = fn => (req, res, next) => (native ? fn(req, res) : next());
  const refused = (res, err) => {
    const why = credentialRefusal(err);
    if (why) return res.redirect(303, flashURL(ACCOUNT, 'error', why));
    throw err;
  };

  app.post('/account/password', nativeOnly(async (req, res) => {
    const current = acc.field(req.body, 'current_password');
    const fresh = acc.field(req.body, 'new_password');
    if (!current || !fresh) return res.redirect(303, flashURL(ACCOUNT, 'error', 'Enter your current password and a new one'));
    if (fresh !== acc.field(req.body, 'confirm_password')) return res.redirect(303, flashURL(ACCOUNT, 'error', 'The two new passwords do not match'));
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/me/password', { json: { current_password: current, new_password: fresh } }));
    } catch (err) {
      return refused(res, err);
    }
    if (!sess.setSession(res, config, data)) throw new ApiError(502, { error: 'unexpected answer from the Uptight API' });
    return res.redirect(303, flashURL(ACCOUNT, 'saved', 'password changed; your other sessions are signed out'));
  }));

  app.post('/account/totp', nativeOnly(async (req, res) => {
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/me/totp'));
    } catch (err) {
      return refused(res, err);
    }
    const enrol = enrolmentOf(data);
    if (!enrol) throw new ApiError(502, { error: 'unexpected answer from the Uptight API' });
    return totpPage(res, enrol);
  }));

  app.post('/account/totp/confirm', nativeOnly(async (req, res) => {
    const enrol = enrolmentOf({ secret: acc.field(req.body, 'secret'), qr: acc.field(req.body, 'qr'), uri: acc.field(req.body, 'uri') });
    if (!enrol) return res.redirect(303, flashURL(ACCOUNT, 'error', 'Start setting up two-factor again'));
    const code = acc.field(req.body, 'code').replace(/\s+/g, '');
    if (!/^\d{6,8}$/.test(code)) return totpPage(res.status(400), enrol, 'Enter the 6-digit code your authenticator app shows.');
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/me/totp/confirm', { json: { code } }));
    } catch (err) {
      const why = credentialRefusal(err);
      // A wrong code shows the same QR code again: the app already holds it.
      if (why && err.status === 400) return totpPage(res.status(400), enrol, `${why}.`);
      return refused(res, err);
    }
    if (!sess.setSession(res, config, data)) throw new ApiError(502, { error: 'unexpected answer from the Uptight API' });
    // The codes are in this answer only (no-store; never in a URL).
    return res.render('account-codes', { title: 'Save your recovery codes', active: 'account', codes: recoveryCodes(data) });
  }));

  // A new set of recovery codes; the old ones stop working. Shown once,
  // in the answer to this POST.
  app.post('/account/totp/recovery-codes', nativeOnly(async (req, res) => {
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/me/totp/recovery-codes'));
    } catch (err) {
      return refused(res, err);
    }
    const codes = recoveryCodes(data);
    if (!codes.length) throw new ApiError(502, { error: 'unexpected answer from the Uptight API' });
    return res.render('account-codes', { title: 'Save your recovery codes', active: 'account', codes, heading: 'New recovery codes' });
  }));

  app.post('/account/totp/remove', nativeOnly(async (req, res) => {
    let answer;
    try {
      answer = await api.request('DELETE', '/api/v1/me/totp', { expect: [200, 204] });
    } catch (err) {
      return refused(res, err);
    }
    // Should central rotate the session here too, keep the new one.
    if (answer.data && answer.data.session) sess.setSession(res, config, answer.data);
    return res.redirect(303, flashURL(ACCOUNT, 'saved', 'two-factor removed'));
  }));

  app.post('/account/tokens/:id/revoke', (req, res, next) => {
    if (!acc.ID.test(req.params.id)) return next();
    return revoke(req, res, api, apiPath('me', 'tokens', req.params.id), ACCOUNT);
  });

  app.post('/account/sessions/:id/revoke', (req, res, next) => {
    if (!acc.ID.test(req.params.id)) return next();
    return sessionChange(req, res, api, apiPath('me', 'sessions', req.params.id), undefined, () => 'session signed out');
  });

  // Every other session; this one stays (sign out ends it).
  app.post('/account/sessions/revoke-others', (req, res) => sessionChange(req, res, api, '/api/v1/me/sessions', { keep_current: '1' },
    a => {
      const n = a && a.data && Number.isSafeInteger(a.data.revoked) ? a.data.revoked : 0;
      return `signed out of ${n} other ${n === 1 ? 'session' : 'sessions'}`;
    }));
}

module.exports = { register };
