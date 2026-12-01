'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');

const { createApi, ApiError, requestContext } = require('./api');
const { identity, hasIdentity, headerValue } = require('./identity');
const { csrfKey, issueToken, csrfProtect, sessionCsrf, sessionCsrfProtect } = require('./csrf');
const { sessionToken } = require('./cookies');
const { PRE_LOGIN_POSTS } = require('./session');
const { allowedPeer } = require('./config');
const { MODE_MISMATCH_REASONS } = require('./centralconfig');
const { tlsRedirect } = require('./tls');
const { parseMe, canFor } = require('./perm');
const { readFlash, safeReturn } = require('./flash');
const ui = require('./ui');
const { ago, fmtTime, selfURL } = require('./view');
const { themeOf, themeMedia, themeReturn, themeRoute } = require('./theme');
const { createCapabilities, inventoryTabsMiddleware, visibleTabs } = require('./inventorytabs');
const { createViewHooks } = require('./viewhooks');
const checkKinds = require('./checkkinds');

const ROOT = path.join(__dirname, '..');
const DIST = path.join(ROOT, 'public', 'dist');

// assetVersion changes whenever the built assets do, so /static URLs carry
// it and a browser never runs an old main.js or CSS against new HTML after
// an upgrade.
function assetVersion() {
  const hash = crypto.createHash('sha256');
  for (const f of ['main.js', 'uptight.css', 'uptight.dark.css', 'favicon.svg']) {
    try {
      hash.update(fs.readFileSync(path.join(DIST, f)));
    } catch {
      hash.update(`missing:${f}`);
    }
  }
  return hash.digest('hex').slice(0, 12);
}

// SUMMARY_PARTIALS are the polled partials that render the summary (the
// dashboard tiles and the Open count on the incidents tabs). Other polls and
// downloads skip the summary request.
const SUMMARY_PARTIALS = new Set(['/', '/incidents']);

// Downloads and the Run now poll (which fills only #test-result). They match
// the action segment, so a check named export or latest-result still gets
// the summary on its own page.
const NO_SUMMARY_ROUTES = [
  /^\/checks\/[^/]+\/(?:export|latest-result)$/,
  /^\/settings\/[^/]+\/[^/]+\/export$/,
];

// AUTH_PATH is a sign-in page (/auth/…). Express matches paths
// case-insensitively, so this does too.
const AUTH_PATH = /^\/auth(?:\/|$)/i;

function needsSummary(req) {
  if (req.method !== 'GET') return false;
  // The sign-in pages show no header badges and run before any session.
  if (AUTH_PATH.test(req.path)) return false;
  if (NO_SUMMARY_ROUTES.some(re => re.test(req.path))) return false;
  return req.query.partial !== '1' || SUMMARY_PARTIALS.has(req.path);
}

// displayName decodes the latin1 identity (one character per header byte,
// forwarded to the API byte for byte) as UTF-8 for display.
function displayName(actor) {
  return Buffer.from(actor, 'latin1').toString('utf8');
}

// clientIP is the browser's address as Express sees it under `trust proxy`
// (UPTIGHT_WEB_TRUST_PROXY), an IPv4-mapped address written as IPv4.
function clientIP(req) {
  const ip = typeof req.ip === 'string' ? req.ip : '';
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  return m ? m[1] : ip;
}

// The reasons of a 401 that mean "sign in (again)" in native mode.
const LOGIN_REASONS = new Set(['login_required', 'session_expired']);

// loginURL is the sign-in page that comes back to returnTo afterwards.
function loginURL(returnTo) {
  return `/auth/login?return_to=${encodeURIComponent(safeReturn(returnTo))}`;
}

// bannerPage reports whether the access warnings (everyone is admin,
// break-glass sign-ins, plain http) belong on the page: the dashboard and
// Settings, not their polls.
function bannerPage(req) {
  return req.method === 'GET' && req.query.partial !== '1' && (req.path === '/' || req.path === '/settings' || req.path.startsWith('/settings/'));
}

// usersPage reports whether req is Settings → Users (not a poll of it).
function usersPage(req) {
  return req.method === 'GET' && req.query.partial !== '1' && req.path === '/settings' && req.query.tab === 'users';
}

// Views use inline style= only, never inline script, and main.js never
// evaluates code.
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'",
  'X-Frame-Options': 'SAMEORIGIN',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
};

// The sign-in pages may never be framed (clickjacking a password form).
const AUTH_SECURITY_HEADERS = {
  'Content-Security-Policy': SECURITY_HEADERS['Content-Security-Policy'].replace("frame-ancestors 'self'", "frame-ancestors 'none'"),
  'X-Frame-Options': 'DENY',
};

// returnOf is where a request should come back to after signing in again:
// the page itself for a GET, the form's return_to for a POST (the page the
// form was on), else the dashboard.
function returnOf(req) {
  if (req.method === 'GET') return req.originalUrl;
  const raw = req.body && typeof req.body.return_to === 'string' ? req.body.return_to : '';
  return raw || '/';
}

// createApp builds the uptight-web Express application from the resolved
// config (centralconfig.js resolveConfig: web.env's settings and central's
// sign-in settings). views are the views directories (default web/views);
// tests add one with extra partials.
function createApp({ config, logger, views = path.join(ROOT, 'views') }) {
  // A 400 that says central's auth.mode is not this app's asks the
  // supervisor to read central's settings again at once.
  const onModeMismatch = typeof config.onModeMismatch === 'function' ? config.onModeMismatch : null;
  const onError = onModeMismatch ? err => {
    if (err.status === 400 && MODE_MISMATCH_REASONS.has(err.reason)) onModeMismatch();
  } : undefined;
  const apiOptions = { baseURL: config.apiURL, token: config.token, relay: true, onError };
  const api = createApi(apiOptions);
  const key = csrfKey(config.token);
  const native = config.auth === 'native';
  const app = express();
  app.disable('x-powered-by');

  // The main listener serves TLS itself (tls.js) and people use https:
  // plain http on the same port goes to the https address (a 400 page
  // behind a proxy that speaks http to it). It reads the socket, never
  // req.protocol, so X-Forwarded-Proto cannot make it loop.
  if (config.tlsActive && config.tlsActive !== 'off' && config.transport === 'https' && config.publicOrigin) {
    app.use(tlsRedirect({ publicOrigin: config.publicOrigin, transport: config.transport, tlsActive: config.tlsActive, logger }));
  }
  // req.ip, forwarded to central as the client address, trusts
  // X-Forwarded-For only from these proxies (UPTIGHT_WEB_TRUST_PROXY).
  app.set('trust proxy', config.trustProxy === undefined ? 'loopback' : config.trustProxy);

  app.use((req, res, next) => {
    res.set(SECURITY_HEADERS);
    next();
  });

  // auth.header.proxy_addrs (central's server.yaml): only the SSO proxy may
  // reach the main listener, so nobody can bypass it and name themselves in
  // the identity header. The check uses the socket's address, never a
  // forwarded one. /healthz stays open for local health checks; it answers
  // "ok" and nothing else.
  if (config.proxyAddrs) {
    app.use((req, res, next) => {
      if (req.path === '/healthz' || allowedPeer(config.proxyAddrs, req.socket.remoteAddress)) return next();
      return res.status(403).type('text/plain').send('uptight-web accepts requests only from its sign-in proxy (auth.header.proxy_addrs in central\'s server.yaml).\n');
    });
  }

  app.set('view engine', 'ejs');
  app.set('views', views);
  app.use((req, res, next) => {
    res.locals.ui = ui;
    next();
  });

  app.use(express.urlencoded({ extended: false, limit: '1mb' }));
  app.use(express.json({ limit: '1mb' }));

  const version = assetVersion();
  app.use('/static', express.static(DIST, { maxAge: '1h', index: false }));
  app.get('/healthz', (req, res) => {
    res.type('text/plain').send('ok');
  });
  // Browsers ask for /favicon.ico whatever the page says. Answered here,
  // before the request log and the summary request, it costs central nothing.
  app.get('/favicon.ico', (req, res) => {
    res.set('Cache-Control', 'public, max-age=86400').redirect(301, '/static/favicon.svg');
  });

  if (native) {
    // Every page in native mode belongs to a signed-in user, and the
    // sign-in pages carry passwords, codes and links: no cache may keep
    // any of them (sso-rbac-plan 9.9). /static, /healthz and /favicon.ico
    // answered above.
    app.use((req, res, next) => {
      res.set('Cache-Control', 'no-store');
      if (AUTH_PATH.test(req.path)) res.set(AUTH_SECURITY_HEADERS);
      next();
    });
  } else {
    // Header mode has no sign-in pages: the proxy signs people in.
    app.use((req, res, next) => {
      if (!AUTH_PATH.test(req.path)) return next();
      return res.status(404).type('text/plain').send('Not found\n');
    });
  }

  app.use(logger.requestLogger());
  app.use((req, res, next) => {
    const named = hasIdentity(req, config.identityHeader);
    // In native mode a proxy may name the user only from an address in
    // auth.header.proxy_addrs (combined mode, during a cutover); otherwise
    // the user comes from the session alone.
    const forwardIdentity = !native || (!!config.proxyAddrs && named);
    const actor = forwardIdentity ? identity(req, config.identityHeader, config.defaultUser) : '';
    const session = native ? sessionToken(req, config.sessionCookie) : '';
    res.locals.actor = actor;
    res.locals.actorDisplay = displayName(actor);
    res.locals.identityPresent = named;
    res.locals.assetVersion = version;
    // Native sign-in: the header shows Sign out when there is a session.
    res.locals.nativeAuth = native;
    res.locals.signedIn = !!session;
    if (native) {
      res.locals.csrfToken = session ? sessionCsrf(session) : '';
    } else {
      res.locals.csrfToken = issueToken(key, actor, Math.floor(Date.now() / 1000));
    }
    res.locals.flash = readFlash(req.query);
    // The colour theme (src/theme.js): top.ejs picks the stylesheets' media
    // from it, so the page paints in the chosen theme from the start.
    res.locals.theme = themeOf(req);
    res.locals.themeMedia = themeMedia(res.locals.theme);
    res.locals.themeReturn = themeReturn(req, selfURL);
    res.locals.now = Date.now();
    res.locals.demo = !!config.demo;
    res.locals.summary = null;
    // Until GET /api/v1/me answers (on the first render), every control
    // shows: central decides anyway.
    res.locals.can = canFor(null);
    res.locals.role = '';
    res.locals.authBanner = null;
    res.locals.breakGlass = [];
    res.locals.plainHTTPBanner = false;
    // What every API call of this request forwards besides the actor
    // (api.js). The relay-only headers go out only with the relay token.
    const ctx = {
      clientIP: clientIP(req),
      userAgent: headerValue(req, 'User-Agent', 512),
      groups: config.groupsHeader && named && forwardIdentity ? headerValue(req, config.groupsHeader, 4096) : '',
      session,
      csrf: session ? sessionCsrf(session) : '',
      background: req.query.partial === '1',
      omitActor: !forwardIdentity,
    };
    requestContext.run(ctx, next);
  });

  // The header's Discovered badge needs the summary on every page. An API
  // failure is logged and the page renders without it.
  app.use(async (req, res, next) => {
    if (!needsSummary(req)) return next();
    // Native mode with no session and no proxy-named user: central can only
    // answer 401, and the page's own API call sends the browser to sign in.
    if (native && !res.locals.signedIn && !res.locals.actor) return next();
    try {
      const { data } = await api.request('GET', '/api/v1/summary', { actor: res.locals.actor });
      res.locals.summary = data;
    } catch (err) {
      // A session that expired (or was revoked) since the cookie was set:
      // the page's own call redirects to sign-in, so it is no error here.
      const signIn = native && err instanceof ApiError && err.status === 401 && LOGIN_REASONS.has(err.reason);
      if (!signIn) logger.error('summary unavailable', { path: req.path, status: err.status || 0, error: err.message });
    }
    return next();
  });

  // The Inventory tabs of features central advertises (src/inventorytabs.js).
  const capabilities = createCapabilities({
    api: createApi({ ...apiOptions, timeoutMs: 5000 }), logger,
  });
  app.use(inventoryTabsMiddleware(capabilities));

  const csrf = native
    ? sessionCsrfProtect(config.publicOrigin, config.sessionCookie, PRE_LOGIN_POSTS)
    : csrfProtect(key, config.identityHeader, config.publicOrigin, config.defaultUser);
  // The theme toggle's form (no script): a cookie in this browser and
  // nothing sent to central, so a read-only demo allows it too. It still
  // needs the page's CSRF token, like every other form.
  app.post('/theme', csrf, themeRoute(config));
  // A public demo changes nothing: refuse writes before CSRF and routes.
  if (config.demo) app.use(require('./demo').readOnly);
  app.use(csrf);

  // GET /api/v1/me, once per rendered page: who the user is and what they
  // may do. res.locals.can(perm) hides the controls they may not use; the
  // dashboard and Settings show admins the "everyone is admin" banner.
  async function loadMe(req, res) {
    if (res.locals.me !== undefined) return res.locals.me;
    let me = null;
    try {
      const { status, data } = await api.request('GET', '/api/v1/me', { actor: res.locals.actor, expect: [200, 404] });
      // 404: a central older than roles. Every control shows, as before.
      if (status === 200) me = parseMe(data);
    } catch (err) {
      // 400, 401 and 403 are about the user or uptight-web's token: the
      // error page says which. Anything else leaves the controls on.
      if (err instanceof ApiError && (err.status === 400 || err.status === 401 || err.status === 403)) throw err;
      logger.error('me unavailable', { path: req.path, status: err.status || 0, error: err.message });
    }
    res.locals.me = me;
    res.locals.can = canFor(me);
    res.locals.role = me ? me.role : '';
    if (native && me && me.user) {
      res.locals.actor = me.user.username;
      res.locals.actorDisplay = me.user.displayName || me.user.username;
    }
    // A break-glass link skips every other sign-in check: user managers see
    // each recent use where they see the other access warnings, so an
    // unplanned one is noticed (sso-rbac-plan 9.16).
    if (native && me && me.perms.has('user.manage') && me.breakGlass.length && bannerPage(req)) {
      res.locals.breakGlass = me.breakGlass.map(b => ({
        username: b.username,
        when: ago(b.at, Date.now()),
        exact: fmtTime(b.at),
      }));
    }
    // auth.allow_http on a network address: passwords and session cookies
    // cross the network in the clear. It is allowed for homelabs, but the
    // people who can fix it should not forget it (central logs a WARN too,
    // which few read).
    if (native && config.plainHTTP && me && me.perms.has('user.manage') && bannerPage(req)) {
      res.locals.plainHTTPBanner = true;
    }
    // A request without the identity header acts as the default user. When
    // that user is an admin, anyone who can reach uptight-web is one.
    if (!native && !config.demo && me && me.role === 'admin' && !res.locals.identityPresent && bannerPage(req)) {
      res.locals.authBanner = { user: res.locals.actorDisplay, role: me.role };
    } else if (!native && !config.demo && !config.proxyAddrs && me && me.role === 'admin' && usersPage(req)) {
      // Without auth.header.proxy_addrs anyone who reaches uptight-web
      // directly can name any user, admins included: lowering roles does
      // not close that. Admins see it where they manage roles.
      res.locals.authOpenNote = true;
    }
    return me;
  }

  // Pages render through res.render; the /me lookup runs just before, so
  // redirects, downloads and error pages cost central nothing extra.
  // res.loadMe() is there for a route that builds HTML without a view.
  app.use((req, res, next) => {
    const render = res.render.bind(res);
    res.loadMe = () => loadMe(req, res);
    res.render = (view, options, callback) => {
      // The sign-in pages (auth-*.ejs) belong to nobody yet.
      if (view === 'error' || view.startsWith('auth-') || res.locals.me !== undefined) return render(view, options, callback);
      const done = typeof options === 'function' ? options : callback;
      loadMe(req, res).then(() => render(view, options, callback), err => (done ? done(err) : req.next(err)));
      return undefined;
    };
    next();
  });

  app.locals.hasSecurity = require('./routes').includes('security');
  // Setup and reset links an admin creates are shown with this origin.
  app.locals.publicOrigin = config.publicOrigin;
  app.locals.nativeAuth = native;
  // The license strips of top.ejs, from the summary's edition.
  app.locals.planBanners = require('./planbanner').planBanners;
  app.locals.visibleInventoryTabs = visibleTabs;
  // The check and server pages' feature partials (src/viewhooks.js) and the
  // check types' modules (src/checkkinds.js).
  app.locals.hooks = createViewHooks(app.get('views'));
  app.locals.checkKinds = checkKinds;
  for (const m of require('./routes')) {
    require('./routes/' + m).register(app, { api, config, logger });
  }

  app.use((req, res) => {
    res.status(404).render('error', { title: 'Page not found', message: 'There is nothing at this address.' });
  });

  // No page shows a stack trace; every error is logged.
  app.use((err, req, res, next) => {
    let status = 500;
    let title = 'Something went wrong';
    let message = 'The error has been logged. Try again in a moment.';
    const signIn = err instanceof ApiError && err.status === 401 && native && LOGIN_REASONS.has(err.reason);
    if (signIn || (err instanceof ApiError && err.reauth)) {
      if (res.headersSent) return next(err);
      if (req.query.partial === '1') return res.status(401).type('text/plain').send('Sign in again.');
      const back = returnOf(req);
      if (signIn) return res.redirect(303, loginURL(back));
      return res.redirect(303, `/auth/reauth?return_to=${encodeURIComponent(safeReturn(back))}`);
    }
    if (err instanceof ApiError && err.status === 404) {
      [status, title, message] = [404, 'Page not found', 'There is nothing at this address.'];
    } else if (err instanceof ApiError && err.status === 401 && err.reason === 'user_disabled') {
      [status, title, message] = [403, 'Account disabled', 'Your Uptight account is disabled. Ask an admin to enable it (Settings → Users).'];
    } else if (err instanceof ApiError && err.needsPermission === 'read') {
      // Only a user with no role yet (pending) lacks read: every page
      // refuses them, so they get the pending page instead.
      if (res.headersSent) return next(err);
      return pendingPage(req, res);
    } else if (err instanceof ApiError && err.needsPermission) {
      [status, title, message] = [403, 'Not allowed', err.message];
    } else if (err instanceof ApiError && err.needsLicense) {
      [status, title, message] = [403, 'Not available in this edition', err.message];
    } else if (err instanceof ApiError && err.status === 403 && err.data && err.data.error === 'forbidden') {
      [status, title, message] = [403, 'Access refused', 'Central refused this request for your user. Ask an admin (Settings → Users).'];
    } else if (err instanceof ApiError && err.status === 400 && MODE_MISMATCH_REASONS.has(err.reason) && err.reason !== 'relay_header_without_relay') {
      // Central's auth.mode changed under this app: uptight-web reads it
      // again at once (onModeMismatch above) and follows it.
      [status, title, message] = [503, 'Sign-in is changing', 'The Uptight server changed how people sign in. uptight-web is following it; reload the page in a moment.'];
    } else if (err instanceof ApiError && (err.status === 401 || err.status === 403 || (err.status === 400 && err.reason === 'relay_header_without_relay'))) {
      [status, title, message] = [502, 'Uptight API refused uptight-web', tokenRefused()];
    } else if (err instanceof ApiError && err.status === 409) {
      [status, title, message] = [409, 'Conflict', err.message];
    } else if (err instanceof ApiError && err.status === 503) {
      [status, title, message] = [503, 'Uptight API unavailable', 'The Uptight API is changing leader or starting up. Try again in a moment.'];
    } else if (err instanceof ApiError && err.status === 502) {
      [status, title, message] = [502, 'Uptight API unavailable', 'uptight-web cannot reach the Uptight API. Try again in a moment.'];
    } else if (err && err.status === 400) {
      [status, title, message] = [400, 'Bad request', 'The request could not be understood.'];
    }
    const fields = { method: req.method, path: req.path, status, error: String((err && err.message) || err) };
    if (status === 500 && !(err instanceof ApiError) && err && err.stack) fields.stack = err.stack;
    logger.error('request failed', fields);
    if (res.headersSent) return next(err);
    res.status(status).render('error', { title, message }, (renderErr, html) => {
      if (renderErr) {
        logger.error('error page failed', { path: req.path, error: renderErr.message });
        res.type('text/plain').send(title);
        return;
      }
      res.send(html);
    });
  });

  // pendingPage is the page of a user with no role yet (pending): who they
  // are signed in as, what they wait for, Your account (which works for
  // them) and, in native mode, Sign out.
  async function pendingPage(req, res) {
    try {
      await res.loadMe();
    } catch {
      // Show the page without the name rather than another error.
      res.locals.me = null;
    }
    res.locals.pendingAccess = true;
    res.status(403).render('pending', { title: 'Waiting for access' }, (renderErr, html) => {
      if (renderErr) {
        logger.error('pending page failed', { path: req.path, error: renderErr.message });
        res.type('text/plain').send('Waiting for access');
        return;
      }
      res.send(html);
    });
  }

  return app;
}

// tokenRefused is the error page text when central refuses uptight-web's
// own credential.
function tokenRefused() {
  return "The Uptight API refused uptight-web's token. Check that UPTIGHT_WEB_TOKEN in /etc/uptight/web.env is one of central's relay tokens (auth.web_tokens in server.yaml, or UPTIGHT_WEB_TOKEN in /etc/uptight/env).";
}

module.exports = { createApp, needsSummary };
