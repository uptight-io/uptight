'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');

const { createApi, ApiError } = require('./api');
const { identity } = require('./identity');
const { csrfKey, issueToken, csrfProtect } = require('./csrf');
const { readFlash } = require('./flash');
const ui = require('./ui');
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

function needsSummary(req) {
  if (req.method !== 'GET') return false;
  if (NO_SUMMARY_ROUTES.some(re => re.test(req.path))) return false;
  return req.query.partial !== '1' || SUMMARY_PARTIALS.has(req.path);
}

// displayName decodes the latin1 identity (one character per header byte,
// forwarded to the API byte for byte) as UTF-8 for display.
function displayName(actor) {
  return Buffer.from(actor, 'latin1').toString('utf8');
}

// Views use inline style= only, never inline script, and main.js never
// evaluates code.
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'",
  'X-Frame-Options': 'SAMEORIGIN',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
};

// createApp builds the uptight-web Express application. views are the
// views directories (default web/views); tests add one with extra partials.
function createApp({ config, logger, views = path.join(ROOT, 'views') }) {
  const api = createApi({ baseURL: config.apiURL, token: config.apiToken });
  const key = csrfKey(config.apiToken);
  const app = express();
  app.disable('x-powered-by');

  app.use((req, res, next) => {
    res.set(SECURITY_HEADERS);
    next();
  });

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

  app.use(logger.requestLogger());
  app.use((req, res, next) => {
    const actor = identity(req, config.identityHeader, config.defaultUser);
    res.locals.actor = actor;
    res.locals.actorDisplay = displayName(actor);
    res.locals.assetVersion = version;
    res.locals.csrfToken = issueToken(key, actor, Math.floor(Date.now() / 1000));
    res.locals.flash = readFlash(req.query);
    res.locals.now = Date.now();
    res.locals.demo = !!config.demo;
    res.locals.summary = null;
    next();
  });

  // The header's Discovered badge needs the summary on every page. An API
  // failure is logged and the page renders without it.
  app.use(async (req, res, next) => {
    if (!needsSummary(req)) return next();
    try {
      const { data } = await api.request('GET', '/api/v1/summary', { actor: res.locals.actor });
      res.locals.summary = data;
    } catch (err) {
      logger.error('summary unavailable', { path: req.path, status: err.status || 0, error: err.message });
    }
    return next();
  });

  // The Inventory tabs of features central advertises (src/inventorytabs.js).
  const capabilities = createCapabilities({
    api: createApi({ baseURL: config.apiURL, token: config.apiToken, timeoutMs: 5000 }), logger,
  });
  app.use(inventoryTabsMiddleware(capabilities));

  // A public demo changes nothing: refuse writes before CSRF and routes.
  if (config.demo) app.use(require('./demo').readOnly);
  app.use(csrfProtect(key, config.identityHeader, config.publicOrigin, config.defaultUser));

  app.locals.hasSecurity = require('./routes').includes('security');
  // The licence strips of top.ejs, from the summary's edition.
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
    if (err instanceof ApiError && err.status === 404) {
      [status, title, message] = [404, 'Page not found', 'There is nothing at this address.'];
    } else if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      [status, title, message] = [502, 'Uptight API refused uptight-web',
        "The Uptight API refused uptight-web's token. Check that UPTIGHT_API_TOKEN in /etc/uptight/web.env matches central's API token (UPTIGHT_API_TOKEN in /etc/uptight/env if set, otherwise api_token in server.yaml)."];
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

  return app;
}

module.exports = { createApp, needsSummary };
