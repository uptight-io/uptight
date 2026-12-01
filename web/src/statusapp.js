'use strict';

// The public status app: the only part of Uptight meant for the internet. It
// is a separate Express app on its own listener (UPTIGHT_WEB_STATUS_LISTEN)
// with GET/HEAD only, no identity, CSRF, summary or internal routes, its own
// minimal pages, no user (the relay token) or the fixed API actor
// 'status-page' (the legacy API token), and one API path,
// GET /api/v1/status-pages/<name>/public, behind a 30s single-flight cache.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');

const { createApi, apiPath, ApiError } = require('./api');
const view = require('./view');
const { themeOf, withTheme } = require('./theme');

const ROOT = path.join(__dirname, '..');
const DIST = path.join(ROOT, 'public', 'dist');

const ACTOR = 'status-page';
// NAME_RE is the Go config name rule.
const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const FRESH_MS = 30 * 1000;
const STALE_MS = 10 * 60 * 1000;
const MAX_ENTRIES = 1000;
const ORIGIN_RE = /^https:\/\/[A-Za-z0-9.-]+(:\d{1,5})?$/;

const BANNER = {
  operational: ['success', 'All systems operational'],
  degraded: ['warning', 'Some systems are degraded'],
  outage: ['danger', 'Service outage'],
  unknown: ['info', 'Status unknown'],
};

const NOT_FOUND = { title: 'Page not found', message: 'There is no status page at this address.' };
// The 503 page reloads itself, as Retry-After does not on a navigation, so a
// status page left open on a wall screen recovers on its own.
const UNAVAILABLE = { title: 'Status temporarily unavailable', message: 'Try again in a moment.', refresh: 30 };

const BASE_HEADERS = {
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

function csp(logoOrigin) {
  const img = logoOrigin ? ` ${logoOrigin}` : '';
  return `default-src 'none'; style-src 'self'; img-src 'self' data:${img}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
}

// publicHeaders sets the headers every response carries.
function publicHeaders(res) {
  res.set(BASE_HEADERS);
  res.set('Content-Security-Policy', csp(''));
}

// logoOrigin is the CSP origin of a page's logo, built from the parsed URL,
// or '' when the logo is absent or unusable (the page then shows no logo).
// WHATWG URL keeps ';', ',' and "'" in host, so the origin is checked too.
function logoOrigin(logoURL) {
  if (typeof logoURL !== 'string' || !logoURL) return '';
  try {
    const u = new URL(logoURL);
    // Browsers block subresource URLs with user info.
    if (u.protocol !== 'https:' || !u.host || u.username || u.password) return '';
    const origin = `${u.protocol}//${u.host}`;
    return ORIGIN_RE.test(origin) ? origin : '';
  } catch {
    return '';
  }
}

// hhmm is an ISO time as "HH:MM UTC", or '' when invalid.
function hhmm(iso) {
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return '';
  return `${new Date(t).toISOString().slice(11, 16)} UTC`;
}

// themedCache is the Cache-Control of a page shown in the theme a visitor
// chose in uptight-web (the uptight_theme cookie, sent here when the status
// listener shares uptight-web's host name). The cookie is only read: nothing
// of it reaches central. A Light or Dark copy is this browser's alone, so no
// shared cache keeps it; a shared cache may still answer a visitor with the
// System copy, which follows their OS.
function themedCache(theme) {
  return theme === 'system' ? 'public, max-age=30' : 'private, max-age=30';
}

function fileVersion(file) {
  const hash = crypto.createHash('sha256');
  try {
    hash.update(fs.readFileSync(path.join(DIST, file)));
  } catch {
    hash.update(`missing:${file}`);
  }
  return hash.digest('hex').slice(0, 12);
}

// createStatusApp builds the public status Express app. now and fetchImpl
// are for tests.
function createStatusApp({ config, logger, now = Date.now, fetchImpl }) {
  // With the relay token (UPTIGHT_WEB_TOKEN) the listener sends no user at
  // all: the relay token alone may read public status pages and nothing
  // else. The legacy API token still names the fixed actor. No browser
  // header, cookie or address is ever forwarded.
  const api = createApi({
    baseURL: config.apiURL, token: config.token, relay: !!config.relay, forwardActor: !config.relay, useContext: false,
    timeoutMs: 5000, fetchImpl,
  });
  const app = express();
  app.disable('x-powered-by');
  app.set('view engine', 'ejs');
  app.set('views', path.join(ROOT, 'views', 'status'));

  const css = { light: fileVersion('status.css'), dark: fileVersion('status.dark.css') };
  const cache = new Map();
  app.locals.cacheSize = () => cache.size;

  function render(name, locals) {
    return new Promise((resolve, reject) => {
      app.render(name, { css, ...locals }, (err, html) => (err ? reject(err) : resolve(html)));
    });
  }

  function renderPage(data, stale) {
    const origin = logoOrigin(data.logo_url);
    const title = typeof data.title === 'string' && data.title ? data.title : 'Status';
    return render('page', {
      view,
      hhmm,
      title,
      logo: origin ? data.logo_url : '',
      stale,
      banner: Object.prototype.hasOwnProperty.call(BANNER, data.overall) ? BANNER[data.overall] : BANNER.unknown,
      note: data.note && typeof data.note === 'object' ? data.note : null,
      services: (Array.isArray(data.services) ? data.services : []).filter(s => s && typeof s === 'object'),
      generatedAt: data.generated_at,
    });
  }

  // refresh fetches a page into entry. A 200 is fresh for 30s and may be
  // shown stale for 10 minutes; a 404 is cached for 30s; any other failure
  // serves the stale page or a 503 for 30s, so a failing API is not hammered.
  async function refresh(name, entry) {
    try {
      const { data } = await api.request('GET', apiPath('status-pages', name, 'public'), { actor: ACTOR });
      if (!data || typeof data !== 'object') throw new ApiError(502, { error: 'invalid status page data' });
      const html = await renderPage(data, '');
      const t = now();
      Object.assign(entry, {
        status: 200, html, data, logo: logoOrigin(data.logo_url), fetchedAt: t, expires: t + FRESH_MS, staleUntil: t + STALE_MS,
      });
      return entry;
    } catch (err) {
      const t = now();
      if (err instanceof ApiError && err.status === 404) {
        Object.assign(entry, {
          status: 404, html: await render('error', NOT_FOUND), data: null, logo: '', staleUntil: 0, expires: t + FRESH_MS,
        });
        return entry;
      }
      // api_status 0: central's API could not be reached at all (as opposed
      // to its own 502 "leader unreachable").
      logger.error('status page fetch failed', {
        listener: 'status', page: name, api_status: err.transport ? 0 : err.status || 0, error: err.message,
      });
      if (entry.data && t < entry.staleUntil) {
        const from = hhmm(entry.data.generated_at) || hhmm(new Date(entry.fetchedAt).toISOString());
        Object.assign(entry, { status: 200, html: await renderPage(entry.data, from) });
      } else {
        Object.assign(entry, { status: 503, html: await render('error', UNAVAILABLE), logo: '' });
      }
      entry.expires = t + FRESH_MS;
      return entry;
    }
  }

  // evictOne makes room in the cache: the least recently used entry that
  // holds no page (a 404 or a failure, not being fetched), else the least
  // recently used entry. So slugs that do not exist never push out a real
  // page and its stale copy.
  function evictOne() {
    let victim = null;
    for (const [key, entry] of cache) {
      if (entry.status !== 200 && !entry.inflight) {
        victim = key;
        break;
      }
    }
    cache.delete(victim === null ? cache.keys().next().value : victim);
  }

  // load is the cached page for name, fetched at most once at a time. The
  // cache keeps entries in least-recently-used order.
  function load(name) {
    let entry = cache.get(name);
    if (entry) {
      cache.delete(name);
      cache.set(name, entry);
    }
    if (entry && now() < entry.expires) return Promise.resolve(entry);
    if (entry && entry.inflight) return entry.inflight;
    if (!entry) {
      if (cache.size >= MAX_ENTRIES) evictOne();
      entry = { expires: 0, status: 0, html: '', data: null, staleUntil: 0, inflight: null, logo: '', fetchedAt: 0 };
      cache.set(name, entry);
    }
    const e = entry;
    e.inflight = refresh(name, e).finally(() => {
      e.inflight = null;
    });
    return e.inflight;
  }

  app.use((req, res, next) => {
    publicHeaders(res);
    next();
  });

  app.use((req, res, next) => {
    if (req.method === 'GET' || req.method === 'HEAD') return next();
    res.status(405).set('Allow', 'GET, HEAD').type('text/plain').send('Method not allowed');
  });

  app.get('/healthz', (req, res) => {
    res.type('text/plain').send('ok');
  });

  // Browser and crawler paths are answered here, never as slugs: no API
  // call and no log line. (Go reserves these names for status pages.)
  app.get(['/favicon.ico', '/robots.txt'], (req, res) => {
    res.status(404).set('Cache-Control', 'public, max-age=86400').end();
  });

  for (const file of ['status.css', 'status.dark.css']) {
    app.get(`/assets/${file}`, (req, res, next) => {
      res.sendFile(file, { root: DIST, maxAge: '1h' }, err => {
        if (err && !res.headersSent) next(err);
      });
    });
  }

  // Only failures are logged, with the path and never the query string.
  app.use((req, res, next) => {
    const start = process.hrtime.bigint();
    const { method, path: reqPath } = req;
    res.on('finish', () => {
      if (res.statusCode < 400) return;
      logger.info('request', {
        listener: 'status',
        method,
        path: reqPath,
        status: res.statusCode,
        ms: Math.round(Number(process.hrtime.bigint() - start) / 1e5) / 10,
      });
    });
    next();
  });

  app.get('/:name', async (req, res, next) => {
    const { name } = req.params;
    if (!NAME_RE.test(name)) return next();
    try {
      const entry = await load(name);
      const theme = themeOf(req);
      res.status(entry.status);
      if (entry.status === 503) {
        res.set({ 'Cache-Control': 'no-store', 'Retry-After': '30' });
      } else {
        res.set('Cache-Control', themedCache(theme));
      }
      if (entry.status === 200 && entry.logo) res.set('Content-Security-Policy', csp(entry.logo));
      res.type('html').send(withTheme(entry.html, theme));
    } catch (err) {
      next(err);
    }
  });

  function sendError(req, res, notFound) {
    publicHeaders(res);
    const page = notFound ? NOT_FOUND : UNAVAILABLE;
    const theme = themeOf(req);
    res.status(notFound ? 404 : 503);
    if (notFound) {
      res.set('Cache-Control', themedCache(theme));
    } else {
      res.set({ 'Cache-Control': 'no-store', 'Retry-After': '30' });
    }
    render('error', page).then(
      html => res.type('html').send(withTheme(html, theme)),
      () => res.type('text/plain').send(page.title),
    );
  }

  // Anything else, '/' and every multi-segment path included, is not found
  // without an API call.
  app.use((req, res) => sendError(req, res, true));

  // No stack trace, path or error text ever reaches the response. A 400 or
  // 404 (a malformed percent escape in the slug, a missing asset) is the
  // not-found page; the log names the path only, plus the error of an
  // internal failure (an internet client's bad escape is not an ERROR).
  app.use((err, req, res, next) => {
    const notFound = Boolean(err && (err.status === 400 || err.status === 404));
    const fields = { listener: 'status', path: req.path, status: notFound ? 404 : 503 };
    if (notFound) {
      logger.info('status request failed', fields);
    } else {
      fields.error = String((err && err.message) || err);
      logger.error('status request failed', fields);
    }
    if (res.headersSent) return next(err);
    return sendError(req, res, notFound);
  });

  return app;
}

module.exports = { createStatusApp, logoOrigin, NAME_RE };
