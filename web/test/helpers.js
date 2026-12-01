'use strict';

// Shared test helpers: a fake Uptight API and a uptight-web app wired to it.

const http = require('node:http');

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}`));
  });
}

function closeServer(server) {
  server.closeAllConnections();
  return new Promise(resolve => server.close(() => resolve()));
}

// startFakeApi serves `routes`, which maps 'METHOD /path' (the raw path, with
// its escapes, without the query string) to (req, body) → [status, json|string, headers?].
// A string is sent as text/plain unless headers say otherwise. Unmatched
// routes get 404 {"error":"not found"}. `calls` records every request as
// { method, path, query (URLSearchParams), headers, body (parsed JSON, or the raw string) }.
async function startFakeApi(routes = {}) {
  const calls = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', async () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      let body = raw;
      if (raw && /json/.test(req.headers['content-type'] || '')) {
        try { body = JSON.parse(raw); } catch { body = raw; }
      }
      const q = req.url.indexOf('?');
      const path = q < 0 ? req.url : req.url.slice(0, q);
      const query = new URLSearchParams(q < 0 ? '' : req.url.slice(q + 1));
      calls.push({ method: req.method, path, query, headers: req.headers, body });

      const handler = routes[`${req.method} ${path}`];
      let status = 404;
      let payload = { error: 'not found' };
      let headers = {};
      if (handler) {
        try {
          [status, payload, headers = {}] = await handler(req, body);
        } catch (err) {
          [status, payload] = [500, { error: `fake api handler: ${err.message}` }];
        }
      }
      if (typeof payload === 'string') {
        res.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8', ...headers });
        res.end(payload);
      } else if (payload === undefined || status === 204) {
        res.writeHead(status, headers);
        res.end();
      } else {
        res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
        res.end(JSON.stringify(payload));
      }
    });
  });
  const url = await listen(server);
  return { url, calls, close: () => closeServer(server) };
}

// RELAY is the relay token (UPTIGHT_WEB_TOKEN) startApp's uptight-web
// sends unless a test sets its own.
const RELAY = 'test-relay-token-0123456789abcdefghijklmn';

// LOCAL_ENV are the web.env settings uptight-web still reads itself
// (config.js loadLocal). Every other UPTIGHT_WEB_* a test sets describes
// central's settings (centralOf).
const LOCAL_ENV = new Set([
  'UPTIGHT_API_URL', 'UPTIGHT_WEB_TOKEN', 'UPTIGHT_WEB_LISTEN', 'UPTIGHT_WEB_STATUS_LISTEN', 'UPTIGHT_WEB_TRUST_PROXY',
  'UPTIGHT_WEB_LOG_FILE', 'UPTIGHT_WEB_DEMO', 'UPTIGHT_WEB_TLS', 'UPTIGHT_WEB_TLS_CERT', 'UPTIGHT_WEB_TLS_KEY', 'UPTIGHT_WEB_STATE_DIR',
]);

// loopbackHost is central's loopbackHost for the hosts tests use: an http
// public URL there is transport localhost, elsewhere plain_http.
function loopbackHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[(.*)\]$/, '$1');
  return h === 'localhost' || h.endsWith('.localhost') || /^127\.\d+\.\d+\.\d+$/.test(h) || h === '::1';
}

// centralOf is the GET /api/v1/auth/config answer of a central set up as
// the legacy web.env variables of env say (the mode most tests were
// written for is header): UPTIGHT_WEB_AUTH is auth.mode (native when
// blank, header for a demo), UPTIGHT_WEB_PUBLIC_URL is public_url, and
// UPTIGHT_WEB_PROXY_ADDRS, _IDENTITY_HEADER, _GROUPS_HEADER and
// _DEFAULT_USER are auth.header.*. The header object is there in header
// mode, and in native mode with proxy addresses (combined mode).
function centralOf(env) {
  const t = k => (env[k] || '').trim();
  const demo = /^(1|true|yes|on)$/i.test(t('UPTIGHT_WEB_DEMO'));
  const mode = t('UPTIGHT_WEB_AUTH').toLowerCase() || (demo ? 'header' : 'native');
  const publicURL = t('UPTIGHT_WEB_PUBLIC_URL');
  let origin = '';
  let transport = '';
  if (publicURL) {
    const u = new URL(publicURL);
    origin = u.origin;
    transport = u.protocol === 'https:' ? 'https' : (loopbackHost(u.hostname) ? 'localhost' : 'plain_http');
  }
  const proxy = t('UPTIGHT_WEB_PROXY_ADDRS').split(',').map(s => s.trim()).filter(Boolean);
  const header = mode === 'header' || proxy.length ? {
    identity_header: t('UPTIGHT_WEB_IDENTITY_HEADER') || 'X-Forwarded-User',
    groups_header: t('UPTIGHT_WEB_GROUPS_HEADER'),
    default_user: env.UPTIGHT_WEB_DEFAULT_USER || '',
    proxy_addrs: proxy,
  } : null;
  return {
    mode,
    public_url: publicURL,
    public_origin: origin,
    transport,
    header,
    local: { enabled: true, password_min_length: 12, require_totp: 'admin' },
    device_sessions: false,
    providers: [],
    admins: true,
    first_admin_link: false,
  };
}

// configFor is the resolved config (centralconfig.js resolveConfig) of
// uptight-web against apiUrl: env's web.env settings, with the relay token
// RELAY unless env sets UPTIGHT_WEB_TOKEN, and central's answer `central`
// (default: centralOf(env)). extra overrides resolved fields (tlsActive,
// onModeMismatch, …).
function configFor(apiUrl, env = {}, { central, extra } = {}) {
  const { loadLocal } = require('../src/config');
  const { validate, resolveConfig } = require('../src/centralconfig');
  const all = { UPTIGHT_WEB_AUTH: 'header', ...env };
  const localEnv = { UPTIGHT_API_URL: apiUrl, UPTIGHT_WEB_TOKEN: RELAY };
  for (const [k, v] of Object.entries(all)) {
    if (LOCAL_ENV.has(k) && !(k === 'UPTIGHT_WEB_TOKEN' && !String(v || '').trim())) localEnv[k] = v;
  }
  const local = loadLocal(localEnv);
  const answer = central || centralOf(all);
  return { ...resolveConfig(local, validate(answer, local)), ...(extra || {}) };
}

// startApp runs uptight-web against apiUrl, in header mode with the relay
// token RELAY unless env says otherwise. `env` adds or overrides UPTIGHT_*
// variables (configFor); `views` replaces createApp's views directories;
// `central` is central's auth config answer instead of the one env
// describes. Log lines (raw JSON strings, newline stripped) are captured in
// logLines instead of going to stdout.
async function startApp(apiUrl, env = {}, { views, central, extra } = {}) {
  const { createLogger } = require('../src/logger');
  const { createApp } = require('../src/app');

  const config = configFor(apiUrl, env, { central, extra });
  const logLines = [];
  const stdout = { write: s => { logLines.push(...s.split('\n').filter(Boolean)); return true; } };
  const logger = createLogger({ stdout, file: config.logFile });
  const server = http.createServer(createApp({ config, logger, ...(views ? { views } : {}) }));
  const url = await listen(server);
  return {
    url,
    logLines,
    config,
    close: async () => {
      await closeServer(server);
      logger.close();
    },
  };
}

// startStatusApp runs the public status app against apiUrl with the relay
// token RELAY and UPTIGHT_WEB_STATUS_LISTEN 127.0.0.1:8092 (the address is
// only validated; the app listens on a free port). `now` replaces the cache
// clock.
async function startStatusApp(apiUrl, env = {}, { now, fetchImpl } = {}) {
  const { createLogger } = require('../src/logger');
  const { createStatusApp } = require('../src/statusapp');

  const config = configFor(apiUrl, { UPTIGHT_WEB_STATUS_LISTEN: '127.0.0.1:8092', ...env });
  const logLines = [];
  const stdout = { write: s => { logLines.push(...s.split('\n').filter(Boolean)); return true; } };
  const logger = createLogger({ stdout, file: config.logFile });
  const app = createStatusApp({ config, logger, ...(now ? { now } : {}), ...(fetchImpl ? { fetchImpl } : {}) });
  const server = http.createServer(app);
  const url = await listen(server);
  return {
    url,
    logLines,
    app,
    close: async () => {
      await closeServer(server);
      logger.close();
    },
  };
}

// tokenFor returns a CSRF token that startApp's app accepts for actor
// (header mode, the relay token RELAY).
function tokenFor(actor) {
  const { csrfKey, issueToken } = require('../src/csrf');
  return issueToken(csrfKey(RELAY), actor, Math.floor(Date.now() / 1000));
}

module.exports = { startFakeApi, startApp, startStatusApp, tokenFor, configFor, centralOf, listen, closeServer, RELAY };
