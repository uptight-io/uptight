'use strict';

// Shared test helpers: a fake Uptight API and a uptight-web app wired to it.

const http = require('node:http');

const API_TOKEN = 't0k';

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

// HEADER_ENV is the mode most tests were written for: header mode (native
// is the default) with the API token 't0k'. A test of native mode
// overrides UPTIGHT_WEB_AUTH.
const HEADER_ENV = { UPTIGHT_WEB_AUTH: 'header', UPTIGHT_API_TOKEN: API_TOKEN };

// startApp runs uptight-web against apiUrl in header mode with token 't0k'.
// `env` adds or overrides UPTIGHT_* variables; `views` replaces createApp's views
// directories. Log lines (raw JSON strings, newline stripped) are captured
// in logLines instead of going to stdout.
async function startApp(apiUrl, env = {}, { views } = {}) {
  const { loadConfig } = require('../src/config');
  const { createLogger } = require('../src/logger');
  const { createApp } = require('../src/app');

  const config = loadConfig({ UPTIGHT_API_URL: apiUrl, ...HEADER_ENV, ...env });
  const logLines = [];
  const stdout = { write: s => { logLines.push(...s.split('\n').filter(Boolean)); return true; } };
  const logger = createLogger({ stdout, file: config.logFile });
  const server = http.createServer(createApp({ config, logger, ...(views ? { views } : {}) }));
  const url = await listen(server);
  return {
    url,
    logLines,
    close: async () => {
      await closeServer(server);
      logger.close();
    },
  };
}

// startStatusApp runs the public status app against apiUrl in header mode
// with token 't0k' and UPTIGHT_WEB_STATUS_LISTEN 127.0.0.1:8092 (the address is only
// validated; the app listens on a free port). `now` replaces the cache clock.
async function startStatusApp(apiUrl, env = {}, { now, fetchImpl } = {}) {
  const { loadConfig } = require('../src/config');
  const { createLogger } = require('../src/logger');
  const { createStatusApp } = require('../src/statusapp');

  const config = loadConfig({ UPTIGHT_API_URL: apiUrl, ...HEADER_ENV, UPTIGHT_WEB_STATUS_LISTEN: '127.0.0.1:8092', ...env });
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

// tokenFor returns a CSRF token that startApp's app accepts for actor.
function tokenFor(actor) {
  const { csrfKey, issueToken } = require('../src/csrf');
  return issueToken(csrfKey(API_TOKEN), actor, Math.floor(Date.now() / 1000));
}

module.exports = { startFakeApi, startApp, startStatusApp, tokenFor };
