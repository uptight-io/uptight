'use strict';

const { loadConfig } = require('./src/config');
const { createLogger } = require('./src/logger');
const { createApp } = require('./src/app');
const { createStatusApp } = require('./src/statusapp');
const { createApi, ApiError } = require('./src/api');

// EX_CONFIG from sysexits.h. The units set RestartPreventExitStatus=78, so
// systemd does not restart uptight-web until its settings are fixed.
const EXIT_CONFIG = 78;

// startupClient is the API client of the startup checks: uptight-web's own
// credential and no user, so the checks never create one at central.
function startupClient(config) {
  return createApi({
    baseURL: config.apiURL, token: config.token, relay: !!config.relay, forwardActor: false, useContext: false, timeoutMs: 10000,
  });
}

// retry runs check again in 5s, for about a minute: central may still be
// starting (boot, compose, migrations).
function retry(check, config, logger, opts, attempt, err) {
  if (attempt < 12) {
    setTimeout(() => check(config, logger, { ...opts, attempt: attempt + 1 }), opts.delayMs === undefined ? 5000 : opts.delayMs).unref();
    return 'retry';
  }
  logger.error('Uptight API check failed', { api: config.apiURL, status: err.status || 0, error: err.message });
  return 'failed';
}

// checkApi asks the API at startup (header mode), so a wrong token or URL is
// named in the log instead of only as failed pages. Unreachable and 5xx
// answers are retried; a refused token is reported at once. It resolves to
// 'ok', 'refused', 'retry' or 'failed' (for tests).
//
// The relay token alone may not read pages, so it is checked on
// GET /api/v1/me: a 2xx, a 403 or a 401 asking for a user means central
// knows the token; any other 401 means it does not.
async function checkApi(config, logger, { attempt = 1, delayMs } = {}) {
  const api = startupClient(config);
  const opts = { delayMs };
  try {
    if (config.relay) {
      await api.request('GET', '/api/v1/me', { expect: [200, 403] });
    } else {
      await api.request('GET', '/api/v1/summary');
    }
  } catch (err) {
    const knowsRelay = config.relay && err instanceof ApiError && err.status === 401 && err.reason === 'login_required';
    if (!knowsRelay) {
      if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
        if (config.relay) {
          logger.error('Uptight API refused UPTIGHT_WEB_TOKEN; check that it is one of central\'s auth.web_tokens and that central runs 0.11 or later', { api: config.apiURL, status: err.status });
        } else {
          logger.error('Uptight API refused UPTIGHT_API_TOKEN; check that it matches central\'s API token', { api: config.apiURL, status: err.status });
        }
        return 'refused';
      }
      return retry(checkApi, config, logger, opts, attempt, err);
    }
  }
  if (attempt > 1) logger.info('Uptight API reachable', { api: config.apiURL });
  return 'ok';
}

// checkAuthConfig is the startup check of native mode: GET
// /api/v1/auth/config with the relay token. A 404 means central offers no
// sign-in (an older central, or one without native sign-in yet), and a mode
// other than native means central refuses sessions: either way uptight-web
// exits 78 instead of serving pages nobody can sign in to. It resolves like
// checkApi, or to 'exit' after calling exit.
async function checkAuthConfig(config, logger, { attempt = 1, delayMs, exit = process.exit } = {}) {
  const api = startupClient(config);
  const opts = { delayMs, exit };
  let data;
  try {
    ({ data } = await api.request('GET', '/api/v1/auth/config'));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      logger.error('central does not offer sign-in (GET /api/v1/auth/config answered 404); upgrade central first, or set UPTIGHT_WEB_AUTH=header', { api: config.apiURL });
      logger.close();
      exit(EXIT_CONFIG);
      return 'exit';
    }
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      logger.error('Uptight API refused UPTIGHT_WEB_TOKEN; check that it is one of central\'s auth.web_tokens and that central\'s auth.mode is native', { api: config.apiURL, status: err.status });
      return 'refused';
    }
    return retry(checkAuthConfig, config, logger, opts, attempt, err);
  }
  const d = data && typeof data === 'object' ? data : {};
  if (d.mode !== undefined && d.mode !== 'native') {
    // Central in header mode refuses sessions: every sign-in would fail.
    // Exit like a config error rather than serve a login nobody can pass.
    logger.error('central\'s auth.mode is not native, so nobody can sign in; set auth.mode: native in server.yaml, or UPTIGHT_WEB_AUTH=header', { api: config.apiURL, mode: String(d.mode) });
    logger.close();
    exit(EXIT_CONFIG);
    return 'exit';
  }
  if (typeof d.public_url === 'string' && d.public_url && originOf(d.public_url) !== config.publicOrigin) {
    logger.error('central\'s public_url differs from UPTIGHT_WEB_PUBLIC_URL; sign-in redirects fail until they match', { central: originOf(d.public_url), web: config.publicOrigin });
  }
  if (attempt > 1) logger.info('Uptight API reachable', { api: config.apiURL });
  return 'ok';
}

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
}

function main() {
  let config;
  try {
    config = loadConfig();
  } catch (err) {
    process.stderr.write(`uptight-web: config error: ${err.message}; set it in /etc/uptight/web.env (or the environment), then restart uptight-web\n`);
    process.exit(EXIT_CONFIG);
  }

  const logger = createLogger({ file: config.logFile });
  for (const w of config.warnings) logger.warn(w);
  const server = createApp({ config, logger }).listen(config.port, config.host);

  server.on('listening', () => {
    logger.info('uptight-web listening', { addr: `${config.host}:${config.port}`, api: config.apiURL, auth: config.auth });
    if (config.auth === 'native') checkAuthConfig(config, logger);
    else checkApi(config, logger);
  });
  server.on('error', err => {
    logger.error('uptight-web cannot listen', { addr: `${config.host}:${config.port}`, error: err.message });
    logger.close();
    process.exit(1);
  });

  // The public status listener, only when UPTIGHT_WEB_STATUS_LISTEN is set. It
  // is a separate app: nothing of the internal UI is reachable through it.
  let statusServer = null;
  if (config.statusPort) {
    statusServer = createStatusApp({ config, logger }).listen(config.statusPort, config.statusHost);
    statusServer.on('listening', () => {
      logger.info('uptight-web status listening', { listener: 'status', addr: `${config.statusHost}:${config.statusPort}` });
    });
    statusServer.on('error', err => {
      logger.error('uptight-web cannot listen', { listener: 'status', addr: `${config.statusHost}:${config.statusPort}`, error: err.message });
      logger.close();
      process.exit(1);
    });
  }

  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, () => {
      logger.info('uptight-web stopping', { signal: sig });
      let open = statusServer ? 2 : 1;
      const closed = () => {
        open -= 1;
        if (open > 0) return;
        logger.close();
        process.exit(0);
      };
      server.close(closed);
      server.closeIdleConnections();
      if (statusServer) {
        statusServer.close(closed);
        statusServer.closeIdleConnections();
      }
      setTimeout(() => process.exit(0), 5000).unref();
    });
  }
}

if (require.main === module) main();

module.exports = { checkApi, checkAuthConfig, EXIT_CONFIG };
