'use strict';

const { loadConfig } = require('./src/config');
const { createLogger } = require('./src/logger');
const { createApp } = require('./src/app');
const { createStatusApp } = require('./src/statusapp');
const { createApi, ApiError } = require('./src/api');

// EX_CONFIG from sysexits.h. The units set RestartPreventExitStatus=78, so
// systemd does not restart uptight-web until its settings are fixed.
const EXIT_CONFIG = 78;

let config;
try {
  config = loadConfig();
} catch (err) {
  process.stderr.write(`uptight-web: config error: ${err.message}; set it in /etc/uptight/web.env (or the environment), then restart uptight-web\n`);
  process.exit(EXIT_CONFIG);
}

const logger = createLogger({ file: config.logFile });
const server = createApp({ config, logger }).listen(config.port, config.host);

server.on('listening', () => {
  logger.info('uptight-web listening', { addr: `${config.host}:${config.port}`, api: config.apiURL });
  checkApi();
});

// checkApi asks the API at startup, so a wrong token or URL is named in the
// log instead of only as failed pages. Central may still be starting (boot,
// compose, migrations), so unreachable/5xx answers are retried for about a
// minute before they are logged as an error; 401/403 is reported at once.
async function checkApi(attempt = 1) {
  const api = createApi({ baseURL: config.apiURL, token: config.apiToken, timeoutMs: 10000 });
  try {
    await api.request('GET', '/api/v1/summary', { actor: 'uptight-web' });
    if (attempt > 1) logger.info('Uptight API reachable', { api: config.apiURL });
  } catch (err) {
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      logger.error('Uptight API refused UPTIGHT_API_TOKEN; check that it matches central\'s API token', { api: config.apiURL, status: err.status });
    } else if (attempt < 12) {
      setTimeout(() => checkApi(attempt + 1), 5000).unref();
    } else {
      logger.error('Uptight API check failed', { api: config.apiURL, status: err.status || 0, error: err.message });
    }
  }
}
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
