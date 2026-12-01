'use strict';

const { loadLocal } = require('./src/config');
const { createLogger } = require('./src/logger');
const { createApp } = require('./src/app');
const { createStatusApp } = require('./src/statusapp');
const { createHoldingApp } = require('./src/holding');
const { createSupervisor, createFetchConfig } = require('./src/centralconfig');
const { createListener } = require('./src/listener');
const { TLSManager, tlsPlan } = require('./src/tls');

// EX_CONFIG from sysexits.h. The units set RestartPreventExitStatus=78, so
// systemd does not restart uptight-web until its settings are fixed. Only
// web.env errors (and unreadable TLS files) exit with it: central's
// settings are waited for, never fatal.
const EXIT_CONFIG = 78;

// hostOf is the host of a public URL as a certificate names it: no
// brackets around IPv6, '' when there is none.
function hostOf(url) {
  if (!url) return '';
  try {
    return new URL(url).hostname.replace(/^\[(.*)\]$/, '$1');
  } catch {
    return '';
  }
}

function listenAddr(host, port) {
  return `${host.includes(':') ? `[${host}]` : host}:${port}`;
}

// startWeb runs uptight-web's main listener for local (config.js
// loadLocal): the holding page at once, then central's settings through the
// supervisor (centralconfig.js), with the app swapped in place whenever
// they change. It resolves once the listener listens, or rejects with the
// listen error. A user certificate that cannot be read rejects with
// err.exitCode 78. fetchImpl and supervisor options are for tests.
async function startWeb({ local, logger, fetchImpl, supervisorOptions = {} }) {
  const tls = new TLSManager({ stateDir: local.stateDir, logger });
  let preloaded;
  try {
    // User files, or the self-signed pair saved by an earlier start, so
    // https visitors see the holding page instead of a reset connection.
    // UPTIGHT_WEB_TLS=off serves plain http from the start, even when an
    // earlier start left a self-signed pair in the state directory.
    preloaded = local.tls.mode === 'off' ? null
      : await tls.preload({ certFile: local.tls.certFile, keyFile: local.tls.keyFile });
  } catch (err) {
    const e = new Error(`cannot load UPTIGHT_WEB_TLS_CERT / UPTIGHT_WEB_TLS_KEY: ${err.message}`);
    e.exitCode = EXIT_CONFIG;
    throw e;
  }

  const listener = createListener({ logger });
  if (preloaded) listener.setTLS(preloaded);
  listener.setHandler(createHoldingApp());

  // plan is the TLS the current app runs with; a renewal installs its new
  // certificate only while TLS is on.
  let plan = 'off';
  let renewing = false;

  async function build(config) {
    const next = tlsPlan({ tls: local.tls, listenHost: local.host, mode: config.auth, transport: config.transport });
    const ctx = await tls.prepare({ plan: next, publicHost: hostOf(config.publicURL), listenHost: local.host });
    const tlsActive = ctx ? next : 'off';
    const app = createApp({ config: { ...config, tlsActive }, logger });
    listener.setTLS(ctx || null);
    listener.setHandler(app);
    plan = tlsActive;
    if (ctx && !renewing) {
      renewing = true;
      tls.startRenewal(renewed => {
        if (plan !== 'off' && renewed) listener.setTLS(renewed);
      });
    }
    return { tls: tlsActive };
  }

  const supervisor = createSupervisor({
    local, logger, fetchConfig: createFetchConfig(local, { fetchImpl }), build, ...supervisorOptions,
  });

  await new Promise((resolve, reject) => {
    let settled = false;
    const onError = err => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    // A callback that takes an argument gets the listen error.
    listener.listen(local.port, local.host, err => {
      if (err) return onError(err);
      if (settled) return undefined;
      settled = true;
      return resolve();
    });
  });
  logger.info('uptight-web listening', {
    addr: listenAddr(local.host, local.port), api: local.apiURL, tls: preloaded ? preloaded.source || 'on' : 'off',
  });
  supervisor.start();

  // reloadTLS re-reads the user certificate files (SIGHUP). A failure keeps
  // the old certificate (tls.js logs it).
  async function reloadTLS() {
    try {
      const ctx = await tls.reload();
      if (ctx && plan !== 'off') listener.setTLS(ctx);
    } catch (err) {
      logger.error('uptight-web cannot reload its TLS certificate; it keeps the current one', { error: err.message });
    }
  }

  function close(cb) {
    supervisor.stop();
    tls.stop();
    listener.close(cb);
    listener.closeIdleConnections();
  }

  return { listener, supervisor, tls, reloadTLS, close };
}

function main() {
  let local;
  try {
    local = loadLocal();
  } catch (err) {
    process.stderr.write(`uptight-web: config error: ${err.message}; set it in /etc/uptight/web.env (or the environment), then restart uptight-web\n`);
    process.exit(EXIT_CONFIG);
  }

  const logger = createLogger({ file: local.logFile });
  for (const w of local.warnings) logger.warn(w);

  // Node's default for SIGHUP is to exit: the handler is in place before
  // anything listens.
  let web = null;
  process.on('SIGHUP', () => {
    if (web) web.reloadTLS();
  });

  // The public status listener, only when UPTIGHT_WEB_STATUS_LISTEN is set. It
  // is a separate app: nothing of the internal UI is reachable through it,
  // and it needs nothing from central's auth config, so it starts at once.
  let statusServer = null;
  if (local.statusPort) {
    statusServer = createStatusApp({ config: local, logger }).listen(local.statusPort, local.statusHost);
    statusServer.on('listening', () => {
      logger.info('uptight-web status listening', { listener: 'status', addr: listenAddr(local.statusHost, local.statusPort) });
    });
    statusServer.on('error', err => {
      logger.error('uptight-web cannot listen', { listener: 'status', addr: listenAddr(local.statusHost, local.statusPort), error: err.message });
      logger.close();
      process.exit(1);
    });
  }

  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, () => {
      logger.info('uptight-web stopping', { signal: sig });
      let open = (web ? 1 : 0) + (statusServer ? 1 : 0);
      const closed = () => {
        open -= 1;
        if (open > 0) return;
        logger.close();
        process.exit(0);
      };
      if (!open) closed();
      if (web) web.close(closed);
      if (statusServer) {
        statusServer.close(closed);
        statusServer.closeIdleConnections();
      }
      setTimeout(() => process.exit(0), 5000).unref();
    });
  }

  startWeb({ local, logger }).then(w => {
    web = w;
  }, err => {
    if (err.exitCode === EXIT_CONFIG) {
      logger.error('uptight-web config error', { error: err.message });
      process.stderr.write(`uptight-web: config error: ${err.message}; fix it in /etc/uptight/web.env, then restart uptight-web\n`);
      logger.close();
      process.exit(EXIT_CONFIG);
    }
    logger.error('uptight-web cannot listen', { addr: listenAddr(local.host, local.port), error: err.message });
    logger.close();
    process.exit(1);
  });
}

if (require.main === module) main();

module.exports = { startWeb, EXIT_CONFIG };
