'use strict';

const { defaultUser } = require('./identity');

// loadConfig reads uptight-web's settings from the environment.
function loadConfig(env = process.env) {
  const apiURL = (env.UPTIGHT_API_URL || '').trim().replace(/\/+$/, '');
  if (!apiURL) throw new Error('UPTIGHT_API_URL is required');
  const apiToken = (env.UPTIGHT_API_TOKEN || '').trim();
  if (!apiToken) throw new Error('UPTIGHT_API_TOKEN is required');

  const { host, port } = parseListen((env.UPTIGHT_WEB_LISTEN || '').trim() || '127.0.0.1:8091', 'UPTIGHT_WEB_LISTEN');

  // The public status listener is off unless UPTIGHT_WEB_STATUS_LISTEN is set.
  let statusHost = null;
  let statusPort = null;
  const statusListen = (env.UPTIGHT_WEB_STATUS_LISTEN || '').trim();
  if (statusListen) {
    ({ host: statusHost, port: statusPort } = parseListen(statusListen, 'UPTIGHT_WEB_STATUS_LISTEN'));
    if (statusHost === host && statusPort === port) {
      throw new Error('UPTIGHT_WEB_STATUS_LISTEN must differ from UPTIGHT_WEB_LISTEN');
    }
  }

  let publicOrigin = '';
  const publicURL = (env.UPTIGHT_WEB_PUBLIC_URL || '').trim();
  if (publicURL) {
    let u;
    try {
      u = new URL(publicURL);
    } catch {
      u = null;
    }
    if (!u || (u.protocol !== 'http:' && u.protocol !== 'https:')) {
      throw new Error('UPTIGHT_WEB_PUBLIC_URL must be an http(s) URL');
    }
    publicOrigin = u.origin;
  }

  return {
    host,
    port,
    apiURL,
    apiToken,
    identityHeader: (env.UPTIGHT_WEB_IDENTITY_HEADER || '').trim() || 'X-Forwarded-User',
    // The actor of a request without the identity header; 'web' when empty.
    defaultUser: defaultUser(env.UPTIGHT_WEB_DEFAULT_USER),
    logFile: (env.UPTIGHT_WEB_LOG_FILE || '').trim(),
    publicOrigin,
    statusHost,
    statusPort,
    // demo makes the UI a read-only public demo (UPTIGHT_WEB_DEMO=1): see
    // demo.js.
    demo: /^(1|true|yes|on)$/i.test((env.UPTIGHT_WEB_DEMO || '').trim()),
  };
}

// parseListen splits host:port; name is the variable named in the error.
function parseListen(listen, name) {
  const i = listen.lastIndexOf(':');
  const host = i > 0 ? listen.slice(0, i).replace(/^\[(.*)\]$/, '$1') : '';
  const portText = i > 0 ? listen.slice(i + 1) : '';
  const port = /^\d{1,5}$/.test(portText) ? Number(portText) : 0;
  if (!host || port < 1 || port > 65535) throw new Error(`${name} must be host:port`);
  return { host, port };
}

module.exports = { loadConfig };
