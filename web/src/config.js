'use strict';

const net = require('node:net');
const { parseTLSEnv } = require('./tls');

// RELAY_MIN is the shortest relay token central accepts (auth.web_tokens).
const RELAY_MIN = 32;
const TRUE_RE = /^(1|true|yes|on)$/i;
const TRUST_NAMES = new Set(['loopback', 'linklocal', 'uniquelocal']);
const DEFAULT_STATE_DIR = '/var/lib/uptight-web';

// MOVED are the web.env settings that central's server.yaml now holds:
// uptight-web reads them from GET /api/v1/auth/config. Each is ignored
// with one WARN at startup, naming where it lives now.
const MOVED = [
  ['UPTIGHT_WEB_PUBLIC_URL', 'public_url'],
  ['UPTIGHT_WEB_ALLOW_HTTP', 'auth.allow_http'],
  ['UPTIGHT_WEB_IDENTITY_HEADER', 'auth.header.identity_header'],
  ['UPTIGHT_WEB_DEFAULT_USER', 'auth.header.default_user'],
  ['UPTIGHT_WEB_GROUPS_HEADER', 'auth.header.groups_header'],
];

// loadLocal reads what web.env says about uptight-web itself: where central
// is, uptight-web's relay token, and this host's listeners, proxies, TLS,
// state directory, log file and demo switch. Everything about sign-in
// (auth.mode, public_url, the header settings) comes from central
// (centralconfig.js). It throws on a setting that cannot work; server.js
// then exits 78. warnings lists what server.js logs as WARN at startup.
function loadLocal(env = process.env) {
  const warnings = [];
  const text = name => (env[name] || '').trim();

  // The flake's installCheck greps for this exact text.
  const apiURL = text('UPTIGHT_API_URL').replace(/\/+$/, '');
  if (!apiURL) throw new Error('UPTIGHT_API_URL is required');

  // The relay token (UPTIGHT_WEB_TOKEN) is uptight-web's own credential. On
  // its own it opens only the sign-in endpoints, the auth config and the
  // public status page; a person's rights come from their session or proxy
  // identity.
  const relayToken = text('UPTIGHT_WEB_TOKEN');
  const apiToken = text('UPTIGHT_API_TOKEN');
  if (!relayToken) {
    if (apiToken) {
      throw new Error('UPTIGHT_API_TOKEN is no longer used: set UPTIGHT_WEB_TOKEN to one of central\'s relay tokens (auth.web_tokens in server.yaml, or UPTIGHT_WEB_TOKEN in central\'s env; sudo uptight auth init makes one) and remove UPTIGHT_API_TOKEN');
    }
    throw new Error('UPTIGHT_WEB_TOKEN is required: set it to one of central\'s relay tokens (auth.web_tokens in server.yaml, or UPTIGHT_WEB_TOKEN in central\'s env; sudo uptight auth init makes one)');
  }
  if (relayToken.length < RELAY_MIN || !/^[\x21-\x7e]+$/.test(relayToken)) {
    throw new Error(`UPTIGHT_WEB_TOKEN must be at least ${RELAY_MIN} printable characters without spaces`);
  }
  if (apiToken) warnings.push('UPTIGHT_API_TOKEN is no longer used; uptight-web uses UPTIGHT_WEB_TOKEN. Remove UPTIGHT_API_TOKEN from web.env');

  // The sign-in proxy's addresses are a security control: ignoring them
  // would open the listener to anyone, so their old place is an error.
  if (text('UPTIGHT_WEB_PROXY_ADDRS')) {
    throw new Error('UPTIGHT_WEB_PROXY_ADDRS moved to auth.header.proxy_addrs in central\'s server.yaml; set it there and remove it from web.env');
  }

  // UPTIGHT_WEB_AUTH: central's auth.mode decides now. native stays as a
  // pin that fails closed (centralconfig.js refuses a header central);
  // header is ignored with a WARN.
  const authText = text('UPTIGHT_WEB_AUTH').toLowerCase();
  if (authText && authText !== 'native' && authText !== 'header') throw new Error('UPTIGHT_WEB_AUTH must be native or header (or unset: central\'s auth.mode decides)');
  const pinNative = authText === 'native';
  if (authText === 'header') warnings.push('UPTIGHT_WEB_AUTH=header is ignored: central\'s auth.mode in server.yaml decides how people sign in. Remove it from web.env');

  for (const [name, key] of MOVED) {
    if (text(name)) warnings.push(`${name} is no longer read: uptight-web follows ${key} in central's server.yaml. Remove it from web.env`);
  }

  const { host, port } = parseListen(text('UPTIGHT_WEB_LISTEN') || '127.0.0.1:8091', 'UPTIGHT_WEB_LISTEN');

  // The public status listener is off unless UPTIGHT_WEB_STATUS_LISTEN is set.
  let statusHost = null;
  let statusPort = null;
  const statusListen = text('UPTIGHT_WEB_STATUS_LISTEN');
  if (statusListen) {
    ({ host: statusHost, port: statusPort } = parseListen(statusListen, 'UPTIGHT_WEB_STATUS_LISTEN'));
    if (statusHost === host && statusPort === port) {
      throw new Error('UPTIGHT_WEB_STATUS_LISTEN must differ from UPTIGHT_WEB_LISTEN');
    }
  }

  const trustProxy = parseTrustProxy(text('UPTIGHT_WEB_TRUST_PROXY') || 'loopback');

  return {
    host,
    port,
    apiURL,
    // token is the relay token, the only credential uptight-web sends.
    token: relayToken,
    relay: true,
    // pinNative: web.env says UPTIGHT_WEB_AUTH=native, so a central in
    // header mode keeps uptight-web on its holding page.
    pinNative,
    logFile: text('UPTIGHT_WEB_LOG_FILE'),
    trustProxy,
    statusHost,
    statusPort,
    // demo makes the UI a read-only public demo (UPTIGHT_WEB_DEMO=1): see
    // demo.js. Central must be in header mode.
    demo: TRUE_RE.test(text('UPTIGHT_WEB_DEMO')),
    stateDir: stateDirOf(env),
    // tls is UPTIGHT_WEB_TLS, _CERT and _KEY (tls.js parseTLSEnv).
    tls: parseTLSEnv(env),
    warnings,
  };
}

// stateDirOf is where uptight-web keeps its self-signed certificate:
// UPTIGHT_WEB_STATE_DIR, else the first of systemd's STATE_DIRECTORY
// (a colon-separated list), else /var/lib/uptight-web.
function stateDirOf(env) {
  const own = (env.UPTIGHT_WEB_STATE_DIR || '').trim();
  if (own) return own;
  const first = (env.STATE_DIRECTORY || '').split(':')[0].trim();
  return first || DEFAULT_STATE_DIR;
}

// parseTrustProxy turns UPTIGHT_WEB_TRUST_PROXY into Express's `trust proxy`
// value: a hop count, or a list of loopback, linklocal, uniquelocal,
// addresses and CIDRs. It decides which X-Forwarded-For entry is the client
// address forwarded to central.
function parseTrustProxy(text) {
  if (/^\d{1,2}$/.test(text)) return Number(text);
  const list = text.split(',').map(s => s.trim()).filter(Boolean);
  if (!list.length || list.some(item => !TRUST_NAMES.has(item) && !parseCIDR(item))) {
    throw new Error('UPTIGHT_WEB_TRUST_PROXY must be a hop count or a comma list of loopback, linklocal, uniquelocal, addresses and CIDRs');
  }
  return list;
}

// parseCIDR parses an address or address/prefix into { addr, prefix, type },
// or null when invalid.
function parseCIDR(text) {
  const [addr, prefixText, extra] = text.split('/');
  if (extra !== undefined) return null;
  const v = net.isIP(addr);
  if (!v) return null;
  const type = v === 4 ? 'ipv4' : 'ipv6';
  const max = v === 4 ? 32 : 128;
  if (prefixText === undefined) return { addr, prefix: max, type };
  if (!/^\d{1,3}$/.test(prefixText) || Number(prefixText) > max) return null;
  return { addr, prefix: Number(prefixText), type };
}

// allowedPeer reports whether the socket address addr may reach the main
// listener under the proxyAddrs list (central's auth.header.proxy_addrs).
// An IPv4-mapped IPv6 address (::ffff:10.0.0.5, as a dual-stack listener
// reports IPv4 peers) is checked as IPv4.
function allowedPeer(proxyAddrs, addr) {
  if (!proxyAddrs) return true;
  if (typeof addr !== 'string' || !addr) return false;
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(addr);
  const a = mapped ? mapped[1] : addr;
  const v = net.isIP(a);
  if (!v) return false;
  return proxyAddrs.check(a, v === 4 ? 'ipv4' : 'ipv6');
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

module.exports = { loadLocal, allowedPeer, parseCIDR, stateDirOf, RELAY_MIN };
