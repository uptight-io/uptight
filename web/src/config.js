'use strict';

const net = require('node:net');
const { defaultUser } = require('./identity');
const { SESSION_COOKIE, PLAIN_SESSION_COOKIE } = require('./cookies');

// RELAY_MIN is the shortest relay token central accepts (auth.web_tokens).
const RELAY_MIN = 32;
const TRUE_RE = /^(1|true|yes|on)$/i;
// HEADER_NAME_RE is an HTTP header name (RFC 9110 token).
const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
const TRUST_NAMES = new Set(['loopback', 'linklocal', 'uniquelocal']);

// loadConfig reads uptight-web's settings from the environment. warnings
// lists what server.js logs as WARN at startup; nothing here is logged.
function loadConfig(env = process.env) {
  const warnings = [];
  const apiURL = (env.UPTIGHT_API_URL || '').trim().replace(/\/+$/, '');
  if (!apiURL) throw new Error('UPTIGHT_API_URL is required');

  // auth is how people sign in: 'header' (an SSO proxy names the user, or
  // everyone is the default user) or 'native' (central's own sign-in).
  const auth = (env.UPTIGHT_WEB_AUTH || '').trim().toLowerCase() || 'header';
  if (auth !== 'header' && auth !== 'native') throw new Error('UPTIGHT_WEB_AUTH must be header or native');

  // The relay token (UPTIGHT_WEB_TOKEN) is uptight-web's own credential. On
  // its own it opens only the sign-in endpoints and the public status page;
  // a person's rights come from their session or proxy identity.
  const relayToken = (env.UPTIGHT_WEB_TOKEN || '').trim();
  if (relayToken && (relayToken.length < RELAY_MIN || !/^[\x21-\x7e]+$/.test(relayToken))) {
    throw new Error(`UPTIGHT_WEB_TOKEN must be at least ${RELAY_MIN} printable characters without spaces`);
  }
  const apiToken = (env.UPTIGHT_API_TOKEN || '').trim();
  if (auth === 'native') {
    if (!relayToken) throw new Error('UPTIGHT_WEB_TOKEN is required when UPTIGHT_WEB_AUTH is native');
    if (apiToken) warnings.push('UPTIGHT_API_TOKEN is set but never used when UPTIGHT_WEB_AUTH is native; remove it from web.env');
  } else if (!relayToken && !apiToken) {
    // The header-mode message names the token every install has today.
    throw new Error('UPTIGHT_API_TOKEN is required');
  } else if (relayToken && apiToken) {
    warnings.push('UPTIGHT_WEB_TOKEN and UPTIGHT_API_TOKEN are both set; uptight-web uses UPTIGHT_WEB_TOKEN. Remove UPTIGHT_API_TOKEN from web.env');
  }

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
  let publicURL = null;
  const publicText = (env.UPTIGHT_WEB_PUBLIC_URL || '').trim();
  if (publicText) {
    try {
      publicURL = new URL(publicText);
    } catch {
      publicURL = null;
    }
    if (!publicURL || (publicURL.protocol !== 'http:' && publicURL.protocol !== 'https:')) {
      throw new Error('UPTIGHT_WEB_PUBLIC_URL must be an http(s) URL');
    }
    publicOrigin = publicURL.origin;
  }

  const allowHTTP = TRUE_RE.test((env.UPTIGHT_WEB_ALLOW_HTTP || '').trim());
  const demo = TRUE_RE.test((env.UPTIGHT_WEB_DEMO || '').trim());
  if (auth === 'native') {
    if (!publicURL) throw new Error('UPTIGHT_WEB_PUBLIC_URL is required when UPTIGHT_WEB_AUTH is native');
    if (publicURL.protocol === 'http:' && !isLocalHost(publicURL.hostname)) {
      if (!allowHTTP) {
        throw new Error('UPTIGHT_WEB_PUBLIC_URL must be https when UPTIGHT_WEB_AUTH is native (set UPTIGHT_WEB_ALLOW_HTTP=1 to allow plain http)');
      }
      warnings.push('UPTIGHT_WEB_ALLOW_HTTP=1: sign-in runs over plain http, so passwords and session cookies cross the network unencrypted');
    }
    if (demo) throw new Error('UPTIGHT_WEB_DEMO cannot be used when UPTIGHT_WEB_AUTH is native');
  }

  const trustProxy = parseTrustProxy((env.UPTIGHT_WEB_TRUST_PROXY || '').trim() || 'loopback');
  const proxyAddrs = parseProxyAddrs((env.UPTIGHT_WEB_PROXY_ADDRS || '').trim());

  const groupsHeader = (env.UPTIGHT_WEB_GROUPS_HEADER || '').trim();
  if (groupsHeader && !HEADER_NAME_RE.test(groupsHeader)) throw new Error('UPTIGHT_WEB_GROUPS_HEADER must be a header name');
  if (groupsHeader && !relayToken) {
    warnings.push('UPTIGHT_WEB_GROUPS_HEADER is ignored without UPTIGHT_WEB_TOKEN: central accepts groups only with the relay token');
  }

  const identitySet = (env.UPTIGHT_WEB_IDENTITY_HEADER || '').trim() || (env.UPTIGHT_WEB_DEFAULT_USER || '').trim();
  if (auth === 'native' && identitySet && !proxyAddrs) {
    warnings.push('UPTIGHT_WEB_IDENTITY_HEADER and UPTIGHT_WEB_DEFAULT_USER are ignored when UPTIGHT_WEB_AUTH is native without UPTIGHT_WEB_PROXY_ADDRS');
  }
  if (auth === 'header' && !publicOrigin && !proxyAddrs) {
    warnings.push('anyone who can reach uptight-web acts as the default user (an admin unless central lowers its role) and can name any user in X-Forwarded-User; put uptight-web behind a sign-in proxy and set UPTIGHT_WEB_PROXY_ADDRS to its address');
  }

  const relay = !!relayToken;
  return {
    host,
    port,
    apiURL,
    auth,
    // token is the credential uptight-web sends to central: the relay token
    // when set, otherwise (header mode only) the legacy api_token.
    token: relay ? relayToken : apiToken,
    relay,
    // tokenName names that credential in messages.
    tokenName: relay ? 'UPTIGHT_WEB_TOKEN' : 'UPTIGHT_API_TOKEN',
    // apiToken is set only when it is the credential in use.
    apiToken: relay ? '' : apiToken,
    identityHeader: (env.UPTIGHT_WEB_IDENTITY_HEADER || '').trim() || 'X-Forwarded-User',
    // The actor of a request without the identity header; 'web' when empty.
    defaultUser: defaultUser(env.UPTIGHT_WEB_DEFAULT_USER),
    // The proxy's groups header, forwarded as X-Uptight-Proxy-Groups only
    // with the relay token.
    groupsHeader: relay ? groupsHeader : '',
    logFile: (env.UPTIGHT_WEB_LOG_FILE || '').trim(),
    publicOrigin,
    allowHTTP,
    sessionCookie: publicURL && publicURL.protocol === 'https:' ? SESSION_COOKIE : PLAIN_SESSION_COOKIE,
    trustProxy,
    // proxyAddrs is a net.BlockList of the addresses allowed to reach the
    // main listener, or null when any address may.
    proxyAddrs,
    statusHost,
    statusPort,
    // demo makes the UI a read-only public demo (UPTIGHT_WEB_DEMO=1): see
    // demo.js.
    demo,
    warnings,
  };
}

function isLocalHost(hostname) {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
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

// parseProxyAddrs turns UPTIGHT_WEB_PROXY_ADDRS (a comma list of addresses
// and CIDRs) into a net.BlockList, or null when unset.
function parseProxyAddrs(text) {
  if (!text) return null;
  const list = new net.BlockList();
  let n = 0;
  for (const item of text.split(',').map(s => s.trim()).filter(Boolean)) {
    const c = parseCIDR(item);
    if (!c) throw new Error(`UPTIGHT_WEB_PROXY_ADDRS: ${JSON.stringify(item)} is not an address or CIDR`);
    list.addSubnet(c.addr, c.prefix, c.type);
    n += 1;
  }
  if (!n) throw new Error('UPTIGHT_WEB_PROXY_ADDRS is empty');
  return list;
}

// allowedPeer reports whether the socket address addr may reach the main
// listener under the proxyAddrs list. An IPv4-mapped IPv6 address
// (::ffff:10.0.0.5, as a dual-stack listener reports IPv4 peers) is checked
// as IPv4.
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

module.exports = { loadConfig, allowedPeer, RELAY_MIN };
