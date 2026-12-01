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

  // auth is how people sign in: 'native' (central's own sign-in, accounts
  // with passwords and two-factor) or 'header' (an SSO proxy names the user,
  // or everyone is the default user). Native is the default: a web.env that
  // says nothing gets sign-in, never an open UI. A proxy setup says header.
  // A public demo (UPTIGHT_WEB_DEMO=1) has no sign-in by design and native
  // refuses it, so there an unset UPTIGHT_WEB_AUTH can only mean header.
  const demo = TRUE_RE.test((env.UPTIGHT_WEB_DEMO || '').trim());
  const authText = (env.UPTIGHT_WEB_AUTH || '').trim().toLowerCase();
  const auth = authText || (demo ? 'header' : 'native');
  if (auth !== 'header' && auth !== 'native') throw new Error('UPTIGHT_WEB_AUTH must be native or header');
  // nativeHint ends every native-mode error: someone upgrading a proxy
  // setup whose web.env never named a mode learns the one line to add.
  const nativeHint = authText ? '' : ' (UPTIGHT_WEB_AUTH is not set, and native is the default; set UPTIGHT_WEB_AUTH=header if a sign-in proxy signs people in)';

  // The relay token (UPTIGHT_WEB_TOKEN) is uptight-web's own credential. On
  // its own it opens only the sign-in endpoints and the public status page;
  // a person's rights come from their session or proxy identity.
  const relayToken = (env.UPTIGHT_WEB_TOKEN || '').trim();
  if (relayToken && (relayToken.length < RELAY_MIN || !/^[\x21-\x7e]+$/.test(relayToken))) {
    throw new Error(`UPTIGHT_WEB_TOKEN must be at least ${RELAY_MIN} printable characters without spaces`);
  }
  const apiToken = (env.UPTIGHT_API_TOKEN || '').trim();
  if (auth === 'native') {
    if (!relayToken) {
      throw new Error(`UPTIGHT_WEB_TOKEN is required when UPTIGHT_WEB_AUTH is native: set it to one of central's relay tokens (auth.web_tokens in server.yaml)${nativeHint}`);
    }
    if (apiToken) warnings.push('UPTIGHT_API_TOKEN is set but never used when UPTIGHT_WEB_AUTH is native; remove it from web.env');
  } else if (!relayToken && !apiToken) {
    // The relay token comes first: it is what packages fill in, and the
    // API token is the older way.
    throw new Error('UPTIGHT_WEB_TOKEN (or the older UPTIGHT_API_TOKEN) is required when UPTIGHT_WEB_AUTH is header');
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
  // plainHTTP: native sign-in over plain http on a network address, which
  // UPTIGHT_WEB_ALLOW_HTTP=1 permits for homelabs. Admins see it on the
  // dashboard and Settings (app.js), not only in a log nobody reads.
  let plainHTTP = false;
  if (auth === 'native') {
    if (!publicURL) {
      throw new Error(`UPTIGHT_WEB_PUBLIC_URL is required when UPTIGHT_WEB_AUTH is native: set it to the address people use in the browser, such as https://uptight.example.com${nativeHint}`);
    }
    if (publicURL.protocol === 'http:' && !(isLocalHost(publicURL.hostname) && isLocalHost(rawHostname(publicText)))) {
      if (!allowHTTP) {
        throw new Error(`UPTIGHT_WEB_PUBLIC_URL must be https when UPTIGHT_WEB_AUTH is native (set UPTIGHT_WEB_ALLOW_HTTP=1 to allow plain http)${nativeHint}`);
      }
      plainHTTP = true;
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

  // Packaged configs name the default identity header (X-Forwarded-User)
  // whatever the mode; only a setting that changes something is worth a
  // warning.
  const identityText = (env.UPTIGHT_WEB_IDENTITY_HEADER || '').trim();
  const identitySet = (identityText && identityText.toLowerCase() !== 'x-forwarded-user') || (env.UPTIGHT_WEB_DEFAULT_USER || '').trim();
  if (auth === 'native' && identitySet && !proxyAddrs) {
    warnings.push('UPTIGHT_WEB_IDENTITY_HEADER and UPTIGHT_WEB_DEFAULT_USER are ignored when UPTIGHT_WEB_AUTH is native without UPTIGHT_WEB_PROXY_ADDRS');
  }
  if (auth === 'header' && !publicOrigin && !proxyAddrs) {
    warnings.push('anyone who can reach uptight-web acts as the default user (an admin unless central lowers its role) and can name any user in X-Forwarded-User; use built-in sign-in (UPTIGHT_WEB_AUTH=native, auth.mode: native at central), or put uptight-web behind a sign-in proxy and set UPTIGHT_WEB_PROXY_ADDRS to its address');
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
    plainHTTP,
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

// LOOPBACK_BLOCKS holds the loopback addresses as Go's net.IP.IsLoopback
// sees them: 127.0.0.0/8, ::1, and (since BlockList matches IPv4-mapped
// IPv6 against IPv4 subnets) ::ffff:127.0.0.0/104.
const LOOPBACK_BLOCKS = new net.BlockList();
LOOPBACK_BLOCKS.addSubnet('127.0.0.0', 8, 'ipv4');
LOOPBACK_BLOCKS.addAddress('::1', 'ipv6');

// isLocalHost reports whether a URL's hostname never leaves the machine:
// localhost or a *.localhost name in any case, or what Go's net.ParseIP
// reads as loopback (127.0.0.0/8 dotted-quad, ::1, IPv4-mapped
// ::ffff:127.x.y.z). It is central's loopbackHost (internal/config/auth.go),
// so the two accept the same plain http public URL without
// UPTIGHT_WEB_ALLOW_HTTP; both tests read test/fixtures/loopback.json.
function isLocalHost(hostname) {
  let h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (h.startsWith('[') && h.endsWith(']')) h = h.slice(1, -1);
  // net.isIPv4 is strict dotted-quad, as net.ParseIP (no 127.1, no 127.0.0.01)
  if (net.isIPv4(h)) return LOOPBACK_BLOCKS.check(h, 'ipv4');
  // Go's ParseIP takes no zone (fe80::1%eth0)
  if (net.isIPv6(h) && !h.includes('%')) return LOOPBACK_BLOCKS.check(h, 'ipv6');
  return false;
}

// rawHostname is the host of an absolute URL as written, before WHATWG URL
// rewrites it: new URL turns 127.1, 0x7f.1 and 2130706433 into 127.0.0.1,
// which central's Go url.Parse keeps as written and does not call loopback.
// Checking both forms keeps the web from accepting what central refuses.
function rawHostname(text) {
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#\\]*)/i.exec(text);
  if (!m) return '';
  const authority = m[1].slice(m[1].lastIndexOf('@') + 1);
  if (authority.startsWith('[')) {
    const end = authority.indexOf(']');
    return end < 0 ? '' : authority.slice(0, end + 1);
  }
  const colon = authority.indexOf(':');
  return colon < 0 ? authority : authority.slice(0, colon);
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

module.exports = { loadConfig, allowedPeer, isLocalHost, RELAY_MIN };
