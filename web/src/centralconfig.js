'use strict';

// Central decides how people sign in: uptight-web reads auth.mode,
// public_url and the header settings from GET /api/v1/auth/config, and
// follows them while it runs. createSupervisor fetches that answer until
// central gives one (the holding page shows meanwhile), builds the app from
// it, polls it every minute (at once when central's answers say the mode
// changed) and swaps the app when what it is built from changes.

const net = require('node:net');
const { createApi, ApiError } = require('./api');
const { defaultUser } = require('./identity');
const { parseCIDR } = require('./config');
const { SESSION_COOKIE, PLAIN_SESSION_COOKIE } = require('./cookies');

// HEADER_NAME_RE is an HTTP header name (RFC 9110 token), as central
// checks auth.header.identity_header and groups_header.
const HEADER_NAME_RE = /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
const TRANSPORTS = new Set(['https', 'localhost', 'plain_http']);

// MODE_MISMATCH_REASONS are central's 400 reasons that mean its auth.mode
// is not the one uptight-web was built for: a header user sent to a native
// central, and the two refusals of a credential mix-up. Each one asks the
// supervisor to read the auth config again at once.
const MODE_MISMATCH_REASONS = new Set(['header_not_accepted', 'relay_header_without_relay', 'api_token_cannot_name_user']);

// The retry delays while central gives no usable answer: 1, 2, 4, 8, 16,
// then every 30 seconds, forever.
const BACKOFF_MS = [1000, 2000, 4000, 8000, 16000, 30000];
const POLL_MS = 60000;
// A nudge refetches at most this often.
const NUDGE_MS = 5000;
// Unreachable or 5xx: WARN on the first attempt, then at most this often.
const DOWN_LOG_MS = 5 * 60000;
// A refused token, a 404 or a bad answer: ERROR at most this often.
const ERROR_LOG_MS = 60000;

// startupClient is the API client of the auth-config reads: uptight-web's
// relay token and no user, so the reads never create one at central.
function startupClient(local, fetchImpl) {
  return createApi({
    baseURL: local.apiURL, token: local.token, relay: true, forwardActor: false, useContext: false, timeoutMs: 10000,
    ...(fetchImpl ? { fetchImpl } : {}),
  });
}

// createFetchConfig returns the function that reads central's auth config.
function createFetchConfig(local, { fetchImpl } = {}) {
  const api = startupClient(local, fetchImpl);
  return async () => {
    const { data } = await api.request('GET', '/api/v1/auth/config');
    return data;
  };
}

function str(v) {
  return typeof v === 'string' ? v : '';
}

// originOf is the WHATWG origin of url, or '' when it does not parse.
function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
}

// parseHeader checks central's `header` object (present when central
// accepts a proxy-named user: header mode, or combined mode in native).
function parseHeader(h) {
  if (h === null || h === undefined) return null;
  if (typeof h !== 'object' || Array.isArray(h)) throw new Error('central\'s auth config has an unreadable header object');
  const identityHeader = str(h.identity_header) || 'X-Forwarded-User';
  if (!HEADER_NAME_RE.test(identityHeader)) throw new Error('central\'s auth.header.identity_header is not a header name');
  const groupsHeader = str(h.groups_header);
  if (groupsHeader && !HEADER_NAME_RE.test(groupsHeader)) throw new Error('central\'s auth.header.groups_header is not a header name');
  let proxyAddrs = null;
  const list = h.proxy_addrs === undefined || h.proxy_addrs === null ? [] : h.proxy_addrs;
  if (!Array.isArray(list)) throw new Error('central\'s auth.header.proxy_addrs is not a list');
  if (list.length) {
    proxyAddrs = new net.BlockList();
    for (const item of list) {
      const c = typeof item === 'string' ? parseCIDR(item.trim()) : null;
      if (!c) throw new Error(`central's auth.header.proxy_addrs: ${JSON.stringify(item)} is not an address or CIDR`);
      proxyAddrs.addSubnet(c.addr, c.prefix, c.type);
    }
  }
  return {
    identityHeader,
    groupsHeader,
    defaultUser: defaultUser(str(h.default_user)),
    proxyAddrs,
  };
}

// validate checks central's answer against what uptight-web can serve and
// returns the parts the app is built from. It throws an Error whose message
// is the ERROR to log; the caller keeps the holding page (or the current
// app) and retries.
function validate(d, local) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new Error('central\'s auth config is not a JSON object');
  const mode = d.mode;
  if (mode !== 'native' && mode !== 'header') throw new Error(`central's auth.mode is ${JSON.stringify(mode === undefined ? null : mode)}; uptight-web serves native or header`);
  const publicURL = str(d.public_url);
  const publicOrigin = str(d.public_origin);
  const transport = str(d.transport);
  if (mode === 'native') {
    if (!publicURL || !publicOrigin) throw new Error('central\'s auth config has no public_url or public_origin; upgrade central to the same version as uptight-web');
    if (!TRANSPORTS.has(transport)) throw new Error(`central's auth config has transport ${JSON.stringify(transport)}; upgrade central to the same version as uptight-web`);
  } else if (transport && !TRANSPORTS.has(transport)) {
    throw new Error(`central's auth config has transport ${JSON.stringify(transport)}; upgrade central to the same version as uptight-web`);
  }
  if (publicURL) {
    // Central's Go parser is the gate (internal/config ParsePublicURL);
    // the browser and this check use WHATWG. Its grammar leaves no
    // difference, so a mismatch means a central that parses otherwise.
    const own = originOf(publicURL);
    if (!own || own !== publicOrigin) throw new Error(`central's public_url reads differently in uptight-web (central: ${publicOrigin || 'none'}, uptight-web: ${own || 'unparsable'}); upgrade central to the same version as uptight-web`);
  } else if (publicOrigin) {
    throw new Error('central\'s auth config has a public_origin but no public_url');
  }
  const header = parseHeader(d.header);
  if (mode === 'native' && header && !header.proxyAddrs) {
    throw new Error('central accepts proxy-named users in native mode without auth.header.proxy_addrs; set it in central\'s server.yaml');
  }
  if (mode === 'native' && local.demo) {
    throw new Error('UPTIGHT_WEB_DEMO needs central in header mode, but central\'s auth.mode is native');
  }
  if (mode === 'header' && local.pinNative) {
    throw new Error('web.env pins native but central\'s auth.mode is header; set auth.mode: native in central\'s server.yaml, or remove UPTIGHT_WEB_AUTH from web.env');
  }
  return {
    mode,
    publicURL,
    publicOrigin: publicURL ? publicOrigin : '',
    transport: publicURL ? transport : '',
    header,
  };
}

// shapeKey is what the app is built from in central's answer. A change of
// it rebuilds the app; the rest (admins, providers, first_admin_link) is
// read by the login page on its own.
function shapeKey(d) {
  const o = d && typeof d === 'object' ? d : {};
  const v = x => (x === undefined ? null : x);
  return JSON.stringify({
    mode: v(o.mode), public_url: v(o.public_url), public_origin: v(o.public_origin), transport: v(o.transport), header: v(o.header),
  });
}

// resolveConfig is what createApp receives: web.env's settings (local)
// and central's (validate's answer).
function resolveConfig(local, central) {
  const native = central.mode === 'native';
  const h = central.header || {
    identityHeader: 'X-Forwarded-User', groupsHeader: '', defaultUser: defaultUser(''), proxyAddrs: null,
  };
  return {
    ...local,
    relay: true,
    auth: central.mode,
    publicURL: central.publicURL,
    publicOrigin: central.publicOrigin,
    transport: central.transport,
    // plainHTTP: native sign-in over plain http on a network address
    // (auth.allow_http). Admins see it on the dashboard and Settings.
    plainHTTP: native && central.transport === 'plain_http',
    sessionCookie: central.transport === 'https' ? SESSION_COOKIE : PLAIN_SESSION_COOKIE,
    identityHeader: h.identityHeader,
    // The actor of a request without the identity header; 'web' when empty.
    defaultUser: h.defaultUser,
    // The proxy's groups header, forwarded as X-Uptight-Proxy-Groups.
    groupsHeader: h.groupsHeader,
    // proxyAddrs is a net.BlockList of the addresses allowed to reach the
    // main listener, or null when any address may.
    proxyAddrs: h.proxyAddrs,
    // tlsActive is what the main listener serves ('off', 'self-signed',
    // 'files'); server.js sets it once the certificate is ready.
    tlsActive: 'off',
    onModeMismatch: () => {},
  };
}

// describe is the log fields of a built config.
function describe(config) {
  return {
    mode: config.auth, public_url: config.publicURL || '', transport: config.transport || '', tls: config.tlsActive || 'off',
  };
}

function realTimers() {
  return {
    setTimeout: (fn, ms) => {
      const t = setTimeout(fn, ms);
      if (t && typeof t.unref === 'function') t.unref();
      return t;
    },
    clearTimeout: t => clearTimeout(t),
  };
}

// createSupervisor runs the lifecycle above. fetchConfig resolves to
// central's answer; build(config) makes and installs the app for a
// resolved config and resolves to { tls } (what the listener serves). now,
// timers and random are for tests.
function createSupervisor({ local, logger, fetchConfig, build, now = Date.now, timers = realTimers(), random = Math.random }) {
  let current = null; // { key, config }
  let attempt = 0; // failed attempts since the last success
  let timer = null;
  let running = null;
  let stopped = false;
  let lastNudge = -Infinity;
  const lastLog = new Map();

  // rateLog logs at level at most once per everyMs for the same kind.
  function rateLog(kind, everyMs, level, msg, fields) {
    const t = now();
    const at = lastLog.get(kind);
    if (at !== undefined && t - at < everyMs) return;
    lastLog.set(kind, t);
    logger[level](msg, fields);
  }

  function schedule(ms) {
    if (stopped) return;
    if (timer) timers.clearTimeout(timer);
    timer = timers.setTimeout(() => {
      timer = null;
      run();
    }, ms);
  }

  function nextDelay() {
    if (!current) return BACKOFF_MS[Math.min(attempt - 1, BACKOFF_MS.length - 1)];
    return Math.round(POLL_MS * (0.9 + 0.2 * random()));
  }

  // fetchFailed logs a failed read of the auth config.
  function fetchFailed(err) {
    const api = { api: local.apiURL };
    const keeping = current ? '; uptight-web keeps its current settings' : '';
    if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
      rateLog('auth', ERROR_LOG_MS, 'error', `Uptight API refused UPTIGHT_WEB_TOKEN; check that it is one of central's relay tokens (auth.web_tokens in server.yaml, or UPTIGHT_WEB_TOKEN in central's env)${keeping}`, { ...api, status: err.status });
    } else if (err instanceof ApiError && err.status === 404) {
      rateLog('old', ERROR_LOG_MS, 'error', `central too old: GET /api/v1/auth/config answered 404; upgrade central to the same version as uptight-web${keeping}`, api);
    } else if (err instanceof ApiError && !err.transport && err.status < 500) {
      rateLog('status', ERROR_LOG_MS, 'error', `Uptight API refused the auth config read${keeping}`, { ...api, status: err.status, error: err.message });
    } else {
      // Unreachable, or 5xx (central starting, or no leader yet).
      const level = current ? 'error' : 'warn';
      rateLog('down', DOWN_LOG_MS, level, `Uptight API unavailable; retrying${keeping}`, { ...api, status: err.transport ? 0 : err.status || 0, error: err.message });
    }
  }

  async function once() {
    let data;
    try {
      data = await fetchConfig();
    } catch (err) {
      fetchFailed(err);
      return false;
    }
    const key = shapeKey(data);
    if (current && current.key === key) return true;
    let central;
    try {
      central = validate(data, local);
    } catch (err) {
      rateLog(`invalid:${err.message}`, ERROR_LOG_MS, 'error', current ? `${err.message}; uptight-web keeps its current settings` : err.message, { api: local.apiURL });
      return false;
    }
    const config = resolveConfig(local, central);
    config.onModeMismatch = nudge;
    let built;
    try {
      built = (await build(config)) || {};
    } catch (err) {
      logger.error(current ? 'uptight-web cannot apply central\'s new settings; it keeps its current ones' : 'uptight-web cannot start its app', { error: err.message });
      return false;
    }
    if (built.tls) config.tlsActive = built.tls;
    const listen = `${local.host.includes(':') ? `[${local.host}]` : local.host}:${local.port}`;
    if (current) {
      const before = describe(current.config);
      const after = describe(config);
      logger.info('central\'s sign-in settings changed; uptight-web follows them', {
        old_mode: before.mode, new_mode: after.mode,
        old_public_url: before.public_url, new_public_url: after.public_url,
        old_transport: before.transport, new_transport: after.transport,
        tls: after.tls,
      });
    } else {
      logger.info('uptight-web ready', { ...describe(config), listen });
    }
    current = { key, config };
    lastLog.clear();
    return true;
  }

  async function run() {
    if (stopped || running) return running;
    running = (async () => {
      let ok = false;
      try {
        ok = await once();
      } catch (err) {
        logger.error('uptight-web cannot read central\'s settings', { error: err.message });
      }
      attempt = ok ? 0 : attempt + 1;
      running = null;
      schedule(nextDelay());
      return ok;
    })();
    return running;
  }

  // nudge reads the auth config again at once (central's answers say its
  // mode changed), at most every 5 seconds.
  function nudge() {
    if (stopped) return;
    const t = now();
    if (t - lastNudge < NUDGE_MS) return;
    lastNudge = t;
    if (running) return;
    if (timer) {
      timers.clearTimeout(timer);
      timer = null;
    }
    run();
  }

  return {
    start: () => run(),
    // runOnce runs one attempt now (tests).
    runOnce: () => run(),
    nudge,
    stop() {
      stopped = true;
      if (timer) timers.clearTimeout(timer);
      timer = null;
    },
    current: () => (current ? current.config : null),
  };
}

module.exports = {
  MODE_MISMATCH_REASONS, BACKOFF_MS, POLL_MS,
  createFetchConfig, startupClient, validate, shapeKey, resolveConfig, createSupervisor,
};
