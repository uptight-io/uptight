'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');
const { DEFAULT_USER } = require('./identity');
const { needsText } = require('./perm');

const UNAVAILABLE = 'Uptight API unavailable';
const UNSAFE = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

class ApiError extends Error {
  constructor(status, data) {
    super(errorMessage(status, data));
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }

  // reason is central's machine-readable reason of a 400 or 401
  // ("login_required", "api_token_cannot_name_user", …), or ''.
  get reason() {
    return this.data && typeof this.data.reason === 'string' ? this.data.reason : '';
  }

  // needsPermission is the permission a 403 says the user lacks, or ''.
  get needsPermission() {
    return this.status === 403 && this.data && typeof this.data.needs_permission === 'string' ? this.data.needs_permission : '';
  }

  // needsLicense is the feature a 403 from central's edition names (the
  // license lacks it), or ''. It is not a permission refusal.
  get needsLicense() {
    return this.status === 403 && this.data && typeof this.data.needs === 'string' ? this.data.needs : '';
  }

  // reauth reports a 403 that asks the user to confirm who they are again.
  get reauth() {
    return this.status === 403 && !!(this.data && this.data.reauth === true);
  }
}

// errorMessage is the message of an API error. A permission refusal reads
// as the role the user needs, so a page that shows err.message says what to
// ask for instead of "forbidden".
function errorMessage(status, data) {
  if (status === 403 && data && typeof data.needs_permission === 'string') return needsText(data.needs_permission);
  return data && typeof data.error === 'string' ? data.error : `Uptight API status ${status}`;
}

// requestContext holds, for the page request being served, what uptight-web
// forwards to central besides the actor (see app.js):
//   clientIP, userAgent  the browser's address and User-Agent;
//   groups               the proxy's groups header ('' when none);
//   session              the native session token ('' when none);
//   csrf                 the session CSRF token, sent on unsafe calls;
//   background           true for a polled partial (partial=1);
//   omitActor            true to send no X-Forwarded-User (native mode).
const requestContext = new AsyncLocalStorage();

// createApi returns a client for the Uptight API. Every request carries fresh
// headers: the token, the actor and Accept. Client headers are never
// forwarded as such.
//
// relay says token is the relay token (UPTIGHT_WEB_TOKEN), as it always is
// in uptight-web now. Only then are the relay-only headers sent
// (X-Uptight-Client-IP, -Client-UA, -Proxy-Groups, -Session, -CSRF,
// -Activity): central answers 400 to any of them on another credential.
// forwardActor false sends no X-Forwarded-User (the status listener and the
// auth config reads, which act as no person). useContext false ignores
// requestContext. onError sees every ApiError an answer from central
// raises, before it is thrown (app.js watches for a changed auth.mode).
function createApi({ baseURL, token, relay = false, forwardActor = true, useContext = true, timeoutMs = 45000, fetchImpl = fetch, onError }) {
  const base = String(baseURL).replace(/\/+$/, '');

  async function request(method, path, { actor, query, json, accept, expect = [200], context } = {}) {
    const qs = query ? queryString(query) : '';
    const url = base + path + (qs ? `?${qs}` : '');
    const ctx = context !== undefined ? context : (useContext ? requestContext.getStore() : undefined);
    const headers = {
      Authorization: `Bearer ${token}`,
      Accept: accept || 'application/json',
    };
    if (forwardActor && !(ctx && ctx.omitActor)) headers['X-Forwarded-User'] = actor || DEFAULT_USER;
    if (relay && ctx) Object.assign(headers, relayHeaders(ctx, method, headers['X-Forwarded-User'] !== undefined));
    const init = { method, headers, signal: AbortSignal.timeout(timeoutMs) };
    if (json !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(json);
    }

    let res;
    let text;
    try {
      res = await fetchImpl(url, init);
      text = await res.text();
    } catch {
      // transport marks a failure to reach the API at all (timeout,
      // refused, reset), as opposed to an answer from it.
      const err = new ApiError(502, { error: UNAVAILABLE });
      err.transport = true;
      throw err;
    }

    let data = null;
    if (/\bjson\b/.test(res.headers.get('content-type') || '') && text) {
      try {
        data = JSON.parse(text);
      } catch {
        data = null;
      }
    }
    if (!expect.includes(res.status)) {
      const body = data && typeof data === 'object' ? data : { error: `unexpected Uptight API status ${res.status}` };
      const err = new ApiError(res.status, body);
      if (onError) onError(err);
      throw err;
    }
    return { status: res.status, data, text, headers: res.headers };
  }

  return { request };
}

// relayHeaders are the relay-only headers for ctx. The proxy's groups go
// only with a named user (withUser): they describe that user.
function relayHeaders(ctx, method, withUser) {
  const h = {};
  if (ctx.clientIP) h['X-Uptight-Client-IP'] = ctx.clientIP;
  if (ctx.userAgent) h['X-Uptight-Client-UA'] = ctx.userAgent;
  if (ctx.groups && withUser) h['X-Uptight-Proxy-Groups'] = ctx.groups;
  if (ctx.session) {
    h['X-Uptight-Session'] = ctx.session;
    if (ctx.csrf && UNSAFE.has(method)) h['X-Uptight-CSRF'] = ctx.csrf;
  }
  if (ctx.background) h['X-Uptight-Activity'] = 'background';
  return h;
}

function queryString(query) {
  const p = new URLSearchParams();
  for (const [k, v] of query instanceof URLSearchParams ? query.entries() : Object.entries(query)) {
    for (const item of Array.isArray(v) ? v : [v]) {
      if (item !== undefined && item !== null && item !== '') p.append(k, String(item));
    }
  }
  return p.toString();
}

// apiPath builds an API path from raw segments, each percent-encoded. An
// empty, '.' or '..' segment is refused: fetch's URL parser would collapse
// it as a dot segment and reach a different API route.
function apiPath(...segments) {
  return '/api/v1/' + segments.map(s => {
    const str = String(s);
    if (str === '' || str === '.' || str === '..') throw new ApiError(404, { error: 'not found' });
    return encodeURIComponent(str);
  }).join('/');
}

module.exports = { ApiError, createApi, apiPath, requestContext };
