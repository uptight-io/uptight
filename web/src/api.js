'use strict';

const { DEFAULT_USER } = require('./identity');
const UNAVAILABLE = 'Uptight API unavailable';

class ApiError extends Error {
  constructor(status, data) {
    const msg = data && typeof data.error === 'string' ? data.error : `Uptight API status ${status}`;
    super(msg);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

// createApi returns a client for the Uptight API. Every request carries fresh
// headers: the API token, the actor and Accept. Client headers are never
// forwarded.
function createApi({ baseURL, token, timeoutMs = 45000, fetchImpl = fetch }) {
  const base = String(baseURL).replace(/\/+$/, '');

  async function request(method, path, { actor, query, json, accept, expect = [200] } = {}) {
    const qs = query ? queryString(query) : '';
    const url = base + path + (qs ? `?${qs}` : '');
    const headers = {
      Authorization: `Bearer ${token}`,
      'X-Forwarded-User': actor || DEFAULT_USER,
      Accept: accept || 'application/json',
    };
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
      throw new ApiError(res.status, body);
    }
    return { status: res.status, data, text, headers: res.headers };
  }

  return { request };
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

module.exports = { ApiError, createApi, apiPath };
