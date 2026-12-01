// Passkey (WebAuthn) helpers for main.js: base64url by hand, central's
// options decoded into what navigator.credentials wants, the credential
// encoded back to JSON for central (go-webauthn's PublicKeyCredential JSON),
// and the replies of uptight-web's passkey routes read safely. They use no
// DOM, so they are unit-tested under node:test with plain fake objects.

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const LOOKUP = new Map([...ALPHABET].map((c, i) => [c, i]));

// Error texts shown under the passkey button. An error that uptight-web
// sends is shown as it is (capped); these cover what the browser decides.
export const MESSAGES = Object.freeze({
  expired: 'This page expired. Reload and try again.',
  failed: 'Something went wrong. Reload and try again.',
  network: 'Uptight did not answer. Check the connection and try again.',
  cancelled: 'No passkey was used.',
  exists: 'This passkey is already registered here.',
  security: 'This address cannot use passkeys. Open Uptight at its public address; if the browser warned about its certificate, trust the certificate first.',
  certificate: 'The browser refused the passkey because it warned about this site\'s certificate. Trust the certificate on this computer first.',
  unsupported: 'This browser cannot use a passkey here.',
});

const ERROR_MAX = 300;

// toBytes is a Uint8Array view of an ArrayBuffer or any ArrayBuffer view.
function toBytes(buf) {
  if (buf instanceof Uint8Array) return buf;
  if (ArrayBuffer.isView(buf)) return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  if (buf instanceof ArrayBuffer) return new Uint8Array(buf);
  throw new TypeError('not binary data');
}

// bytesToB64url encodes binary data as unpadded base64url.
export function bytesToB64url(buf) {
  const b = toBytes(buf);
  let out = '';
  let i = 0;
  for (; i + 2 < b.length; i += 3) {
    const n = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
    out += ALPHABET[n >> 18] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63] + ALPHABET[n & 63];
  }
  const rest = b.length - i;
  if (rest === 1) {
    const n = b[i] << 16;
    out += ALPHABET[n >> 18] + ALPHABET[(n >> 12) & 63];
  } else if (rest === 2) {
    const n = (b[i] << 16) | (b[i + 1] << 8);
    out += ALPHABET[n >> 18] + ALPHABET[(n >> 12) & 63] + ALPHABET[(n >> 6) & 63];
  }
  return out;
}

// b64urlToBytes decodes base64url (padding allowed and ignored). Anything
// else throws: a value that is not base64url never becomes bytes.
export function b64urlToBytes(str) {
  if (typeof str !== 'string') throw new TypeError('base64url: not a string');
  const s = str.replace(/=+$/, '');
  if (s.length % 4 === 1) throw new TypeError('base64url: bad length');
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let bits = 0;
  let acc = 0;
  let o = 0;
  for (const c of s) {
    const v = LOOKUP.get(c);
    if (v === undefined) throw new TypeError('base64url: bad character');
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out;
}

function descriptors(list) {
  if (!Array.isArray(list)) return undefined;
  return list.map(d => ({ ...d, id: b64urlToBytes(d.id) }));
}

// decodeRequestOptions is central's PublicKeyCredentialRequestOptions JSON
// (sign-in, reauth) with its challenge and credential ids as bytes, for
// navigator.credentials.get({ publicKey }).
export function decodeRequestOptions(pk) {
  if (!pk || typeof pk !== 'object') throw new TypeError('no options');
  const out = { ...pk, challenge: b64urlToBytes(pk.challenge) };
  const allow = descriptors(pk.allowCredentials);
  if (allow) out.allowCredentials = allow;
  else delete out.allowCredentials;
  return out;
}

// decodeCreationOptions is central's PublicKeyCredentialCreationOptions
// JSON (adding a passkey) with its challenge, user id and excluded
// credential ids as bytes, for navigator.credentials.create({ publicKey }).
export function decodeCreationOptions(pk) {
  if (!pk || typeof pk !== 'object' || !pk.user || typeof pk.user !== 'object') throw new TypeError('no options');
  const out = { ...pk, challenge: b64urlToBytes(pk.challenge), user: { ...pk.user, id: b64urlToBytes(pk.user.id) } };
  const exclude = descriptors(pk.excludeCredentials);
  if (exclude) out.excludeCredentials = exclude;
  else delete out.excludeCredentials;
  return out;
}

function isBinary(v) {
  return v instanceof ArrayBuffer || ArrayBuffer.isView(v);
}

// jsonable copies extension results, with any binary value as base64url.
function jsonable(v, depth = 0) {
  if (depth > 8) return null;
  if (isBinary(v)) return bytesToB64url(v);
  if (Array.isArray(v)) return v.map(x => jsonable(x, depth + 1));
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, x] of Object.entries(v)) out[k] = jsonable(x, depth + 1);
    return out;
  }
  return v;
}

function call(obj, name) {
  return obj && typeof obj[name] === 'function' ? obj[name]() : undefined;
}

// encodeByHand is the PublicKeyCredential JSON of a credential: rawId and
// every binary field of the response as base64url.
function encodeByHand(cred) {
  const r = cred.response;
  if (!r || !isBinary(r.clientDataJSON) || !isBinary(cred.rawId)) throw new TypeError('not a credential');
  const response = { clientDataJSON: bytesToB64url(r.clientDataJSON) };
  if (isBinary(r.attestationObject)) {
    // Registration (AuthenticatorAttestationResponse).
    response.attestationObject = bytesToB64url(r.attestationObject);
    const transports = call(r, 'getTransports');
    if (Array.isArray(transports)) response.transports = transports.filter(t => typeof t === 'string');
    const authData = call(r, 'getAuthenticatorData');
    if (isBinary(authData)) response.authenticatorData = bytesToB64url(authData);
    const key = call(r, 'getPublicKey');
    if (isBinary(key)) response.publicKey = bytesToB64url(key);
    const alg = call(r, 'getPublicKeyAlgorithm');
    if (Number.isInteger(alg)) response.publicKeyAlgorithm = alg;
  } else if (isBinary(r.authenticatorData) && isBinary(r.signature)) {
    // Sign-in (AuthenticatorAssertionResponse).
    response.authenticatorData = bytesToB64url(r.authenticatorData);
    response.signature = bytesToB64url(r.signature);
    if (isBinary(r.userHandle)) response.userHandle = bytesToB64url(r.userHandle);
  } else {
    throw new TypeError('not a credential');
  }
  const out = {
    id: bytesToB64url(cred.rawId),
    rawId: bytesToB64url(cred.rawId),
    type: typeof cred.type === 'string' ? cred.type : 'public-key',
    response,
    clientExtensionResults: jsonable(call(cred, 'getClientExtensionResults') || {}),
  };
  if (typeof cred.authenticatorAttachment === 'string' && cred.authenticatorAttachment) {
    out.authenticatorAttachment = cred.authenticatorAttachment;
  }
  return out;
}

// encodeCredential is the JSON central parses for a credential the browser
// made or used: encoded by hand, else (a shape this code does not know) the
// browser's own toJSON().
export function encodeCredential(cred) {
  try {
    return encodeByHand(cred);
  } catch (err) {
    if (cred && typeof cred.toJSON === 'function') return cred.toJSON();
    throw err;
  }
}

// safePath reports whether p is a path on this site that the page may go
// to: it starts with one "/" (never "//" or "/\", another host).
export function safePath(p) {
  return typeof p === 'string' && p.length <= 4096 && p.startsWith('/') && !p.startsWith('//') && !p.startsWith('/\\');
}

// readReply turns an answer of uptight-web's passkey routes into one of
// { publicKey }, { redirect }, { reauth } or { error }. Anything else (an
// HTML error page, a proxy's answer, an unsafe path) becomes an error the
// user can act on.
export function readReply(status, contentType, text) {
  let data = null;
  if (/\bjson\b/i.test(contentType || '')) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    return { error: status === 403 ? MESSAGES.expired : MESSAGES.failed };
  }
  if (typeof data.redirect === 'string') return safePath(data.redirect) ? { redirect: data.redirect } : { error: MESSAGES.failed };
  if (typeof data.reauth === 'string') return safePath(data.reauth) ? { reauth: data.reauth } : { error: MESSAGES.failed };
  if (typeof data.error === 'string' && data.error) return { error: data.error.slice(0, ERROR_MAX) };
  if (status >= 200 && status < 300 && data.publicKey && typeof data.publicKey === 'object') return { publicKey: data.publicKey };
  return { error: status === 403 ? MESSAGES.expired : MESSAGES.failed };
}

// ceremonyError is the message for an error navigator.credentials threw
// (a DOMException, by name). Cancelling, or no matching passkey, is quiet.
// Chrome and Edge show the button on an https page whose certificate warning
// was clicked through (isSecureContext is still true), then refuse the
// ceremony with a NotAllowedError whose message names the certificate.
export function ceremonyError(err, creating = false) {
  const name = err && typeof err.name === 'string' ? err.name : '';
  const message = err && typeof err.message === 'string' ? err.message : '';
  switch (name) {
    case 'NotAllowedError':
      return /certificate/i.test(message) ? MESSAGES.certificate : MESSAGES.cancelled;
    case 'AbortError':
      return MESSAGES.cancelled;
    case 'InvalidStateError':
      return creating ? MESSAGES.exists : MESSAGES.failed;
    case 'SecurityError':
      return MESSAGES.security;
    case 'NotSupportedError':
      return MESSAGES.unsupported;
    default:
      return MESSAGES.failed;
  }
}

// supported reports whether this browser can run a passkey ceremony here:
// WebAuthn exists and the page is a secure context (https, or localhost).
export function supported(win) {
  return !!(win && win.PublicKeyCredential && win.isSecureContext
    && win.navigator && win.navigator.credentials
    && typeof win.navigator.credentials.get === 'function');
}
