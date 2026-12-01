'use strict';

// A self-signed certificate for uptight-web's built-in https, built with a
// minimal DER writer so no dependency is needed. The key is ECDSA P-256 and
// the certificate is an end-entity one (CA:FALSE) for serverAuth, the shape
// Go's generate_cert.go makes with -ca=false.

const crypto = require('node:crypto');
const net = require('node:net');

const DAY_MS = 24 * 60 * 60 * 1000;

const OID = {
  ecdsaWithSHA256: '1.2.840.10045.4.3.2',
  commonName: '2.5.4.3',
  subjectKeyIdentifier: '2.5.29.14',
  keyUsage: '2.5.29.15',
  subjectAltName: '2.5.29.17',
  basicConstraints: '2.5.29.19',
  extKeyUsage: '2.5.29.37',
  serverAuth: '1.3.6.1.5.5.7.3.1',
};

// tlv encodes one DER element: tag, definite length, content.
function tlv(tag, content) {
  const len = content.length;
  let head;
  if (len < 0x80) {
    head = Buffer.from([tag, len]);
  } else {
    const bytes = [];
    for (let n = len; n > 0; n = Math.floor(n / 256)) bytes.unshift(n & 0xff);
    head = Buffer.from([tag, 0x80 | bytes.length, ...bytes]);
  }
  return Buffer.concat([head, content]);
}

const seq = (...parts) => tlv(0x30, Buffer.concat(parts));
const set = (...parts) => tlv(0x31, Buffer.concat(parts));
const octets = buf => tlv(0x04, buf);
const bitString = (buf, unused = 0) => tlv(0x03, Buffer.concat([Buffer.from([unused]), buf]));
const utf8 = s => tlv(0x0c, Buffer.from(s, 'utf8'));
const TRUE = Buffer.from([0x01, 0x01, 0xff]);

function oid(dotted) {
  const parts = dotted.split('.').map(Number);
  const bytes = [40 * parts[0] + parts[1]];
  for (const n of parts.slice(2)) {
    const enc = [n & 0x7f];
    for (let v = Math.floor(n / 128); v > 0; v = Math.floor(v / 128)) enc.unshift((v & 0x7f) | 0x80);
    bytes.push(...enc);
  }
  return tlv(0x06, Buffer.from(bytes));
}

// time is UTCTime before 2050 and GeneralizedTime from then (RFC 5280 4.1.2.5),
// to the second, in UTC.
function time(d) {
  const p = n => String(n).padStart(2, '0');
  const y = d.getUTCFullYear();
  const rest = p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) +
    p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z';
  if (y >= 1950 && y < 2050) return tlv(0x17, Buffer.from(p(y % 100) + rest, 'ascii'));
  return tlv(0x18, Buffer.from(String(y).padStart(4, '0') + rest, 'ascii'));
}

// ipBytes gives the 4 or 16 octets of an IP address for an iPAddress SAN.
function ipBytes(ip) {
  if (net.isIPv4(ip)) return Buffer.from(ip.split('.').map(Number));
  if (!net.isIPv6(ip)) throw new Error(`not an IP address: ${ip}`);
  // WHATWG URL serialises IPv6 as hex groups with at most one "::" and no
  // dotted tail; it refuses a zone.
  const h = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
  const [head, tail] = h.includes('::') ? h.split('::') : [h, null];
  const hg = head ? head.split(':') : [];
  const tg = tail ? tail.split(':') : [];
  const groups = tail === null ? hg : [...hg, ...Array(8 - hg.length - tg.length).fill('0'), ...tg];
  const out = Buffer.alloc(16);
  groups.forEach((g, i) => out.writeUInt16BE(parseInt(g, 16), i * 2));
  return out;
}

function name(cn) {
  return seq(set(seq(oid(OID.commonName), utf8(cn))));
}

function extension(id, critical, value) {
  return critical ? seq(oid(id), TRUE, octets(value)) : seq(oid(id), octets(value));
}

// serial is 16 random bytes with the top bit cleared (so the INTEGER is
// positive) and a non-zero first byte (so the encoding is minimal).
function serial() {
  const b = crypto.randomBytes(16);
  b[0] &= 0x7f;
  if (b[0] === 0) b[0] = 1;
  return tlv(0x02, b);
}

function pem(label, der) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

// selfSigned makes a new P-256 key and a self-signed certificate for it.
// cn is the subject and issuer common name, cut to 64 characters. dns and
// ips are the subjectAltName entries; duplicates are dropped. The
// certificate is valid from an hour before `now` for `days` days.
function selfSigned({ cn, dns = [], ips = [], now = new Date(), days = 825 } = {}) {
  const at = new Date(now);
  if (Number.isNaN(at.getTime())) throw new Error('selfSigned: now is not a date');
  const common = Array.from(String(cn || 'Uptight')).slice(0, 64).join('');

  const names = [];
  const seen = new Set();
  for (const d of dns) {
    const host = String(d).toLowerCase();
    if (!host || seen.has(`d:${host}`)) continue;
    if (!/^[\x21-\x7e]+$/.test(host)) throw new Error(`selfSigned: DNS name must be printable ASCII: ${d}`);
    seen.add(`d:${host}`);
    names.push(tlv(0x82, Buffer.from(host, 'ascii'))); // [2] dNSName, IA5String
  }
  for (const ip of ips) {
    const bytes = ipBytes(String(ip));
    const key = `i:${bytes.toString('hex')}`;
    if (seen.has(key)) continue;
    seen.add(key);
    names.push(tlv(0x87, bytes)); // [7] iPAddress
  }

  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const jwk = publicKey.export({ format: 'jwk' });
  // The SKI is the SHA-1 of the subjectPublicKey bits, the uncompressed point
  // (RFC 5280 4.2.1.2, method 1).
  const point = Buffer.concat([Buffer.from([0x04]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
  const ski = crypto.createHash('sha1').update(point).digest();

  const extensions = [
    extension(OID.subjectAltName, false, seq(...names)),
    extension(OID.basicConstraints, true, seq()), // cA defaults to FALSE
    extension(OID.keyUsage, true, bitString(Buffer.from([0x80]), 7)), // digitalSignature
    extension(OID.extKeyUsage, false, seq(oid(OID.serverAuth))),
    extension(OID.subjectKeyIdentifier, false, octets(ski)),
  ];

  const alg = seq(oid(OID.ecdsaWithSHA256)); // no parameters (RFC 5758)
  const subject = name(common);
  const tbs = seq(
    tlv(0xa0, tlv(0x02, Buffer.from([0x02]))), // [0] version v3
    serial(),
    alg,
    subject,
    seq(time(new Date(at.getTime() - 60 * 60 * 1000)), time(new Date(at.getTime() + days * DAY_MS))),
    subject,
    spki,
    tlv(0xa3, seq(...extensions)), // [3] extensions
  );
  const signature = crypto.sign('sha256', tbs, { key: privateKey, dsaEncoding: 'der' });
  const cert = seq(tbs, alg, bitString(signature));

  return {
    certPem: pem('CERTIFICATE', cert),
    keyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

module.exports = { selfSigned };
