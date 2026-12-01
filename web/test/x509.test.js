'use strict';

// The self-signed certificate behind uptight-web's built-in https
// (src/x509.js): its fields as Node reads them, its DER details, and that a
// real TLS client accepts it.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const https = require('node:https');

const { selfSigned } = require('../src/x509');

const DAY = 24 * 60 * 60 * 1000;
const HOUR = 60 * 60 * 1000;

function make(opts = {}) {
  const out = selfSigned({
    cn: 'Uptight (uptight.lan)',
    dns: ['uptight.lan', 'localhost'],
    ips: ['127.0.0.1', '::1', '192.168.1.10', '2001:db8::7'],
    ...opts,
  });
  return { ...out, x509: new crypto.X509Certificate(out.certPem), key: crypto.createPrivateKey(out.keyPem) };
}

function der(certPem) {
  return Buffer.from(certPem.replace(/-----[^-]+-----|\s/g, ''), 'base64');
}

test('the certificate verifies with its own key and matches the private key', () => {
  const c = make();
  assert.ok(c.x509.verify(c.x509.publicKey), 'self-signature verifies');
  assert.ok(c.x509.checkPrivateKey(c.key));
  assert.equal(c.x509.publicKey.asymmetricKeyDetails.namedCurve, 'prime256v1');
  assert.equal(c.key.asymmetricKeyType, 'ec');
  assert.match(c.keyPem, /^-----BEGIN PRIVATE KEY-----\n/);
  assert.match(c.certPem, /^-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{64}\n)*[A-Za-z0-9+/=]{1,64}\n-----END CERTIFICATE-----\n$/);
  assert.equal(c.x509.ca, false);
  assert.equal(c.x509.subject, 'CN=Uptight (uptight.lan)');
  assert.equal(c.x509.issuer, c.x509.subject);
  // Node's keyUsage is the extended key usage.
  assert.deepEqual(c.x509.keyUsage, ['1.3.6.1.5.5.7.3.1']);
  const other = make();
  assert.equal(c.x509.checkPrivateKey(other.key), false, 'another key does not match');
});

test('SANs cover DNS names, IPv4 and IPv6, and nothing else', () => {
  const c = make({ dns: ['uptight.lan', 'localhost', 'UPTIGHT.lan', 'web_1', 'uptight'], ips: ['127.0.0.1', '::1', '0:0::1', '2001:db8::7', '::ffff:10.0.0.1'] });
  assert.equal(c.x509.subjectAltName,
    'DNS:uptight.lan, DNS:localhost, DNS:web_1, DNS:uptight, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1, IP Address:2001:DB8:0:0:0:0:0:7, IP Address:0:0:0:0:0:FFFF:A00:1');
  for (const h of ['uptight.lan', 'UPTIGHT.LAN', 'localhost', 'web_1', 'uptight']) assert.ok(c.x509.checkHost(h), h);
  assert.equal(c.x509.checkHost('other.lan'), undefined);
  assert.equal(c.x509.checkHost('x.uptight.lan'), undefined);
  for (const ip of ['127.0.0.1', '::1', '2001:db8::7', '2001:0db8:0:0:0:0:0:7']) assert.ok(c.x509.checkIP(ip), ip);
  assert.equal(c.x509.checkIP('127.0.0.2'), undefined);
  assert.equal(c.x509.checkIP('192.168.1.10'), undefined);
});

test('validity is 825 days from an hour before now; UTCTime and GeneralizedTime', () => {
  const now = new Date('2026-12-01T10:20:30.456Z');
  const c = make({ now });
  assert.equal(new Date(c.x509.validFrom).getTime(), Date.parse('2026-12-01T09:20:30Z'));
  assert.equal(new Date(c.x509.validTo).getTime(), Date.parse('2026-12-01T10:20:30Z') + 825 * DAY);
  const d = der(c.certPem);
  assert.ok(d.includes(Buffer.from('261201092030Z')), 'notBefore is UTCTime');
  assert.ok(d.includes(Buffer.from('290305102030Z')), 'notAfter is UTCTime');

  // From 2050 the times are GeneralizedTime.
  const late = make({ now: new Date('2049-06-01T00:00:00Z') });
  const ld = der(late.certPem);
  assert.ok(ld.includes(Buffer.from([0x17, 0x0d, ...Buffer.from('490531230000Z')])), 'notBefore stays UTCTime');
  assert.ok(ld.includes(Buffer.from([0x18, 0x0f, ...Buffer.from('20510904000000Z')])), 'notAfter is GeneralizedTime');
  assert.equal(new Date(late.x509.validTo).getTime(), Date.parse('2049-06-01T00:00:00Z') + 825 * DAY);

  const short = make({ now, days: 10 });
  assert.equal(new Date(short.x509.validTo) - new Date(short.x509.validFrom), 10 * DAY + HOUR);
});

test('the serial is a positive, minimal 16-byte integer and differs each time', () => {
  const seen = new Set();
  for (let i = 0; i < 20; i++) {
    const s = make().x509.serialNumber;
    assert.match(s, /^[0-7][0-9A-F]{31}$/);
    assert.notEqual(s.slice(0, 2), '00');
    seen.add(s);
  }
  assert.equal(seen.size, 20);
});

test('the common name is cut to 64 characters', () => {
  const long = `Uptight (${'a'.repeat(80)}.example)`;
  const c = make({ cn: long });
  assert.equal(c.x509.subject, `CN=${long.slice(0, 64)}`);
  assert.equal(make({ cn: 'Uptight (ü.example)' }).x509.subject, 'CN=Uptight (ü.example)');
});

test('the DER carries the exact algorithm and extensions', () => {
  const d = der(make().certPem);
  const has = (hex, what) => assert.ok(d.includes(Buffer.from(hex.replace(/ /g, ''), 'hex')), what);
  has('30 0a 06 08 2a 86 48 ce 3d 04 03 02', 'ecdsa-with-SHA256 with no parameters');
  has('a0 03 02 01 02', 'version v3');
  has('30 0c 06 03 55 1d 13 01 01 ff 04 02 30 00', 'basicConstraints CA:FALSE, critical');
  has('30 0e 06 03 55 1d 0f 01 01 ff 04 04 03 02 07 80', 'keyUsage digitalSignature, critical');
  has('30 13 06 03 55 1d 25 04 0c 30 0a 06 08 2b 06 01 05 05 07 03 01', 'extKeyUsage serverAuth');
  has('06 03 55 1d 0e 04 16 04 14', 'a 20-byte subject key identifier');
  // The SKI is the SHA-1 of the public point.
  const c = make();
  const spki = c.x509.publicKey.export({ type: 'spki', format: 'der' });
  const ski = crypto.createHash('sha1').update(spki.subarray(spki.length - 65)).digest();
  assert.ok(der(c.certPem).includes(Buffer.concat([Buffer.from('0414', 'hex'), ski])));
});

test('bad input is refused', () => {
  assert.throws(() => selfSigned({ cn: 'x', dns: ['bücher.example'] }), /printable ASCII/);
  assert.throws(() => selfSigned({ cn: 'x', ips: ['fe80::1%en0'] }));
  assert.throws(() => selfSigned({ cn: 'x', ips: ['1.2.3'] }), /not an IP address/);
  assert.throws(() => selfSigned({ cn: 'x', now: 'nonsense' }), /not a date/);
});

test('a TLS client that trusts the certificate connects, by IP and by name', async () => {
  const c = make({ dns: ['localhost'], ips: ['127.0.0.1', '::1'] });
  const server = https.createServer({ cert: c.certPem, key: c.keyPem, minVersion: 'TLSv1.2' }, (req, res) => res.end('ok'));
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const get = opts => new Promise((resolve, reject) => {
    https.get({ port, path: '/', agent: false, ...opts }, (res) => {
      let body = '';
      res.on('data', d => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, body, fp: res.socket.getPeerCertificate && res.socket.getPeerCertificate().fingerprint256 }));
    }).on('error', reject);
  });
  try {
    const byIP = await get({ host: '127.0.0.1', ca: c.certPem });
    assert.equal(byIP.status, 200);
    assert.equal(byIP.body, 'ok');
    const byName = await get({ host: '127.0.0.1', servername: 'localhost', ca: c.certPem, checkServerIdentity: (h, cert) => require('node:tls').checkServerIdentity('localhost', cert) });
    assert.equal(byName.status, 200);
    // Without trusting it, the client refuses.
    await assert.rejects(get({ host: '127.0.0.1' }), /self[- ]signed/i);
    // A name the certificate does not cover is refused.
    await assert.rejects(get({ host: '127.0.0.1', ca: c.certPem, checkServerIdentity: (h, cert) => require('node:tls').checkServerIdentity('other.lan', cert) }), /altnames/i);
  } finally {
    server.close();
  }
});
