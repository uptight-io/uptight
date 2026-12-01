'use strict';

// uptight-web's built-in https settings and certificates (src/tls.js):
// UPTIGHT_WEB_TLS*, the plan, the self-signed pair in the state directory,
// the operator's files and reloads.

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { parseTLSEnv, tlsPlan, TLSManager, tlsRedirect } = require('../src/tls');
const { selfSigned } = require('../src/x509');

const DAY = 24 * 60 * 60 * 1000;

function capture() {
  const lines = [];
  return {
    lines,
    logger: {
      info: (msg, f = {}) => lines.push({ level: 'INFO', msg, ...f }),
      warn: (msg, f = {}) => lines.push({ level: 'WARN', msg, ...f }),
      error: (msg, f = {}) => lines.push({ level: 'ERROR', msg, ...f }),
    },
    of: (level, re) => lines.filter(l => l.level === level && re.test(l.msg)),
  };
}

function tmpdir(t) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-tls-'));
  t.after(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

const mode = f => fs.statSync(f).mode & 0o777;

test('parseTLSEnv reads the three variables and names the one that is wrong', () => {
  assert.deepEqual(parseTLSEnv({}), { mode: 'auto', certFile: '', keyFile: '' });
  assert.deepEqual(parseTLSEnv({ UPTIGHT_WEB_TLS: ' ON ' }), { mode: 'on', certFile: '', keyFile: '' });
  assert.deepEqual(parseTLSEnv({ UPTIGHT_WEB_TLS: 'off' }).mode, 'off');
  assert.deepEqual(parseTLSEnv({ UPTIGHT_WEB_TLS_CERT: ' /c.pem ', UPTIGHT_WEB_TLS_KEY: '/k.pem' }), { mode: 'auto', certFile: '/c.pem', keyFile: '/k.pem' });
  assert.throws(() => parseTLSEnv({ UPTIGHT_WEB_TLS: 'yes' }), /^Error: UPTIGHT_WEB_TLS must be auto, on or off, not "yes"$/);
  assert.throws(() => parseTLSEnv({ UPTIGHT_WEB_TLS_CERT: '/c.pem' }), /UPTIGHT_WEB_TLS_CERT and UPTIGHT_WEB_TLS_KEY must be set together: UPTIGHT_WEB_TLS_KEY is not set/);
  assert.throws(() => parseTLSEnv({ UPTIGHT_WEB_TLS_KEY: '/k.pem' }), /UPTIGHT_WEB_TLS_CERT is not set/);
  assert.throws(() => parseTLSEnv({ UPTIGHT_WEB_TLS: 'off', UPTIGHT_WEB_TLS_CERT: '/c', UPTIGHT_WEB_TLS_KEY: '/k' }), /UPTIGHT_WEB_TLS is off but UPTIGHT_WEB_TLS_CERT/);
});

test('tlsPlan: off, files, self-signed, and auto only where it is needed', () => {
  const auto = { mode: 'auto', certFile: '', keyFile: '' };
  const files = { mode: 'auto', certFile: '/c', keyFile: '/k' };
  const lan = { listenHost: '0.0.0.0', mode: 'native', transport: 'https' };
  assert.equal(tlsPlan({ tls: auto, ...lan }), 'self-signed');
  assert.equal(tlsPlan({ tls: { ...auto, mode: 'off' }, ...lan }), 'off');
  assert.equal(tlsPlan({ tls: files, ...lan }), 'files');
  assert.equal(tlsPlan({ tls: files, listenHost: '127.0.0.1', mode: 'header', transport: '' }), 'files');
  assert.equal(tlsPlan({ tls: { ...files, mode: 'on' }, ...lan }), 'files');
  assert.equal(tlsPlan({ tls: { ...auto, mode: 'on' }, listenHost: '127.0.0.1', mode: 'header', transport: 'localhost' }), 'self-signed');
  for (const listenHost of ['', '::', '192.168.1.10', 'uptight.lan', '[2001:db8::1]']) {
    assert.equal(tlsPlan({ tls: auto, ...lan, listenHost }), 'self-signed', listenHost);
  }
  for (const listenHost of ['127.0.0.1', '127.1.2.3', '::1', '[::1]', 'localhost', 'LOCALHOST', '::ffff:127.0.0.1']) {
    assert.equal(tlsPlan({ tls: auto, ...lan, listenHost }), 'off', listenHost);
  }
  assert.equal(tlsPlan({ tls: auto, ...lan, mode: 'header' }), 'off');
  assert.equal(tlsPlan({ tls: auto, ...lan, transport: 'plain_http' }), 'off');
  assert.equal(tlsPlan({ tls: auto, ...lan, transport: 'localhost' }), 'off');
  assert.equal(tlsPlan({ tls: auto, ...lan, transport: '' }), 'off');
});

test('a self-signed pair is saved 0600 in a 0700 directory and reused', async (t) => {
  const dir = tmpdir(t);
  const log = capture();
  const m = new TLSManager({ stateDir: dir, logger: log.logger });
  const ctx = await m.prepare({ plan: 'self-signed', publicHost: '192.168.1.10', listenHost: '0.0.0.0' });
  assert.equal(ctx.source, 'self-signed');
  assert.match(ctx.fingerprint256, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.ok(ctx.secureContext);
  assert.ok(ctx.notAfter instanceof Date);
  const certFile = path.join(dir, 'tls', 'self-signed-cert.pem');
  const keyFile = path.join(dir, 'tls', 'self-signed-key.pem');
  assert.equal(mode(path.join(dir, 'tls')), 0o700);
  assert.equal(mode(keyFile), 0o600);
  assert.ok(fs.existsSync(certFile));
  assert.deepEqual(fs.readdirSync(path.join(dir, 'tls')).sort(), ['self-signed-cert.pem', 'self-signed-key.pem'], 'no temporary files left');
  const x = new crypto.X509Certificate(fs.readFileSync(certFile));
  assert.equal(x.fingerprint256, ctx.fingerprint256);
  assert.equal(x.subject, 'CN=Uptight (192.168.1.10)');
  assert.equal(x.subjectAltName, 'DNS:localhost, IP Address:192.168.1.10, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1',
    'the public host, localhost and loopback; not the wildcard listen address');

  const info = log.of('INFO', /^tls certificate$/);
  assert.equal(info.length, 1);
  assert.deepEqual(Object.keys(info[0]).sort(), ['file', 'level', 'msg', 'not_after', 'sans', 'sha256', 'source']);
  assert.equal(info[0].sha256, ctx.fingerprint256);
  assert.equal(info[0].file, certFile);
  assert.equal(info[0].source, 'self-signed');
  assert.equal(info[0].not_after, ctx.notAfter.toISOString());

  // The same manager and a new one (a restart) keep the fingerprint.
  assert.equal((await m.prepare({ plan: 'self-signed', publicHost: '192.168.1.10', listenHost: '0.0.0.0' })).fingerprint256, ctx.fingerprint256);
  assert.equal(log.of('INFO', /^tls certificate$/).length, 1, 'no new log line for the same certificate');
  const restart = new TLSManager({ stateDir: dir, logger: capture().logger });
  const pre = restart.preload({});
  assert.equal(pre.fingerprint256, ctx.fingerprint256, 'preload serves the cached pair before central answers');
  assert.equal((await restart.prepare({ plan: 'self-signed', publicHost: '192.168.1.10', listenHost: '0.0.0.0' })).fingerprint256, ctx.fingerprint256);

  // A specific listen IP is covered too; a DNS public host goes in as DNS.
  const d2 = tmpdir(t);
  const c2 = await new TLSManager({ stateDir: d2 }).prepare({ plan: 'self-signed', publicHost: '[2001:db8::5]', listenHost: '10.0.0.4' });
  assert.equal(c2.x509.subjectAltName, 'DNS:localhost, IP Address:2001:DB8:0:0:0:0:0:5, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1, IP Address:10.0.0.4');
  const d3 = tmpdir(t);
  const c3 = await new TLSManager({ stateDir: d3 }).prepare({ plan: 'self-signed', publicHost: 'Uptight.LAN', listenHost: '' });
  assert.equal(c3.x509.subjectAltName, 'DNS:uptight.lan, DNS:localhost, IP Address:127.0.0.1, IP Address:0:0:0:0:0:0:0:1');
});

test('the pair is replaced with under 30 days left, for an uncovered host, or when torn', async (t) => {
  const dir = tmpdir(t);
  const old = new TLSManager({ stateDir: dir, now: () => Date.now() - 800 * DAY, logger: capture().logger });
  const first = await old.prepare({ plan: 'self-signed', publicHost: 'uptight.lan' });

  // 825 - 800 = 25 days left: renewed, with the note.
  const log = capture();
  const m = new TLSManager({ stateDir: dir, logger: log.logger });
  const renewed = await m.prepare({ plan: 'self-signed', publicHost: 'uptight.lan' });
  assert.notEqual(renewed.fingerprint256, first.fingerprint256);
  const line = log.of('INFO', /^tls certificate$/)[0];
  assert.equal(line.note, 'browsers will warn once more; check the new fingerprint');
  assert.ok(renewed.notAfter.getTime() > Date.now() + 820 * DAY);

  // 31 days left is kept.
  const d2 = tmpdir(t);
  const keep = await new TLSManager({ stateDir: d2, now: () => Date.now() - 794 * DAY }).prepare({ plan: 'self-signed', publicHost: 'uptight.lan' });
  assert.equal((await new TLSManager({ stateDir: d2 }).prepare({ plan: 'self-signed', publicHost: 'uptight.lan' })).fingerprint256, keep.fingerprint256);

  // A public host the certificate does not cover.
  const moved = await m.prepare({ plan: 'self-signed', publicHost: 'other.lan' });
  assert.notEqual(moved.fingerprint256, renewed.fingerprint256);
  assert.ok(moved.x509.checkHost('other.lan'));
  const ip = await m.prepare({ plan: 'self-signed', publicHost: '192.168.1.20' });
  assert.ok(ip.x509.checkIP('192.168.1.20'));
  assert.equal((await m.prepare({ plan: 'self-signed', publicHost: '192.168.1.20' })).fingerprint256, ip.fingerprint256);

  // A torn pair: the key from another generation.
  const keyFile = path.join(dir, 'tls', 'self-signed-key.pem');
  fs.writeFileSync(keyFile, selfSigned({ cn: 'x', dns: ['localhost'] }).keyPem);
  const m2 = new TLSManager({ stateDir: dir, logger: capture().logger });
  assert.equal(m2.preload({}), null, 'preload refuses a torn pair');
  const fixed = await m2.prepare({ plan: 'self-signed', publicHost: '192.168.1.20' });
  assert.notEqual(fixed.fingerprint256, ip.fingerprint256);
  assert.ok(fixed.x509.checkPrivateKey(crypto.createPrivateKey(fs.readFileSync(keyFile))));

  // An unparsable certificate.
  fs.writeFileSync(path.join(dir, 'tls', 'self-signed-cert.pem'), 'garbage');
  const m3 = new TLSManager({ stateDir: dir, logger: capture().logger });
  assert.equal(m3.preload({}), null);
  assert.ok((await m3.prepare({ plan: 'self-signed', publicHost: '192.168.1.20' })).x509.checkIP('192.168.1.20'));

  // An expired cached pair is not preloaded.
  const d4 = tmpdir(t);
  await new TLSManager({ stateDir: d4, now: () => Date.now() - 900 * DAY }).prepare({ plan: 'self-signed' });
  assert.equal(new TLSManager({ stateDir: d4 }).preload({}), null);
});

test('a certificate that cannot be saved is kept in memory with an ERROR', async (t) => {
  const dir = tmpdir(t);
  const file = path.join(dir, 'not-a-dir');
  fs.writeFileSync(file, '');
  const log = capture();
  const m = new TLSManager({ stateDir: file, logger: log.logger });
  const ctx = await m.prepare({ plan: 'self-signed', publicHost: 'uptight.lan' });
  assert.equal(ctx.source, 'self-signed');
  assert.equal(ctx.file, '');
  const err = log.of('ERROR', /cannot save the certificate in .*not-a-dir.*; it changes on every restart/);
  assert.equal(err.length, 1);
  // A rebuild reuses the in-memory certificate rather than making another.
  assert.equal((await m.prepare({ plan: 'self-signed', publicHost: 'uptight.lan' })).fingerprint256, ctx.fingerprint256);
  assert.equal(log.of('ERROR', /cannot save/).length, 1);

  const none = new TLSManager({ logger: capture().logger });
  assert.ok(await none.prepare({ plan: 'self-signed' }), 'no state directory: in memory');
  assert.equal(none.preload({}), null);

  if (process.getuid && process.getuid() !== 0) {
    const ro = path.join(dir, 'ro');
    fs.mkdirSync(ro, { mode: 0o500 }); // empty, so the cleanup can still remove it
    const l2 = capture();
    assert.ok(await new TLSManager({ stateDir: ro, logger: l2.logger }).prepare({ plan: 'self-signed' }));
    assert.equal(l2.of('ERROR', /cannot save/).length, 1);
  }
});

test('plan off gives null', async () => {
  const m = new TLSManager({});
  assert.equal(await m.prepare({ plan: 'off' }), null);
  await assert.rejects(m.prepare({ plan: 'nope' }), /unknown tls plan/);
});

function writePair(dir, name, opts) {
  const { certPem, keyPem } = selfSigned({ cn: 'files', dns: ['uptight.example.com', 'localhost'], ips: ['127.0.0.1'], ...opts });
  const cert = path.join(dir, `${name}.crt`);
  const key = path.join(dir, `${name}.key`);
  fs.writeFileSync(cert, certPem);
  fs.writeFileSync(key, keyPem, { mode: 0o600 });
  return { cert, key, certPem, keyPem };
}

test("the operator's files: preload, warnings, never written", async (t) => {
  const dir = tmpdir(t);
  const p = writePair(dir, 'a');
  const log = capture();
  const m = new TLSManager({ stateDir: dir, logger: log.logger });
  const ctx = m.preload({ certFile: p.cert, keyFile: p.key });
  assert.equal(ctx.source, 'files');
  assert.equal(ctx.file, p.cert);
  assert.equal(log.of('INFO', /^tls certificate$/)[0].file, p.cert);
  assert.equal(log.of('WARN', /./).length, 0);
  const same = await m.prepare({ plan: 'files', publicHost: 'uptight.example.com' });
  assert.equal(same.fingerprint256, ctx.fingerprint256);
  assert.equal(log.of('INFO', /^tls certificate$/).length, 1);
  assert.equal(log.of('WARN', /./).length, 0);

  // A host the operator's certificate does not cover: WARN, still served.
  const other = await m.prepare({ plan: 'files', publicHost: 'other.example.com' });
  assert.equal(other.fingerprint256, ctx.fingerprint256);
  assert.equal(log.of('WARN', /does not cover the public host/).length, 1);
  assert.equal(fs.existsSync(path.join(dir, 'tls')), false, 'nothing is written');
  assert.equal(fs.readFileSync(p.cert, 'utf8'), p.certPem);

  // Under 14 days left: WARN.
  const soon = writePair(dir, 'soon', { now: new Date(Date.now() - 820 * DAY) });
  const l2 = capture();
  new TLSManager({ logger: l2.logger }).preload({ certFile: soon.cert, keyFile: soon.key });
  assert.equal(l2.of('WARN', /expires soon/).length, 1);
  assert.equal(l2.of('WARN', /expires soon/)[0].days_left, 4);

  // Bad files throw (the caller exits 78), naming the variable.
  assert.throws(() => new TLSManager({}).preload({ certFile: path.join(dir, 'missing.crt'), keyFile: p.key }), /UPTIGHT_WEB_TLS_CERT: cannot read/);
  assert.throws(() => new TLSManager({}).preload({ certFile: p.cert, keyFile: path.join(dir, 'missing.key') }), /UPTIGHT_WEB_TLS_KEY: cannot read/);
  const b = writePair(dir, 'b');
  assert.throws(() => new TLSManager({}).preload({ certFile: p.cert, keyFile: b.key }), /does not match the certificate/);
  fs.writeFileSync(path.join(dir, 'junk.crt'), 'junk');
  assert.throws(() => new TLSManager({}).preload({ certFile: path.join(dir, 'junk.crt'), keyFile: p.key }), /UPTIGHT_WEB_TLS_CERT \/ UPTIGHT_WEB_TLS_KEY/);
});

test('reload swaps in new files, and keeps the old ones when the new are bad', async (t) => {
  const dir = tmpdir(t);
  const p = writePair(dir, 'live');
  const log = capture();
  const m = new TLSManager({ logger: log.logger });
  const first = m.preload({ certFile: p.cert, keyFile: p.key });
  const seen = [];
  m.startRenewal(ctx => seen.push(ctx.fingerprint256));
  t.after(() => m.stop());

  // Unchanged files: nothing happens.
  assert.equal(m.reload().fingerprint256, first.fingerprint256);
  assert.deepEqual(seen, []);

  // New files: swapped and logged.
  const next = selfSigned({ cn: 'next', dns: ['localhost'] });
  fs.writeFileSync(p.key, next.keyPem);
  fs.writeFileSync(p.cert, next.certPem);
  const swapped = m.reload();
  assert.notEqual(swapped.fingerprint256, first.fingerprint256);
  assert.deepEqual(seen, [swapped.fingerprint256]);
  assert.equal(log.of('INFO', /^tls certificate$/).length, 2);

  // Torn files (a renewal half-written): the old context stays, ERROR.
  fs.writeFileSync(p.cert, selfSigned({ cn: 'torn', dns: ['localhost'] }).certPem);
  const kept = m.reload();
  assert.equal(kept.fingerprint256, swapped.fingerprint256);
  assert.equal(m.current.fingerprint256, swapped.fingerprint256);
  assert.equal(log.of('ERROR', /tls certificate reload failed; the current certificate is kept/).length, 1);
  assert.deepEqual(seen, [swapped.fingerprint256]);
  fs.rmSync(p.cert);
  assert.equal(m.reload().fingerprint256, swapped.fingerprint256);
  assert.equal(log.of('ERROR', /reload failed/).length, 2);

  // Before anything is loaded, reload does nothing.
  assert.equal(new TLSManager({}).reload(), null);
});

test('the daily check renews a self-signed pair that is running out', async (t) => {
  const dir = tmpdir(t);
  let now = Date.now() - 800 * DAY;
  const m = new TLSManager({ stateDir: dir, now: () => now, logger: capture().logger });
  const first = await m.prepare({ plan: 'self-signed', publicHost: 'uptight.lan' });
  const seen = [];
  m.startRenewal(ctx => seen.push(ctx));
  t.after(() => m.stop());
  assert.equal(m.refresh('daily check').fingerprint256, first.fingerprint256);
  assert.equal(seen.length, 0);
  now = Date.now();
  const renewed = m.refresh('daily check');
  assert.notEqual(renewed.fingerprint256, first.fingerprint256);
  assert.equal(seen.length, 1);
  assert.equal(seen[0], renewed);
  assert.ok(m.timer.hasRef() === false, 'the timer does not keep the process alive');
});

function fakeReq({ url = '/', headers = {}, encrypted = false } = {}) {
  return { originalUrl: url, url, headers, socket: { encrypted, localAddress: '::ffff:192.168.1.10', localPort: 8091 } };
}

function fakeRes() {
  const res = { statusCode: 200, headers: {}, body: '' };
  res.setHeader = (k, v) => { res.headers[k.toLowerCase()] = v; };
  res.end = (b = '') => { res.body = b; res.ended = true; };
  return res;
}

function run(mw, req) {
  const res = fakeRes();
  let nexted = false;
  mw(req, res, () => { nexted = true; });
  return { res, nexted };
}

test('tlsRedirect: 308 to the fixed origin, 400 for a plain-http proxy, served otherwise', () => {
  const log = capture();
  const mw = tlsRedirect({ publicOrigin: 'https://192.168.1.10:8091', transport: 'https', logger: log.logger });

  let r = run(mw, fakeReq({ url: '/checks?x=1&y=%20', headers: { host: 'evil.example' } }));
  assert.equal(r.nexted, false);
  assert.equal(r.res.statusCode, 308);
  assert.equal(r.res.headers.location, 'https://192.168.1.10:8091/checks?x=1&y=%20');
  r = run(mw, fakeReq({ url: 'http://evil.example/x' }));
  assert.equal(r.res.headers.location, 'https://192.168.1.10:8091/', 'an absolute-form target is not echoed');

  assert.equal(run(mw, fakeReq({ encrypted: true })).nexted, true, 'https is served');
  assert.equal(run(mw, fakeReq({ url: '/healthz' })).nexted, true, '/healthz is served over http');
  assert.equal(run(mw, fakeReq({ url: '/healthz?x' })).nexted, true);
  for (const xfp of ['https', 'HTTPS', 'https, http', ['https']]) {
    assert.equal(run(mw, fakeReq({ headers: { 'x-forwarded-proto': xfp, 'x-forwarded-for': '1.2.3.4' } })).nexted, true, String(xfp));
  }
  for (const headers of [{ 'x-forwarded-for': '1.2.3.4' }, { forwarded: 'for=1.2.3.4' }, { 'x-real-ip': '1.2.3.4' }, { 'x-forwarded-proto': 'http' }, { 'x-forwarded-proto': 'http, https' }]) {
    r = run(mw, fakeReq({ headers }));
    assert.equal(r.res.statusCode, 400, JSON.stringify(headers));
    assert.equal(r.res.body, 'uptight-web serves https on this port, but your reverse proxy speaks plain http to it: proxy to https://192.168.1.10:8091, send X-Forwarded-Proto: https, or set UPTIGHT_WEB_TLS=off\n');
  }
  assert.equal(log.of('WARN', /reverse proxy speaks plain http/).length, 1, 'WARN at most once a minute');

  // Inactive unless transport is https and the listener serves TLS.
  for (const opts of [{ transport: 'localhost' }, { transport: 'plain_http' }, { transport: '' }, { transport: 'https', tlsActive: 'off' }, { transport: 'https', publicOrigin: '' }]) {
    const off = tlsRedirect({ publicOrigin: 'https://192.168.1.10:8091', logger: log.logger, ...opts });
    assert.equal(run(off, fakeReq({ headers: { 'x-forwarded-for': '1.2.3.4' } })).nexted, true, JSON.stringify(opts));
  }
  const on = tlsRedirect({ publicOrigin: 'https://h.example', transport: 'https', tlsActive: 'self-signed' });
  assert.equal(run(on, fakeReq({ url: '/a' })).res.headers.location, 'https://h.example/a');
});
