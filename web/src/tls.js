'use strict';

// Built-in https for uptight-web: which certificate to serve (tlsPlan), the
// certificate itself (TLSManager: the operator's files or a self-signed pair
// kept in the state directory) and the http-to-https redirect (tlsRedirect).

const crypto = require('node:crypto');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');

const { selfSigned } = require('./x509');

const DAY_MS = 24 * 60 * 60 * 1000;
const RENEW_DAYS = 30; // a self-signed certificate is replaced with less left
const WARN_DAYS = 14; // the operator's certificate is warned about with less left
const CHECK_MS = DAY_MS; // the daily re-check

// parseTLSEnv reads UPTIGHT_WEB_TLS, UPTIGHT_WEB_TLS_CERT and
// UPTIGHT_WEB_TLS_KEY. It throws, naming the variable; the caller exits 78.
function parseTLSEnv(env = process.env) {
  const raw = (env.UPTIGHT_WEB_TLS || '').trim().toLowerCase();
  const mode = raw || 'auto';
  if (!['auto', 'on', 'off'].includes(mode)) {
    throw new Error(`UPTIGHT_WEB_TLS must be auto, on or off, not "${env.UPTIGHT_WEB_TLS}"`);
  }
  const certFile = (env.UPTIGHT_WEB_TLS_CERT || '').trim();
  const keyFile = (env.UPTIGHT_WEB_TLS_KEY || '').trim();
  if (Boolean(certFile) !== Boolean(keyFile)) {
    const missing = certFile ? 'UPTIGHT_WEB_TLS_KEY' : 'UPTIGHT_WEB_TLS_CERT';
    throw new Error(`UPTIGHT_WEB_TLS_CERT and UPTIGHT_WEB_TLS_KEY must be set together: ${missing} is not set`);
  }
  if (mode === 'off' && certFile) {
    throw new Error('UPTIGHT_WEB_TLS is off but UPTIGHT_WEB_TLS_CERT and UPTIGHT_WEB_TLS_KEY are set: unset them or drop UPTIGHT_WEB_TLS=off');
  }
  return { mode, certFile, keyFile };
}

function bare(host) {
  const h = String(host || '').trim();
  return h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
}

// isLoopback: 127/8, ::1 (also as ::ffff:127.x) and localhost.
function isLoopback(host) {
  const h = bare(host).toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost')) return true;
  if (net.isIPv4(h)) return h.startsWith('127.');
  if (net.isIPv6(h)) {
    const n = new URL(`http://[${h}]/`).hostname;
    return n === '[::1]' || /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/.test(n);
  }
  return false;
}

// tlsPlan says what the main port serves: 'off', 'files' (the operator's
// certificate) or 'self-signed'. Auto turns https on only where it is
// needed: central is native, its public_url is https and the web is
// reachable from other hosts.
function tlsPlan({ tls: t = {}, listenHost = '', mode = '', transport = '' } = {}) {
  const tlsMode = t.mode || 'auto';
  if (tlsMode === 'off') return 'off';
  if (t.certFile && t.keyFile) return 'files';
  if (tlsMode === 'on') return 'self-signed';
  if (mode === 'native' && transport === 'https' && !isLoopback(listenHost)) return 'self-signed';
  return 'off';
}

// sansFor lists the names a self-signed certificate covers: the public host,
// localhost, 127.0.0.1, ::1 and the listen address when it is a specific IP.
// Interfaces are not enumerated, so the certificate does not reveal them.
function sansFor(publicHost, listenHost) {
  const dns = [];
  const ips = [];
  const pub = bare(publicHost).toLowerCase();
  if (pub) (net.isIP(pub) ? ips : dns).push(pub);
  dns.push('localhost');
  ips.push('127.0.0.1', '::1');
  const listen = bare(listenHost);
  if (net.isIP(listen) && listen !== '0.0.0.0' && !/^[0:]+$/.test(listen)) ips.push(listen);
  return { dns, ips };
}

function covers(cert, host) {
  const h = bare(host);
  if (!h) return true;
  return net.isIP(h) ? cert.checkIP(h) !== undefined : cert.checkHost(h) !== undefined;
}

function daysLeft(cert, now) {
  return (new Date(cert.validTo).getTime() - now.getTime()) / DAY_MS;
}

// writeAtomic writes through a temporary file, fsync and rename, so a crash
// leaves either the old file or the new one.
function writeAtomic(file, data, mode) {
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
  let fd = null;
  try {
    fd = fs.openSync(tmp, 'wx', mode);
    fs.writeSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.chmodSync(tmp, mode); // exactly mode, whatever the umask
    fs.renameSync(tmp, file);
  } catch (err) {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch { /* already failed */ }
    }
    try { fs.unlinkSync(tmp); } catch { /* not created */ }
    throw err;
  }
  try {
    const dfd = fs.openSync(path.dirname(file), 'r');
    try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); }
  } catch {
    // Not every platform can fsync a directory; the rename is still atomic.
  }
}

class TLSManager {
  constructor({ stateDir = '', logger, now = () => new Date() } = {}) {
    this.stateDir = stateDir;
    this.logger = logger || { info() {}, warn() {}, error() {} };
    this.nowFn = now;
    this.current = null; // the context being served
    this.args = null; // the last prepare() arguments, for renewal and reload
    this.plan = 'off';
    this.certFile = '';
    this.keyFile = '';
    this.timer = null;
    this.onContext = null;
    this.warnedHost = null;
  }

  now() {
    return new Date(this.nowFn());
  }

  get dir() {
    return this.stateDir ? path.join(this.stateDir, 'tls') : '';
  }

  // preload runs before central has answered, so https visitors see the
  // holding page. The operator's files must load (a throw: the caller exits
  // 78); a cached self-signed pair that cannot be used gives null.
  preload({ certFile = '', keyFile = '' } = {}) {
    if (certFile || keyFile) {
      this.certFile = certFile;
      this.keyFile = keyFile;
      const ctx = this.loadFiles(certFile, keyFile);
      this.warnFiles(ctx, '');
      this.plan = 'files';
      return this.use(ctx);
    }
    let ctx = null;
    try {
      ctx = this.loadSelfSigned();
    } catch {
      ctx = null;
    }
    if (!ctx || daysLeft(ctx.x509, this.now()) <= 0) return null;
    this.plan = 'self-signed';
    return this.use(ctx);
  }

  // prepare gives the context for a plan, or null for 'off'. A self-signed
  // pair is reused while it is whole, covers the public host and has 30 days
  // left; otherwise a new one is made and saved (key first, then
  // certificate). If it cannot be saved it is kept in memory.
  async prepare({ plan, publicHost = '', listenHost = '', certFile, keyFile } = {}) {
    return this.compute({ plan, publicHost, listenHost, certFile, keyFile }, false);
  }

  compute({ plan, publicHost = '', listenHost = '', certFile, keyFile }, reread) {
    if (certFile !== undefined) this.certFile = certFile;
    if (keyFile !== undefined) this.keyFile = keyFile;
    this.args = { plan, publicHost, listenHost };
    this.plan = plan;
    if (plan === 'off') {
      this.current = null;
      return null;
    }
    if (plan === 'files') {
      if (!this.certFile || !this.keyFile) throw new Error('tls plan is files but UPTIGHT_WEB_TLS_CERT and UPTIGHT_WEB_TLS_KEY are not set');
      const cur = this.current;
      const same = cur && cur.source === 'files' && cur.file === this.certFile;
      const ctx = same && !reread ? cur : this.loadFiles(this.certFile, this.keyFile);
      if (ctx !== cur || this.args.publicHost !== this.warnedHost) this.warnFiles(ctx, publicHost);
      this.warnedHost = publicHost;
      return this.use(ctx);
    }
    if (plan !== 'self-signed') throw new Error(`unknown tls plan "${plan}"`);
    return this.use(this.selfSignedFor(publicHost, listenHost));
  }

  usable(ctx, publicHost) {
    if (!ctx) return false;
    const now = this.now();
    if (now.getTime() < new Date(ctx.x509.validFrom).getTime()) return false;
    if (daysLeft(ctx.x509, now) < RENEW_DAYS) return false;
    return covers(ctx.x509, publicHost);
  }

  selfSignedFor(publicHost, listenHost) {
    let previous = null;
    let saved = null;
    try {
      saved = this.loadSelfSigned();
    } catch {
      saved = null; // missing, unparsable or torn: replaced below
    }
    if (this.usable(saved, publicHost)) return saved;
    previous = saved;
    const cur = this.current;
    if (cur && cur.source === 'self-signed' && !cur.file && this.usable(cur, publicHost)) return cur;
    previous = previous || (cur && cur.source === 'self-signed' ? cur : null);

    const { dns, ips } = sansFor(publicHost, listenHost);
    const host = bare(publicHost) || 'localhost';
    const { certPem, keyPem } = selfSigned({ cn: `Uptight (${host})`, dns, ips, now: this.now() });
    let file = '';
    const dir = this.dir;
    try {
      if (!dir) throw new Error('no state directory');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      fs.chmodSync(dir, 0o700);
      writeAtomic(path.join(dir, 'self-signed-key.pem'), keyPem, 0o600);
      writeAtomic(path.join(dir, 'self-signed-cert.pem'), certPem, 0o644);
      file = path.join(dir, 'self-signed-cert.pem');
    } catch (err) {
      this.logger.error(`cannot save the certificate in ${dir || 'the state directory'}; it changes on every restart`, { error: err.message });
    }
    const ctx = this.build(certPem, keyPem, 'self-signed', file);
    if (previous) ctx.renewed = true;
    return ctx;
  }

  loadSelfSigned() {
    const dir = this.dir;
    if (!dir) return null;
    const certPath = path.join(dir, 'self-signed-cert.pem');
    const keyPath = path.join(dir, 'self-signed-key.pem');
    if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) return null;
    return this.build(fs.readFileSync(certPath, 'utf8'), fs.readFileSync(keyPath, 'utf8'), 'self-signed', certPath);
  }

  loadFiles(certFile, keyFile) {
    let cert;
    let key;
    try {
      cert = fs.readFileSync(certFile, 'utf8');
    } catch (err) {
      throw new Error(`UPTIGHT_WEB_TLS_CERT: cannot read ${certFile}: ${err.message}`);
    }
    try {
      key = fs.readFileSync(keyFile, 'utf8');
    } catch (err) {
      throw new Error(`UPTIGHT_WEB_TLS_KEY: cannot read ${keyFile}: ${err.message}`);
    }
    try {
      return this.build(cert, key, 'files', certFile);
    } catch (err) {
      throw new Error(`UPTIGHT_WEB_TLS_CERT / UPTIGHT_WEB_TLS_KEY (${certFile}, ${keyFile}): ${err.message}`);
    }
  }

  // build parses and checks a pair; it throws on an unparsable certificate
  // or key, or a key that does not match.
  build(certPem, keyPem, source, file) {
    const x509 = new crypto.X509Certificate(certPem);
    const key = crypto.createPrivateKey(keyPem);
    if (!x509.checkPrivateKey(key)) throw new Error('the private key does not match the certificate');
    const secureContext = tls.createSecureContext({ cert: certPem, key: keyPem, minVersion: 'TLSv1.2' });
    return {
      secureContext,
      fingerprint256: x509.fingerprint256,
      notAfter: new Date(x509.validTo),
      source,
      file,
      sans: x509.subjectAltName || '',
      cert: certPem,
      key: keyPem,
      x509,
    };
  }

  warnFiles(ctx, publicHost) {
    const left = daysLeft(ctx.x509, this.now());
    if (left < WARN_DAYS) {
      this.logger.warn(left <= 0 ? 'tls certificate has expired' : 'tls certificate expires soon',
        { file: ctx.file, not_after: ctx.notAfter.toISOString(), days_left: Math.floor(left) });
    }
    if (publicHost && !covers(ctx.x509, publicHost)) {
      this.logger.warn('tls certificate does not cover the public host', { file: ctx.file, host: bare(publicHost), sans: ctx.sans });
    }
  }

  // use makes ctx current and logs it when it is new.
  use(ctx) {
    const prev = this.current;
    this.current = ctx;
    if (!prev || prev.fingerprint256 !== ctx.fingerprint256) {
      const fields = {
        source: ctx.source,
        sha256: ctx.fingerprint256,
        not_after: ctx.notAfter.toISOString(),
        sans: ctx.sans,
        file: ctx.file,
      };
      if (ctx.renewed) fields.note = 'browsers will warn once more; check the new fingerprint';
      this.logger.info('tls certificate', fields);
    }
    return ctx;
  }

  // refresh re-runs the last plan; a change goes to onContext. A failure
  // keeps the old context and logs an ERROR.
  refresh(why) {
    if (!this.args && this.plan === 'files') this.args = { plan: 'files', publicHost: '', listenHost: '' };
    if (!this.args) return this.current;
    const before = this.current;
    let ctx;
    try {
      ctx = this.compute(this.args, true);
    } catch (err) {
      this.current = before;
      this.logger.error(`tls certificate ${why} failed; the current certificate is kept`, { error: err.message });
      return before;
    }
    if (ctx && (!before || before.fingerprint256 !== ctx.fingerprint256) && this.onContext) {
      try {
        this.onContext(ctx);
      } catch (err) {
        this.logger.error('tls certificate could not be applied', { error: err.message });
      }
    }
    return ctx;
  }

  // startRenewal checks the certificate every 24h on an unref'd timer.
  startRenewal(onContext) {
    this.onContext = onContext || null;
    if (this.timer) clearInterval(this.timer);
    this.timer = setInterval(() => this.refresh('daily check'), CHECK_MS);
    this.timer.unref();
  }

  // reload re-reads the operator's files (SIGHUP). It never throws.
  reload() {
    return this.refresh('reload');
  }

  stop() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}

function firstValue(v) {
  const s = Array.isArray(v) ? v[0] : v;
  return String(s || '').split(',')[0].trim().toLowerCase();
}

function listenAddress(socket) {
  let a = socket.localAddress || '';
  if (a.startsWith('::ffff:')) a = a.slice(7);
  if (net.isIPv6(a)) a = `[${a}]`;
  return `${a}:${socket.localPort}`;
}

// tlsRedirect sends a plain-http request to the https public origin. It is a
// convenience, not a security control: Secure / __Host- cookies never travel
// over http. It does nothing unless transport is https (and, when the
// options carry tlsActive, unless the listener serves TLS).
function tlsRedirect({ publicOrigin = '', transport = '', logger, tlsActive } = {}) {
  if (transport !== 'https' || !publicOrigin || tlsActive === 'off') return (req, res, next) => next();
  const origin = String(publicOrigin).replace(/\/+$/, '');
  let lastWarn = 0;
  return (req, res, next) => {
    if (req.socket && req.socket.encrypted) return next();
    const url = req.originalUrl || req.url || '/';
    if (url.split('?')[0] === '/healthz') return next();
    const h = req.headers;
    const xfp = h['x-forwarded-proto'];
    if (xfp !== undefined && firstValue(xfp) === 'https') return next();
    if (xfp !== undefined || h['x-forwarded-for'] !== undefined || h.forwarded !== undefined || h['x-real-ip'] !== undefined) {
      const listen = listenAddress(req.socket || {});
      const now = Date.now();
      if (logger && now - lastWarn >= 60 * 1000) {
        lastWarn = now;
        logger.warn('a reverse proxy speaks plain http to the https port', { listen, x_forwarded_proto: firstValue(xfp) });
      }
      res.statusCode = 400;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end(`uptight-web serves https on this port, but your reverse proxy speaks plain http to it: proxy to https://${listen}, send X-Forwarded-Proto: https, or set UPTIGHT_WEB_TLS=off\n`);
      return undefined;
    }
    // Only origin-form targets are kept; the Host header is never used.
    const target = url.startsWith('/') ? url : '/';
    res.statusCode = 308;
    res.setHeader('Location', origin + target);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end(`uptight-web serves https: ${origin}${target}\n`);
    return undefined;
  };
}

module.exports = { parseTLSEnv, tlsPlan, TLSManager, tlsRedirect };
