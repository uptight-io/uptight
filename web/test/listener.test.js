'use strict';

// One port for http and https (src/listener.js): the first-byte peek, the
// redirect through a real listener, keep-alive and pipelining on both
// protocols, Node's connection tracking (closeIdleConnections and the
// headers timeout) and certificate rotation.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const tls = require('node:tls');

const { createListener } = require('../src/listener');
const { TLSManager, tlsRedirect } = require('../src/tls');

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

async function newCtx(t, publicHost = '127.0.0.1') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'uptight-listener-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return new TLSManager({ stateDir: dir }).prepare({ plan: 'self-signed', publicHost, listenHost: '127.0.0.1' });
}

const echo = (req, res) => {
  res.setHeader('Content-Type', 'text/plain');
  res.end(`${req.socket.encrypted ? 'https' : 'http'} ${req.method} ${req.url}`);
};

async function start(t, { ctx = null, handler = echo, ...opts } = {}) {
  const log = capture();
  const l = createListener({ logger: log.logger, ...opts });
  l.setHandler(handler);
  if (ctx) l.setTLS(ctx);
  await new Promise((resolve, reject) => l.listen(0, '127.0.0.1', err => (err ? reject(err) : resolve())));
  t.after(() => new Promise(resolve => l.close(() => resolve())));
  return { l, port: l.address().port, log };
}

function request(port, { tls: secure = false, ca, path: p = '/', headers = {}, method = 'GET', agent = false } = {}) {
  const mod = secure ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request({ host: '127.0.0.1', port, path: p, method, headers, agent, ca }, (res) => {
      // A keep-alive agent takes the socket back at 'end'.
      const socket = res.socket;
      const fp = secure ? socket.getPeerCertificate().fingerprint256 : '';
      let body = '';
      res.setEncoding('utf8');
      res.on('data', d => { body += d; });
      res.on('end', () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body,
        socket,
        fp,
      }));
    });
    req.on('error', reject);
    req.end();
  });
}

// exchange writes `data` on a raw connection (TLS when ca is given) and
// collects everything until the server closes it.
function exchange(port, data, { ca, write } = {}) {
  return new Promise((resolve, reject) => {
    const s = ca
      ? tls.connect({ host: '127.0.0.1', port, ca, ALPNProtocols: ['http/1.1'] })
      : net.connect(port, '127.0.0.1');
    let out = '';
    s.setEncoding('utf8');
    s.on('data', d => { out += d; });
    s.on('end', () => resolve(out));
    s.on('close', () => resolve(out));
    s.on('error', reject);
    s.once(ca ? 'secureConnect' : 'connect', () => (write ? write(s) : s.write(data)));
  });
}

const statusLines = out => out.match(/HTTP\/1\.1 \d{3} [A-Za-z ]+(?=\r\n)/g) || [];

// slowRelay forwards to `port`, sending the client's first byte alone and
// then every other byte separately, so the listener's first read is a
// single byte.
async function slowRelay(t, port) {
  const sockets = new Set();
  const relay = net.createServer((c) => {
    const u = net.connect(port, '127.0.0.1');
    sockets.add(c);
    sockets.add(u);
    c.setNoDelay(true);
    u.setNoDelay(true);
    let first = true;
    let chain = Promise.resolve();
    c.on('data', (buf) => {
      chain = chain.then(async () => {
        for (const byte of buf) {
          if (u.destroyed) return;
          u.write(Buffer.from([byte]));
          await new Promise(r => (first ? setTimeout(r, 50) : setImmediate(r)));
          first = false;
        }
      });
    });
    c.on('end', () => chain.then(() => u.end()));
    u.pipe(c);
    c.on('error', () => u.destroy());
    u.on('error', () => c.destroy());
  });
  await new Promise(r => relay.listen(0, '127.0.0.1', r));
  t.after(() => new Promise((r) => {
    for (const s of sockets) s.destroy();
    relay.close(() => r());
  }));
  return relay.address().port;
}

test('http and https on one port, through one handler', async (t) => {
  const ctx = await newCtx(t);
  const { l, port } = await start(t, { ctx });
  const a = await request(port, { path: '/a?b=1' });
  assert.equal(a.status, 200);
  assert.equal(a.body, 'http GET /a?b=1');
  const b = await request(port, { tls: true, ca: ctx.cert, path: '/b', method: 'POST' });
  assert.equal(b.body, 'https POST /b');
  assert.equal(b.fp, ctx.fingerprint256);
  const negotiated = await new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port, ca: ctx.cert, ALPNProtocols: ['h2', 'http/1.1'] }, () => {
      resolve({ alpn: s.alpnProtocol, version: s.getProtocol() });
      s.destroy();
    });
    s.on('error', reject);
  });
  assert.equal(negotiated.alpn, 'http/1.1', 'no h2');
  assert.ok(['TLSv1.2', 'TLSv1.3'].includes(negotiated.version));

  // The handler swaps in place.
  l.setHandler((req, res) => res.end('swapped'));
  assert.equal((await request(port)).body, 'swapped');
  assert.equal((await request(port, { tls: true, ca: ctx.cert })).body, 'swapped');
  assert.throws(() => l.setHandler(null), /request handler/);

  // TLS 1.1 is refused.
  await assert.rejects(new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port, ca: ctx.cert, maxVersion: 'TLSv1.1', minVersion: 'TLSv1' }, resolve);
    s.on('error', reject);
  }));
});

test('before a handler is set the listener answers 503', async (t) => {
  const l = createListener({});
  await new Promise(r => l.listen(0, '127.0.0.1', r));
  t.after(() => new Promise(r => l.close(() => r())));
  const r = await request(l.address().port);
  assert.equal(r.status, 503);
  assert.equal(r.headers['retry-after'], '5');
});

test('the redirect through a real listener', async (t) => {
  const ctx = await newCtx(t);
  const log = capture();
  const redirect = tlsRedirect({ publicOrigin: 'https://192.168.1.10:8091', transport: 'https', logger: log.logger, tlsActive: 'self-signed' });
  const { port } = await start(t, { ctx, handler: (req, res) => redirect(req, res, () => echo(req, res)) });

  const r = await request(port, { path: '/checks/1?tab=history&q=a%20b', headers: { Host: 'evil.example' } });
  assert.equal(r.status, 308);
  assert.equal(r.headers.location, 'https://192.168.1.10:8091/checks/1?tab=history&q=a%20b');
  assert.equal((await request(port, { method: 'POST', path: '/x' })).status, 308);

  assert.equal((await request(port, { path: '/healthz' })).body, 'http GET /healthz');
  assert.equal((await request(port, { tls: true, ca: ctx.cert, path: '/checks' })).body, 'https GET /checks');
  assert.equal((await request(port, { headers: { 'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '10.0.0.1' } })).body, 'http GET /');

  const bad = await request(port, { headers: { 'X-Forwarded-For': '10.0.0.1' } });
  assert.equal(bad.status, 400);
  assert.equal(bad.body, `uptight-web serves https on this port, but your reverse proxy speaks plain http to it: proxy to https://127.0.0.1:${port}, send X-Forwarded-Proto: https, or set UPTIGHT_WEB_TLS=off\n`);
  assert.equal((await request(port, { headers: { 'X-Forwarded-Proto': 'http' } })).status, 400);
  assert.equal(log.of('WARN', /reverse proxy/).length, 1);

  // transport localhost: no redirect at all.
  const local = tlsRedirect({ publicOrigin: 'http://localhost:8091', transport: 'localhost', logger: log.logger });
  const second = await start(t, { ctx, handler: (req, res) => local(req, res, () => echo(req, res)) });
  assert.equal((await request(second.port, { path: '/checks' })).body, 'http GET /checks');
  assert.equal((await request(second.port, { headers: { 'X-Forwarded-For': '10.0.0.1' } })).status, 200);
});

test('with TLS off a ClientHello is closed, with a WARN at most once a minute', async (t) => {
  const { l, port, log } = await start(t);
  const hello = () => new Promise((resolve, reject) => {
    const s = tls.connect({ host: '127.0.0.1', port, rejectUnauthorized: false }, () => resolve('connected'));
    s.on('error', reject);
  });
  await assert.rejects(hello());
  await assert.rejects(hello());
  assert.equal(log.of('WARN', /https connection on a port that serves only http/).length, 1);
  assert.equal((await request(port)).body, 'http GET /', 'plain http still works');

  // setTLS(null) turns it off again.
  const ctx = await newCtx(t);
  l.setTLS(ctx);
  assert.equal((await request(port, { tls: true, ca: ctx.cert })).status, 200);
  l.setTLS(null);
  await assert.rejects(request(port, { tls: true, ca: ctx.cert }));
});

test('a connection that sends nothing is closed after the first-byte timeout', async (t) => {
  const { port } = await start(t, { firstByteTimeoutMs: 150 });
  const began = Date.now();
  await new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1');
    s.on('close', resolve);
    s.on('error', reject);
    s.resume();
  });
  const took = Date.now() - began;
  assert.ok(took >= 120 && took < 3000, `closed after ${took}ms`);

  // A connection that does send keeps going past the timeout.
  const slow = await start(t, { firstByteTimeoutMs: 100, handler: (req, res) => setTimeout(() => res.end('late'), 250) });
  assert.equal((await request(slow.port)).body, 'late');
});

test('keep-alive and pipelining on both protocols', async (t) => {
  const ctx = await newCtx(t);
  const { port } = await start(t, { ctx });
  const two = 'GET /one HTTP/1.1\r\nHost: x\r\n\r\nGET /two HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n';
  for (const ca of [undefined, ctx.cert]) {
    const out = await exchange(port, two, { ca });
    assert.deepEqual(statusLines(out), ['HTTP/1.1 200 OK', 'HTTP/1.1 200 OK'], out);
    const scheme = ca ? 'https' : 'http';
    assert.ok(out.indexOf(`${scheme} GET /one`) < out.indexOf(`${scheme} GET /two`), out);
  }

  // Keep-alive: several requests on one connection, one at a time.
  for (const secure of [false, true]) {
    const agent = new (secure ? https : http).Agent({ keepAlive: true, maxSockets: 1 });
    t.after(() => agent.destroy());
    const first = await request(port, { tls: secure, ca: ctx.cert, agent, path: '/1' });
    const second = await request(port, { tls: secure, ca: ctx.cert, agent, path: '/2' });
    assert.equal(second.body, `${secure ? 'https' : 'http'} GET /2`);
    assert.equal(first.socket, second.socket, 'the same connection');
  }
});

test('one byte at a time, on both protocols', async (t) => {
  const ctx = await newCtx(t);
  const { port } = await start(t, { ctx });
  const relay = await slowRelay(t, port);
  const plain = await exchange(relay, 'GET /bytes?x=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
  assert.deepEqual(statusLines(plain), ['HTTP/1.1 200 OK']);
  assert.ok(plain.endsWith('http GET /bytes?x=1'), plain);
  const secure = await request(relay, { tls: true, ca: ctx.cert, path: '/bytes' });
  assert.equal(secure.body, 'https GET /bytes');
});

test("closeIdleConnections closes idle keep-alive connections on both protocols", async (t) => {
  const ctx = await newCtx(t);
  const { l, port } = await start(t, { ctx });
  for (const secure of [false, true]) {
    const agent = new (secure ? https : http).Agent({ keepAlive: true });
    t.after(() => agent.destroy());
    const r = await request(port, { tls: secure, ca: ctx.cert, agent });
    assert.equal(r.status, 200);
    const closed = new Promise(resolve => r.socket.once('close', resolve));
    l.closeIdleConnections();
    await closed;
  }
});

test('a request whose headers come too slowly times out (Node tracks the inner servers)', async (t) => {
  const ctx = await newCtx(t);
  const { port } = await start(t, {
    ctx,
    serverOptions: { headersTimeout: 200, requestTimeout: 400, connectionsCheckingInterval: 50 },
  });
  for (const ca of [undefined, ctx.cert]) {
    const began = Date.now();
    const out = await exchange(port, null, { ca, write: s => s.write('GET / HTTP/1.1\r\nHost: x\r\n') });
    assert.match(out, /^HTTP\/1\.1 408 /, out);
    assert.ok(Date.now() - began < 3000);
  }
});

test('setTLS rotates the certificate for new connections', async (t) => {
  const one = await newCtx(t);
  const two = await newCtx(t);
  assert.notEqual(one.fingerprint256, two.fingerprint256);
  const { l, port } = await start(t, { ctx: one });
  assert.equal((await request(port, { tls: true, ca: one.cert })).fp, one.fingerprint256);
  l.setTLS(two);
  assert.equal((await request(port, { tls: true, ca: two.cert })).fp, two.fingerprint256);
  await assert.rejects(request(port, { tls: true, ca: one.cert }), /self[- ]signed|unable to verify/i);
});

test('close() stops listening and closes idle connections; a listen error reaches the callback', async (t) => {
  const ctx = await newCtx(t);
  const log = capture();
  const l = createListener({ logger: log.logger });
  l.setHandler(echo);
  l.setTLS(ctx);
  await new Promise(r => l.listen(0, '127.0.0.1', r));
  const { port } = l.address();
  const agents = [new http.Agent({ keepAlive: true }), new https.Agent({ keepAlive: true })];
  t.after(() => agents.forEach(a => a.destroy()));
  const a = await request(port, { agent: agents[0] });
  const b = await request(port, { tls: true, ca: ctx.cert, agent: agents[1] });
  const closedSockets = Promise.all([a.socket, b.socket].map(s => new Promise(r => s.once('close', r))));
  await new Promise((resolve) => l.close(resolve));
  await closedSockets;
  await assert.rejects(request(port), /ECONNREFUSED/);

  // EADDRINUSE: a callback with an argument gets it.
  const busy = await start(t);
  const again = createListener({ logger: log.logger });
  const err = await new Promise(r => again.listen(busy.port, '127.0.0.1', e => r(e)));
  assert.equal(err.code, 'EADDRINUSE');
  assert.equal(log.of('ERROR', /cannot listen/).length, 1);
});
