'use strict';

// One port, both protocols: an outer net.Server peeks at each connection's
// first byte and hands the socket to an inner https server (0x16, a TLS
// handshake record) or an inner http server. The inner servers never listen
// themselves; both call the same, swappable request handler.

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');

const TLS_HANDSHAKE = 0x16;

function noop() {}

// createListener returns the main listener. serverOptions (optional) go to
// both inner servers, e.g. headersTimeout or requestTimeout.
function createListener({ logger, firstByteTimeoutMs = 10000, serverOptions = {} } = {}) {
  const log = logger || { info: noop, warn: noop, error: noop };
  let handler = (req, res) => {
    res.statusCode = 503;
    res.setHeader('Retry-After', '5');
    res.end('starting\n');
  };
  let tlsOn = false;
  let lastWarn = 0;

  const dispatch = (req, res) => handler(req, res);
  const httpServer = http.createServer({ ...serverOptions }, dispatch);
  const httpsServer = https.createServer({ ...serverOptions, minVersion: 'TLSv1.2', ALPNProtocols: ['http/1.1'] }, dispatch);
  const outer = net.createServer({ pauseOnConnect: false }, onConnection);

  // Node starts an http server's connection tracking (closeIdleConnections
  // and the headersTimeout / requestTimeout checks) when it emits
  // 'listening'. The inner servers never listen, so they hear it from the
  // outer one.
  outer.on('listening', () => {
    httpServer.emit('listening');
    httpsServer.emit('listening');
  });

  function onConnection(socket) {
    // Until the socket is handed over, a reset must not crash the process.
    socket.on('error', noop);
    const onTimeout = () => socket.destroy();
    socket.setTimeout(firstByteTimeoutMs, onTimeout);
    socket.once('data', (chunk) => {
      socket.setTimeout(0);
      socket.removeListener('timeout', onTimeout);
      socket.pause();
      socket.unshift(chunk);
      if (chunk[0] === TLS_HANDSHAKE) {
        if (!tlsOn) {
          const now = Date.now();
          if (now - lastWarn >= 60 * 1000) {
            lastWarn = now;
            log.warn('https connection on a port that serves only http: closed', { peer: socket.remoteAddress || '' });
          }
          socket.destroy();
          return;
        }
        // TLSSocket reads what is buffered in the socket before it starts
        // reading the handle itself.
        httpsServer.emit('connection', socket);
        return;
      }
      httpServer.emit('connection', socket);
      // The http server's 'data' listener does not restart a socket that was
      // paused explicitly; resuming it delivers the unshifted chunk first.
      socket.resume();
    });
  }

  return {
    // listen(port, host, cb): cb() once listening. A callback that takes an
    // argument gets the listen error; otherwise the error is thrown, which
    // ends the process.
    listen(port, host, cb) {
      const onError = (err) => {
        outer.removeListener('listening', onListening);
        log.error('cannot listen', { address: `${host || ''}:${port}`, error: err.message });
        if (typeof cb === 'function' && cb.length >= 1) cb(err);
        else throw err;
      };
      const onListening = () => {
        outer.removeListener('error', onError);
        if (typeof cb === 'function') cb();
      };
      outer.once('error', onError);
      outer.once('listening', onListening);
      outer.listen(port, host);
    },
    address() {
      return outer.address();
    },
    setHandler(fn) {
      if (typeof fn !== 'function') throw new TypeError('setHandler needs a request handler');
      handler = fn;
    },
    // setTLS(ctx) serves https with ctx (from TLSManager); null turns it off.
    // Connections already open keep their certificate.
    setTLS(ctx) {
      if (!ctx) {
        tlsOn = false;
        return;
      }
      httpsServer.setSecureContext({ cert: ctx.cert, key: ctx.key, minVersion: 'TLSv1.2' });
      tlsOn = true;
    },
    close(cb) {
      outer.close(cb);
      for (const s of [httpServer, httpsServer]) {
        s.close(noop); // not listening itself: the error is expected
        s.closeIdleConnections();
      }
    },
    closeIdleConnections() {
      httpServer.closeIdleConnections();
      httpsServer.closeIdleConnections();
    },
  };
}

module.exports = { createListener };
