'use strict';

const fs = require('node:fs');

// createLogger writes one JSON line per entry, the shape of Go's slog JSON,
// to stdout and, when `file` is set, appends it to that file too.
function createLogger({ stdout = process.stdout, file = '' } = {}) {
  let fd = null;

  function write(level, msg, fields) {
    const line = JSON.stringify({ time: new Date().toISOString(), level, msg, ...fields }) + '\n';
    stdout.write(line);
    if (fd !== null) {
      try {
        fs.writeSync(fd, line);
      } catch {
        // A full disk must not take the UI down; stdout still has the line.
      }
    }
  }

  if (file) {
    try {
      fd = fs.openSync(file, 'a');
    } catch (err) {
      write('ERROR', 'cannot open log file', { file, error: err.message });
    }
  }

  const logger = {
    info: (msg, fields = {}) => write('INFO', msg, fields),
    warn: (msg, fields = {}) => write('WARN', msg, fields),
    error: (msg, fields = {}) => write('ERROR', msg, fields),
    // requestLogger writes one line per request: method, path (never the
    // query string), status, ms and user. No header value is logged.
    requestLogger() {
      return (req, res, next) => {
        const start = process.hrtime.bigint();
        const { method, path } = req;
        res.on('finish', () => {
          logger.info('request', {
            method,
            path,
            status: res.statusCode,
            ms: Math.round(Number(process.hrtime.bigint() - start) / 1e5) / 10,
            user: res.locals.actor || '',
          });
        });
        next();
      };
    },
    close() {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // already closed
        }
        fd = null;
      }
    },
  };
  return logger;
}

module.exports = { createLogger };
