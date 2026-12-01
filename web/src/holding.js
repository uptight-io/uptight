'use strict';

// The holding page: what uptight-web answers until central has said how
// people sign in (centralconfig.js). Every path is a 503 that reloads
// itself; /healthz answers 503 "starting", so a load balancer keeps traffic
// away. It names no URL or setting: the details are in uptight-web's log.

const HOLDING_TEXT = 'Uptight is starting: uptight-web is waiting for the Uptight server. Details are in uptight-web\'s log.';
const RETRY_SECONDS = 5;

const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="${RETRY_SECONDS}">
<title>Uptight is starting</title>
<style>
body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; padding: 4rem 1rem; background: #f6f7f9; color: #1f2933; }
main { max-width: 32rem; margin: 0 auto; }
h1 { font-size: 1.25rem; }
@media (prefers-color-scheme: dark) { body { background: #16191d; color: #e4e7eb; } }
</style>
</head>
<body>
<main>
<h1>Uptight is starting</h1>
<p>${HOLDING_TEXT}</p>
</main>
</body>
</html>
`;

const HEADERS = {
  'Retry-After': String(RETRY_SECONDS),
  'Cache-Control': 'no-store',
  'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Frame-Options': 'DENY',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

// createHoldingApp returns the holding page's request handler.
function createHoldingApp() {
  return (req, res) => {
    const path = (req.url || '/').split('?')[0];
    const head = req.method === 'HEAD';
    if (path.toLowerCase() === '/healthz') {
      res.writeHead(503, { ...HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(head ? undefined : 'starting');
      return;
    }
    res.writeHead(503, { ...HEADERS, 'Content-Type': 'text/html; charset=utf-8' });
    res.end(head ? undefined : PAGE);
  };
}

module.exports = { createHoldingApp, HOLDING_TEXT };
