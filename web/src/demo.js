'use strict';

// Demo mode (UPTIGHT_WEB_DEMO=1) turns uptight-web into a public, read-only
// demo: every page works, but nothing can be changed. Any request that is
// not GET or HEAD is refused before it reaches a route, so no config edit,
// mute, acknowledgement, channel test or "Test now" ever reaches central:
// a stranger cannot change the demo or make it send requests anywhere. A
// page form is sent back where it came from with a note; a script request
// (the polled partials and buttons that fetch) gets a short 403.

const { flashURL, safeReturn } = require('./flash');

// sameOriginPath is the path of a Referer on this host, or '' when there is
// none or it is another site's.
function sameOriginPath(req) {
  const ref = req.get('referer');
  if (!ref) return '';
  try {
    const u = new URL(ref);
    if (u.host !== req.get('host')) return '';
    return u.pathname + u.search;
  } catch {
    return '';
  }
}

// stripFlash drops an earlier flash from a return path, so notes do not pile up.
function stripFlash(path) {
  const [base, query = ''] = path.split('?');
  const q = new URLSearchParams(query);
  q.delete('flash');
  q.delete('subject');
  const rest = q.toString();
  return rest ? `${base}?${rest}` : base;
}

function readOnly(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD') return next();
  const wantsJSON = req.get('x-csrf-token') || (req.get('accept') || '').includes('application/json');
  if (wantsJSON) {
    return res.status(403).type('text/plain').send('This is a read-only demo: changes are turned off.');
  }
  const back = req.body && typeof req.body.return_to === 'string' ? req.body.return_to : sameOriginPath(req);
  return res.redirect(303, flashURL(stripFlash(safeReturn(back || '/')), 'demo_readonly'));
}

module.exports = { readOnly };
