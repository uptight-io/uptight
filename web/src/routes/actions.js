'use strict';

const { ApiError, apiPath } = require('../api');
const { flashURL, safeReturn } = require('../flash');
const { parseTags } = require('../tags');
const { DURATIONS, parseTargets } = require('../windows');

// Ids are decimal and fit an int64 easily; anything else is not a route.
const ID = /^\d{1,18}$/;
const MAINTENANCE = '/settings?tab=maintenance';
const OLD_HUB = 'central does not support deploy windows yet (needs 0.7.0)';

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

// returnTo is the form's return_to, or def when it is absent, made safe.
function returnTo(body, def) {
  const v = field(body, 'return_to');
  return safeReturn(v === '' ? def : v);
}

// apiStatus rethrows err unless it is an ApiError with one of statuses.
function apiStatus(err, statuses) {
  if (err instanceof ApiError && statuses.includes(err.status)) return err.status;
  throw err;
}

function register(app, { api }) {
  app.post('/mutes', async (req, res) => {
    const back = returnTo(req.body, '/');
    const json = {
      kind: field(req.body, 'kind'),
      target: field(req.body, 'target'),
      duration: field(req.body, 'duration'),
      reason: field(req.body, 'reason'),
    };
    if (json.kind === 'tag') {
      json.tags = parseTags(field(req.body, 'tags'));
      if (!json.tags) return res.redirect(303, flashURL(back, 'error', 'tags required (one k=v per line)'));
      json.target = '';
    }
    try {
      await api.request('POST', '/api/v1/mutes', { actor: res.locals.actor, json, expect: [201] });
    } catch (err) {
      apiStatus(err, [400]);
      return res.redirect(303, flashURL(back, 'error', err.message));
    }
    return res.redirect(303, flashURL(back, 'muted', json.kind === 'tag' ? 'tag selector' : json.target));
  });

  app.post('/mutes/:id/end', async (req, res, next) => {
    if (!ID.test(req.params.id)) return next();
    const back = returnTo(req.body, '/incidents?state=muted');
    try {
      await api.request('DELETE', apiPath('mutes', req.params.id), { actor: res.locals.actor, expect: [204] });
    } catch (err) {
      apiStatus(err, [404]);
      return res.redirect(303, flashURL(back, 'error', 'mute already ended'));
    }
    return res.redirect(303, flashURL(back, 'unmuted', req.params.id));
  });

  // A deploy (ad-hoc) maintenance window, started by the signed-in user.
  app.post('/maintenance-windows', async (req, res) => {
    const parsed = parseTargets(field(req.body, 'targets'));
    if (parsed.error) return res.redirect(303, flashURL(MAINTENANCE, 'error', parsed.error));
    const duration = field(req.body, 'duration');
    if (!DURATIONS.includes(duration)) return res.redirect(303, flashURL(MAINTENANCE, 'error', 'pick a duration'));
    const json = { targets: parsed.targets, duration, reason: field(req.body, 'reason') };
    // Several checked boxes arrive as an array, which field() would drop.
    const announce = [].concat(req.body.announce ?? []).filter(v => typeof v === 'string' && v !== '');
    if (announce.length) json.announce = announce;
    let data;
    try {
      ({ data } = await api.request('POST', '/api/v1/maintenance/windows', { actor: res.locals.actor, json, expect: [201] }));
    } catch (err) {
      // A 0.6 hub has no such route.
      if (apiStatus(err, [400, 404, 409]) === 404) return res.redirect(303, flashURL(MAINTENANCE, 'error', OLD_HUB));
      return res.redirect(303, flashURL(MAINTENANCE, 'error', err.message));
    }
    const id = data && Number.isSafeInteger(data.id) ? `#${data.id}` : '';
    const code = data && data.covered_checks === 0 ? 'window_started_empty' : 'window_started';
    return res.redirect(303, flashURL(MAINTENANCE, code, id));
  });

  app.post('/maintenance-windows/:id/end', async (req, res, next) => {
    if (!ID.test(req.params.id)) return next();
    try {
      await api.request('DELETE', apiPath('maintenance', 'windows', req.params.id), { actor: res.locals.actor, expect: [200] });
    } catch (err) {
      apiStatus(err, [404]);
      return res.redirect(303, flashURL(MAINTENANCE, 'error', 'maintenance window not found'));
    }
    return res.redirect(303, flashURL(MAINTENANCE, 'window_ended', `#${req.params.id}`));
  });

  app.post('/incidents/:id/ack', async (req, res, next) => {
    if (!ID.test(req.params.id)) return next();
    const back = returnTo(req.body, '/incidents');
    try {
      await api.request('POST', apiPath('incidents', req.params.id, 'ack'), { actor: res.locals.actor });
    } catch (err) {
      apiStatus(err, [404, 409]);
      return res.redirect(303, flashURL(back, 'error', err.message));
    }
    return res.redirect(303, flashURL(back, 'acked', req.params.id));
  });
}

module.exports = { register };
