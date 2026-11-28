'use strict';

// The On-call page: every rotation with who is on call now, the next four
// weeks of shifts, and the overrides with add and delete forms.

const { ApiError, apiPath } = require('../api');
const { flashURL } = require('../flash');
const view = require('../view');

const BACK = '/oncall';
const NAME = /^[a-z0-9][a-z0-9._-]{0,62}$/;
const ID = /^\d{1,18}$/;
const OLD_CENTRAL = 'Central does not support on-call yet (upgrade central to 0.5)';
const NOT_RUNNING = 'On-call rotations are configured but not running: they need an Uptight Team licence. '
  + "Alerts still go to each rule's channels.";

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

function strings(v) {
  return Array.isArray(v) ? v.filter(s => typeof s === 'string') : [];
}

function objects(v) {
  return Array.isArray(v) ? v.filter(o => o && typeof o === 'object') : [];
}

// handoffText describes when a rotation hands over, e.g.
// "weekly, monday 10:00 America/Los_Angeles" or "daily, 09:00 UTC".
function handoffText(r) {
  const h = r.handoff && typeof r.handoff === 'object' ? r.handoff : {};
  const at = typeof h.at === 'string' ? h.at : '';
  if (r.every === '1d') return `daily, ${at} ${r.timezone}`;
  return `weekly, ${typeof h.day === 'string' && h.day ? `${h.day} ` : ''}${at} ${r.timezone}`;
}

// rotationView normalizes one rotation from the API for the template.
function rotationView(r, channelNames) {
  const members = strings(r.rotation);
  const memberSet = new Set(members);
  return {
    name: r.name,
    timezone: typeof r.timezone === 'string' ? r.timezone : '',
    handoff: handoffText({ ...r, timezone: typeof r.timezone === 'string' ? r.timezone : '' }),
    editable: r.file === 'ui',
    editHref: `/settings/oncall/${encodeURIComponent(r.name)}/edit`,
    action: `/oncall/${encodeURIComponent(r.name)}/overrides`,
    current: r.current && typeof r.current === 'object' && typeof r.current.channel === 'string' && r.current.channel
      ? r.current : null,
    shifts: objects(r.shifts),
    overrides: objects(r.overrides).filter(o => Number.isSafeInteger(o.id) && o.id > 0),
    members,
    others: channelNames.filter(n => !memberSet.has(n)),
    // notRunning: central's edition does not page from the rotation (the
    // API's not_running), so no override can be added.
    notRunning: typeof r.not_running === 'string' && r.not_running !== '',
  };
}

// channelNames lists every configured channel for the override form. A
// failure leaves the form with the rotation members only.
async function channelNames(api, actor) {
  try {
    const { data } = await api.request('GET', apiPath('config', 'channels'), { actor });
    return objects(data && data.items).map(c => c.name).filter(n => typeof n === 'string' && n !== '');
  } catch (err) {
    if (err instanceof ApiError) return [];
    throw err;
  }
}

async function page(req, res, api) {
  const actor = res.locals.actor;
  const locals = { view, active: 'oncall', title: 'On-call', unsupported: false, rotations: [], notRunning: '' };
  const [oncall, names] = await Promise.all([
    api.request('GET', '/api/v1/oncall', { actor }).catch(err => {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }),
    channelNames(api, actor),
  ]);
  if (oncall === null) {
    locals.unsupported = true;
  } else {
    locals.rotations = objects(oncall.data && oncall.data.items)
      .filter(r => typeof r.name === 'string' && r.name !== '')
      .map(r => rotationView(r, names));
    if (locals.rotations.some(r => r.notRunning)) locals.notRunning = NOT_RUNNING;
  }
  locals.oldCentral = OLD_CENTRAL;
  res.render('oncall', locals);
}

async function addOverride(req, res, api, name) {
  const body = {
    channel: field(req.body, 'channel'),
    starts_at: field(req.body, 'starts_at'),
    ends_at: field(req.body, 'ends_at'),
    reason: field(req.body, 'reason'),
  };
  for (const f of ['channel', 'starts_at', 'ends_at']) {
    if (body[f] === '') return res.redirect(303, flashURL(BACK, 'error', `${f} required`));
  }
  try {
    await api.request('POST', apiPath('oncall', name, 'overrides'), { actor: res.locals.actor, json: body, expect: [201] });
  } catch (err) {
    // The edition's 403 carries needs; a refused permission
    // (needs_permission) goes on to the needs-permission page.
    if (err instanceof ApiError && err.status === 403 && err.data && typeof err.data.needs === 'string') return res.redirect(303, flashURL(BACK, 'needs_licence', err.message));
    if (err instanceof ApiError && [400, 404].includes(err.status)) return res.redirect(303, flashURL(BACK, 'error', err.message));
    throw err;
  }
  return res.redirect(303, flashURL(BACK, 'override_added'));
}

async function deleteOverride(req, res, api, name, id) {
  try {
    await api.request('DELETE', apiPath('oncall', name, 'overrides', id), { actor: res.locals.actor, expect: [204] });
  } catch (err) {
    if (err instanceof ApiError && [400, 404].includes(err.status)) return res.redirect(303, flashURL(BACK, 'error', err.message));
    throw err;
  }
  return res.redirect(303, flashURL(BACK, 'override_deleted'));
}

function register(app, { api }) {
  app.get('/oncall', (req, res) => page(req, res, api));
  app.post('/oncall/:name/overrides', (req, res, next) => {
    if (!NAME.test(req.params.name)) return next();
    return addOverride(req, res, api, req.params.name);
  });
  app.post('/oncall/:name/overrides/:id/delete', (req, res, next) => {
    if (!NAME.test(req.params.name) || !ID.test(req.params.id)) return next();
    return deleteOverride(req, res, api, req.params.name, req.params.id);
  });
}

module.exports = { register, handoffText, NOT_RUNNING };
