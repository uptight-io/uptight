'use strict';

// The internal Status Pages UI: the list, a preview of each page with its
// incident notes, and the YAML editor shared with Settings.

const { ApiError, apiPath } = require('../api');
const { flashURL } = require('../flash');
const { kindBySlug } = require('../kinds');
const { handleEditorPost } = require('../configforms');
const settings = require('./settings');
const view = require('../view');

const KIND = kindBySlug('status-pages');
const ID = /^\d{1,18}$/;
const LEVELS = ['info', 'degraded', 'outage'];
const NOTE_BADGE = { info: 'designation', degraded: 'actionable', outage: 'negative' };
const NOTE_ALERT = { info: 'info', degraded: 'warning', outage: 'danger' };

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

// noteBadge is an incident note's level as a badge.
function noteBadge(level) {
  const cls = Object.prototype.hasOwnProperty.call(NOTE_BADGE, level) ? NOTE_BADGE[level] : 'designation';
  return `<span class="badge ${cls}">${view.esc(level)}</span>`;
}

function noteAlert(level) {
  return Object.prototype.hasOwnProperty.call(NOTE_ALERT, level) ? NOTE_ALERT[level] : 'info';
}

function pageHref(name) {
  return KIND.detailPath(name);
}

// listTable lists the status pages; Edit and Delete need config.write (can
// is res.locals.can).
function listTable(items, csrf, can = () => true) {
  return {
    headers: [
      { title: 'Name', modifiers: { cellValueSafe: true } },
      { title: 'Title' },
      { title: 'Owner', modifiers: { cellValueSafe: true } },
      { title: 'Services' },
      { title: 'Status', modifiers: { cellValueSafe: true } },
      { title: 'Note', modifiers: { cellValueSafe: true } },
      { title: 'Actions', modifiers: { cellValueSafe: true } },
    ],
    data: items.map((p, i) => [
      String(i),
      `<a href="${view.esc(pageHref(p.name))}"><strong>${view.esc(p.name)}</strong></a>`,
      p.title || '',
      settings.ownerBadge(p),
      String(Number(p.services) || 0),
      // A page past the edition's limit is listed but not served.
      p.inactive ? `<span class="badge designation" title="${view.esc(p.inactive)}">not served</span>` : view.publicBadge(p.overall),
      p.note && typeof p.note === 'object' ? noteBadge(p.note.level) : '',
      settings.objectActions(KIND, p, csrf, can),
    ]),
    settings: { currentUrl: KIND.listPath, emptyMessage: 'No status pages' },
  };
}

async function list(req, res, api) {
  const { data } = await api.request('GET', '/api/v1/status-pages', { actor: res.locals.actor });
  const items = ((data && data.items) || []).filter(p => p && typeof p.name === 'string');
  res.render('status-pages', {
    view,
    active: 'status-pages',
    title: 'Status Pages',
    tableOptions: () => listTable(items, res.locals.csrfToken, res.locals.can),
  });
}

async function detail(req, res, api, name) {
  let p;
  try {
    ({ data: p } = await api.request('GET', apiPath('status-pages', name), { actor: res.locals.actor }));
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      return res.status(404).render('error', { title: 'Status page not found', message: 'There is no such status page.' });
    }
    throw err;
  }
  const page = p || {};
  const names = Array.isArray(page.service_names) ? page.service_names : [];
  const notes = (Array.isArray(page.notes) ? page.notes : []).filter(n => n && typeof n === 'object');
  const active = notes.find(n => n.cleared_at === null && Number.isSafeInteger(n.id) && n.id > 0) || null;
  return res.render('status-page', {
    view,
    noteBadge,
    noteAlert,
    levels: LEVELS,
    active: 'status-pages',
    title: page.title || name,
    name,
    href: pageHref(name),
    page,
    note: page.note && typeof page.note === 'object' ? page.note : null,
    services: (Array.isArray(page.services) ? page.services : [])
      .filter(s => s && typeof s === 'object')
      .map((s, i) => ({ ...s, internal: typeof names[i] === 'string' ? names[i] : '' })),
    notes,
    activeNote: active,
    editable: page.owner === 'ui',
  });
}

async function postNote(req, res, api, name) {
  const back = pageHref(name);
  try {
    await api.request('POST', apiPath('status-pages', name, 'notes'), {
      actor: res.locals.actor,
      json: { message: field(req.body, 'message'), level: field(req.body, 'level') },
      expect: [201],
    });
  } catch (err) {
    if (err instanceof ApiError && err.status === 400) return res.redirect(303, flashURL(back, 'error', err.message));
    throw err;
  }
  return res.redirect(303, flashURL(back, 'note_posted'));
}

async function clearNote(req, res, api, name, id) {
  const back = pageHref(name);
  try {
    await api.request('DELETE', apiPath('status-pages', name, 'notes', id), { actor: res.locals.actor, expect: [204] });
  } catch (err) {
    if (err instanceof ApiError && [400, 404].includes(err.status)) return res.redirect(303, flashURL(back, 'error', err.message));
    throw err;
  }
  return res.redirect(303, flashURL(back, 'note_cleared'));
}

function register(app, { api }) {
  app.get('/status-pages', (req, res) => list(req, res, api));
  app.get('/status-pages/new', (req, res) => settings.newForm(req, res, KIND));
  app.post('/status-pages/new', (req, res) => handleEditorPost(req, res, { api, kind: KIND }));

  // named runs fn for a usable page name, else falls through to the 404.
  const named = fn => (req, res, next) => {
    if (!settings.usableName(req.params.name)) return next();
    return fn(req, res, req.params.name, next);
  };
  app.get('/status-pages/:name', named((req, res, name) => detail(req, res, api, name)));
  app.get('/status-pages/:name/edit', named((req, res, name) => settings.editForm(req, res, api, KIND, name)));
  app.post('/status-pages/:name/edit', named((req, res, name) => handleEditorPost(req, res, { api, kind: KIND, name })));
  app.post('/status-pages/:name/delete', named((req, res, name) => settings.remove(req, res, api, KIND, name)));
  app.get('/status-pages/:name/export', named((req, res, name) => settings.exportYAML(req, res, api, KIND, name)));
  app.post('/status-pages/:name/notes', named((req, res, name) => postNote(req, res, api, name)));
  app.post('/status-pages/:name/notes/:id/clear', named((req, res, name, next) => {
    if (!ID.test(req.params.id)) return next();
    return clearNote(req, res, api, name, req.params.id);
  }));
}

module.exports = { register };
