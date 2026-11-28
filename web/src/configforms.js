'use strict';

// The YAML editor shared by every UI-editable config kind: create and edit
// forms, validate, test now (checks) and save.

const { ApiError, apiPath } = require('./api');
const { flashURL } = require('./flash');
const view = require('./view');

const UNAVAILABLE = 'Uptight API unavailable';
// SECRETS is the editor's error when central refused config.secrets.
const SECRETS = 'Only an admin can add a ${secret:} reference or send a secret to a new address or host. '
  + 'Remove the change, or ask an admin to save it.';

// rejection is the reason a 422 gives: its first problem, else its error,
// else a fixed message, so a rejection is never shown without one.
function rejection(data) {
  const d = data || {};
  if (Array.isArray(d.problems) && typeof d.problems[0] === 'string' && d.problems[0]) return d.problems[0];
  if (typeof d.error === 'string' && d.error) return d.error;
  return 'The change was rejected.';
}

function field(body, name) {
  const v = body && body[name];
  return typeof v === 'string' ? v : '';
}

function badRequest(message) {
  const err = new Error(message);
  err.status = 400;
  return err;
}

// errorAlert is the RAW text of the danger alert for an API error: the
// escaped message plus, when one applies, a link out of the form.
function errorAlert(error, link) {
  let html = view.esc(error);
  if (link) {
    html += `${link.before ? ` ${view.esc(link.before)}` : ''} <a href="${view.esc(link.href)}">${view.esc(link.text)}</a>`;
  }
  return html;
}

// renderEditor renders the config form for kind. mode is 'create' or 'edit';
// spec and version are what the textarea and hidden field hold.
function renderEditor(res, {
  kind, mode, name, spec, version, problems = [], warnings = [], error = '', status = 200, testResult = null,
  link = null, valid = false,
}) {
  const edit = mode === 'edit';
  const breadcrumbs = [{ title: kind.label, url: kind.listPath }];
  if (edit) breadcrumbs.push({ title: name, url: kind.detailPath(name) });
  res.status(status).render('config-form', {
    view,
    active: kind.active || (kind.slug === 'checks' ? 'checks' : 'settings'),
    title: edit ? `Edit ${name}` : `New ${kind.singular}`,
    kind,
    mode,
    name,
    spec: spec || '',
    version: version === undefined || version === null ? '' : String(version),
    problems: Array.isArray(problems) ? problems : [],
    warnings: Array.isArray(warnings) ? warnings : [],
    errorText: error ? errorAlert(error, link) : '',
    valid,
    testResult,
    testable: kind.slug === 'checks',
    cancelHref: edit ? kind.detailPath(name) : kind.listPath,
    headerOptions: () => ({ title: edit ? `Edit ${kind.singular}` : `New ${kind.singular}`, breadcrumbs }),
  });
}

// errorView maps an ApiError from validate, test or save to the form's
// status, error text and link out.
function errorView(err, kind, name, mode) {
  const data = err.data || {};
  if (err.needsPermission === 'config.secrets') return { status: 403, error: SECRETS, link: null };
  const error = err.status === 502 ? UNAVAILABLE : String(data.error || err.message);
  if (err.status === 409) {
    if (data.current_version !== undefined) {
      return { status: 409, error, link: { href: kind.editPath(name), text: 'Reload to see the latest version' } };
    }
    return mode === 'edit'
      ? { status: 409, error, link: { href: kind.detailPath(name), text: `View ${name}` } }
      : { status: 409, error, link: { href: kind.listPath, text: `Back to ${kind.label.toLowerCase()}` } };
  }
  if (err.status === 404) {
    return { status: 404, error, link: { before: 'This object no longer exists.', href: kind.listPath, text: `Back to ${kind.label.toLowerCase()}` } };
  }
  return { status: err.status, error, link: null };
}

// savedFlash is the flash after a save: saved_not_running when the API says
// the object was saved but will not run (an escalation, an on-call rotation
// or an alert rule with an escalation, without the licence for them), else
// saved.
function savedFlash(data) {
  return data && typeof data.not_running === 'string' && data.not_running !== '' ? 'saved_not_running' : 'saved';
}

// handleEditorPost runs the form's op (validate, test or save) for kind.
// name is the object being edited, or undefined on create. The posted spec
// and version are kept on every re-render.
async function handleEditorPost(req, res, { api, kind, name, version }) {
  const mode = name === undefined ? 'create' : 'edit';
  const op = field(req.body, 'op');
  const spec = field(req.body, 'spec');
  const posted = version === undefined ? field(req.body, 'version') : String(version);
  const actor = res.locals.actor;
  const base = { kind, mode, name, spec, version: posted };
  const replace = mode === 'edit' ? { replace: name } : {};

  try {
    if (op === 'validate') {
      const { data } = await api.request('POST', apiPath('config', kind.slug, 'validate'), {
        actor, json: { spec, ...replace },
      });
      return renderEditor(res, { ...base, warnings: data && data.warnings, valid: true });
    }
    if (op === 'test' && kind.slug === 'checks') {
      const { data } = await api.request('POST', apiPath('config', 'checks', 'test'), {
        actor, json: { spec, ...replace },
      });
      return renderEditor(res, { ...base, testResult: data });
    }
    if (op === 'save' && mode === 'create') {
      const { data } = await api.request('POST', apiPath('config', kind.slug), { actor, json: { spec }, expect: [201] });
      const saved = data && typeof data.name === 'string' ? data.name : '';
      return res.redirect(303, flashURL(kind.detailPath(saved), savedFlash(data), saved));
    }
    if (op === 'save') {
      const v = Number.parseInt(posted, 10);
      const { data } = await api.request('PUT', apiPath('config', kind.slug, name), {
        actor, json: { version: Number.isNaN(v) ? 0 : v, spec },
      });
      return res.redirect(303, flashURL(kind.detailPath(name), savedFlash(data), name));
    }
  } catch (err) {
    if (!(err instanceof ApiError)) throw err;
    // A refused permission is the needs-permission page, except
    // config.secrets: an editor keeps the draft and reads why (SECRETS).
    if (err.needsPermission && err.needsPermission !== 'config.secrets') throw err;
    if (err.status === 422) {
      const data = err.data || {};
      const problems = Array.isArray(data.problems) ? data.problems : [];
      return renderEditor(res, {
        ...base, status: 422, problems, warnings: data.warnings, error: problems.length ? '' : rejection(data),
      });
    }
    const { status, error, link } = errorView(err, kind, name, mode);
    return renderEditor(res, { ...base, status, error, link });
  }
  throw badRequest(`unknown op ${JSON.stringify(op)}`);
}

module.exports = { renderEditor, handleEditorPost, rejection };
