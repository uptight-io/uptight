'use strict';

// FLASH is the fixed set of messages an action can redirect with. The text
// never comes from the URL; only the subject does, and it is escaped.
const FLASH = Object.freeze({
  acked: ['success', 'Incident acknowledged'],
  muted: ['success', 'Mute created'],
  unmuted: ['success', 'Mute ended'],
  approved: ['success', 'Approved'],
  ignored: ['success', 'Ignored'],
  unignored: ['success', 'Ignore removed'],
  stopped: ['success', 'Stopped monitoring'],
  rewatched: ['success', 'Watching again'],
  rule_created: ['success', 'Rule created'],
  saved: ['success', 'Saved'],
  saved_not_running: ['warning', 'Saved, but not running: escalation and on-call need an Uptight Team licence (alert rules still notify their own channels)'],
  deleted: ['success', 'Deleted'],
  retired: ['success', 'Agent retired'],
  revoked: ['success', 'Agent revoked'],
  key_reset: ['success', 'Agent key reset'],
  upgrade_requested: ['success', 'Upgrade requested'],
  dismissed: ['success', 'Notice dismissed'],
  reloaded: ['success', 'Configuration reloaded'],
  reload_rejected: ['danger', 'Configuration revision rejected'],
  demo_readonly: ['info', 'This is a read-only demo: changes are turned off. Install Uptight to try them'],
  test_sent: ['success', 'Test notification sent'],
  note_posted: ['success', 'Incident note posted'],
  note_cleared: ['success', 'Incident note cleared'],
  override_added: ['success', 'Override added'],
  override_deleted: ['success', 'Override deleted'],
  window_started: ['success', 'Maintenance window started'],
  window_started_empty: ['warning', 'Maintenance window started, but its targets cover no live check right now'],
  window_ended: ['success', 'Maintenance window ended'],
  git_managed: ['warning', 'Managed in git; change it in the config repository'],
  accepted: ['success', 'Accepted'],
  unaccepted: ['success', 'Acceptance removed'],
  feeds_refreshing: ['success', 'Refreshing feeds. New matches appear within a few minutes.'],
  feeds_busy: ['warning', 'Feeds are already refreshing.'],
  feeds_recent: ['warning', 'Feeds were refreshed less than 5 minutes ago.'],
  feeds_none: ['warning', 'No feeds to refresh.'],
  remediation_queued: ['success', 'Fix queued; each server applies it on its next push'],
  remediation_none: ['warning', 'Nothing queued'],
  remediation_canceled: ['success', 'Fix canceled'],
  needs_licence: ['warning', 'Not available in this edition'],
  error: ['danger', 'Action failed'],
});

const SUBJECT_MAX = 200;

function capSubject(s) {
  return Array.from(String(s)).slice(0, SUBJECT_MAX).join('');
}

// flashURL appends flash=<code>[&subject=<text>] to path.
function flashURL(path, code, subject) {
  let url = `${path}${path.includes('?') ? '&' : '?'}flash=${encodeURIComponent(code)}`;
  if (subject !== undefined && subject !== null && subject !== '') {
    url += `&subject=${encodeURIComponent(capSubject(subject))}`;
  }
  return url;
}

// readFlash turns ?flash=<code>&subject=<text> into { level, text }, or null
// for an unknown code.
function readFlash(query) {
  const code = query && query.flash;
  if (typeof code !== 'string' || !Object.prototype.hasOwnProperty.call(FLASH, code)) return null;
  const [level, text] = FLASH[code];
  const subject = typeof query.subject === 'string' ? capSubject(query.subject) : '';
  return { level, text: subject ? `${text}: ${subject}` : text };
}

// safeReturn allows only same-site absolute paths: "/" not followed by "/"
// or "\" (browsers treat "\" as "/"), and no control characters.
function safeReturn(p) {
  if (typeof p === 'string' && /^\/(?![/\\])/.test(p) && !/[\u0000-\u001f\u007f]/.test(p)) return p;
  return '/';
}

module.exports = { FLASH, flashURL, readFlash, safeReturn };
