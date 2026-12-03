'use strict';

// A disk's fill-time forecast, as central sends it (forecast.Disk: the
// `forecast` of a GET /api/v1/inventory/disks row, the `disk_forecast` of
// GET /api/v1/checks/{name}). Central does the maths and the rounding
// ("about 3 days"); this only checks the fields and words them. Every
// helper that returns markup escapes what it prints.

const view = require('./view');

const STATES = ['filling', 'not_filling', 'unknown'];

// REASONS say why there is no estimate, or why a disk is not filling.
const REASONS = {
  too_little_history: 'Not enough usage history yet: a forecast needs a day of it.',
  recent_drop: 'Usage dropped sharply less than a day ago (a cleanup?): a forecast needs a day of history since.',
  no_recent_data: 'No usage reported in the last 3 hours.',
  irregular: 'Usage over the last week follows no clear trend.',
  flat: 'Usage has been flat over the last week.',
  shrinking: 'Usage has been going down over the last week.',
  slow: 'Usage grows too slowly to reach critical within 90 days.',
};

function str(v) {
  return typeof v === 'string' ? v : '';
}

function hoursOf(v) {
  return Number.isSafeInteger(v) && v >= 0 ? v : null;
}

// trendOf is one series (space or inodes) with its fields checked; null
// for anything else.
function trendOf(t) {
  if (!t || typeof t !== 'object' || !STATES.includes(t.state)) return null;
  return {
    state: t.state,
    reason: str(t.reason),
    method: str(t.method),
    rate: Number.isFinite(t.rate_pct_per_day) ? t.rate_pct_per_day : 0,
    nowPct: Number.isInteger(t.now_pct) ? t.now_pct : null,
    criticalPct: Number.isInteger(t.critical_pct) ? t.critical_pct : null,
    criticalInHours: hoursOf(t.critical_in_hours),
    fullInHours: hoursOf(t.full_in_hours),
    criticalIn: str(t.critical_in),
    fullIn: str(t.full_in),
  };
}

// forecastOf is a forecast with its fields checked; null when central sent
// none (an older central, or none computed yet) or a bad one.
function forecastOf(f) {
  if (!f || typeof f !== 'object' || !STATES.includes(f.state)) return null;
  const space = trendOf(f.space);
  if (!space) return null;
  return {
    state: f.state,
    reason: str(f.reason),
    resource: f.resource === 'inodes' ? 'inodes' : 'space',
    summary: str(f.summary),
    criticalInHours: hoursOf(f.critical_in_hours),
    space,
    inodes: trendOf(f.inodes),
  };
}

// rateText is a trend's rate as "+2.1 points a day".
function rateText(t) {
  const r = Math.round(t.rate * 10) / 10;
  return `${r > 0 ? '+' : ''}${r} ${Math.abs(r) === 1 ? 'point' : 'points'} a day`;
}

// detailText is one series in a sentence: "Space: critical (95%) in about
// 2 days, full in about 3 days, +2.1 points a day over the last 7 days."
function detailText(label, t) {
  if (t.state === 'unknown') return `${label}: no estimate. ${REASONS[t.reason] || ''}`.trim();
  const over = t.method === 'daily_peaks' ? 'in its daily highs (it is cleaned up regularly)' : 'over the last week';
  if (t.state === 'not_filling') {
    if (t.reason === 'slow') return `${label}: growing ${rateText(t)} ${over}, more than 90 days from critical.`;
    if (t.reason === 'shrinking') return `${label}: not filling (${rateText(t)} ${over}).`;
    return `${label}: not filling (flat ${over}).`;
  }
  const parts = [];
  if (t.criticalInHours === 0) parts.push(`past critical (${t.criticalPct}%) already`);
  else if (t.criticalIn) parts.push(`critical (${t.criticalPct}%) in ${t.criticalIn}`);
  if (t.fullInHours === 0) parts.push('full');
  else if (t.fullIn) parts.push(`full in ${t.fullIn}`);
  return `${label}: ${parts.join(', ')} (${rateText(t)} ${over}).`;
}

// titleText is the whole forecast as plain text for a title attribute.
function titleText(f) {
  const lines = [detailText('Space', f.space)];
  if (f.inodes) lines.push(detailText('Inodes', f.inodes));
  lines.push('An estimate from the trend of the hourly peaks, not a promise.');
  return lines.join('\n');
}

// soon reports whether a filling forecast reaches critical within a week.
function soon(f) {
  return f.state === 'filling' && f.criticalInHours !== null && f.criticalInHours <= 7 * 24;
}

// forecastCell is the Disks table's Forecast cell.
function forecastCell(raw) {
  const f = forecastOf(raw);
  if (!f) return '<span class="help-text" title="No forecast yet: central makes one within a minute of starting">–</span>';
  const title = view.esc(titleText(f));
  if (f.state === 'unknown') return `<span class="help-text" title="${title}">–</span>`;
  if (f.state === 'not_filling') return `<span class="help-text nowrap" title="${title}">${view.esc(f.summary || 'not filling')}</span>`;
  const cls = soon(f) ? 'uptight-forecast soon' : 'uptight-forecast';
  const t = f.resource === 'inodes' ? f.inodes : f.space;
  const sub = t && t.criticalInHours > 0 && t.criticalIn && t.fullInHours !== null
    ? `<div class="help-text">critical in ${view.esc(t.criticalIn)}</div>` : '';
  return `<span class="${cls}" title="${title}">${view.esc(f.summary)}</span>${sub}`;
}

// checkLines are the check page's forecast lines, one per series, as
// plain text; [] without a forecast.
function checkLines(raw) {
  const f = forecastOf(raw);
  if (!f) return [];
  const lines = [detailText('Space', f.space)];
  if (f.inodes) lines.push(detailText('Inodes', f.inodes));
  return lines;
}

// rowSuffix is the dashboard Detail's addition for a check row's
// disk_forecast ("full in about 3 days"), '' without one.
function rowSuffix(text) {
  return typeof text === 'string' && text !== '' ? ` · ${text}` : '';
}

module.exports = { forecastOf, forecastCell, checkLines, titleText, rowSuffix, soon, REASONS };
