'use strict';

// Server-side HTML for the pieces every view shares: alerts, tables with
// paging, and page headers. Each function returns an HTML string. Text is
// escaped unless the caller marks it safe.

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&#34;')
    .replace(/'/g, '&#39;');
}

function attrs(map) {
  return Object.entries(map)
    .filter(([, v]) => v !== undefined && v !== null && v !== false)
    .map(([k, v]) => ` ${k}="${esc(v)}"`)
    .join('');
}

const ALERT_ICONS = { info: 'info', success: 'circle-check', warning: 'circle-warning', danger: 'circle-warning', pending: 'clock' };

// alert renders a notice: { level: info|success|warning|danger|pending, text, title,
// textSafe (text and title are HTML), dismissable, id, hidden }.
function alert({ level = 'info', text, title, textSafe = false, dismissable = false, id, hidden = false } = {}) {
  if (!ALERT_ICONS[level]) throw new Error(`alert: unknown level ${level}`);
  if (!text) throw new Error('alert: text is required');
  const show = v => (textSafe ? String(v) : esc(v));
  const classes = ['alert', level, ...(hidden ? ['hide'] : [])].join(' ');
  return `<div${attrs({ id, class: classes, role: level === 'danger' ? 'alert' : 'status' })}>`
    + (dismissable ? '<button type="button" class="button close" data-close aria-label="Dismiss"><i class="icon icon-close" aria-hidden="true"></i></button>' : '')
    + `<i class="icon icon-${ALERT_ICONS[level]}" aria-hidden="true"></i>`
    + '<span class="alert-content">'
    + (title !== undefined ? `<strong class="alert-title">${show(title)}</strong><br>` : '')
    + show(text)
    + '</span></div>';
}

// pageLink is link with its page parameter set to page; hidden is every
// other query parameter, for the page-number form.
function pageParts(link) {
  const [path, query = ''] = String(link || '').split('?');
  const params = new URLSearchParams(query);
  const page = Math.max(1, Number.parseInt(params.get('page') || '1', 10) || 1);
  params.delete('page');
  const rest = params.toString();
  return { page, params, base: `${path}?${rest ? `${rest}&` : ''}` };
}

// pagination renders "Page [n] of N" with previous and next links.
function pagination({ total, perPage = 25, link }) {
  const { page, params, base } = pageParts(link);
  const pages = Math.max(1, Math.ceil(total / perPage));
  const hidden = [...params.entries()]
    .map(([name, value]) => `<input type="hidden" name="${esc(name)}" value="${esc(value)}">`)
    .join('');
  const step = (to, label, text) => (to >= 1 && to <= pages
    ? `<a href="${esc(`${base}page=${to}`)}" data-tooltip="${label}" class="button" aria-label="${label}">${text}</a>`
    : `<span class="button disabled" aria-disabled="true" aria-label="${label}">${text}</span>`);
  return '<div class="pagination">'
    + `<form method="get" class="pagination-form">${hidden}`
    + `<label>Page <input type="number" name="page" value="${page}" min="1" max="${pages}" required></label> <span>of ${pages} </span></form>`
    + `<div class="button-group">${step(page - 1, 'Previous Page', '«')}${step(page + 1, 'Next Page', '»')}</div>`
    + '</div>';
}

function rowObject(headers, row) {
  const obj = { __ID__: row[0] };
  headers.forEach((h, i) => {
    obj[h.title] = row[i + 1];
  });
  return obj;
}

function tableRow(headers, row, rows) {
  const obj = rowObject(headers, row);
  const cls = rows && rows.modifiers && rows.modifiers.classes ? rows.modifiers.classes(obj) : '';
  const cells = headers.map((h, i) => {
    const cell = row[i + 1];
    const m = h.modifiers || {};
    const classes = [h.nowrap === false ? '' : 'nowrap', m.cellClasses ? m.cellClasses(cell, obj) : ''].filter(Boolean);
    const extra = m.cellAttributes ? m.cellAttributes(cell, obj) : {};
    const value = m.cellValue ? m.cellValue(cell, obj) : cell;
    return `<td${attrs({ ...extra, class: classes.join(' ') || undefined })}>${m.cellValueSafe ? String(value ?? '') : esc(value)}</td>`;
  });
  return `<tr data-id="${esc(row[0])}"${cls ? ` class="${esc(cls)}"` : ''}>${cells.join('')}</tr>`;
}

// table renders { headers, data, rows, settings }.
//   headers: [{ title, nowrap (default true), modifiers: { cellValueSafe,
//     cellValue(cell, row), cellClasses(cell, row), cellAttributes(cell, row) } }]
//   data: rows, each [id, ...cells]; with rows.grouped, a list of row lists,
//     one <tbody> each
//   rows: { grouped, modifiers: { classes(row) } }
//   settings: { currentUrl, emptyMessage, results: { total, perPage, text } }
// The row object given to modifiers maps each header title to its cell and
// __ID__ to the row id.
function table({ headers, data, rows, settings = {} } = {}) {
  if (!Array.isArray(headers) || !headers.length) throw new Error('table: headers are required');
  const groups = !data || !data.length ? [] : (rows && rows.grouped ? data : [data]);
  const results = settings.results;
  const bar = results && (results.text || results.total)
    ? '<div class="frame-section table-bar">'
      + `<span>${esc(results.text || '')}</span>`
      + (results.total ? pagination({ total: results.total, perPage: results.perPage, link: settings.currentUrl }) : '')
      + '</div>'
    : '';
  const head = headers
    .map(h => `<th scope="col" data-title="${esc(h.title)}"${h.nowrap === false ? '' : ' class="nowrap"'}>${esc(h.title)}</th>`)
    .join('');
  const body = groups.length
    ? groups.map(g => `<tbody${rows && rows.grouped ? ' class="row-group"' : ''}>${g.map(r => tableRow(headers, r, rows)).join('\n')}</tbody>`).join('\n')
    : `<tbody><tr class="empty-row"><td colspan="${headers.length}">${esc(settings.emptyMessage || 'No data available')}</td></tr></tbody>`;
  return '<div class="frame">'
    + bar
    + `<div class="frame-section no-padding scroll-x"><table class="table"><thead><tr>${head}</tr></thead>\n${body}</table></div>`
    + (results && results.total ? bar : '')
    + '</div>';
}

// pageHeader renders { title, breadcrumbs: [{ title, url }], description }.
function pageHeader({ title, breadcrumbs, description } = {}) {
  if (!title) throw new Error('pageHeader: title is required');
  return '<div class="margin-bottom">'
    + (breadcrumbs && breadcrumbs.length
      ? `<div class="breadcrumb">${breadcrumbs.map(b => `<a href="${esc(b.url)}">${esc(b.title)}</a>`).join('')}<span>${esc(title)}</span></div>`
      : '')
    + `<h1 class="no-margin word-break">${esc(title)}</h1>`
    + (description ? `<p class="no-margin word-break">${esc(description)}</p>` : '')
    + '</div>';
}

module.exports = { alert, table, pageHeader, pagination };
