'use strict';

// The "problems by type" chip strip on the Dashboard and the Incidents page:
// one chip per check type with a down or warning check, from central's
// by_type (GET /api/v1/dashboard or /api/v1/summary), such as
// "Disk 2 down · 1 warning". A chip with a down check is red, one with only
// warnings amber. Clicking a chip filters the page to its type; the active
// chip is highlighted and clicking it again, or "× all types", clears the
// filter. With no problems there is no strip.

// count is v as a non-negative integer, 0 for anything else.
function count(v) {
  return Number.isSafeInteger(v) && v > 0 ? v : 0;
}

// normalize keeps the by_type items with a non-empty string type and a
// problem, reading their counts and dropping anything malformed. Central's
// order (most down, then most warning, then title) is kept.
function normalize(items) {
  return (Array.isArray(items) ? items : [])
    .filter(it => it && typeof it === 'object' && typeof it.type === 'string' && it.type !== '')
    .map(it => ({
      type: it.type,
      title: typeof it.title === 'string' && it.title !== '' ? it.title : it.type,
      down: count(it.down),
      warning: count(it.warning),
    }))
    .filter(it => it.down + it.warning > 0);
}

// chipText is a chip's plain text, such as "Disk 2 down · 1 warning",
// "CPU 1 down" or "Memory 3 warnings".
function chipText(c) {
  const parts = [];
  if (c.down) parts.push(`${c.down} down`);
  if (c.warning) parts.push(`${c.warning} ${c.warning === 1 ? 'warning' : 'warnings'}`);
  return `${c.title} ${parts.join(' · ')}`;
}

// typeChips builds the strip for the by_type items, the page's active type
// filter (a string, '' or undefined) and hrefFor(type), the page's URL
// filtered to type (undefined: no type filter). It is null when no type has
// a problem. Each chip's href filters to its type, or for the active chip
// clears the filter; clearHref is the "× all types" link, '' without a type
// filter. Hrefs and text are raw: the template escapes them.
function typeChips(items, active, hrefFor) {
  const list = normalize(items);
  if (list.length === 0) return null;
  const current = typeof active === 'string' ? active : '';
  return {
    chips: list.map(c => ({
      type: c.type,
      title: c.title,
      text: chipText(c),
      level: c.down > 0 ? 'danger' : 'warning',
      active: c.type === current,
      href: c.type === current ? hrefFor(undefined) : hrefFor(c.type),
    })),
    clearHref: current ? hrefFor(undefined) : '',
  };
}

module.exports = { typeChips, chipText };
