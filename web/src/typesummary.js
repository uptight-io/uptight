'use strict';

// The issue type summary above the By issue type tab: one row per check
// type from the dashboard's type_counts (every check, whatever the filters),
// with its Down / Critical, Warning and Unknown counts, the hosts affected
// and the total. Column headers set the sort; every non-zero count links to
// the checks behind it.

const view = require('./view');

// SORTS are the group sorts the summary's headers set, with the count each
// orders by (largest first). issues counts down, warning and unknown rows.
const SORTS = {
  issues: c => c.down + c.warning + c.unknown,
  critical: c => c.down,
  warning: c => c.warning,
  hosts: c => c.hosts,
};

// count is v as a non-negative integer, 0 for anything else.
function count(v) {
  return Number.isSafeInteger(v) && v > 0 ? v : 0;
}

// normalize keeps the type_counts items with a string type and reads their
// counts, dropping anything malformed.
function normalize(items) {
  return (Array.isArray(items) ? items : [])
    .filter(it => it && typeof it === 'object' && typeof it.type === 'string')
    .map(it => {
      const c = it.counts && typeof it.counts === 'object' ? it.counts : {};
      return {
        type: it.type,
        title: typeof it.title === 'string' && it.title !== '' ? it.title : it.type,
        down: count(c.down),
        warning: count(c.warning),
        unknown: count(c.unknown),
        total: count(c.total),
        hosts: count(it.hosts_affected),
      };
    });
}

// countHref links a count of type t to the All checks tab filtered to t and
// status (all statuses when status is undefined); '' for a zero count or an
// empty type, which the type filter cannot select.
function countHref(t, n, status) {
  if (n === 0 || t === '') return '';
  return `/?${view.qs({ tab: 'all', type: t, status })}`;
}

// typeSummary builds the summary for the type_counts items and the
// dashboard filters f (src/routes/dashboard.js). The rows with issues come
// first, ordered by f.sort when it is one of SORTS (else by issues), ties
// keeping central's order (most issues, then most down, then title); the
// rows without issues follow, dim, in central's order. Each header's href
// sets its sort on the By issue type tab and keeps the filters; active
// marks the one that orders the rows. Hrefs are raw: the template escapes.
function typeSummary(items, f) {
  const active = Object.hasOwn(SORTS, f.sort) ? f.sort : 'issues';
  const rows = normalize(items).map(r => ({ ...r, issues: SORTS.issues(r) }));
  const key = SORTS[active];
  const withIssues = rows.filter(r => r.issues > 0).sort((a, b) => key(b) - key(a)); // stable
  const without = rows.filter(r => r.issues === 0);
  const header = (text, sort, help) => ({
    text, sort, help, active: sort === active,
    href: sort ? `/?${view.qs({ tab: 'type', sort, type: f.type, status: f.status, tag: f.tag, q: f.q })}` : '',
  });
  return {
    columns: [
      header('Type', 'issues', 'Most issues first (down, warning and unknown)'),
      header('Down / Critical', 'critical', 'Most down or critical first'),
      header('Warning', 'warning', 'Most warnings first'),
      header('Unknown', '', ''),
      header('Hosts affected', 'hosts', 'Most hosts affected first'),
      header('Total', '', ''),
    ],
    rows: [...withIssues, ...without].map(r => ({
      type: r.type,
      title: r.title,
      dim: r.issues === 0,
      cells: [
        { n: r.down, href: countHref(r.type, r.down, 'down') },
        { n: r.warning, href: countHref(r.type, r.warning, 'warning') },
        { n: r.unknown, href: countHref(r.type, r.unknown, 'unknown') },
        // The servers with that type, problem servers first and open.
        { n: r.hosts, href: r.hosts > 0 && r.type !== '' ? `/?${view.qs({ tab: 'server', type: r.type })}` : '' },
        { n: r.total, href: countHref(r.type, r.total) },
      ],
    })),
  };
}

module.exports = { SORTS, typeSummary };
