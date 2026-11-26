'use strict';

// Partial hooks: places in a page where a feature drops in a partial of its
// own instead of editing the page.
//
// - The check page (views/check.ejs) includes partials/check-detail-<type>.ejs
//   in its Latest tab, after the result line, when that file exists for the
//   check's type (such as check-detail-container.ejs). It sees the page's
//   locals: c (the check), d (GET /api/v1/checks/{name}), latest (the newest
//   result or null), view and now.
// - The server page (views/server.ejs) includes every
//   partials/server-<section>.ejs, in name order, after its Checks table. It
//   sees the page's locals: s (GET /api/v1/servers/{id}), agent, checks, view
//   and now. A section renders nothing when s has nothing for it, such as a
//   server without containers or an older central.
//
// The partials are listed once, when the app starts, so a missing partial
// renders nothing and a check type from central is only ever used to pick
// one of the files that exist, never to build a path.

const fs = require('node:fs');
const path = require('node:path');

// NAME is a partial name a hook may include: lower-case words joined by '-'.
const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

// listPartials is the set of partial names (file name without .ejs) in the
// partials directory of each views directory; a missing directory has none.
function listPartials(viewDirs) {
  const names = new Set();
  for (const dir of [].concat(viewDirs)) {
    let files = [];
    try {
      files = fs.readdirSync(path.join(dir, 'partials'));
    } catch {
      continue;
    }
    for (const f of files) {
      if (f.endsWith('.ejs') && NAME.test(f.slice(0, -4))) names.add(f.slice(0, -4));
    }
  }
  return names;
}

// createViewHooks returns the hooks for the partials found under viewDirs
// (a directory or a list, as Express's 'views' setting).
function createViewHooks(viewDirs) {
  const names = listPartials(viewDirs);
  const serverSections = Object.freeze([...names].filter(n => n.startsWith('server-')).sort().map(n => `partials/${n}`));
  return Object.freeze({
    // checkDetail is the include path of the check-detail partial for type,
    // or '' when there is none.
    checkDetail(type) {
      const n = `check-detail-${type}`;
      return typeof type === 'string' && names.has(n) ? `partials/${n}` : '';
    },
    // serverSections are the include paths of the server page sections.
    serverSections,
  });
}

module.exports = { createViewHooks, listPartials };
