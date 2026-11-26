'use strict';

// Check type modules: what uptight-web knows about a check type that a
// feature adds (such as container), kept in one file per type,
// src/kinds/<type>.js, and loaded from that directory when the app starts,
// so a feature never edits the shared pages' type lists.
//
// (src/kinds.js is a different thing: the config kinds edited from the
// Settings pages.)
//
// A module exports one object:
//   type            the check type, which is also its discovery kind, such
//                   as 'container'; lower-case words joined by '-'
//   label           its display name, such as 'Container'
//   text            optional: what one check of the type looks at, for "How
//                   this check works", such as 'a container'
//   runNow          optional: true when the agent can run it on demand (the
//                   check page's Run now)
//   upShowsMessage  optional: true when an up result shows the check's
//                   message (such as "running 3/3 · healthy") instead of
//                   "All steps passed"
// A module that breaks this contract, or a second module for one type,
// stops the app at startup.

const fs = require('node:fs');
const path = require('node:path');

const TYPE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const FIELDS = new Set(['type', 'label', 'text', 'runNow', 'upShowsMessage']);

// checkKind validates one module's export; file names it in errors.
function checkKind(k, file) {
  if (!k || typeof k !== 'object') throw new Error(`${file}: a check kind module exports an object`);
  for (const f of Object.keys(k)) {
    if (!FIELDS.has(f)) throw new Error(`${file}: unknown field ${f}`);
  }
  if (typeof k.type !== 'string' || !TYPE.test(k.type)) throw new Error(`${file}: type must be lower-case words joined by '-'`);
  if (typeof k.label !== 'string' || k.label === '') throw new Error(`${file}: label must be a non-empty string`);
  if (k.text !== undefined && (typeof k.text !== 'string' || k.text === '')) throw new Error(`${file}: text must be a non-empty string`);
  for (const f of ['runNow', 'upShowsMessage']) {
    if (k[f] !== undefined && typeof k[f] !== 'boolean') throw new Error(`${file}: ${f} must be true or false`);
  }
  return Object.freeze({ ...k });
}

// loadKinds loads every .js file of dir, in name order, into kinds (a new
// Map by default) keyed by type, and returns it. A missing dir has none.
function loadKinds(dir, kinds = new Map()) {
  let files = [];
  try {
    files = fs.readdirSync(dir).filter(f => f.endsWith('.js')).sort();
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  for (const f of files) {
    const file = path.join(dir, f);
    const k = checkKind(require(file), file);
    if (kinds.has(k.type)) throw new Error(`${file}: a second module for type ${k.type}`);
    kinds.set(k.type, k);
  }
  return kinds;
}

const KINDS = loadKinds(path.join(__dirname, 'kinds'));

// kind is the module of type, or undefined.
function kind(type) {
  return typeof type === 'string' ? KINDS.get(type) : undefined;
}

module.exports = {
  loadKinds,
  // registry is the loaded modules by type; tests load more into it.
  registry: KINDS,
  kind,
  types: () => [...KINDS.keys()],
  // typeLabel is type's display name: its label, else type itself.
  typeLabel: type => (kind(type) ? kind(type).label : String(type ?? '')),
  // typeText is type's text, or '' when it has none.
  typeText: type => (kind(type) && kind(type).text) || '',
  runNow: type => !!(kind(type) && kind(type).runNow),
  upShowsMessage: type => !!(kind(type) && kind(type).upShowsMessage),
};
