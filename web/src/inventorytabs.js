'use strict';

// The Inventory tab row at the top of the Servers page and of every
// /inventory/* page (views/partials/inventory-tabs.ejs). A feature adds its
// page by adding one entry to INVENTORY_TABS; its own route and view are
// separate files.
//
// A tab with a capability shows only when central advertises that
// capability, so this uptight-web can ship before the central that serves
// the page: an older central keeps the tab hidden. The web learns the
// capabilities from GET /api/v1/cluster (its `capabilities` array, a list of
// feature names such as "containers"), asked at most once a minute per
// uptight-web process and only for the Inventory pages. Each central node
// answers that route itself (it is never forwarded to the leader), and the
// capabilities are a property of the central binary, so whichever node
// answers is right for the pages it serves. A central without the field
// (older than the containers release) or one that answers 404 has no
// capabilities.

// INVENTORY_TABS are the tabs in display order. capability '' is always shown.
const INVENTORY_TABS = Object.freeze([
  { key: 'servers', href: '/servers', text: 'Servers', capability: '' },
  { key: 'disks', href: '/inventory/disks', text: 'Disks', capability: '' },
  { key: 'java', href: '/inventory/java', text: 'Java', capability: '' },
  { key: 'packages', href: '/inventory/packages', text: 'Packages', capability: '' },
  { key: 'containers', href: '/inventory/containers', text: 'Containers', capability: 'containers' },
].map(t => Object.freeze(t)));

// visibleTabs are the tabs to show: those without a capability, those whose
// capability is in caps (a Set of strings), and the current page's tab
// (current, a tab key) so a page never hides its own tab.
function visibleTabs(caps, current) {
  const has = caps instanceof Set ? caps : new Set();
  return INVENTORY_TABS.filter(t => !t.capability || has.has(t.capability) || t.key === current);
}

// isInventoryPage reports whether a GET of path renders the tab row.
function isInventoryPage(path) {
  return path === '/servers' || /^\/inventory\/[^/]+$/.test(path);
}

// CAP_RE is a capability name as uptight-web accepts it from central.
const CAP_RE = /^[a-z][a-z0-9-]{0,31}$/;
const MAX_CAPS = 64;

// parseCapabilities is the Set of well-formed names in a GET /api/v1/cluster
// answer; empty for anything else.
function parseCapabilities(data) {
  const list = data && typeof data === 'object' && Array.isArray(data.capabilities) ? data.capabilities : [];
  return new Set(list.filter(c => typeof c === 'string' && CAP_RE.test(c)).slice(0, MAX_CAPS));
}

// FRESH_MS is how long an answer is used; RETRY_MS is how long a failure
// waits before the next try (the last good answer is used meanwhile).
const FRESH_MS = 60000;
const RETRY_MS = 10000;

// createCapabilities returns get(actor), a promise of central's capabilities
// as a Set. It never rejects: on an API failure it logs once per outage and
// returns the last good answer, or an empty Set before the first one. One
// request is in flight at a time; concurrent callers share it.
function createCapabilities({ api, logger, now = Date.now }) {
  let caps = new Set();
  let until = 0;
  let inflight = null;
  let failing = false;

  async function refresh(actor) {
    try {
      const { data } = await api.request('GET', '/api/v1/cluster', { actor, expect: [200, 404] });
      caps = parseCapabilities(data);
      until = now() + FRESH_MS;
      failing = false;
    } catch (err) {
      if (!failing && logger) {
        logger.error('central capabilities unavailable', { status: err.status || 0, error: err.message });
      }
      failing = true;
      until = now() + RETRY_MS;
    }
    return caps;
  }

  return {
    get(actor) {
      if (now() < until) return Promise.resolve(caps);
      if (!inflight) inflight = refresh(actor).finally(() => { inflight = null; });
      return inflight;
    },
  };
}

// inventoryTabsMiddleware sets res.locals.inventoryCapabilities on the
// Inventory pages; the partial passes it to visibleTabs. Elsewhere it is
// unset and the partial shows only the tabs without a capability.
function inventoryTabsMiddleware(capabilities) {
  return async (req, res, next) => {
    if (req.method !== 'GET' || !isInventoryPage(req.path)) return next();
    res.locals.inventoryCapabilities = await capabilities.get(res.locals.actor);
    return next();
  };
}

module.exports = {
  INVENTORY_TABS, visibleTabs, isInventoryPage, parseCapabilities, createCapabilities, inventoryTabsMiddleware,
  FRESH_MS, RETRY_MS,
};
