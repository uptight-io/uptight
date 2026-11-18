// DOM helpers for swapped regions and side-panel triggers. They use only the
// DOM API so they can be unit-tested with plain fake objects.

const FILL_PREFIX = 'data-fill-';
const FILL_LABEL = 'data-fill-label';

// collapseOpen reports whether a [data-collapse] toggle is open: the state
// the user left it in, else the server's data-default.
export function collapseOpen(el, state) {
  const key = el.getAttribute('data-collapse');
  if (state.has(key)) return state.get(key);
  return el.getAttribute('data-default') === 'show';
}

// toggleCollapse records a click on a [data-collapse] toggle.
export function toggleCollapse(state, el) {
  state.set(el.getAttribute('data-collapse'), !collapseOpen(el, state));
}

// initRegion writes the remembered state into data-default before a region
// is inserted, so its toggles come up in the state the user left them in. Toggles never clicked keep the server's
// value.
export function initRegion(root, state) {
  for (const el of root.querySelectorAll('[data-collapse]')) {
    const key = el.getAttribute('data-collapse');
    if (state.has(key)) el.setAttribute('data-default', state.get(key) ? 'show' : 'hide');
  }
}

// fillFromTrigger copies a trigger's data-fill-<field> attributes into the
// [name="<field>"] controls of root, and data-fill-label into the text of
// root's [data-fill-label] element. It sets values and text only, never
// markup. Fields root lacks are skipped.
export function fillFromTrigger(trigger, root) {
  for (const attr of trigger.getAttributeNames()) {
    if (!attr.startsWith(FILL_PREFIX) || attr === FILL_LABEL) continue;
    const field = attr.slice(FILL_PREFIX.length);
    if (!/^[a-z0-9_-]+$/.test(field)) continue;
    const input = root.querySelector(`[name="${field}"]`);
    if (input) input.value = trigger.getAttribute(attr);
  }
  const label = trigger.getAttribute(FILL_LABEL);
  if (label !== null) {
    const target = root.querySelector('[data-fill-label]');
    if (target) target.textContent = label;
  }
  syncKindFields(root);
}

// syncKindFields shows root's [data-only-kind="<kind>"] parts only while
// root's [name="kind"] control holds that kind (the mute panel's tag
// selector is for tag mutes only).
export function syncKindFields(root) {
  const input = root.querySelector('[name="kind"]');
  const kind = input ? input.value : '';
  for (const el of root.querySelectorAll('[data-only-kind]')) {
    el.hidden = el.getAttribute('data-only-kind') !== kind;
  }
}

// refreshToken copies a fresh CSRF token (from a polled region) into the
// page's csrf-token meta tag and every _csrf input, so forms and requests
// outside the polled region do not expire on a page left open.
export function refreshToken(doc, token) {
  if (!token) return;
  const meta = doc.querySelector('meta[name="csrf-token"]');
  if (meta) meta.setAttribute('content', token);
  for (const input of doc.querySelectorAll('input[name="_csrf"]')) input.value = token;
}

// shouldPoll is true only when nothing the user is doing would be lost by
// swapping #live.
export function shouldPoll({ hidden, panelOpen, focusedInLive, dirty }) {
  return !hidden && !panelOpen && !focusedInLive && !dirty;
}

// runNowNext decides the Run now poller's next step: 'stop' once the queued
// element is gone or the give-up time has passed, 'timeout' once at the
// deadline (show the timeout text), then 'slow' polls, else 'poll'.
export function runNowNext({ connected, now, deadline, giveUp, timedOut }) {
  if (!connected || now >= giveUp) return 'stop';
  if (now >= deadline) return timedOut ? 'slow' : 'timeout';
  return 'poll';
}
