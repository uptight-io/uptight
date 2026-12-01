// uptight-web browser entry: page behaviours (ui.mjs), the polled region,
// Run now, copy buttons and confirm dialogs. No inline script and no eval,
// as the CSP requires.
import { initUI, initCollapses, openModal, closeOverlays } from './ui.mjs';
import { initRegion, toggleCollapse, fillFromTrigger, shouldPoll, refreshToken, runNowNext } from './region.mjs';
import {
  supported as passkeysSupported, decodeRequestOptions, decodeCreationOptions, encodeCredential, readReply, ceremonyError, MESSAGES,
} from './passkey.mjs';
import { initThemeToggle } from './theme.mjs';

// Collapse state the user chose, by data-collapse key; it survives swaps.
const collapseState = new Map();
let dirty = false;
let polling = false;

// Record a toggle's click before initUI's handler changes it.
document.addEventListener('click', event => {
  const el = closestIn(event, '[data-collapse]');
  if (el) toggleCollapse(collapseState, el);
}, true);

initUI();
initThemeToggle(document);

function closestIn(event, selector) {
  return event.target instanceof Element ? event.target.closest(selector) : null;
}

function csrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') : '';
}

// swap replaces target's children with the response HTML. When the response
// holds an element with target's id (a polled #live), its children are used.
function swap(target, html) {
  const tpl = document.createElement('template');
  tpl.innerHTML = html;
  initRegion(tpl.content, collapseState);
  const fresh = target.id ? tpl.content.getElementById(target.id) : null;
  if (fresh) {
    target.replaceChildren(...fresh.childNodes);
    refreshToken(document, fresh.getAttribute('data-csrf'));
  } else {
    target.replaceChildren(tpl.content);
  }
  initCollapses(target);
}

// Fill a side panel or modal from its trigger. Capture phase, so this runs
// before the panel opens; a second trigger for an open panel still refills
// it.
document.addEventListener('click', event => {
  const trigger = closestIn(event, '[data-open-panel],[data-open]');
  if (!trigger) return;
  const id = trigger.getAttribute('data-open-panel') || trigger.getAttribute('data-open');
  const root = id ? document.getElementById(id) : null;
  if (root) fillFromTrigger(trigger, root);
}, true);

// Polling of the [data-poll] region (#live).
document.addEventListener('change', event => {
  if (closestIn(event, '#live')) dirty = true;
});

function pollState() {
  const active = document.activeElement;
  return {
    hidden: document.hidden,
    panelOpen: document.querySelector('.side-panel:not(.hide), .modal.frame:not(.hide)') !== null,
    focusedInLive: !!active && /^(INPUT|SELECT|TEXTAREA)$/.test(active.tagName) && !!active.closest('#live'),
    dirty,
  };
}

async function poll() {
  const live = document.querySelector('[data-poll]');
  if (!live || polling || !shouldPoll(pollState())) return;
  polling = true;
  try {
    const url = new URL(window.location.href);
    url.searchParams.set('partial', '1');
    const res = await fetch(url, { headers: { Accept: 'text/html' }, credentials: 'same-origin' });
    if (signedOut(res)) return;
    if (!res.ok || res.redirected) return;
    const html = await res.text();
    // The user may have started editing while the request was in flight.
    if (!shouldPoll(pollState())) return;
    swap(live, html);
    dirty = false;
  } catch {
    // Try again on the next tick.
  } finally {
    polling = false;
  }
}

// signedOut reloads the page when a background request finds the session
// gone (native sign-in answers a polled fragment with 401 "Sign in again."),
// so the user lands on the login page instead of a page that stopped
// updating. It reports whether it did.
function signedOut(res) {
  if (res.status !== 401) return false;
  window.location.reload();
  return true;
}

const pollEl = document.querySelector('[data-poll]');
if (pollEl) {
  const ms = Number(pollEl.getAttribute('data-poll')) || 5000;
  setInterval(poll, ms);
}

// Run now polling. A queued partial ([data-run-now-poll]) is polled every
// RUN_NOW_EVERY ms until a fragment without [data-run-now-waiting] arrives.
// At data-run-now-timeout-ms it shows its template[data-run-now-timeout]
// and goes on every RUN_NOW_SLOW_EVERY ms until data-run-now-give-up-ms.
const RUN_NOW_EVERY = 2000;
const RUN_NOW_SLOW_EVERY = 10000;
const FULL_PAGE = /<html[\s>]/i;

// watchRunNow starts polling when target now holds a queued Run now, and
// reports whether it did. The poller then owns btn: it stays disabled until
// a result is swapped in, the deadline passes, or the poller stops.
function watchRunNow(target, btn) {
  const el = target.querySelector('[data-run-now-poll]');
  if (!el) return false;
  const url = el.getAttribute('data-run-now-poll');
  const start = Date.now();
  const deadline = start + (Number(el.getAttribute('data-run-now-timeout-ms')) || 0);
  const giveUp = start + (Number(el.getAttribute('data-run-now-give-up-ms')) || 0);
  const timeoutTpl = el.querySelector('template[data-run-now-timeout]');
  let timedOut = false;
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    btn.disabled = false;
    btn.removeAttribute('aria-busy');
  };
  btn.disabled = true;
  btn.setAttribute('aria-busy', 'true');

  const later = () => setTimeout(tick, timedOut ? RUN_NOW_SLOW_EVERY : RUN_NOW_EVERY);
  async function tick() {
    const next = runNowNext({ connected: el.isConnected, now: Date.now(), deadline, giveUp, timedOut });
    if (next === 'stop') {
      release();
      return;
    }
    if (next === 'timeout') {
      // el keeps data-run-now-poll; only its text changes.
      el.replaceChildren(...(timeoutTpl ? [timeoutTpl.content.cloneNode(true)] : []));
      timedOut = true;
      release();
    }
    try {
      const res = await fetch(url, { headers: { Accept: 'text/html' }, credentials: 'same-origin' });
      if (signedOut(res)) return;
      const html = await res.text();
      // A full page (an SSO sign-in, an error page) never ends the poll.
      if (!res.redirected && !FULL_PAGE.test(html)) {
        const parsed = document.createElement('template');
        parsed.innerHTML = html;
        if (!parsed.content.querySelector('[data-run-now-waiting]')) {
          if (el.isConnected) swap(target, html);
          release();
          return;
        }
      }
    } catch {
      // Try again on the next tick.
    }
    later();
  }
  later();
  return true;
}

// [data-fetch-partial="<url>"] buttons POST to <url> and put the response
// into the element whose id is data-target.
document.addEventListener('click', async event => {
  const btn = closestIn(event, '[data-fetch-partial]');
  if (!btn) return;
  event.preventDefault();
  const target = document.getElementById(btn.getAttribute('data-target'));
  if (!target || btn.disabled) return;
  btn.disabled = true;
  let watching = false;
  try {
    const res = await fetch(btn.getAttribute('data-fetch-partial'), {
      method: 'POST',
      headers: { 'X-CSRF-Token': csrfToken(), Accept: 'text/html' },
      credentials: 'same-origin',
    });
    const html = await res.text();
    if (res.ok || !/<html[\s>]/i.test(html)) {
      swap(target, html);
      watching = watchRunNow(target, btn);
    } else {
      target.textContent = `Request failed (${res.status}). Reload the page and try again.`;
    }
  } catch {
    target.textContent = 'Request failed. Check the connection and try again.';
  } finally {
    // A Run now poller re-enables the button itself.
    if (!watching) btn.disabled = false;
  }
});

// A [data-open-panel][data-auto-open] trigger opens its side panel on load:
// the server rendered an answer inside the panel (a rule draft's preview).
const autoOpen = document.querySelector('[data-open-panel][data-auto-open]');
if (autoOpen) autoOpen.click();

// [data-copy-from="<id>"] buttons copy that field's text to the clipboard.
document.addEventListener('click', async event => {
  const btn = closestIn(event, '[data-copy-from]');
  if (!btn) return;
  const field = document.getElementById(btn.getAttribute('data-copy-from'));
  if (!field) return;
  try {
    await navigator.clipboard.writeText(field.value);
    btn.textContent = 'Copied';
  } catch {
    // No clipboard access (plain http, an old browser): select it instead.
    field.focus();
    field.select();
  }
});

// form[data-confirm="<question>"] asks before submitting.
let pending = null;
document.addEventListener('submit', event => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement) || !form.hasAttribute('data-confirm')) return;
  if (form.dataset.confirmed === '1') {
    delete form.dataset.confirmed;
    return;
  }
  const dialog = document.getElementById('confirm-modal');
  if (!dialog) return;
  event.preventDefault();
  pending = { form, submitter: event.submitter || null };
  dialog.querySelector('[data-confirm-message]').textContent = form.getAttribute('data-confirm') || 'Are you sure?';
  openModal(dialog);
});

document.addEventListener('click', event => {
  if (!closestIn(event, '[data-confirm-ok]') || !pending) return;
  const { form, submitter } = pending;
  pending = null;
  closeOverlays();
  form.dataset.confirmed = '1';
  if (submitter) form.requestSubmit(submitter);
  else form.requestSubmit();
});


// form[data-fragment-form]: a setup, reset or break-glass link
// (/auth/setup#<code>). The code is in the fragment so that it reaches no
// server log, proxy or Referer. Move it into the form, take it out of the
// address bar and history, and submit.
const fragmentForm = document.querySelector('form[data-fragment-form]');
if (fragmentForm) {
  const code = window.location.hash.slice(1);
  if (code) {
    let value = code;
    try {
      value = decodeURIComponent(code);
    } catch {
      // Not percent-encoded: send it as it is.
    }
    fragmentForm.elements.code.value = value;
    window.history.replaceState(null, '', window.location.pathname + window.location.search);
    fragmentForm.submit();
  } else {
    fragmentForm.querySelector('[data-fragment-wait]').hidden = true;
    fragmentForm.querySelector('[data-fragment-missing]').classList.remove('hide');
  }
}

// Passkeys (WebAuthn). The controls render hidden and show only where the
// browser can use them; each ceremony asks uptight-web for central's
// options (JSON), runs navigator.credentials and sends the credential back.
// uptight-web answers { publicKey }, { redirect }, { reauth } or { error }
// (passkey.mjs readReply).

// postJSON posts body to url and reads the reply; a failure to reach
// uptight-web is an error reply too.
async function postJSON(url, body) {
  try {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      credentials: 'same-origin',
      body: JSON.stringify(body),
    });
    return readReply(res.status, res.headers.get('Content-Type'), await res.text());
  } catch {
    return { error: MESSAGES.network };
  }
}

function showError(root, text) {
  const el = root.querySelector('[data-passkey-error]');
  if (!el) return;
  el.textContent = text;
  el.hidden = !text;
}

function fieldValue(root, name) {
  const el = root.querySelector(`[name="${name}"]`);
  return el && typeof el.value === 'string' ? el.value : '';
}

// passkeyCeremony runs one ceremony for the control root. options and
// finish are uptight-web's routes; extraStart and extraFinish add fields to
// the two posts. A redirect or reauth reply leaves the page; an error
// shows under the control.
async function passkeyCeremony(root, button, { options, finish, creating = false, extraStart = {}, extraFinish = () => ({}) }) {
  if (button.disabled) return;
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  showError(root, '');
  let leaving = false;
  const go = reply => {
    const to = reply.redirect || reply.reauth;
    if (to) {
      leaving = true;
      window.location.assign(to);
      return true;
    }
    if (reply.error) showError(root, reply.error);
    return !!reply.error;
  };
  try {
    const _csrf = fieldValue(root, '_csrf');
    const start = await postJSON(options, { _csrf, ...extraStart });
    if (go(start)) return;
    let cred;
    try {
      cred = creating
        ? await navigator.credentials.create({ publicKey: decodeCreationOptions(start.publicKey) })
        : await navigator.credentials.get({ publicKey: decodeRequestOptions(start.publicKey) });
    } catch (err) {
      showError(root, ceremonyError(err, creating));
      return;
    }
    if (!cred) {
      showError(root, MESSAGES.cancelled);
      return;
    }
    let credential;
    try {
      credential = encodeCredential(cred);
    } catch {
      showError(root, MESSAGES.unsupported);
      return;
    }
    const done = await postJSON(finish, { _csrf, credential, ...extraFinish() });
    if (!go(done)) showError(root, MESSAGES.failed);
  } finally {
    if (!leaving) {
      button.disabled = false;
      button.removeAttribute('aria-busy');
    }
  }
}

function reveal(el) {
  el.hidden = false;
  el.classList.remove('hide');
}

if (passkeysSupported(window)) {
  // Sign in with a passkey (the login page). "Keep me signed in" comes from
  // the password form's checkbox when the page has one.
  const login = document.querySelector('[data-passkey-login]');
  const loginButton = login && login.querySelector('[data-passkey-start]');
  if (login && loginButton) {
    reveal(login);
    loginButton.addEventListener('click', event => {
      event.preventDefault();
      const device = document.querySelector('form[data-login-form] input[name="device"]');
      passkeyCeremony(login, loginButton, {
        options: '/auth/passkey/options',
        finish: '/auth/passkey',
        extraStart: { device: !!(device && device.checked), return_to: fieldValue(login, 'return_to') },
        extraFinish: () => ({ return_to: fieldValue(login, 'return_to') }),
      });
    });
  }

  // Confirm it is you with a passkey (step-up).
  const reauth = document.querySelector('[data-passkey-reauth]');
  const reauthButton = reauth && reauth.querySelector('[data-passkey-start]');
  if (reauth && reauthButton) {
    reveal(reauth);
    reauthButton.addEventListener('click', event => {
      event.preventDefault();
      passkeyCeremony(reauth, reauthButton, {
        options: '/auth/reauth/passkey/options',
        finish: '/auth/reauth/passkey',
        extraStart: { return_to: fieldValue(reauth, 'return_to') },
        extraFinish: () => ({ return_to: fieldValue(reauth, 'return_to') }),
      });
    });
  }

  // Add a passkey (Your account): form[data-passkey-register] carries the
  // session's _csrf and the passkey's name.
  for (const form of document.querySelectorAll('form[data-passkey-register]')) {
    reveal(form);
    form.addEventListener('submit', event => {
      event.preventDefault();
      const button = event.submitter || form.querySelector('[type="submit"]');
      if (!button) return;
      passkeyCeremony(form, button, {
        options: '/account/passkeys/options',
        finish: '/account/passkeys',
        creating: true,
        extraFinish: () => ({ name: fieldValue(form, 'name') }),
      });
    });
  }
}
