// Page behaviours driven by data attributes: tabs, the mobile menu, side
// panels, modals, collapses, dismissable alerts and table filters. Every
// handler is delegated from the document, so content swapped in later needs
// no setup of its own.

function closest(event, selector) {
  return event.target instanceof Element ? event.target.closest(selector) : null;
}

let backdrop = null;
let lastFocus = null;

function overlayOpen() {
  return document.querySelector('.side-panel:not(.hide), .modal:not(.hide)');
}

function showBackdrop() {
  if (!backdrop) {
    backdrop = document.createElement('div');
    backdrop.className = 'backdrop';
    backdrop.addEventListener('click', closeOverlays);
    document.body.appendChild(backdrop);
  }
  backdrop.hidden = false;
}

function openOverlay(el, kind) {
  closeOverlays();
  lastFocus = document.activeElement;
  el.classList.add(kind);
  el.classList.remove('hide');
  showBackdrop();
  const first = el.querySelector('input:not([type="hidden"]), select, textarea, button:not(.close)');
  (first || el).focus();
}

export function closeOverlays() {
  for (const el of document.querySelectorAll('.side-panel:not(.hide), .modal:not(.hide)')) el.classList.add('hide');
  if (backdrop) backdrop.hidden = true;
  if (lastFocus instanceof HTMLElement && lastFocus.isConnected) lastFocus.focus();
  lastFocus = null;
}

export function openModal(el) {
  openOverlay(el, 'modal');
}

// [data-collapse="name"] toggles every element with class "name". Its label
// is data-show while closed and data-hide while open.
function applyCollapse(toggle, open) {
  const name = toggle.getAttribute('data-collapse');
  if (!name) return;
  for (const el of document.getElementsByClassName(name)) el.classList.toggle('hide', !open);
  toggle.setAttribute('aria-expanded', String(open));
  const label = toggle.getAttribute(open ? 'data-hide' : 'data-show');
  if (label) toggle.textContent = label;
}

// initCollapses puts each toggle under root in its data-default state.
export function initCollapses(root = document) {
  for (const toggle of root.querySelectorAll('[data-collapse]')) {
    applyCollapse(toggle, toggle.getAttribute('data-default') === 'show');
  }
}

// [data-tabs] holds <a href="#panel-id"> links: the active link's panel
// shows and the others hide.
function selectTab(tabs, link) {
  for (const a of tabs.querySelectorAll('a[href^="#"]')) {
    const on = a === link;
    a.classList.toggle('active', on);
    if (on) a.setAttribute('aria-current', 'true');
    else a.removeAttribute('aria-current');
    const panel = document.getElementById(a.getAttribute('href').slice(1));
    if (panel) panel.classList.toggle('hide', !on);
  }
}

function initTabs() {
  for (const tabs of document.querySelectorAll('[data-tabs]')) {
    const links = [...tabs.querySelectorAll('a[href^="#"]')];
    const fromHash = links.find(a => a.getAttribute('href') === window.location.hash);
    const link = fromHash || links.find(a => a.classList.contains('active')) || links[0];
    if (link) selectTab(tabs, link);
  }
}

// input[data-filter="<container selector>"][data-filter-element="tr"] hides
// the container's elements whose [data-filterable] text lacks the input.
function applyFilter(input) {
  const box = document.querySelector(input.getAttribute('data-filter'));
  if (!box) return;
  const needle = input.value.trim().toLowerCase();
  for (const el of box.querySelectorAll(input.getAttribute('data-filter-element') || 'tr')) {
    const text = [...el.querySelectorAll('[data-filterable]')].map(c => c.textContent).join(' ').toLowerCase();
    el.classList.toggle('hide', needle !== '' && !text.includes(needle));
  }
}

// DISMISS_MS is how long a dismissed license strip (data-dismiss-key) stays
// hidden in this browser.
const DISMISS_MS = 7 * 24 * 3600 * 1000;

function dismissedAt(key) {
  try {
    return Number(window.localStorage.getItem(`uptight.dismissed.${key}`)) || 0;
  } catch {
    return 0;
  }
}

// initDismissed hides the strips dismissed in the last DISMISS_MS.
function initDismissed() {
  const now = Date.now();
  for (const el of document.querySelectorAll('[data-dismiss-key]')) {
    if (now - dismissedAt(el.getAttribute('data-dismiss-key')) < DISMISS_MS) el.remove();
  }
}

export function initUI() {
  initTabs();
  initCollapses();
  initDismissed();
  window.addEventListener('hashchange', initTabs);

  document.addEventListener('click', event => {
    const dismiss = closest(event, '[data-dismiss-banner]');
    if (dismiss) {
      const strip = dismiss.closest('[data-dismiss-key]');
      if (strip) {
        try {
          window.localStorage.setItem(`uptight.dismissed.${strip.getAttribute('data-dismiss-key')}`, String(Date.now()));
        } catch {
          // Storage is off: the strip comes back on the next page.
        }
        strip.remove();
      }
      return;
    }

    const tab = closest(event, '[data-tabs] a[href^="#"]');
    if (tab) {
      event.preventDefault();
      selectTab(tab.closest('[data-tabs]'), tab);
      history.replaceState(null, '', tab.getAttribute('href'));
      return;
    }

    const menu = closest(event, '[data-dropdown]');
    if (menu) {
      const target = menu.nextElementSibling;
      if (target) menu.setAttribute('aria-expanded', String(target.classList.toggle('open')));
      return;
    }

    const collapse = closest(event, '[data-collapse]');
    if (collapse) {
      applyCollapse(collapse, collapse.getAttribute('aria-expanded') !== 'true');
      return;
    }

    const openPanel = closest(event, '[data-open-panel]');
    if (openPanel) {
      const panel = document.getElementById(openPanel.getAttribute('data-open-panel'));
      if (panel) {
        event.preventDefault();
        openOverlay(panel, 'side-panel');
      }
      return;
    }

    const open = closest(event, '[data-open]');
    if (open) {
      const modal = document.getElementById(open.getAttribute('data-open'));
      if (modal) {
        event.preventDefault();
        openOverlay(modal, 'modal');
      }
      return;
    }

    const close = closest(event, '[data-close-panel], [data-close]');
    if (close) {
      const alert = close.hasAttribute('data-close') ? close.closest('.alert') : null;
      if (alert) {
        alert.remove();
        return;
      }
      // A link (the rule panel's Close) still navigates.
      if (!(close instanceof HTMLAnchorElement)) event.preventDefault();
      closeOverlays();
    }
  });

  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && overlayOpen()) closeOverlays();
  });

  document.addEventListener('input', event => {
    const input = closest(event, 'input[data-filter]');
    if (input) applyFilter(input);
  });
}
