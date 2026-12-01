// The theme toggle without a reload: the same cookie and media attributes
// as src/theme.js (a test keeps the two in step).

export const THEME_COOKIE = 'uptight_theme';
export const THEMES = ['system', 'light', 'dark'];
export const THEME_MAX_AGE = 365 * 24 * 3600;

export const MEDIA = {
  system: {
    light: '(prefers-color-scheme: no-preference), (prefers-color-scheme: light)',
    dark: '(prefers-color-scheme: dark)',
  },
  light: { light: 'all', dark: 'not all' },
  dark: { light: 'not all', dark: 'all' },
};

export function validTheme(v) {
  return typeof v === 'string' && THEMES.includes(v);
}

export function themeCookie(theme, secure) {
  return `${THEME_COOKIE}=${theme}; Path=/; Max-Age=${THEME_MAX_AGE}; SameSite=Lax${secure ? '; Secure' : ''}`;
}

// applyTheme switches doc to theme: the stylesheet links' media, every
// toggle's pressed button, and (unless persist is false) the cookie for the
// next page.
export function applyTheme(doc, theme, { persist = true } = {}) {
  if (!validTheme(theme)) return false;
  const media = MEDIA[theme];
  for (const link of doc.querySelectorAll('link[data-theme-sheet]')) {
    const which = link.getAttribute('data-theme-sheet');
    if (which === 'light' || which === 'dark') link.setAttribute('media', media[which]);
  }
  doc.documentElement.setAttribute('data-theme', theme);
  for (const btn of doc.querySelectorAll('[data-theme-toggle] [data-theme-choice]')) {
    btn.setAttribute('aria-pressed', String(btn.getAttribute('data-theme-choice') === theme));
  }
  if (persist) doc.cookie = themeCookie(theme, doc.location && doc.location.protocol === 'https:');
  return true;
}

// initThemeToggle makes every toggle switch in place, and shows the ones
// that work only with script (the sign-in pages have no session to post
// with).
export function initThemeToggle(doc) {
  for (const el of doc.querySelectorAll('[data-theme-toggle][hidden]')) el.hidden = false;
  doc.addEventListener('click', event => {
    const btn = event.target instanceof Element ? event.target.closest('[data-theme-toggle] [data-theme-choice]') : null;
    if (!btn) return;
    if (applyTheme(doc, btn.getAttribute('data-theme-choice'))) event.preventDefault();
  });
  // A page restored from the back/forward cache keeps the theme it had
  // when it was left; re-apply the one the cookie holds now (set on
  // another page), without writing the cookie again.
  const win = doc.defaultView;
  if (win) {
    win.addEventListener('pageshow', event => {
      if (!event.persisted) return;
      const m = /(?:^|;\s*)uptight_theme=([^;]*)/.exec(doc.cookie);
      applyTheme(doc, m && validTheme(m[1]) ? m[1] : 'system', { persist: false });
    });
  }
}
