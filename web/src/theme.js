'use strict';

// The colour theme a browser chose: System (follow the OS), Light or Dark.
// It lives in the uptight_theme cookie, a preference and no secret, so
// main.js may set it too (assets/js/theme.mjs holds the same values). Pages
// render their two stylesheet links with media attributes for the theme, so
// the right one applies from the first paint, with no flash of the other.

const { cookieValue, SESSION_COOKIE } = require('./cookies');
const { safeReturn } = require('./flash');

const THEME_COOKIE = 'uptight_theme';
const THEMES = Object.freeze(['system', 'light', 'dark']);
const THEME_MAX_AGE = 365 * 24 * 3600;

// The media attributes of the light and dark stylesheets. System leaves the
// choice to prefers-color-scheme, as before the toggle; "not all" never
// applies, so the browser still fetches the sheet (for a switch without a
// reload) but never uses it.
const SYSTEM_MEDIA = Object.freeze({
  light: '(prefers-color-scheme: no-preference), (prefers-color-scheme: light)',
  dark: '(prefers-color-scheme: dark)',
});
const MEDIA = Object.freeze({
  system: SYSTEM_MEDIA,
  light: Object.freeze({ light: 'all', dark: 'not all' }),
  dark: Object.freeze({ light: 'not all', dark: 'all' }),
});

function validTheme(v) {
  return typeof v === 'string' && THEMES.includes(v);
}

// themeOf is req's theme from its cookie: system when absent or unknown.
function themeOf(req) {
  const v = cookieValue(req.get('Cookie'), THEME_COOKIE);
  return validTheme(v) ? v : 'system';
}

function themeMedia(theme) {
  return MEDIA[validTheme(theme) ? theme : 'system'];
}

// themeCookie is the Set-Cookie value for theme. Secure over https (the
// __Host- session cookie is in use, or the request came over TLS).
function themeCookie(theme, secure) {
  return `${THEME_COOKIE}=${theme}; Path=/; Max-Age=${THEME_MAX_AGE}; SameSite=Lax${secure ? '; Secure' : ''}`;
}

// withTheme rewrites the stylesheet links of a page rendered for System
// (the public status pages cache one copy for everyone) to theme's media.
function withTheme(html, theme) {
  if (!validTheme(theme) || theme === 'system') return html;
  const media = MEDIA[theme];
  return html
    .replace(`media="${SYSTEM_MEDIA.light}"`, `media="${media.light}"`)
    .replace(`media="${SYSTEM_MEDIA.dark}"`, `media="${media.dark}"`);
}

// themeReturn is where the toggle's form comes back to: the page itself
// (without partial, flash or subject) for a GET, else the dashboard.
function themeReturn(req, selfURL) {
  if (req.method !== 'GET') return '/';
  return safeReturn(selfURL(req));
}

// themeRoute handles POST /theme (theme=system|light|dark, return_to). The
// CSRF check runs before it. An unknown theme changes nothing.
function themeRoute(config) {
  return (req, res) => {
    const body = req.body || {};
    const theme = body.theme;
    if (validTheme(theme)) {
      const secure = req.secure || config.sessionCookie === SESSION_COOKIE;
      res.append('Set-Cookie', themeCookie(theme, secure));
    }
    const back = typeof body.return_to === 'string' ? body.return_to : '/';
    res.redirect(303, safeReturn(back));
  };
}

module.exports = {
  THEME_COOKIE, THEMES, THEME_MAX_AGE, SYSTEM_MEDIA, MEDIA,
  validTheme, themeOf, themeMedia, themeCookie, withTheme, themeReturn, themeRoute,
};
