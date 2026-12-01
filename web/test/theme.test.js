'use strict';

// The blue accent and the theme toggle: the colour tokens (blue brand, green
// only for up), the logo, the uptight_theme cookie → each stylesheet's media
// on every kind of page, and POST /theme (CSRF, safe return_to, unknown
// values ignored).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { startFakeApi, startApp, startStatusApp, tokenFor } = require('./helpers');
const { sessionCsrf } = require('../src/csrf');
const theme = require('../src/theme');

const WEB = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(WEB, f), 'utf8');

const SYSTEM_LIGHT = '(prefers-color-scheme: no-preference), (prefers-color-scheme: light)';
const SYSTEM_DARK = '(prefers-color-scheme: dark)';
const EXPECT = {
  system: [SYSTEM_LIGHT, SYSTEM_DARK],
  light: ['all', 'not all'],
  dark: ['not all', 'all'],
};

// ---- Colours -------------------------------------------------------------

function tokens(file) {
  const out = {};
  for (const m of read(file).matchAll(/(--[a-z-]+):\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

function rgb(hex) {
  const h = hex.replace('#', '');
  return [0, 2, 4].map(i => parseInt(h.slice(i, i + 2), 16));
}

function luminance(c) {
  const [r, g, b] = c.map(v => {
    const s = v / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
  const [x, y] = [luminance(rgb(a)), luminance(rgb(b))];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

test('the accent is blue in both themes; up stays green', () => {
  const light = tokens('assets/css/theme.light.css');
  const dark = tokens('assets/css/theme.dark.css');
  assert.equal(light['--accent'], '#0969DA');
  assert.equal(light['--accent-ink'], '#FFFFFF');
  assert.equal(light['--link'], '#0969DA');
  assert.equal(light['--accent-soft'], 'rgba(9, 105, 218, .10)');
  assert.equal(dark['--accent'], '#4493F8');
  assert.equal(dark['--accent-ink'], '#04172E');
  assert.equal(dark['--link'], '#4493F8');
  assert.equal(dark['--accent-soft'], 'rgba(68, 147, 248, .14)');
  // Status colours are unchanged.
  assert.deepEqual([light['--up'], light['--warn'], light['--down'], light['--unknown']], ['#1A7F37', '#B45309', '#CF222E', '#6E7781']);
  assert.deepEqual([dark['--up'], dark['--warn'], dark['--down'], dark['--unknown']], ['#3FB950', '#F0883E', '#F85149', '#8B949E']);
  for (const t of [light, dark]) {
    assert.notEqual(t['--info'], t['--accent'], 'info is not the accent');
    assert.notEqual(t['--accent'], t['--up'], 'the accent is not the up colour');
  }
});

test('the accent pairs meet WCAG AA', () => {
  const light = tokens('assets/css/theme.light.css');
  const dark = tokens('assets/css/theme.dark.css');
  for (const [name, t] of [['light', light], ['dark', dark]]) {
    // Text on a primary button.
    assert.ok(contrast(t['--accent-ink'], t['--accent']) >= 4.5, `${name}: accent ink on accent`);
    // Links on the page, panels and the header.
    for (const bg of ['--bg', '--panel', '--header']) {
      assert.ok(contrast(t['--link'], t[bg]) >= 4.5, `${name}: link on ${bg}`);
      // Focus rings and active-tab bars are UI glyphs: 3:1.
      assert.ok(contrast(t['--accent'], t[bg]) >= 3, `${name}: accent on ${bg}`);
      assert.ok(contrast(t['--info'], t[bg]) >= 4.5, `${name}: info on ${bg}`);
    }
  }
});

test('the logo is the blue mark', () => {
  const svg = read('assets/img/favicon.svg');
  assert.match(svg, /<rect width="64" height="64" rx="14" fill="#4493F8"\/>/);
  assert.match(svg, /stroke="#04172E"/);
  assert.ok(!/#3FB950|#22C55E|#06140A|#052E14/i.test(svg), 'no green left in the logo');
});

test('status rules read --up, never the accent; no hard-coded green is left', () => {
  const css = read('assets/css/base.css') + read('assets/css/status.css');
  const rule = sel => {
    const i = css.indexOf(`${sel} {`);
    assert.ok(i >= 0, `${sel} exists`);
    return css.slice(i, css.indexOf('}', i));
  };
  for (const sel of ['.hist i', '.uptight-hbar-o', '.uptight-key-o', '.tile.up b', '.badge.positive', '.alert.success > .icon']) {
    const body = rule(sel);
    assert.match(body, /var\(--up\)/, sel);
    assert.ok(!body.includes('--accent'), `${sel} never uses the accent`);
  }
  assert.ok(!/#3FB950|#22C55E|#7EE08F|#136C2E/i.test(css), 'no hard-coded green in the shared rules');
  assert.match(rule('.uptight-demo-banner'), /var\(--accent-soft\)/);
});

// ---- Pending: waiting for a decision ------------------------------------

test('pending is its own violet, apart from info, the accent and every status', () => {
  const light = tokens('assets/css/theme.light.css');
  const dark = tokens('assets/css/theme.dark.css');
  assert.equal(light['--pending'], '#8250DF');
  assert.equal(light['--pending-soft'], '#F7F3FD');
  assert.equal(dark['--pending'], '#A371F7');
  assert.equal(dark['--pending-soft'], '#221E36');
  // Info stays cyan.
  assert.equal(light['--info'], '#0C6A7E');
  assert.equal(dark['--info'], '#39C5CF');
  for (const t of [light, dark]) {
    for (const other of ['--info', '--accent', '--link', '--up', '--warn', '--down', '--unknown']) {
      assert.notEqual(t['--pending'].toUpperCase(), t[other].toUpperCase(), `pending is not ${other}`);
    }
    // Opaque, so the badge's contrast does not depend on what is under it.
    assert.match(t['--pending-soft'], /^#[0-9A-F]{6}$/);
  }
});

test('the pending pairs meet WCAG AA on every surface they are used on', () => {
  const light = tokens('assets/css/theme.light.css');
  const dark = tokens('assets/css/theme.dark.css');
  for (const [name, t] of [['light', light], ['dark', dark]]) {
    // Badge text (12px) on its own tint: the nav badge, the Waiting and
    // pending pills. The tint is opaque, so a hovered or active nav link
    // under it changes nothing.
    assert.ok(contrast(t['--pending'], t['--pending-soft']) >= 4.5, `${name}: pending on pending-soft`);
    // Pending text straight on the page, panels and the header.
    for (const bg of ['--bg', '--panel', '--header']) {
      assert.ok(contrast(t['--pending'], t[bg]) >= 4.5, `${name}: pending on ${bg}`);
    }
    // The To approve tile's 32px number is large text: 3:1, also when hovered.
    for (const bg of ['--panel', '--hover']) {
      assert.ok(contrast(t['--pending'], t[bg]) >= 3, `${name}: tile number on ${bg}`);
    }
    // A pending alert: body text on the tint, and its icon (a glyph, 3:1).
    assert.ok(contrast(t['--text'], t['--pending-soft']) >= 4.5, `${name}: text on pending-soft`);
    assert.ok(contrast(t['--muted'], t['--pending-soft']) >= 4.5, `${name}: muted on pending-soft`);
    assert.ok(contrast(t['--link'], t['--pending-soft']) >= 4.5, `${name}: link on pending-soft`);
  }
});

test('waiting-for-a-decision rules read --pending; info rules stay cyan', () => {
  const css = read('assets/css/base.css');
  const rule = sel => {
    const i = css.indexOf(`${sel} {`);
    assert.ok(i >= 0, `${sel} exists`);
    return css.slice(i, css.indexOf('}', i));
  };
  for (const sel of ['.tile.waiting b', '.badge.pending', '.alert.pending', '.alert.pending > .icon']) {
    const body = rule(sel);
    assert.match(body, /var\(--pending(?:-soft)?\)/, sel);
    for (const other of ['--info', '--accent', '--warn', '--up', '--down']) {
      assert.ok(!body.includes(other), `${sel} never uses ${other}`);
    }
  }
  assert.match(rule('.badge.pending'), /color: var\(--pending\);/);
  assert.match(rule('.badge.pending'), /background: var\(--pending-soft\);/);
  assert.match(rule('.alert.pending'), /background: var\(--pending-soft\);/);
  assert.match(rule('.tile.warning b'), /var\(--warn\)/);
  assert.ok(!/\.tile\.waiting b\s*[,{][^}]*--warn/.test(css), 'the waiting tile is no longer amber');
  for (const sel of ['.badge.info', '.alert.info > .icon']) assert.match(rule(sel), /var\(--info\)/, sel);
  // Only these rules read --pending.
  const bare = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const users = [...bare.matchAll(/([^{}]+)\{[^}]*var\(--pending/g)].map(m => m[1].trim()).sort();
  assert.deepEqual(users, ['.alert.pending', '.alert.pending > .icon', '.badge.pending', '.tile.waiting b']);
});

test('the views mark waiting-for-a-decision with pending', () => {
  const ui = require('../src/ui');
  const alert = ui.alert({ level: 'pending', text: 'x' });
  assert.match(alert, /^<div class="alert pending" role="status"><i class="icon icon-clock" aria-hidden="true"><\/i>/);
  assert.match(read('assets/css/base.css'), /\.icon-clock \{ --icon: url\(/);
  // The To approve tile and the systemd banner on the dashboard.
  const dash = read('views/partials/dashboard-live.ejs');
  assert.match(dash, /<a class="frame frame-section tile waiting" href="\/discovered">/);
  assert.match(dash, /ui\.alert\(\{ level: 'pending', textSafe: true, text: systemdBanner \}\)/);
  // An unwatched container waiting for approval; an ignored one stays grey.
  const containers = require('../src/routes/containers');
  assert.equal(containers.statusCell({ watched: false, verdict: 'waiting' }), '<span class="badge pending">Waiting</span>');
  assert.equal(containers.statusCell({ watched: false, verdict: 'ignore' }), '<span class="badge designation">Ignored</span>');
  // People waiting for access.
  for (const f of ['views/partials/settings-users.ejs', 'views/partials/settings-users-detail.ejs']) {
    const src = read(f);
    assert.match(src, /<span class="badge pending">pending<\/span>/, f);
    assert.ok(!/badge actionable">pending/.test(src), f);
  }
  assert.match(read('views/partials/settings-users.ejs'), /<div class="alert pending" role="status" data-users-pending>/);
  // Genuine information stays info.
  assert.match(read('views/partials/run-now.ejs'), /ui\.alert\(\{ level: 'info', text: `Queued; waiting for/);
});

// ---- Server and browser agree --------------------------------------------

test('main.js uses the same cookie and media as the server', async () => {
  const js = await import(path.join(WEB, 'assets', 'js', 'theme.mjs'));
  assert.deepEqual(js.THEMES, [...theme.THEMES]);
  assert.equal(js.THEME_COOKIE, theme.THEME_COOKIE);
  assert.deepEqual(JSON.parse(JSON.stringify(js.MEDIA)), JSON.parse(JSON.stringify(theme.MEDIA)));
  for (const t of theme.THEMES) {
    assert.equal(js.themeCookie(t, true), theme.themeCookie(t, true));
    assert.equal(js.themeCookie(t, false), theme.themeCookie(t, false));
  }
  assert.equal(theme.themeCookie('dark', false), 'uptight_theme=dark; Path=/; Max-Age=31536000; SameSite=Lax');
  assert.deepEqual([theme.MEDIA.system.light, theme.MEDIA.system.dark], EXPECT.system);
});

test('main.js loads the toggle and the bundle has no eval', () => {
  assert.match(read('assets/js/main.js'), /import \{ initThemeToggle \} from '\.\/theme\.mjs';[\s\S]*initThemeToggle\(document\);/);
  assert.ok(!/\beval\(|new Function/.test(read('assets/js/theme.mjs')));
});

test('withTheme rewrites only the stylesheet media', () => {
  const html = `<link rel="stylesheet" href="/a.css" media="${SYSTEM_LIGHT}">\n<link rel="stylesheet" href="/b.css" media="${SYSTEM_DARK}">`;
  assert.equal(theme.withTheme(html, 'system'), html);
  assert.equal(theme.withTheme(html, 'nonsense'), html);
  assert.equal(theme.withTheme(html, 'dark'), '<link rel="stylesheet" href="/a.css" media="not all">\n<link rel="stylesheet" href="/b.css" media="all">');
});

// ---- Pages ---------------------------------------------------------------

const SUMMARY = {
  up: 1, down: 0, warning: 0, unknown: 0, muted: 0, waiting: 0, agents_total: 0, agents_silent: 0,
  open_incidents: 0, failed_deliveries: 0, retrying_deliveries: 0, config_ok: true,
};

async function withHeaderApp(t, env = {}) {
  const api = await startFakeApi({ 'GET /api/v1/summary': () => [200, SUMMARY] });
  t.after(() => api.close());
  const app = await startApp(api.url, env);
  t.after(() => app.close());
  return { api, app };
}

function sheets(body) {
  const light = /<link rel="stylesheet" href="\/(?:static\/uptight|assets\/status)\.css\?v=[0-9a-f]*" media="([^"]*)"/.exec(body);
  const dark = /<link rel="stylesheet" href="\/(?:static\/uptight|assets\/status)\.dark\.css\?v=[0-9a-f]*" media="([^"]*)"/.exec(body);
  assert.ok(light && dark, 'both stylesheets are linked');
  return [light[1], dark[1]];
}

function pressed(fragment) {
  return [...fragment.matchAll(/data-theme-choice="(\w+)" aria-pressed="true"/g)].map(m => m[1]);
}

const COOKIES = [
  [undefined, 'system'],
  ['uptight_theme=system', 'system'],
  ['uptight_theme=light', 'light'],
  ['uptight_theme=dark', 'dark'],
  ['other=1; uptight_theme=dark', 'dark'],
  ['uptight_theme=DARK', 'system'],
  ['uptight_theme=purple', 'system'],
  ['uptight_theme="light"', 'light'],
];

test('the theme cookie picks the stylesheets\' media in rendered pages', async t => {
  const { app } = await withHeaderApp(t);
  for (const [cookie, want] of COOKIES) {
    const headers = { 'X-Forwarded-User': 'alice', ...(cookie ? { Cookie: cookie } : {}) };
    // The 404 page has the shell every page has; the dashboard is a full page.
    for (const p of ['/no-such-page', '/']) {
      const body = await (await fetch(app.url + p, { headers })).text();
      assert.deepEqual(sheets(body), EXPECT[want], `${cookie} on ${p}`);
      assert.match(body, new RegExp(`<html lang="en" data-theme="${want}">`));
      assert.match(body, /data-theme-sheet="light">/);
      assert.match(body, /data-theme-sheet="dark">/);
    }
  }
});

test('the header has the toggle in the user area and in the narrow menu', async t => {
  const { app } = await withHeaderApp(t);
  const body = await (await fetch(`${app.url}/checks?env=prod&partial=0&flash=saved`, { headers: { 'X-Forwarded-User': 'alice', Cookie: 'uptight_theme=light' } })).text();
  const header = /<header id="header"[\s\S]*?<\/header>/.exec(body)[0];
  const forms = header.match(/<form method="post" action="\/theme"[\s\S]*?<\/form>/g) || [];
  assert.equal(forms.length, 2, 'one for wide screens, one in the menu');
  const nav = /<nav class="app-nav"[\s\S]*?<\/nav>/.exec(header)[0];
  assert.match(nav, /<form method="post" action="\/theme" class="theme-toggle app-nav-account" data-theme-toggle>/);
  assert.match(/<span class="app-user">[\s\S]*<\/span>/.exec(header)[0], /action="\/theme"/);
  for (const form of forms) {
    assert.match(form, /<input type="hidden" name="_csrf" value="\d+\.[A-Za-z0-9_-]+">/);
    // Back to this page, without transport params.
    assert.match(form, /<input type="hidden" name="return_to" value="\/checks\?env=prod">/);
    assert.match(form, /role="group" aria-label="Colour theme"/);
    for (const v of ['system', 'light', 'dark']) {
      assert.match(form, new RegExp(`<button type="submit" class="button small" name="theme" value="${v}" data-theme-choice="${v}" aria-pressed="(true|false)">`));
    }
    assert.deepEqual(pressed(form), ['light']);
    assert.ok(!/\son\w+=/.test(form), 'no inline handlers');
  }
  assert.equal((body.match(/<script/g) || []).length, 1, 'main.js is still the only script');
});

test('the header\'s Discovered count is a pending badge', async t => {
  const api = await startFakeApi({ 'GET /api/v1/summary': () => [200, { ...SUMMARY, waiting: 4 }] });
  t.after(() => api.close());
  const app = await startApp(api.url);
  t.after(() => app.close());
  const body = await (await fetch(`${app.url}/no-such-page`, { headers: { 'X-Forwarded-User': 'alice' } })).text();
  assert.ok(body.includes('<a href="/discovered">Discovered <span class="badge pending">4</span></a>'), body);
  assert.ok(!body.includes('Discovered <span class="badge actionable">'));
});

// ---- POST /theme ---------------------------------------------------------

function postTheme(app, form, headers = {}) {
  return fetch(`${app.url}/theme`, {
    method: 'POST',
    headers: { 'X-Forwarded-User': 'alice', ...headers },
    body: new URLSearchParams(form),
    redirect: 'manual',
  });
}

test('POST /theme sets the cookie and comes back to the page', async t => {
  const { api, app } = await withHeaderApp(t);
  for (const v of ['system', 'light', 'dark']) {
    const res = await postTheme(app, { _csrf: tokenFor('alice'), theme: v, return_to: '/checks?env=prod' });
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/checks?env=prod');
    assert.deepEqual(res.headers.getSetCookie(), [`uptight_theme=${v}; Path=/; Max-Age=31536000; SameSite=Lax`]);
  }
  // No return_to: the dashboard.
  const res = await postTheme(app, { _csrf: tokenFor('alice'), theme: 'dark' });
  assert.equal(res.headers.get('location'), '/');
  assert.equal(api.calls.filter(c => c.method !== 'GET').length, 0, 'central hears nothing of it');
});

test('POST /theme over https sets a Secure cookie', async t => {
  const { app } = await withHeaderApp(t, { UPTIGHT_WEB_PUBLIC_URL: 'https://uptight.example.com' });
  const res = await postTheme(app, { _csrf: tokenFor('alice'), theme: 'dark' }, { Origin: 'https://uptight.example.com' });
  assert.equal(res.status, 303);
  assert.deepEqual(res.headers.getSetCookie(), ['uptight_theme=dark; Path=/; Max-Age=31536000; SameSite=Lax; Secure']);
});

test('POST /theme ignores unknown themes', async t => {
  const { app } = await withHeaderApp(t);
  for (const v of ['', 'purple', 'DARK', 'dark; Path=/x', 'light\r\nSet-Cookie: x=1']) {
    const res = await postTheme(app, { _csrf: tokenFor('alice'), theme: v, return_to: '/checks' });
    assert.equal(res.status, 303, v);
    assert.equal(res.headers.get('location'), '/checks');
    assert.deepEqual(res.headers.getSetCookie(), [], `${JSON.stringify(v)} sets nothing`);
  }
  // Repeated fields arrive as an array: ignored too.
  const res = await fetch(`${app.url}/theme`, {
    method: 'POST', headers: { 'X-Forwarded-User': 'alice', 'Content-Type': 'application/x-www-form-urlencoded' }, redirect: 'manual',
    body: `_csrf=${encodeURIComponent(tokenFor('alice'))}&theme=dark&theme=light`,
  });
  assert.equal(res.status, 303);
  assert.deepEqual(res.headers.getSetCookie(), []);
});

test('POST /theme needs the CSRF token', async t => {
  const { app } = await withHeaderApp(t);
  for (const form of [{ theme: 'dark' }, { _csrf: 'nope', theme: 'dark' }, { _csrf: tokenFor('bob'), theme: 'dark' }]) {
    const res = await postTheme(app, form);
    assert.equal(res.status, 403, JSON.stringify(form));
    assert.deepEqual(res.headers.getSetCookie(), []);
  }
});

const REFUSED = [
  '//evil.example', '///evil.example', '/\\evil.example', '\\\\evil.example', 'https://evil.example', 'HTTPS://evil.example',
  '/%2F%2Fevil.example', '/%5Cevil.example', '/\t/evil.example', '/%09/evil.example', '/%0d%0a/evil.example',
  'javascript:alert(1)', ' javascript:alert(1)', 'data:text/html,x', 'evil.example', ' /checks', '../etc',
  '/auth/login', '/AUTH/login', '/%61uth/login', '/%E0%A4%A', `/${'a'.repeat(2048)}`,
];
const KEPT = ['/', '/checks', '/checks/web1%3Apm2%3Aa%2Fb', '/incidents?state=open', '/settings?tab=users&view=pending'];

test('POST /theme comes back only to a page of this site', async t => {
  const { app } = await withHeaderApp(t);
  for (const back of REFUSED) {
    const res = await postTheme(app, { _csrf: tokenFor('alice'), theme: 'dark', return_to: back });
    assert.equal(res.status, 303, JSON.stringify(back));
    assert.equal(res.headers.get('location'), '/', JSON.stringify(back));
  }
  for (const back of KEPT) {
    const res = await postTheme(app, { _csrf: tokenFor('alice'), theme: 'dark', return_to: back });
    assert.equal(res.headers.get('location'), back);
  }
});

test('a read-only demo lets visitors choose a theme', async t => {
  const { api, app } = await withHeaderApp(t, { UPTIGHT_WEB_DEMO: '1' });
  const ok = await postTheme(app, { _csrf: tokenFor('alice'), theme: 'dark', return_to: '/checks' });
  assert.equal(ok.status, 303);
  assert.equal(ok.headers.get('location'), '/checks');
  assert.deepEqual(ok.headers.getSetCookie(), ['uptight_theme=dark; Path=/; Max-Age=31536000; SameSite=Lax']);
  const refused = await postTheme(app, { theme: 'dark' });
  assert.equal(refused.status, 403, 'still needs the token');
  assert.equal(api.calls.filter(c => c.method !== 'GET').length, 0);
});

// ---- Native sign-in ------------------------------------------------------

const RELAY = 'r'.repeat(40);
const SESSION = 'S'.repeat(43);
const ORIGIN = 'https://uptight.example.com';

async function withNative(t) {
  const api = await startFakeApi({
    'GET /api/v1/summary': () => [200, SUMMARY],
    'GET /api/v1/auth/config': () => [200, {
      mode: 'native', public_url: ORIGIN, local: { enabled: true, password_min_length: 12, require_totp: 'admin' },
      device_sessions: true, providers: [], admins: true,
    }],
    'GET /api/v1/me': () => [200, {
      user: { id: 7, username: 'alice', display_name: '', email: '', kind: 'person', origin: 'native', role: 'admin', role_source: 'manual', status: 'active' },
      principal: { kind: 'session', auth: 'session', name: 'alice', role: 'admin' },
      permissions: [], mode: 'native',
    }],
  });
  t.after(() => api.close());
  const app = await startApp(api.url, { UPTIGHT_WEB_AUTH: 'native', UPTIGHT_WEB_TOKEN: RELAY, UPTIGHT_API_TOKEN: '', UPTIGHT_WEB_PUBLIC_URL: ORIGIN });
  t.after(() => app.close());
  return { api, app };
}

test('native mode: signed in, the toggle posts with the session token', async t => {
  const { app } = await withNative(t);
  const cookie = `__Host-uptight_session=${SESSION}; uptight_theme=dark`;
  const page = await (await fetch(`${app.url}/checks`, { headers: { Cookie: cookie } })).text();
  assert.deepEqual(sheets(page), EXPECT.dark);
  const forms = page.match(/<form method="post" action="\/theme"[\s\S]*?<\/form>/g) || [];
  assert.equal(forms.length, 2);
  for (const form of forms) {
    assert.ok(form.includes(`name="_csrf" value="${sessionCsrf(SESSION)}"`));
    assert.deepEqual(pressed(form), ['dark']);
  }
  const post = (form, headers = {}) => fetch(`${app.url}/theme`, {
    method: 'POST', redirect: 'manual', body: new URLSearchParams(form),
    headers: { Cookie: cookie, Origin: ORIGIN, ...headers },
  });
  let res = await post({ _csrf: sessionCsrf(SESSION), theme: 'light', return_to: '/checks' });
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/checks');
  assert.deepEqual(res.headers.getSetCookie(), ['uptight_theme=light; Path=/; Max-Age=31536000; SameSite=Lax; Secure']);
  res = await post({ _csrf: 'wrong', theme: 'light' });
  assert.equal(res.status, 403);
  assert.deepEqual(res.headers.getSetCookie(), []);
  res = await post({ _csrf: sessionCsrf(SESSION), theme: 'light' }, { Origin: 'https://evil.example' });
  assert.equal(res.status, 403, 'another site cannot post it');
});

test('native mode: signed out, the sign-in page respects the cookie and has a script-only toggle', async t => {
  const { app } = await withNative(t);
  for (const [cookie, want] of COOKIES) {
    const res = await fetch(`${app.url}/auth/login`, { headers: cookie ? { Cookie: cookie } : {} });
    const body = await res.text();
    assert.equal(res.status, 200, body);
    assert.deepEqual(sheets(body), EXPECT[want], String(cookie));
    const toggle = /<div class="theme-toggle auth-theme" data-theme-toggle hidden>[\s\S]*?<\/div>/.exec(body);
    assert.ok(toggle, 'a toggle under the card, shown by main.js');
    assert.deepEqual(pressed(toggle[0]), [want]);
    assert.ok(!toggle[0].includes('type="submit"'), 'its buttons submit nothing');
    assert.ok(!body.includes('action="/theme"'), 'no form: there is no session to post with');
  }
  // Without a session the form route refuses, as every other form does.
  const res = await fetch(`${app.url}/theme`, {
    method: 'POST', redirect: 'manual', headers: { Origin: ORIGIN }, body: new URLSearchParams({ theme: 'dark' }),
  });
  assert.equal(res.status, 403);
});

// ---- Status pages --------------------------------------------------------

test('public status pages respect the theme cookie', async t => {
  const api = await startFakeApi({
    'GET /api/v1/status-pages/acme/public': () => [200, {
      title: 'Acme status', logo_url: '', overall: 'operational', note: null, services: [], generated_at: '2026-11-10T11:58:00Z',
    }],
  });
  t.after(() => api.close());
  const app = await startStatusApp(api.url);
  t.after(() => app.close());
  for (const [cookie, want] of COOKIES) {
    for (const p of ['/acme', '/no/such/page']) {
      const res = await fetch(app.url + p, { headers: cookie ? { Cookie: cookie } : {} });
      const body = await res.text();
      assert.deepEqual(sheets(body), EXPECT[want], `${cookie} on ${p}`);
      // A chosen theme is this browser's copy: no shared cache keeps it.
      assert.equal(res.headers.get('cache-control'), want === 'system' ? 'public, max-age=30' : 'private, max-age=30');
    }
  }
  // One API call: the theme is applied to the cached copy, not fetched per theme.
  assert.equal(api.calls.length, 1);
  assert.ok(!api.calls[0].headers.cookie, 'no cookie reaches central');
});

// A fake document for the browser module: two stylesheet links, one toggle
// with three buttons, a cookie jar and a window that records listeners.
function fakeDoc(cookie) {
  const attrs = () => { const a = {}; return { getAttribute: k => (k in a ? a[k] : null), setAttribute: (k, v) => { a[k] = String(v); } }; };
  const link = which => Object.assign(attrs(), { which });
  const links = [link('light'), link('dark')];
  links[0].setAttribute('data-theme-sheet', 'light');
  links[1].setAttribute('data-theme-sheet', 'dark');
  const buttons = ['system', 'light', 'dark'].map(t => { const b = attrs(); b.setAttribute('data-theme-choice', t); return b; });
  const listeners = {};
  const writes = [];
  const doc = {
    documentElement: attrs(),
    location: { protocol: 'http:' },
    get cookie() { return cookie; },
    set cookie(v) { writes.push(v); },
    querySelectorAll: sel => (sel.startsWith('link') ? links : sel.includes('[hidden]') ? [] : buttons),
    addEventListener() {},
    defaultView: { addEventListener: (type, fn) => { listeners[type] = fn; } },
  };
  return { doc, links, buttons, listeners, writes };
}

test('a page restored from the back/forward cache takes the cookie theme without rewriting it', async () => {
  const js = await import(path.join(WEB, 'assets', 'js', 'theme.mjs'));
  const f = fakeDoc('a=1; uptight_theme=dark');
  js.initThemeToggle(f.doc);
  assert.equal(typeof f.listeners.pageshow, 'function');
  f.listeners.pageshow({ persisted: false });
  assert.equal(f.doc.documentElement.getAttribute('data-theme'), null, 'a normal load is left to the server');
  f.listeners.pageshow({ persisted: true });
  assert.equal(f.doc.documentElement.getAttribute('data-theme'), 'dark');
  assert.deepEqual([f.links[0].getAttribute('media'), f.links[1].getAttribute('media')], [theme.MEDIA.dark.light, theme.MEDIA.dark.dark]);
  assert.deepEqual(f.buttons.map(b => b.getAttribute('aria-pressed')), ['false', 'false', 'true']);
  assert.deepEqual(f.writes, [], 'restoring never writes the cookie');
  const g = fakeDoc('uptight_theme=bogus');
  js.initThemeToggle(g.doc);
  g.listeners.pageshow({ persisted: true });
  assert.equal(g.doc.documentElement.getAttribute('data-theme'), 'system');
});
