'use strict';

// The open-redirect corpus for safeReturn (sso-rbac-plan 9.6): return_to
// values from a URL or a form may only name a page of this site, and never
// a sign-in page (a loop).

const test = require('node:test');
const assert = require('node:assert/strict');

const { safeReturn, RETURN_MAX } = require('../src/flash');

const REFUSED = [
  // Another host.
  '//evil.example',
  '//evil.example/path',
  '///evil.example',
  '/\\evil.example',
  '/\\/evil.example',
  '\\\\evil.example',
  'https://evil.example',
  'http://evil.example/',
  'HTTPS://evil.example',
  '//evil.example%2F',
  // Percent-encoded slashes and backslashes, decoded once.
  '/%2F%2Fevil.example',
  '/%2f%2fevil.example',
  '/%2Fevil.example',
  '/%5Cevil.example',
  '/%5cevil.example',
  '%2F%2Fevil.example',
  // Tabs and newlines, which browsers strip ("/\t/evil" is "//evil").
  '/\t/evil.example',
  '/\n/evil.example',
  '/\r\n/evil.example',
  '/%09/evil.example',
  '/%0A/evil.example',
  '/%0d%0a/evil.example',
  '/a\u0000b',
  '/a%00b',
  '/a\u007fb',
  // Schemes and other non-paths.
  'javascript:alert(1)',
  'JavaScript:alert(1)',
  ' javascript:alert(1)',
  'data:text/html,<script>alert(1)</script>',
  'evil.example',
  '',
  ' /checks',
  '.',
  '../etc',
  // Sign-in pages (loops), however spelled.
  '/auth/login',
  '/auth/login?return_to=/',
  '/auth/reauth',
  '/auth',
  '/auth?x=1',
  '/AUTH/login',
  '/Auth/Totp',
  '/%61uth/login',
  '/auth%2Flogin',
  '/auth\\login',
  // Malformed escapes and oversized values.
  '/%E0%A4%A',
  '/%',
  `/${'a'.repeat(RETURN_MAX)}`,
  // Not strings.
  undefined,
  null,
  42,
  ['/checks'],
  { toString: () => '/checks' },
];

const KEPT = [
  '/',
  '/checks',
  '/checks/web1%3Apm2%3Aa%2Fb',
  '/incidents?state=open',
  '/settings?tab=users&view=pending',
  '/settings/users/8',
  '/servers#disks',
  '/authors',
  '/authentication-help',
  '/account',
  '/javascript:alert(1)',
  '/search?q=%2F%2Fevil',
  `/${'a'.repeat(RETURN_MAX - 1)}`,
];

test('safeReturn refuses every way out of this site, and sign-in pages', () => {
  for (const bad of REFUSED) {
    assert.equal(safeReturn(bad), '/', JSON.stringify(bad));
  }
});

test('safeReturn keeps same-site paths as given', () => {
  for (const good of KEPT) {
    assert.equal(safeReturn(good), good, good);
  }
});

test('safeReturn counts bytes, not characters', () => {
  const half = RETURN_MAX / 2;
  assert.equal(safeReturn(`/${'é'.repeat(half)}`), '/', 'two bytes each: over the limit');
  assert.equal(safeReturn(`/${'é'.repeat(half - 1)}`), `/${'é'.repeat(half - 1)}`);
});
