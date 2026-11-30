'use strict';

const fs = require('node:fs');
const path = require('node:path');

// Page route modules under src/routes, registered in this order by createApp.
const routes = ['actions', 'dashboard', 'servers', 'inventory', 'java', 'packages', 'containers', 'checks', 'discovered', 'incidents', 'oncall', 'status-pages', 'settings'];

// The sign-in pages (auth.js: native sign-in) and Your account
// (account.js), and OIDC (oidc.js) once it ships: each is registered when
// its module exists.
for (const m of ['auth', 'oidc', 'account']) {
  if (fs.existsSync(path.join(__dirname, `${m}.js`))) routes.push(m);
}

// The Pro edition adds its page modules in pro.js; the open source build has none.
if (fs.existsSync(path.join(__dirname, 'pro.js'))) routes.push(...require('./pro'));

module.exports = routes;
