// Uptight docs: builds the sidebar (with search) from NAV, marks the
// current page, adds the previous/next links and copy buttons.
(function () {
  'use strict';
  // NAV is the one list of pages: [section, [[file, title, keywords], ...]].
  var NAV = [
    ['Getting started', [
      ['index.html', 'Overview', 'introduction architecture central agent web'],
      ['install-central.html', 'Install central', 'server postgres docker compose deb nix nixos flake build apt public_url license license pro web ui token port 8090 8091 8092'],
      ['downloads.html', 'Downloads and verification', 'download release apt repository packages deb docker image ghcr tags binaries tarball sha256sums gpg signature verify keys fingerprint cosign pro channel community edition eula'],
    ]],
    ['Using Uptight', [
      ['using-uptight.html', 'Using the web UI', 'dashboard checks incidents servers disks java containers discovered approve ignore security fix now how to fix settings fleet upgrade data sources config on-call status pages mcp claude ai mute acknowledge test now run now config_quiet quiet grouped resolves quiet_resolve thresholds retire revoke retry_interval zip phase timings dns tls ttfb download size daily digest daily_digest group_alerts service alert grouping'],
      ['sign-in.html', 'Built-in sign-in', 'sign in login log in password two-factor 2fa mfa totp authenticator recovery codes local accounts native auth.mode setup link reset password locked lockout unlock break-glass sessions keep me signed in reauth secret key public_url https allow_http'],
      ['users-and-roles.html', 'Users and roles', 'users roles rbac permissions viewer responder editor admin none pending sso proxy header x-forwarded-user tokens api token mcp token service account ci relay token uptight_web_token auth init secrets account disable'],
    ]],
    ['Agent', [
      ['agent-linux.html', 'Linux', 'ubuntu debian rocky rhel systemd deb raspberry pi arm apt install-agent.sh one-line installer curl nixos remediation self-update'],
      ['agent-macos.html', 'macOS', 'launchd plist apple silicon intel'],
      ['agent-windows.html', 'Windows', 'service powershell install-agent.ps1 one-line installer programdata server'],
      ['agent-freebsd.html', 'FreeBSD', 'rc.d daemon zfs ufs'],
      ['agent-config.html', 'Agent configuration', 'agent.yaml enrollment token central_url ca_file proxy tags state secrets upgrade_url report_packages packages_interval observe_interval remediation containers'],
      ['containers.html', 'Docker containers', 'docker container compose daemon docker.sock socket crash loop restart unhealthy health check oom out of memory image uptight.name uptight.watch restart policy containers.enabled'],
    ]],
    ['Without the agent', [
      ['data-sources.html', 'Data sources', 'push telegraf prometheus influxdb snmp ssh netdata glances'],
    ]],
    ['Help', [
      ['troubleshooting.html', 'Troubleshooting', 'error silent enroll 409 401 78 logs disk not found stale no data host key timeout upgrade rolled back self-update remediation fix now refused java node demo docker container socket'],
      ['faq.html', 'FAQ', 'pricing pro community license ports security demo self-update mcp kubernetes logs containers sso roles sign-in login two-factor telemetry privacy feature request bug report ideas feedback support'],
    ]],
  ];

  var here = location.pathname.split('/').pop() || 'index.html';
  var side = document.querySelector('.side');
  if (!side) return;

  function el(tag, attrs, text) {
    var e = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    if (text) e.textContent = text;
    return e;
  }

  var nav = el('nav', { 'aria-label': 'Documentation' });
  var flat = [];
  NAV.forEach(function (sec) {
    nav.appendChild(el('h4', {}, sec[0]));
    var ul = el('ul');
    sec[1].forEach(function (p) {
      flat.push({ file: p[0], title: p[1], section: sec[0], words: (p[1] + ' ' + sec[0] + ' ' + p[2]).toLowerCase() });
      var a = el('a', { href: p[0] }, p[1]);
      if (p[0] === here) a.setAttribute('aria-current', 'page');
      var li = el('li');
      li.appendChild(a);
      ul.appendChild(li);
    });
    nav.appendChild(ul);
  });

  var toggle = el('button', { type: 'button', class: 'btn btn-ghost btn-sm menu-toggle', 'aria-expanded': 'false' }, 'Docs menu');
  var search = el('input', { type: 'search', placeholder: 'Search the docs', 'aria-label': 'Search the docs' });
  var results = el('ul', { class: 'results', hidden: '' });
  side.appendChild(toggle);
  side.appendChild(search);
  side.appendChild(results);
  side.appendChild(nav);
  side.classList.add('collapsed');
  toggle.addEventListener('click', function () {
    var open = side.classList.toggle('collapsed') === false;
    toggle.setAttribute('aria-expanded', String(open));
  });

  search.addEventListener('input', function () {
    var q = search.value.trim().toLowerCase();
    results.textContent = '';
    if (!q) { results.hidden = true; nav.hidden = false; return; }
    var terms = q.split(/\s+/);
    var hits = flat.filter(function (p) { return terms.every(function (t) { return p.words.indexOf(t) >= 0; }); });
    // The page being read is searched in full too: its headings link here.
    document.querySelectorAll('.doc h2[id], .doc h3[id], details.qa[id]').forEach(function (h) {
      var text = (h.tagName === 'DETAILS' ? h.querySelector('summary').textContent : h.textContent);
      var body = (h.tagName === 'DETAILS' ? h.textContent : text).toLowerCase();
      if (terms.every(function (t) { return body.indexOf(t) >= 0; })) {
        hits.push({ file: '#' + h.id, title: text, section: 'On this page' });
      }
    });
    nav.hidden = true;
    results.hidden = false;
    if (!hits.length) { results.appendChild(el('li', { class: 'none' }, 'No page matches')); return; }
    hits.slice(0, 20).forEach(function (h) {
      var li = el('li', { class: 'hit' });
      var a = el('a', { href: h.file }, h.title);
      a.appendChild(el('small', {}, h.section));
      li.appendChild(a);
      results.appendChild(li);
    });
  });

  // Previous and next page.
  var i = flat.findIndex(function (p) { return p.file === here; });
  var doc = document.querySelector('.doc');
  if (doc && i >= 0) {
    var pager = el('nav', { class: 'pager', 'aria-label': 'Previous and next page' });
    if (i > 0) {
      var prev = el('a', { href: flat[i - 1].file }, flat[i - 1].title);
      prev.insertBefore(el('small', {}, '← Previous'), prev.firstChild);
      pager.appendChild(prev);
    }
    if (i < flat.length - 1) {
      var next = el('a', { href: flat[i + 1].file, class: 'next' }, flat[i + 1].title);
      next.insertBefore(el('small', {}, 'Next →'), next.firstChild);
      pager.appendChild(next);
    }
    doc.appendChild(pager);
  }

  // A link to a troubleshooting entry (#id on a details.qa) opens it.
  function openTarget() {
    var id = decodeURIComponent(location.hash.slice(1));
    var t = id && document.getElementById(id);
    if (t && t.tagName === 'DETAILS') {
      t.open = true;
      t.scrollIntoView();
    }
  }
  window.addEventListener('hashchange', openTarget);
  openTarget();

  // Copy buttons on code blocks.
  document.querySelectorAll('.doc pre').forEach(function (pre) {
    var b = el('button', { type: 'button', class: 'copy' }, 'Copy');
    b.addEventListener('click', function () {
      navigator.clipboard.writeText(pre.querySelector('code').innerText).then(function () {
        b.textContent = 'Copied';
        setTimeout(function () { b.textContent = 'Copy'; }, 1500);
      });
    });
    pre.appendChild(b);
  });
})();
