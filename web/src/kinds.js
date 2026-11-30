'use strict';

const { checkHref } = require('./view');

// RUN_FROM is the commented run_from example appended to the templates of
// the outside check types an agent can run (not ping).
const RUN_FROM = `# Run from agents inside a private network instead of central:
# run_from:
#   agents: { host: ["app-qa-01*"] }   # or tags: { env: [qa] }
#   central: false                      # true: also run from central
#   quorum: 1                           # default: half the locations, rounded up
# \${secret:x} resolves on the agent; add the host to its probes.secret_hosts
`;

// Starter YAML per kind and type. Each is one object with its name left
// empty for the user to fill in.
const CHECK_TEMPLATES = {
  http: `name:
type: http
env: prod
severity: warning
url: https://
expect:
  status: 200
# Basic auth: uptight builds the Authorization header; keep the password in a secret.
# basic_auth:
#   username: monitor
#   password: \${secret:http_basic_password}
` + RUN_FROM,
  'http-flow': `name:
type: http-flow
env: prod
severity: warning
# Basic auth for every step (a step can set its own basic_auth):
# basic_auth:
#   username: monitor
#   password: \${secret:http_basic_password}
steps:
  - get: https://
    expect:
      status: 200
  - get: https://
    expect:
      status: 200
` + RUN_FROM,
  tcp: `name:
type: tcp
env: prod
severity: warning
host:
port: 443
` + RUN_FROM,
  ping: `name:
type: ping
env: prod
severity: warning
host:
`,
  cert: `name:
type: cert
env: prod
severity: warning
host:
port: 443
# cert:
#   warn_days: 14   # default: defaults.cert_warn_days, else 5
` + RUN_FROM,
  dns: `name:
type: dns
env: prod
severity: warning
host:
record: A
` + RUN_FROM,
};

// settingsKind is a kind edited from the Settings pages.
function settingsKind(slug, label, singular, templates) {
  return {
    slug,
    label,
    singular,
    listPath: `/settings?tab=${slug}`,
    detailPath: () => `/settings?tab=${slug}`,
    editPath: name => `/settings/${slug}/${encodeURIComponent(name)}/edit`,
    templates,
  };
}

// KINDS are the UI-editable config kinds, keyed by URL slug.
const KINDS = Object.freeze({
  checks: {
    slug: 'checks',
    label: 'Checks',
    singular: 'check',
    listPath: '/checks',
    detailPath: checkHref,
    editPath: name => `${checkHref(name)}/edit`,
    templates: CHECK_TEMPLATES,
  },
  channels: settingsKind('channels', 'Channels', 'channel', {
    slack: `name:
type: slack
webhook_url: \${secret:}
`,
    email: `name:
type: email
smtp_host:
smtp_port: 587
# Port 465 needs smtp_port: 465 and tls: true. A relay without login needs starttls: false and no username or password lines.
username:
password: \${secret:smtp_password}
from:
to: []
`,
    pushover: `name:
type: pushover
token: \${secret:pushover_token}
user_key: \${secret:pushover_user}
`,
    ntfy: `name:
type: ntfy
server: https://ntfy.sh
# On a public server, anyone who knows the topic reads its alerts: keep it in a secret.
topic: \${secret:ntfy_topic}
# A protected topic: token: \${secret:ntfy_token}, or username: and password: \${secret:ntfy_password}
`,
    webhook: `name:
type: webhook
url: \${secret:webhook_url}
# The webhook_auth secret holds the whole header value, such as Bearer <token>.
headers:
  Authorization: \${secret:webhook_auth}
`,
  }),
  'alert-rules': settingsKind('alert-rules', 'Alert rules', 'alert rule', {
    rule: `name:
match:
  env: prod
  severity: critical
channels: []
# escalation: prod-critical   # page more people when nobody acknowledges
`,
  }),
  escalations: settingsKind('escalations', 'Escalations', 'escalation', {
    chain: `name:
levels: [down]
steps:
  - after: 0m
    notify: []
  - after: 15m
    notify: []
# repeat_last_every: 30m
`,
  }),
  oncall: settingsKind('oncall', 'On-call rotations', 'on-call rotation', {
    rotation: `name:
timezone: UTC
every: 1w
handoff: { day: monday, at: "09:00" }
start: 2026-01-05
rotation: []
`,
  }),
  services: settingsKind('services', 'Services', 'service', {
    service: `name:
display:
members:
  checks: []
`,
  }),
  'discovery-rules': settingsKind('discovery-rules', 'Discovery rules', 'discovery rule', {
    rule: `name:
action: watch
kind: pm2
identity: []
`,
    disk: `name:
action: watch
kind: disk
identity: []
disk:
  warn_pct: 85
  crit_pct: 95
  inode_warn_pct: 85
  inode_crit_pct: 95
`,
    cpu: `name:
action: watch
kind: cpu
cpu:
  warn_pct: 90
  crit_pct: 95
  window: 5m
  pressure_warn_pct: 40
`,
    memory: `name:
action: watch
kind: memory
memory:
  warn_pct: 90
  crit_pct: 95
  window: 5m
  pressure_warn_pct: 40
`,
    io: `name:
action: watch
kind: io
io:
  warn_pct: 90
  crit_pct: 95
  window: 5m
  pressure_warn_pct: 40
`,
  }),
  maintenance: settingsKind('maintenance', 'Maintenance', 'maintenance window', {
    'one-off': `name:
reason:
targets:
  - service:
start: 2026-01-01T02:00:00Z
end: 2026-01-01T04:00:00Z
`,
    recurring: `name:
reason:
targets:
  - tags: {env: prod}
repeat:
  days: [sun]
  at: "02:00"
  duration: 2h
  timezone: UTC
`,
  }),
  'status-pages': {
    slug: 'status-pages',
    label: 'Status pages',
    singular: 'status page',
    listPath: '/status-pages',
    detailPath: n => `/status-pages/${encodeURIComponent(n)}`,
    editPath: n => `/status-pages/${encodeURIComponent(n)}/edit`,
    active: 'status-pages',
    templates: {
      page: `name:
title:
services:
  - service:
    display:
`,
    },
  },
  'tag-rules': settingsKind('tag-rules', 'Tag rules', 'tag rule', {
    runs: `name:
match: { runs: [pm2, node, java] }
tags: { role: app }
`,
    rule: `name:
match:
  host: []
tags: {}
`,
  }),
});

// kindBySlug returns the kind for a URL slug, or undefined.
function kindBySlug(slug) {
  return Object.prototype.hasOwnProperty.call(KINDS, slug) ? KINDS[slug] : undefined;
}

module.exports = { KINDS, kindBySlug };
